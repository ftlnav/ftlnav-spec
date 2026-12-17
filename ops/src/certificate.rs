use crate::{artifact::LEGO, instance::Layout, lifecycle::Services, private};
use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, symlink},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::process::Command;

const KEY_LIMIT: u64 = 128 * 1024;
const CERT_LIMIT: u64 = 512 * 1024;
const EXTERNAL_PEM: &str = "external-pem";
const MANAGED_ACME: &str = "acme-managed";

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Dns,
    Http,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub method: Option<Method>,
    pub domain: Option<String>,
    pub email: Option<String>,
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloudflare_zone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_tcp_only: Option<bool>,
    #[serde(default)]
    pub secret_files: BTreeMap<String, PathBuf>,
    pub http_address: Option<SocketAddr>,
    pub trust_ca: Option<PathBuf>,
    pub directory: Option<String>,
    pub directory_ca: Option<PathBuf>,
    pub backend_archive: Option<PathBuf>,
    #[serde(default)]
    pub staging: bool,
    #[serde(default)]
    pub accept_terms: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terms_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terms_accepted_at: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub share_account: bool,
}

#[derive(Clone, Serialize)]
pub struct Paths {
    pub certificate: PathBuf,
    pub key: PathBuf,
    pub trust_ca: Option<PathBuf>,
}

pub struct Certificates<'a> {
    layout: &'a Layout,
    root: PathBuf,
}

impl<'a> Certificates<'a> {
    pub fn new(layout: &'a Layout) -> Self {
        Self {
            layout,
            root: layout.state.join("certificates"),
        }
    }

    pub(crate) fn renewal_options(&self) -> Result<Options> {
        let raw = self.retained_settings()?;
        let options: Options =
            toml::from_str(&raw).map_err(|_| anyhow::anyhow!("invalid stored ACME settings"))?;
        if !self.active_marker(MANAGED_ACME)? {
            self.verify_legacy_ownership(&options)?;
        }
        Ok(options)
    }

    fn verify_legacy_ownership(&self, options: &Options) -> Result<()> {
        let domain = options
            .domain
            .as_deref()
            .context("stored ACME domain is missing")?;
        validate_domain(domain)?;
        let (_, namespace) = acme_directory(options)?;
        let issued = self.root.join(namespace).join("certificates");
        let paths = self.managed_paths();
        let certificate = bounded(&paths.certificate, CERT_LIMIT)?;
        let key = bounded(&paths.key, KEY_LIMIT)?;
        // A legacy import could copy ACME settings even if the PEM came from another issuer.
        ensure!(
            bounded(&issued.join(format!("{domain}.crt")), CERT_LIMIT)
                .is_ok_and(|stored| stored == certificate)
                && bounded(&issued.join(format!("{domain}.key")), KEY_LIMIT)
                    .is_ok_and(|stored| stored == key),
            "cannot verify ACME ownership for the active certificate; use cert import or cert issue explicitly"
        );
        Ok(())
    }

    fn active_marker(&self, marker: &str) -> Result<bool> {
        match fs::symlink_metadata(self.root.join("active").join(marker)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error).context("read active certificate ownership"),
        }
    }

    fn retained_settings(&self) -> Result<String> {
        let path = self.root.join("active/acme.toml");
        match fs::symlink_metadata(&path) {
            Ok(_) => private::read_secret(&path, CERT_LIMIT),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                private::read_secret(&self.root.join("acme.toml"), CERT_LIMIT)
            }
            Err(error) => Err(error).context("read active ACME settings"),
        }
    }

    pub fn managed_paths(&self) -> Paths {
        let active = self.root.join("active");
        Paths {
            certificate: active.join("fullchain.pem"),
            key: active.join("privkey.pem"),
            trust_ca: active
                .join("ca.pem")
                .is_file()
                .then(|| active.join("ca.pem")),
        }
    }

    pub async fn import(
        &self,
        cert: &Path,
        key: &Path,
        ca: Option<&Path>,
        host: &str,
        reload: bool,
    ) -> Result<Paths> {
        validate_domain(host)?;
        let _lock = self.lock()?;
        self.publish(cert, key, ca, host, None, reload).await
    }

    pub async fn obtain(&self, input: &Options, reload: bool) -> Result<Paths> {
        let _lock = self.lock()?;
        self.obtain_locked(input, false, reload).await
    }

    pub async fn renew(&self, reload: bool) -> Result<Option<Paths>> {
        self.renew_for(reload, None).await
    }

    pub async fn renew_for(
        &self,
        reload: bool,
        expected_host: Option<&str>,
    ) -> Result<Option<Paths>> {
        let _lock = self.lock()?;
        if self.active_marker(EXTERNAL_PEM)? {
            return Ok(None);
        }
        let options = self.renewal_options()?;
        check_listener(expected_host, options.domain.as_deref())?;
        self.obtain_locked(&options, true, reload).await.map(Some)
    }

    async fn obtain_locked(&self, input: &Options, renew: bool, reload: bool) -> Result<Paths> {
        let method = input
            .method
            .context("choose DNS-01 or HTTP-01 in the certificate profile")?;
        let domain = input.domain.as_deref().context("ACME domain is required")?;
        validate_domain(domain)?;
        let email = input
            .email
            .as_deref()
            .context("ACME contact email is required")?;
        validate_email(email)?;
        ensure!(
            input.accept_terms,
            "record acceptance of the CA terms in the certificate profile"
        );
        ensure!(
            !input.staging || input.trust_ca.is_some(),
            "staging requires an explicit staging trust bundle"
        );
        if let Some(ca) = &input.trust_ca {
            ensure!(
                ca.is_absolute() && ca.is_file(),
                "ACME trust bundle must be an absolute file path"
            );
        }
        let (directory, namespace) = acme_directory(input)?;
        let mut retained = input.clone();
        if !renew || input.terms_accepted_at.is_some() {
            let current = terms(input).await?;
            if renew || input.terms_accepted_at.is_some() {
                ensure!(
                    input.terms_url == current,
                    "CA subscriber agreement changed; review the current terms and run cert issue explicitly"
                );
            }
            retained.terms_url = current;
            retained.terms_accepted_at = input.terms_accepted_at.or(Some(
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            ));
        }
        let acme = self.root.join(&namespace);
        private::private_dir(&acme)?;
        let _account = if input.share_account {
            Some(shared_account(self.layout, &acme, &namespace, email)?)
        } else {
            None
        };
        let cache = self.layout.cache.join("acme-tools");
        let lego = match LEGO.installed(&cache)? {
            Some(executable) => executable,
            None => {
                LEGO.install(&cache, input.backend_archive.as_deref())
                    .await?
            }
        };
        let mut command = Command::new(lego);
        command
            .arg("run")
            .env_clear()
            .env("HOME", &acme)
            .env("PATH", "/usr/bin:/bin")
            .arg("--path")
            .arg(&acme)
            .arg("--email")
            .arg(email)
            .arg("--domains")
            .arg(domain)
            .arg("--accept-tos")
            .args([
                "--key-type",
                "EC256",
                "--http-timeout",
                "15",
                "--overall-request-limit",
                "18",
                "--no-random-sleep",
            ])
            .arg("--server")
            .arg(directory);
        if let Some(path) = &input.directory_ca {
            ensure!(
                path.is_absolute() && path.is_file(),
                "the ACME directory CA must be an absolute file path"
            );
            command.env("LEGO_CA_CERTIFICATES", path);
        }
        let _dns_operation =
            matches!(method, Method::Dns).then(crate::terminal::DnsOperation::begin);
        let mut limit = Duration::from_secs(180);
        let mut challenge = None;
        match method {
            Method::Dns => {
                let provider = input
                    .provider
                    .as_deref()
                    .context("choose a supported Lego DNS provider")?;
                let files = provider_secrets(provider, &input.secret_files)?;
                let rfc2136 = provider == "dnsupdate";
                let authorities = if rfc2136 {
                    let server = files
                        .get("DNSUPDATE_NAMESERVER")
                        .context("RFC2136 requires an explicit DNSUPDATE_NAMESERVER file")?;
                    vec![private::read_secret(server, 8192)?]
                } else if provider == "cloudflare"
                    && let Some(zone) = &input.cloudflare_zone
                {
                    let token = private::read_secret(&files["CLOUDFLARE_DNS_API_TOKEN"], 8192)?;
                    crate::setup::verify_cloudflare(zone, domain, &token).await?
                } else {
                    Vec::new()
                };
                let tcp_only =
                    crate::dns::preflight(domain, authorities, input.dns_tcp_only.unwrap_or(false))
                        .await?;
                retained.dns_tcp_only = Some(tcp_only);
                let (english, chinese) = if tcp_only {
                    (
                        "ACME DNS propagation transport: TCP only",
                        "ACME DNS 传播检测使用 TCP",
                    )
                } else {
                    (
                        "ACME DNS propagation transport: UDP with TCP fallback",
                        "ACME DNS 传播检测使用 UDP，可回退至 TCP",
                    )
                };
                crate::progress::notice(english, chinese);
                command
                    .arg("--dns")
                    .arg(if rfc2136 { "httpreq" } else { provider })
                    .args(["--dns.resolvers", crate::dns::RECURSORS]);
                // An interactive Ctrl-C is handled by the caller. Keep the backend alive
                // until its challenge cleanup or the existing deadline.
                if crate::terminal::handles_interrupt() {
                    command.process_group(0);
                }
                if tcp_only {
                    command.env("LEGO_EXPERIMENTAL_DNS_TCP_ONLY", "true");
                }
                if rfc2136 {
                    let pending = acme.join(format!("pending-dns-{domain}.json"));
                    challenge = Some(
                        crate::rfc2136::Challenge::start(&mut command, &files, domain, &pending)
                            .await?,
                    );
                } else {
                    for (name, path) in files {
                        command.env(format!("{name}_FILE"), path);
                    }
                }
                if provider == "cloudflare" {
                    if let Some(path) = crate::setup::cloudflare_ca_file()? {
                        command.env("SSL_CERT_FILE", path);
                    }
                    // Unpublished names can be negatively cached for half an hour.
                    command
                        .env("CLOUDFLARE_PROPAGATION_TIMEOUT", "1920")
                        .env("CLOUDFLARE_POLLING_INTERVAL", "10");
                    limit = Duration::from_secs(2100);
                } else {
                    limit = Duration::from_secs(900);
                }
            }
            Method::Http => {
                ensure!(
                    input.secret_files.is_empty(),
                    "HTTP-01 does not need DNS credentials"
                );
                let address = input
                    .http_address
                    .context("set the authorized HTTP-01 bind address")?;
                ensure!(
                    address.port() != 0,
                    "HTTP-01 requires a concrete listener port"
                );
                command
                    .arg("--http")
                    .arg("--http.address")
                    .arg(address.to_string());
            }
        }
        let leaf = acme.join("certificates").join(format!("{domain}.crt"));
        let key = acme.join("certificates").join(format!("{domain}.key"));
        ensure!(
            !renew || (leaf.is_file() && key.is_file()),
            "retained ACME certificate files are missing; run cert issue explicitly"
        );
        // Backend diagnostics can include API response bodies. Keep them out of service logs.
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let progress = if matches!(method, Method::Dns) {
            crate::progress::Progress::stage(
                "Waiting for DNS-01 propagation, ACME validation and issuance",
                "等待 DNS-01 传播、ACME 验证与签发",
            )
        } else {
            crate::progress::Progress::stage(
                "Waiting for HTTP-01 validation and ACME issuance",
                "等待 HTTP-01 验证与 ACME 签发",
            )
        };
        if crate::terminal::cancellation_pending() {
            if let Some(challenge) = challenge {
                challenge.cleanup().await?;
            }
            progress.cancelled();
            return Err(crate::terminal::Cancelled.into());
        }
        let status = tokio::time::timeout(limit, command.status()).await;
        if let Some(challenge) = challenge {
            challenge.cleanup().await?;
        }
        let status = status.context("ACME backend timed out; verify the isolated challenge and its cleanup before retrying")?
            .context("start the pinned ACME backend")?;
        ensure!(
            status.success(),
            "ACME attempt failed; check challenge reachability, DNS token scope and CA rate limits"
        );
        if crate::terminal::cancellation_pending() {
            progress.cancelled();
            return Err(crate::terminal::Cancelled.into());
        }
        progress.finish();
        let progress = crate::progress::Progress::stage(
            "Verifying the issued certificate",
            "核验证书与信任链",
        );
        if input.staging {
            verify(&leaf, &key, input.trust_ca.as_deref(), domain).await?;
            progress.finish();
            return Ok(Paths {
                certificate: leaf,
                key,
                trust_ca: input.trust_ca.clone(),
            });
        }
        let settings = toml::to_string(&retained)?;
        let paths = self
            .publish(
                &leaf,
                &key,
                input.trust_ca.as_deref(),
                domain,
                Some(&settings),
                reload,
            )
            .await?;
        progress.finish();
        Ok(paths)
    }

    pub async fn install_timer(&self) -> Result<String> {
        let _lock = self.lock()?;
        ensure!(
            !self.active_marker(EXTERNAL_PEM)?,
            "the active certificate is externally managed; issue an ACME certificate before scheduling renewal"
        );
        self.renewal_options()?;
        Services::new(self.layout)?.install_renewal().await
    }

    pub fn renewable(&self) -> Result<bool> {
        self.active_marker(MANAGED_ACME)
    }

    /// Return the relative active generation for a caller-managed, targeted
    /// service reload. The generation is never an arbitrary filesystem path.
    pub fn active_generation(&self) -> Result<PathBuf> {
        let generation = fs::read_link(self.root.join("active"))
            .context("read active certificate generation")?;
        checked_generation(&self.root, &generation)?;
        Ok(generation)
    }

    pub async fn restore_generation(&self, generation: &Path, host: &str) -> Result<()> {
        let _lock = self.lock()?;
        let prior = checked_generation(&self.root, generation)?;
        verify(
            &prior.certificate,
            &prior.key,
            prior.trust_ca.as_deref(),
            host,
        )
        .await?;
        switch(&self.root, generation)
    }

    async fn publish(
        &self,
        cert: &Path,
        key: &Path,
        ca: Option<&Path>,
        host: &str,
        settings: Option<&str>,
        reload: bool,
    ) -> Result<Paths> {
        let old_paths = self.managed_paths();
        let cert_bytes = bounded(cert, CERT_LIMIT)?;
        let key_bytes = bounded(key, KEY_LIMIT)?;
        let ca_bytes = ca.map(|path| bounded(path, CERT_LIMIT)).transpose()?;
        let same_material = bounded(&old_paths.certificate, CERT_LIMIT).ok().as_ref()
            == Some(&cert_bytes)
            && bounded(&old_paths.key, KEY_LIMIT).ok().as_ref() == Some(&key_bytes)
            && old_paths
                .trust_ca
                .as_ref()
                .and_then(|path| bounded(path, CERT_LIMIT).ok())
                == ca_bytes;
        let same_ownership = match settings {
            Some(expected) => {
                self.active_marker(MANAGED_ACME)?
                    && private::read_secret(&self.root.join("active/acme.toml"), CERT_LIMIT)
                        .is_ok_and(|stored| stored == expected)
            }
            None => self.active_marker(EXTERNAL_PEM)?,
        };
        if same_material && same_ownership {
            verify(
                &old_paths.certificate,
                &old_paths.key,
                old_paths.trust_ca.as_deref(),
                host,
            )
            .await?;
            return Ok(old_paths);
        }
        let staging = tempfile::Builder::new()
            .prefix("generation-")
            .tempdir_in(&self.root)?;
        let root = staging.path();
        let next = Paths {
            certificate: root.join("fullchain.pem"),
            key: root.join("privkey.pem"),
            trust_ca: ca_bytes.as_ref().map(|_| root.join("ca.pem")),
        };
        private::atomic(&next.certificate, &cert_bytes, 0o600)?;
        private::atomic(&next.key, &key_bytes, 0o600)?;
        if let (Some(path), Some(contents)) = (&next.trust_ca, &ca_bytes) {
            private::atomic(path, contents, 0o600)?;
        }
        if let Some(settings) = settings {
            // Renewal settings must move with the certificate and key through activation.
            private::atomic(&root.join("acme.toml"), settings.as_bytes(), 0o600)?;
            private::atomic(&root.join(MANAGED_ACME), b"managed\n", 0o600)?;
        } else {
            // This also suppresses fallback to pre-generation ACME settings.
            private::atomic(&root.join(EXTERNAL_PEM), b"external\n", 0o600)?;
        }
        verify(&next.certificate, &next.key, next.trust_ca.as_deref(), host).await?;
        let services = Services::new(self.layout)?;
        let _maintenance = reload.then(|| services.lock()).transpose()?;
        let running = reload && !same_material && services.status().await?.active == Some(true);
        let active = self.root.join("active");
        let previous = match fs::read_link(&active) {
            Ok(path) => Some(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error).context("read active certificate generation"),
        };
        let retained = staging.keep();
        let generation = retained
            .file_name()
            .context("unexpected certificate storage")?;
        switch(&self.root, Path::new(generation))?;
        if running && let Err(reason) = services.restart().await {
            match previous {
                Some(prior) => switch(&self.root, &prior)?,
                None => fs::remove_file(&active)?,
            }
            services
                .restart()
                .await
                .context("service failed with both candidate and previous certificate material")?;
            bail!("certificate activation rolled back: {reason}");
        }
        Ok(self.managed_paths())
    }

    fn lock(&self) -> Result<File> {
        private::private_dir(&self.layout.state)?;
        private::private_dir(&self.root)?;
        let path = self.root.join("certificate.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        private::owned(&path, &file.metadata()?)?;
        FileExt::try_lock_exclusive(&file)
            .context("another operation is managing this certificate")?;
        Ok(file)
    }
}

fn shared_account(layout: &Layout, acme: &Path, namespace: &str, email: &str) -> Result<File> {
    use sha2::{Digest, Sha256};

    let identity = hex::encode(Sha256::digest(format!("{namespace}\n{email}")));
    let parent = layout.config.join("acme-accounts");
    private::private_dir(&parent)?;
    let root = parent.join(identity);
    private::private_dir(&root)?;
    let path = root.join("account.lock");
    let lock = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)?;
    private::owned(&path, &lock.metadata()?)?;
    ensure!(lock.metadata()?.is_file(), "invalid ACME account lock");
    FileExt::try_lock_exclusive(&lock).context("another instance is using this ACME account")?;
    let target = root.join("accounts");
    private::private_dir(&target)?;
    let link = acme.join("accounts");
    match fs::symlink_metadata(&link) {
        Ok(metadata) => ensure!(
            metadata.file_type().is_symlink() && fs::read_link(&link)? == target,
            "the instance already owns an ACME account; keep the existing account instead"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => symlink(&target, &link)?,
        Err(error) => return Err(error.into()),
    }
    Ok(lock)
}

fn acme_directory(options: &Options) -> Result<(String, String)> {
    use sha2::{Digest, Sha256};
    if let Some(directory) = &options.directory {
        let url = reqwest::Url::parse(directory).context("invalid ACME directory URL")?;
        ensure!(
            url.scheme() == "https"
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "the ACME directory must be HTTPS without credentials, query or fragment"
        );
        let digest = hex::encode(Sha256::digest(url.as_str().as_bytes()));
        let prefix = if options.staging {
            "staging-directory"
        } else {
            "directory"
        };
        return Ok((url.to_string(), format!("{prefix}-{}", &digest[..24])));
    }
    let (endpoint, namespace) = if options.staging {
        (
            "https://acme-staging-v02.api.letsencrypt.org/directory",
            "staging",
        )
    } else {
        (
            "https://acme-v02.api.letsencrypt.org/directory",
            "production",
        )
    };
    Ok((endpoint.to_owned(), namespace.to_owned()))
}

pub(crate) async fn terms(input: &Options) -> Result<Option<String>> {
    #[derive(Deserialize)]
    struct Directory {
        meta: Option<Meta>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Meta {
        terms_of_service: Option<String>,
    }

    let (directory, _) = acme_directory(input)?;
    let mut client = crate::setup::client();
    if let Some(path) = &input.directory_ca {
        ensure!(
            path.is_absolute(),
            "the ACME directory CA must be an absolute file path"
        );
        for certificate in reqwest::Certificate::from_pem_bundle(&bounded(path, CERT_LIMIT)?)? {
            client = client.add_root_certificate(certificate);
        }
    }
    let result = client
        .build()?
        .get(directory)
        .send()
        .await?
        .error_for_status()?
        .json::<Directory>()
        .await
        .context("invalid ACME directory metadata")?;
    let terms = result.meta.and_then(|meta| meta.terms_of_service);
    if let Some(value) = &terms {
        let url = reqwest::Url::parse(value).context("invalid CA terms URL")?;
        let inline = input.directory.is_some()
            && input.directory_ca.is_some()
            && value.starts_with("data:text/plain,");
        let https = url.scheme() == "https"
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none();
        ensure!(
            (https || inline) && value.len() <= 2048 && !value.chars().any(char::is_control),
            "use HTTPS CA terms or bounded plain text terms from a controlled CA"
        );
    }
    Ok(terms)
}

pub(crate) fn validate_email(email: &str) -> Result<()> {
    let Some((local, domain)) = email.split_once('@') else {
        bail!("invalid ACME contact email");
    };
    ensure!(
        !local.is_empty()
            && !domain.contains('@')
            && email.len() <= 254
            && !email.chars().any(|c| c.is_control() || c.is_whitespace()),
        "invalid ACME contact email"
    );
    validate_domain(domain).context("invalid ACME contact email domain")
}

pub(crate) fn provider_secrets(
    provider: &str,
    files: &BTreeMap<String, PathBuf>,
) -> Result<BTreeMap<String, PathBuf>> {
    ensure!(
        !provider.is_empty()
            && provider != "exec"
            && provider != "manual"
            && provider.bytes().all(|byte| byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || byte == b'-'
                || byte == b'_'),
        "use a supported DNS provider; for manual DNS use external PEM import"
    );
    if provider == "cloudflare" {
        ensure!(
            files.contains_key("CLOUDFLARE_DNS_API_TOKEN")
                && files.keys().all(|name| matches!(
                    name.as_str(),
                    "CLOUDFLARE_DNS_API_TOKEN" | "CLOUDFLARE_ZONE_API_TOKEN"
                )),
            "Cloudflare requires scoped DNS and optional Zone tokens supplied in private files"
        );
    }
    for (name, path) in files {
        ensure!(
            !name.is_empty()
                && name.len() <= 80
                && !name.starts_with("LEGO_")
                && !name.ends_with("_FILE")
                && !name.ends_with("_BASE_URL")
                && !name.ends_with("_ENDPOINT")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
            "invalid DNS provider credential variable"
        );
        ensure!(
            path.is_absolute(),
            "DNS credentials require absolute file paths"
        );
        private::read_secret(path, 8192)?;
    }
    Ok(files.clone())
}

pub async fn verify(cert: &Path, key: &Path, ca: Option<&Path>, host: &str) -> Result<String> {
    validate_domain(host)?;
    let host_flag = if host.parse::<std::net::IpAddr>().is_ok() {
        "-verify_ip"
    } else {
        "-verify_hostname"
    };
    let mut chain = Command::new("openssl");
    chain.args(["verify", "-purpose", "sslserver", host_flag, host]);
    if let Some(ca) = ca {
        chain.arg("-CAfile").arg(ca);
    }
    chain.arg("-untrusted").arg(cert).arg(cert);
    openssl(&mut chain, "certificate chain, validity and hostname").await?;
    let names = openssl(
        Command::new("openssl")
            .args(["x509", "-noout", "-ext", "subjectAltName", "-in"])
            .arg(cert),
        "certificate subject alternative names",
    )
    .await?;
    let required = if host_flag == "-verify_ip" {
        "IP Address:"
    } else {
        "DNS:"
    };
    ensure!(
        String::from_utf8_lossy(&names).contains(required),
        "certificate lacks a subject alternative name of the required kind"
    );
    let public = openssl(
        Command::new("openssl")
            .args(["x509", "-noout", "-pubkey", "-in"])
            .arg(cert),
        "certificate public key",
    )
    .await?;
    let private_public = openssl(
        Command::new("openssl")
            .args(["pkey", "-pubout", "-passin", "pass:", "-in"])
            .arg(key),
        "certificate private key",
    )
    .await?;
    ensure!(
        !public.is_empty() && public == private_public,
        "certificate and private key do not match"
    );
    expiration(cert).await
}

pub(crate) async fn expiration(cert: &Path) -> Result<String> {
    let result = openssl(
        Command::new("openssl")
            .args(["x509", "-noout", "-enddate", "-in"])
            .arg(cert),
        "certificate expiry",
    )
    .await?;
    Ok(String::from_utf8(result)?
        .trim()
        .trim_start_matches("notAfter=")
        .to_owned())
}

async fn openssl(command: &mut Command, check: &str) -> Result<Vec<u8>> {
    command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let answer = tokio::time::timeout(Duration::from_secs(5), command.output())
        .await
        .with_context(|| format!("{check}: OpenSSL timed out"))?
        .context("OpenSSL is required for certificate verification")?;
    ensure!(answer.status.success(), "{check} failed");
    Ok(answer.stdout)
}

fn bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = File::open(path)?;
    let mut data = Vec::new();
    file.take(max + 1).read_to_end(&mut data)?;
    ensure!(
        (1..=max).contains(&(data.len() as u64)),
        "certificate material is empty or exceeds size limit"
    );
    Ok(data)
}

pub(crate) fn validate_domain(host: &str) -> Result<()> {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    ensure!(
        host.len() <= 253
            && host.split('.').all(|label| {
                let bytes = label.as_bytes();
                (1..=63).contains(&bytes.len())
                    && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                    && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                    && bytes
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            }),
        "certificate host must be a valid DNS name or IP address"
    );
    Ok(())
}

pub(crate) fn check_listener(expected: Option<&str>, requested: Option<&str>) -> Result<()> {
    if let Some(name) = expected {
        ensure!(
            requested.is_some_and(|host| host.eq_ignore_ascii_case(name)),
            "certificate hostname differs from the configured listener"
        );
    }
    Ok(())
}

// Managed leaves are private regular files. Do not follow a substituted
// generation directory, a linked leaf or a broken optional trust bundle.
fn checked_generation(root: &Path, generation: &Path) -> Result<Paths> {
    use std::os::unix::fs::MetadataExt;
    ensure!(
        generation.file_name() == Some(generation.as_os_str())
            && generation.to_str().is_some_and(|s| {
                s.strip_prefix("generation-")
                    .is_some_and(|suffix| !suffix.is_empty())
            }),
        "invalid managed certificate generation"
    );
    let directory = root.join(generation);
    for dir in [root, &directory] {
        let meta = fs::symlink_metadata(dir)?;
        // SAFETY: geteuid takes no arguments.
        ensure!(
            meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0,
            "unsafe managed certificate directory"
        );
    }
    let certificate = directory.join("fullchain.pem");
    let key = directory.join("privkey.pem");
    private::open(&certificate)?;
    private::open(&key)?;
    for name in ["acme.toml", MANAGED_ACME, EXTERNAL_PEM, "ca.pem"] {
        let path = directory.join(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                private::open(&path)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    let ca = directory.join("ca.pem");
    Ok(Paths {
        certificate,
        key,
        trust_ca: ca.try_exists()?.then_some(ca),
    })
}

fn switch(root: &Path, generation: &Path) -> Result<()> {
    checked_generation(root, generation)?;
    let staging = tempfile::tempdir_in(root)?;
    let link = staging.path().join("active");
    symlink(generation, &link)?;
    fs::rename(link, root.join("active"))?;
    File::open(root)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_refuses_unsafe_generations_without_switching() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
        let good = Path::new("generation-good");
        let dir = root.join(good);
        private::private_dir(&dir)?;
        private::atomic(&dir.join("fullchain.pem"), b"public", 0o600)?;
        private::atomic(&dir.join("privkey.pem"), b"synthetic", 0o600)?;
        switch(root, good)?;
        symlink(good, root.join("generation-link"))?;
        for invalid in [
            "../generation-good",
            "/generation-good",
            "generation-link",
            "generation-good/.",
            "generation-",
        ] {
            assert!(switch(root, Path::new(invalid)).is_err());
        }
        let bad = root.join("generation-bad");
        private::private_dir(&bad)?;
        for leaf in ["fullchain.pem", "privkey.pem", "ca.pem", "acme.toml"] {
            for name in ["fullchain.pem", "privkey.pem"] {
                private::atomic(&bad.join(name), b"synthetic", 0o600)?;
            }
            let path = bad.join(leaf);
            if path.exists() {
                fs::remove_file(&path)?;
            }
            symlink(dir.join("privkey.pem"), &path)?;
            assert!(switch(root, Path::new("generation-bad")).is_err());
            fs::remove_file(path)?;
        }
        assert_eq!(fs::read_link(root.join("active"))?, good);
        Ok(())
    }

    #[test]
    fn staging_does_not_share_custom_ca_storage() -> Result<()> {
        let mut options = Options {
            directory: Some("https://ca.example.test/directory".to_owned()),
            ..Options::default()
        };
        let (live, live_storage) = acme_directory(&options)?;
        options.staging = true;
        let (staging, staging_storage) = acme_directory(&options)?;
        assert_eq!(live, staging);
        assert_ne!(live_storage, staging_storage);
        Ok(())
    }
}
