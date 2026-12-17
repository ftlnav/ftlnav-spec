use crate::{
    certificate::{self, Certificates, Method, Options, Paths},
    instance::Layout,
    private, terminal,
};
use anyhow::{Context, Result, ensure};
use reqwest::{Client, StatusCode, redirect::Policy};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    net::{IpAddr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const DNS_TOKEN: &str = "CLOUDFLARE_DNS_API_TOKEN";
const API: &str = "https://api.cloudflare.com/client/v4";

type Choice = (&'static str, &'static str, &'static str);
type Choose = fn(&str, &[Choice]) -> Result<Option<&'static str>>;

pub struct Prompts {
    pub choose: Choose,
    pub input: fn(&str, &str, bool) -> Result<Option<String>>,
    pub secret: fn(&str) -> Result<Option<String>>,
    pub confirm: fn(&str) -> Result<Option<bool>>,
}

pub async fn manage(
    layout: &Layout,
    profile: Option<&Path>,
    host: Option<&str>,
    prompt: &Prompts,
) -> Result<Option<serde_json::Value>> {
    manage_with_certificate(layout, host, prompt, |action| {
        crate::command::certificate(layout, profile, action, Some(prompt))
    })
    .await
}

/// Use the same maintenance menu with the product's listener activation path.
pub async fn manage_with_certificate<F, Fut>(
    layout: &Layout,
    host: Option<&str>,
    prompt: &Prompts,
    certificate: F,
) -> Result<Option<serde_json::Value>>
where
    F: FnOnce(crate::command::CertificateAction) -> Fut,
    Fut: std::future::Future<Output = Result<serde_json::Value>>,
{
    use crate::command::{self, CertificateAction, ServiceAction};

    let options = [
        ("status", "Service status", "服务状态"),
        ("start", "Start", "启动"),
        ("stop", "Stop", "停止"),
        ("restart", "Restart", "重启"),
        ("certificate", "Certificates", "证书管理"),
        ("back", "Back", "返回"),
    ];
    let title = format!("Manage {}", layout.name);
    let action = match (prompt.choose)(&title, &options)? {
        Some("status") => ServiceAction::Status,
        Some("start") => ServiceAction::Start,
        Some("stop") => ServiceAction::Stop,
        Some("restart") => ServiceAction::Restart,
        Some("certificate") => {
            let cert = [
                ("certificate", "Show status", "查看状态"),
                (
                    "configure",
                    "Configure or import a certificate",
                    "配置或导入证书",
                ),
                ("renew", "Renew certificate", "续期证书"),
                ("rotate", "Rotate saved token", "更新 Token"),
                ("back", "Back", "返回"),
            ];
            let action = match (prompt.choose)("Certificates", &cert)? {
                Some("certificate") => CertificateAction::Status {
                    host: host.map(str::to_owned),
                },
                Some("configure") => {
                    let host = host.context("this instance has no managed TLS listener; check its protocol and TLS configuration")?;
                    CertificateAction::Setup {
                        host: host.to_owned(),
                    }
                }
                Some("renew")
                    if (prompt.confirm)("Attempt renewal of this instance's certificate?")?
                        == Some(true) =>
                {
                    CertificateAction::Renew
                }
                Some("rotate") => CertificateAction::RotateCredential,
                _ => return Ok(None),
            };
            return certificate(action).await.map(Some);
        }
        _ => return Ok(None),
    };
    command::service(layout, action).await.map(Some)
}

pub struct Setup(Plan);

enum Plan {
    Pem(Paths),
    Acme {
        options: Box<Options>,
        token: Option<(PathBuf, String)>,
    },
}

impl Setup {
    pub fn method(&self) -> &'static str {
        match &self.0 {
            Plan::Pem(_) => "External PEM",
            Plan::Acme { options, .. } => match options.method {
                Some(Method::Dns) => "ACME DNS-01",
                Some(Method::Http) => "ACME HTTP-01",
                None => unreachable!("guided ACME always selects a method"),
            },
        }
    }

    pub fn credential(&self) -> Option<&'static str> {
        match &self.0 {
            Plan::Acme { options, .. } if !options.secret_files.is_empty() => Some("****"),
            _ => None,
        }
    }

    pub async fn apply(self, layout: &Layout, host: &str, reload: bool) -> Result<Paths> {
        let certificates = Certificates::new(layout);
        match self.0 {
            Plan::Pem(paths) => {
                certificates
                    .import(
                        &paths.certificate,
                        &paths.key,
                        paths.trust_ca.as_deref(),
                        host,
                        reload,
                    )
                    .await
            }
            Plan::Acme { options, token } => {
                if let Some((path, value)) = token {
                    private::private_dir(path.parent().context("missing credential directory")?)?;
                    if let Err(error) = private::atomic_new(&path, value.as_bytes()) {
                        if !error
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists)
                        {
                            return Err(error);
                        }
                        ensure!(
                            private::read_secret(&path, 8192)? == value,
                            "a credential was saved during setup; restart setup to reuse it"
                        );
                    }
                }
                certificates.obtain(&options, reload).await
            }
        }
    }
}

pub async fn ask(
    layout: &Layout,
    profile: Option<&Path>,
    host: &str,
    prompt: &Prompts,
) -> Result<Option<Setup>> {
    ask_for_section(layout, profile, host, prompt, "cert").await
}

pub async fn ask_for_section(
    layout: &Layout,
    profile: Option<&Path>,
    host: &str,
    prompt: &Prompts,
    section: &str,
) -> Result<Option<Setup>> {
    certificate::validate_domain(host)?;
    ensure!(
        matches!(section, "cert" | "beacon"),
        "unsupported certificate profile section"
    );
    let proposed: Options = layout.profiles(profile)?.section(section)?;
    let mut choices = [
        (
            "cloudflare",
            "ACME DNS-01 with Cloudflare",
            "ACME DNS-01（Cloudflare）",
        ),
        (
            "rfc2136",
            "ACME DNS-01 with RFC2136",
            "ACME DNS-01（RFC2136）",
        ),
        (
            "other",
            "ACME DNS-01 with another provider",
            "ACME DNS-01（其他服务商）",
        ),
        ("http", "ACME HTTP-01", "ACME HTTP-01"),
        ("pem", "Import external PEM", "导入外部 PEM"),
        ("back", "Back", "返回"),
    ];
    let proposed_method = match (proposed.method, proposed.provider.as_deref()) {
        (Some(Method::Http), _) => Some("http"),
        (Some(Method::Dns), Some("cloudflare")) => Some("cloudflare"),
        (Some(Method::Dns), Some("dnsupdate")) => Some("rfc2136"),
        (Some(Method::Dns), _) => Some("other"),
        _ => None,
    };
    if let Some(index) = choices
        .iter()
        .position(|choice| Some(choice.0) == proposed_method)
    {
        choices.swap(0, index);
    }
    while let Some(method) = (prompt.choose)("Certificate method", &choices)? {
        let attempt = match method {
            "back" => return Ok(None),
            "pem" => ask_pem(host, prompt).await,
            _ => ask_managed(layout, host, method, prompt, &proposed).await,
        };
        match attempt {
            Ok(Some(plan)) => {
                let review = [
                    ("continue", "Use this certificate method", "使用此证书方式"),
                    ("back", "Choose another method", "返回选择证书方式"),
                    ("cancel", "Cancel setup", "取消设置"),
                ];
                match (prompt.choose)("Confirm certificate method", &review)? {
                    Some("continue") => return Ok(Some(Setup(plan))),
                    Some("back") => continue,
                    _ => return Ok(None),
                }
            }
            Ok(None) => return Ok(None),
            Err(error) => {
                let details = error.to_string();
                terminal::info(&format!(
                    "{} · {}",
                    terminal::text("Certificate setup"),
                    terminal::text(&details)
                ));
            }
        }
    }
    Ok(None)
}

fn file_path(value: String) -> Result<PathBuf> {
    let path = PathBuf::from(value);
    ensure!(
        path.is_absolute() && path.is_file(),
        "enter an absolute path to a readable file"
    );
    Ok(path)
}

async fn ask_pem(host: &str, prompt: &Prompts) -> Result<Option<Plan>> {
    let Some(certificate) = (prompt.input)("Certificate chain (absolute path)", "", true)? else {
        return Ok(None);
    };
    let Some(key) = (prompt.input)("Private key (absolute path)", "", true)? else {
        return Ok(None);
    };
    let Some(ca) = (prompt.input)("Private CA bundle (optional)", "", false)? else {
        return Ok(None);
    };
    let paths = Paths {
        certificate: file_path(certificate)?,
        key: file_path(key)?,
        trust_ca: (!ca.is_empty()).then(|| file_path(ca)).transpose()?,
    };
    certificate::verify(
        &paths.certificate,
        &paths.key,
        paths.trust_ca.as_deref(),
        host,
    )
    .await?;
    Ok(Some(Plan::Pem(paths)))
}

async fn ask_managed(
    layout: &Layout,
    host: &str,
    method: &str,
    prompt: &Prompts,
    proposed: &Options,
) -> Result<Option<Plan>> {
    let Some(email) = (prompt.input)(
        "ACME contact email",
        proposed.email.as_deref().unwrap_or(""),
        true,
    )?
    else {
        return Ok(None);
    };
    let email = email.trim().to_owned();
    certificate::validate_email(&email)?;
    let mut options = Options {
        domain: Some(host.to_owned()),
        email: Some(email),
        ..Options::default()
    };
    let mut authorities = [
        ("public", "Let's Encrypt", "Let's Encrypt"),
        ("private", "Controlled ACME CA", "私有 ACME CA"),
        ("back", "Cancel this choice", "取消此选择"),
    ];
    if proposed.directory.is_some() {
        authorities.swap(0, 1);
    }
    match (prompt.choose)("Certificate authority", &authorities)? {
        Some("public") => {}
        Some("private") => {
            let Some(directory) = (prompt.input)(
                "HTTPS ACME directory URL",
                proposed.directory.as_deref().unwrap_or(""),
                true,
            )?
            else {
                return Ok(None);
            };
            let Some(directory_ca) = (prompt.input)(
                "ACME server trust bundle (absolute path)",
                proposed
                    .directory_ca
                    .as_deref()
                    .and_then(Path::to_str)
                    .unwrap_or(""),
                true,
            )?
            else {
                return Ok(None);
            };
            let Some(issuer) = (prompt.input)(
                "Issued certificate trust bundle (absolute path)",
                proposed
                    .trust_ca
                    .as_deref()
                    .and_then(Path::to_str)
                    .unwrap_or(""),
                true,
            )?
            else {
                return Ok(None);
            };
            options.directory = Some(directory);
            options.directory_ca = Some(file_path(directory_ca)?);
            options.trust_ca = Some(file_path(issuer)?);
            let Some(archive) = (prompt.input)(
                "Original pinned Lego archive for offline use (optional)",
                proposed
                    .backend_archive
                    .as_deref()
                    .and_then(Path::to_str)
                    .unwrap_or(""),
                false,
            )?
            else {
                return Ok(None);
            };
            options.backend_archive = (!archive.is_empty())
                .then(|| file_path(archive))
                .transpose()?;
        }
        _ => return Ok(None),
    }
    let mut token = None;
    match method {
        "http" => {
            if (prompt.confirm)(
                "Confirm this hostname resolves here and public TCP port 80 is authorized for HTTP-01?",
            )? != Some(true)
            {
                return Ok(None);
            }
            let suggested = proposed.http_address.map(|address| address.to_string());
            let address = loop {
                let Some(address) = (prompt.input)(
                    "HTTP-01 bind address",
                    suggested.as_deref().unwrap_or("0.0.0.0:80"),
                    true,
                )?
                else {
                    return Ok(None);
                };
                let address: SocketAddr =
                    address.parse().context("invalid HTTP-01 bind address")?;
                if address.port() != 0 && (options.directory.is_some() || address.port() == 80) {
                    break address;
                }
                terminal::info(terminal::translate(
                    terminal::locale(),
                    "The public CA requires TCP port 80 for HTTP-01.",
                    "公共 CA 的 HTTP-01 需要 TCP 80 端口。",
                ));
            };
            TcpListener::bind(address)
                .context("HTTP-01 bind failed; check port ownership or select DNS-01")?;
            options.method = Some(Method::Http);
            options.http_address = Some(address);
        }
        "cloudflare" => {
            terminal::info(terminal::text(
                "Use an authorized token with Zone Read and DNS Edit.",
            ));
            let zone = loop {
                let Some(zone) = (prompt.input)(
                    "Cloudflare zone",
                    proposed.cloudflare_zone.as_deref().unwrap_or(host),
                    true,
                )?
                else {
                    return Ok(None);
                };
                let zone = zone.trim_end_matches('.').to_ascii_lowercase();
                if certificate::validate_domain(&zone).is_ok() && in_zone(host, &zone) {
                    break zone;
                }
                terminal::info(terminal::translate(
                    terminal::locale(),
                    "Enter a zone that contains the certificate hostname.",
                    "请输入包含证书域名的 DNS 区域。",
                ));
            };
            let shared = layout.config.join("credentials/cloudflare").join(&zone);
            let local = layout.state.join("credentials/cloudflare").join(&zone);
            let existing = if local.try_exists()? { &local } else { &shared };
            let stored = match fs::symlink_metadata(existing) {
                Ok(_) => (prompt.confirm)("Reuse the saved Cloudflare token for this zone?")?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(false),
                Err(error) => return Err(error.into()),
            };
            let path;
            if stored == Some(true) {
                private::private_dir(existing.parent().context("missing credential directory")?)?;
                let value = private::read_secret(existing, 8192)?;
                verify_cloudflare(&zone, host, &value).await?;
                path = existing.clone();
            } else if stored == Some(false) {
                let Some(value) = (prompt.secret)("Cloudflare API token")? else {
                    return Ok(None);
                };
                verify_cloudflare(&zone, host, &value).await?;
                let Some(save_shared) = (prompt.confirm)(
                    "Allow this local account to reuse the token in another FTL Nav instance?",
                )?
                else {
                    return Ok(None);
                };
                path = if save_shared { shared } else { local };
                token = Some((path.clone(), value.trim().to_owned()));
            } else {
                return Ok(None);
            }
            options.method = Some(Method::Dns);
            options.provider = Some("cloudflare".to_owned());
            options.cloudflare_zone = Some(zone);
            options.secret_files.insert(DNS_TOKEN.to_owned(), path);
        }
        other => {
            let provider = if other == "rfc2136" {
                if (prompt.confirm)(
                    "Confirm the RFC2136 server authorizes exact TXT updates for this challenge name?",
                )? != Some(true)
                {
                    return Ok(None);
                }
                "dnsupdate".to_owned()
            } else {
                let Some(value) = (prompt.input)(
                    "Lego provider name",
                    proposed.provider.as_deref().unwrap_or(""),
                    true,
                )?
                else {
                    return Ok(None);
                };
                value
            };
            let Some(settings) = (prompt.input)(
                "Provider credential files (NAME=/absolute/file, comma separated)",
                "",
                false,
            )?
            else {
                return Ok(None);
            };
            let files = settings
                .split(',')
                .filter(|value| !value.trim().is_empty())
                .map(|entry| {
                    let (name, path) = entry.split_once('=').context("use NAME=/absolute/file")?;
                    Ok((name.trim().to_owned(), file_path(path.trim().to_owned())?))
                })
                .collect::<Result<BTreeMap<_, _>>>()?;
            options.secret_files = certificate::provider_secrets(&provider, &files)?;
            options.method = Some(Method::Dns);
            options.provider = Some(provider);
        }
    }
    let stage = crate::progress::Progress::stage("Checking the ACME directory", "检查 ACME 目录");
    let terms = certificate::terms(&options).await?;
    stage.finish();
    let label = if let Some(url) = &terms {
        terminal::info(&format!(
            "{}\n{url}",
            terminal::text("CA subscriber agreement")
        ));
        "Accept the CA subscriber agreement?"
    } else {
        ensure!(
            options.directory.is_some(),
            "the public CA did not advertise subscriber agreement terms"
        );
        "Confirm that you are authorized to register an account with the selected CA?"
    };
    if (prompt.confirm)(label)? != Some(true) {
        return Ok(None);
    }
    options.accept_terms = true;
    options.terms_url = terms;
    options.terms_accepted_at = Some(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs());
    let Some(share_account) = (prompt.confirm)(
        "Allow named FTL Nav instances on this account to share this ACME registration?",
    )?
    else {
        return Ok(None);
    };
    options.share_account = share_account;
    Ok(Some(Plan::Acme {
        options: Box::new(options),
        token,
    }))
}

fn in_zone(host: &str, zone: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == zone
        || host
            .strip_suffix(zone)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

pub(crate) fn client() -> reqwest::ClientBuilder {
    Client::builder()
        .user_agent(concat!("FTL-Nav/", env!("CARGO_PKG_VERSION")))
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(15))
}

pub(crate) fn cloudflare_ca_file() -> Result<Option<PathBuf>> {
    let Some(path) = std::env::var_os("SSL_CERT_FILE").map(PathBuf::from) else {
        return Ok(None);
    };
    ensure!(
        path.is_absolute()
            && fs::metadata(&path)?.is_file()
            && fs::metadata(&path)?.len() < 2 * 1024 * 1024,
        "SSL_CERT_FILE must point to an absolute CA bundle file"
    );
    Ok(Some(path))
}

#[derive(Deserialize)]
struct CloudflareResponse<T> {
    success: bool,
    result: T,
}

#[derive(Deserialize)]
struct Zone {
    id: String,
    name: String,
    status: String,
    #[serde(default)]
    name_servers: Vec<String>,
}

pub(crate) async fn verify_cloudflare(zone: &str, host: &str, token: &str) -> Result<Vec<String>> {
    let token = token.trim();
    ensure!(
        (24..=256).contains(&token.len())
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "invalid Cloudflare API token format"
    );
    let mut builder = client();
    if let Some(path) = cloudflare_ca_file()? {
        for certificate in reqwest::Certificate::from_pem_bundle(&fs::read(path)?)? {
            builder = builder.add_root_certificate(certificate);
        }
    }
    let client = builder.build()?;
    let response = client
        .get(format!("{API}/zones"))
        .query(&[("name", zone)])
        .bearer_auth(token)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("cannot connect to the Cloudflare API"))?;
    ensure!(
        response.status() == StatusCode::OK,
        "Cloudflare denied the zone query; check token scope, Zone Read and token validity"
    );
    let body = response
        .json::<CloudflareResponse<Vec<Zone>>>()
        .await
        .map_err(|_| anyhow::anyhow!("invalid Cloudflare zone response"))?;
    let matching = body.result.iter().find(|record| {
        record.name == zone
            && record.status == "active"
            && record.id.len() == 32
            && record.id.bytes().all(|b| b.is_ascii_hexdigit())
    });
    ensure!(body.success, "Cloudflare rejected the zone query");
    let matching = matching.context("Cloudflare token does not cover that active zone")?;
    let response = client
        .get(format!("{API}/zones/{}/dns_records", matching.id))
        .query(&[
            ("per_page", "1"),
            ("type", "TXT"),
            (
                "name",
                &format!("_acme-challenge.{}", host.trim_end_matches('.')),
            ),
        ])
        .bearer_auth(token)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("cannot query the Cloudflare DNS API"))?;
    ensure!(
        response.status() == StatusCode::OK,
        "Cloudflare denied DNS record access for the selected zone"
    );
    let records = response
        .json::<CloudflareResponse<Vec<serde_json::Value>>>()
        .await
        .map_err(|_| anyhow::anyhow!("invalid Cloudflare DNS record response"))?;
    ensure!(records.success, "Cloudflare rejected the DNS record query");
    Ok(matching.name_servers.clone())
}

pub(crate) async fn rotate(layout: &Layout, options: &Options, prompt: &Prompts) -> Result<bool> {
    ensure!(
        options.provider.as_deref() == Some("cloudflare"),
        "interactive rotation is available for Cloudflare credentials saved by the wizard"
    );
    let path = options
        .secret_files
        .get(DNS_TOKEN)
        .context("no Cloudflare credential")?;
    let local = layout.state.join("credentials/cloudflare");
    let shared = layout.config.join("credentials/cloudflare");
    let parent = path.parent().context("missing credential directory")?;
    ensure!(
        parent == local || parent == shared,
        "rotate externally managed token files with their original owner"
    );
    let zone = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid credential reference")?;
    let host = options.domain.as_deref().context("missing ACME domain")?;
    ensure!(
        in_zone(host, zone) && zone.parse::<IpAddr>().is_err(),
        "invalid stored zone"
    );
    private::private_dir(parent)?;
    let _ = private::read_secret(path, 8192)?;
    let Some(value) = (prompt.secret)("New Cloudflare API token")? else {
        return Ok(false);
    };
    verify_cloudflare(zone, host, &value).await?;
    let label = if parent == shared {
        "Replace this saved token for all local instances that explicitly reuse it?"
    } else {
        "Replace the saved Cloudflare API token for this instance?"
    };
    if (prompt.confirm)(label)? != Some(true) {
        return Ok(false);
    }
    private::atomic(path, value.trim().as_bytes(), 0o600)?;
    Ok(true)
}
