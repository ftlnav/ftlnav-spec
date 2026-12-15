use crate::{
    certificate::{self, Certificates, Method, Options, Paths},
    instance::{Layout, read_secret},
    lifecycle::{self, Services},
};
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Subcommand};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub enum ServiceAction {
    Status,
    Install {
        #[arg(long)]
        enable: bool,
        #[arg(long)]
        start: bool,
    },
    Start,
    Stop,
    Restart,
    Enable,
}

pub async fn service(layout: &Layout, action: ServiceAction) -> Result<Value> {
    let service = Services::new(layout)?;
    match action {
        ServiceAction::Status => {}
        ServiceAction::Install { enable, start } => {
            service.install().await?;
            if enable {
                service.enable().await?;
            }
            if start {
                service.start().await?;
            }
        }
        ServiceAction::Start => service.start().await?,
        ServiceAction::Stop => service.stop().await?,
        ServiceAction::Restart => service.restart().await?,
        ServiceAction::Enable => service.enable().await?,
    }
    Ok(serde_json::to_value(service.status().await?)?)
}

#[derive(Args)]
pub struct Update {
    #[arg(long, requires = "sha256", conflicts_with = "rollback")]
    archive: Option<PathBuf>,
    #[arg(long, requires = "archive", conflicts_with = "rollback")]
    sha256: Option<String>,
    #[arg(long)]
    rollback: bool,
}

impl Update {
    pub async fn execute(self, layout: &Layout) -> Result<Value> {
        let source = self.archive.as_deref().zip(self.sha256.as_deref());
        ensure!(
            source.is_some() || self.rollback,
            "supply --archive with --sha256, or --rollback"
        );
        let services = Services::new(layout)?;
        let version = services.update(source).await?;
        Ok(json!({"version": version, "service_binary": services.executable()}))
    }
}

pub async fn uninstall(layout: &Layout, confirmed: bool) -> Result<Value> {
    ensure!(
        confirmed,
        "uninstall requires --yes to remove the selected instance's user service"
    );
    Services::new(layout)?.uninstall().await?;
    Ok(json!({"uninstalled": true, "retained_state": layout.state}))
}

#[derive(Subcommand)]
pub enum BackupAction {
    Create {
        #[arg(long)]
        output: PathBuf,
    },
    Restore {
        #[arg(long)]
        input: PathBuf,
    },
}

pub fn backup(layout: &Layout, output: &Path) -> Result<Value> {
    lifecycle::backup_config(layout, output)?;
    Ok(
        json!({"backup": output, "includes": "instance_settings", "requires_fresh_federation": true}),
    )
}

pub fn restore<T: DeserializeOwned>(layout: &Layout, input: &Path) -> Result<T> {
    for item in [
        "instance.json",
        "state.sqlite",
        "state-sequence",
        "admin.sock",
    ] {
        ensure!(
            !layout.state.join(item).try_exists()?,
            "restore requires a fresh, uninitialized instance"
        );
    }
    let value = read_secret(input, 256 * 1024)?;
    serde_json::from_str(&value).context("invalid configuration backup")
}

#[derive(Subcommand)]
pub enum CertificateAction {
    Status {
        #[arg(long)]
        host: Option<String>,
    },
    Import {
        #[arg(long)]
        certificate: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        host: String,
        #[arg(long)]
        trust_ca: Option<PathBuf>,
    },
    Issue(AcmeArgs),
    Renew,
    Schedule,
}

#[derive(Args)]
pub struct AcmeArgs {
    #[arg(long)]
    domain: Option<String>,
    #[arg(long)]
    email: Option<String>,
    #[arg(long, conflicts_with = "http_address")]
    dns: Option<String>,
    #[arg(long)]
    http_address: Option<SocketAddr>,
    #[arg(long)]
    cloudflare_token_file: Option<PathBuf>,
    #[arg(long)]
    cloudflare_zone_token_file: Option<PathBuf>,
    #[arg(
        long,
        help = "Import the original pinned Lego archive when network access is restricted"
    )]
    backend_archive: Option<PathBuf>,
    #[arg(long)]
    trust_ca: Option<PathBuf>,
    #[arg(long, conflicts_with = "production")]
    staging: bool,
    #[arg(long)]
    production: bool,
    #[arg(long)]
    accept_terms: bool,
}

impl AcmeArgs {
    fn apply(self, mut values: Options) -> Options {
        values.domain = self.domain.or(values.domain);
        values.email = self.email.or(values.email);
        if let Some(dns) = self.dns {
            values.method = Some(Method::Dns);
            values.provider = Some(dns);
        }
        if let Some(address) = self.http_address {
            values.method = Some(Method::Http);
            values.http_address = Some(address);
            values.secret_files.clear();
        }
        if let Some(path) = self.cloudflare_token_file {
            values
                .secret_files
                .insert("CLOUDFLARE_DNS_API_TOKEN".to_owned(), path);
        }
        if let Some(path) = self.cloudflare_zone_token_file {
            values
                .secret_files
                .insert("CLOUDFLARE_ZONE_API_TOKEN".to_owned(), path);
        }
        values.trust_ca = self.trust_ca.or(values.trust_ca);
        values.backend_archive = self.backend_archive.or(values.backend_archive);
        values.staging = self.staging || (values.staging && !self.production);
        values.accept_terms |= self.accept_terms;
        values
    }
}

pub async fn certificate(
    layout: &Layout,
    profile: Option<&Path>,
    action: CertificateAction,
) -> Result<Value> {
    let certificates = Certificates::new(layout);
    let paths = match action {
        CertificateAction::Status { host } => {
            let paths = certificates.managed_paths();
            let present = paths.certificate.try_exists()? && paths.key.try_exists()?;
            let expiry = match (present, host) {
                (true, Some(host)) => Some(
                    certificate::verify(
                        &paths.certificate,
                        &paths.key,
                        paths.trust_ca.as_deref(),
                        &host,
                    )
                    .await?,
                ),
                (false, Some(_)) => bail!("no managed certificate for this instance"),
                _ => None,
            };
            return Ok(json!({"managed": present, "expires_at": expiry, "paths": paths}));
        }
        CertificateAction::Issue(explicit) => {
            let settings = layout.profiles(profile)?.section("cert")?;
            certificates
                .obtain(&explicit.apply(settings), false, true)
                .await?
        }
        CertificateAction::Renew => {
            let settings = certificates.retained_options()?;
            certificates.obtain(&settings, true, true).await?
        }
        CertificateAction::Schedule => {
            return Ok(json!({"timer": certificates.install_timer().await?}));
        }
        CertificateAction::Import {
            certificate,
            key,
            host,
            trust_ca,
        } => {
            certificates
                .import(&certificate, &key, trust_ca.as_deref(), &host, true)
                .await?
        }
    };
    Ok(serde_json::to_value(paths)?)
}

pub fn ask_acme(
    domain: &str,
    input: impl Fn(&str, &str, bool) -> Result<Option<String>>,
    confirm: impl Fn(&str) -> Result<Option<bool>>,
) -> Result<Option<Options>> {
    let Some(challenge) = input("ACME challenge (dns or http)", "dns", true)? else {
        return Ok(None);
    };
    let Some(email) = input("ACME contact email", "", true)? else {
        return Ok(None);
    };
    let mut options = Options {
        domain: Some(domain.to_owned()),
        email: Some(email),
        ..Options::default()
    };
    match challenge.as_str() {
        "dns" => {
            let Some(provider) = input("Lego DNS provider", "cloudflare", true)? else {
                return Ok(None);
            };
            if provider == "cloudflare" {
                let Some(path) = input(
                    "Absolute path to the private Cloudflare DNS token file",
                    "",
                    true,
                )?
                else {
                    return Ok(None);
                };
                options
                    .secret_files
                    .insert("CLOUDFLARE_DNS_API_TOKEN".to_owned(), PathBuf::from(path));
                let Some(path) = input(
                    "Separate Cloudflare Zone Read token file (optional)",
                    "",
                    false,
                )?
                else {
                    return Ok(None);
                };
                if !path.is_empty() {
                    options
                        .secret_files
                        .insert("CLOUDFLARE_ZONE_API_TOKEN".to_owned(), PathBuf::from(path));
                }
            } else {
                let Some(settings) = input(
                    "Provider credentials as NAME=/absolute/file, separated by commas",
                    "",
                    false,
                )?
                else {
                    return Ok(None);
                };
                for setting in settings.split(',').filter(|value| !value.is_empty()) {
                    let (name, file) = setting
                        .split_once('=')
                        .context("a provider credential requires NAME=/absolute/file")?;
                    options
                        .secret_files
                        .insert(name.trim().to_owned(), PathBuf::from(file.trim()));
                }
            }
            options.provider = Some(provider);
            options.method = Some(Method::Dns);
        }
        "http" => {
            let Some(address) = input("Authorized HTTP-01 bind address", "0.0.0.0:80", true)?
            else {
                return Ok(None);
            };
            options.http_address = Some(address.parse().context("invalid HTTP-01 bind address")?);
            options.method = Some(Method::Http);
        }
        _ => bail!("choose dns or http"),
    }
    let Some(staging) = confirm("Use Let's Encrypt staging first?")? else {
        return Ok(None);
    };
    options.staging = staging;
    if staging {
        let Some(path) = input(
            "Absolute path to the Let's Encrypt staging CA bundle",
            "",
            true,
        )?
        else {
            return Ok(None);
        };
        options.trust_ca = Some(PathBuf::from(path));
    }
    let Some(accepted) =
        confirm("Accept the Let's Encrypt subscriber agreement (letsencrypt.org/repository)?")?
    else {
        return Ok(None);
    };
    if !accepted {
        return Ok(None);
    }
    options.accept_terms = true;
    Ok(Some(options))
}

pub async fn prepare_certificate(
    layout: &Layout,
    profile: Option<&Path>,
    default_domain: &str,
    guided: Option<Options>,
) -> Result<Option<Paths>> {
    let certificates = Certificates::new(layout);
    let existing = certificates.managed_paths();
    if existing.certificate.is_file() && existing.key.is_file() {
        return Ok(Some(existing));
    }
    let mut options: Options = match guided {
        Some(input) => input,
        None => layout.profiles(profile)?.section("cert")?,
    };
    if options.method.is_none() {
        return Ok(None);
    }
    if options.domain.is_none() {
        options.domain = Some(default_domain.to_owned());
    } else {
        ensure!(
            options.domain.as_deref() == Some(default_domain),
            "ACME profile domain differs from the configured HTTPS or TLS name"
        );
    }
    Ok(Some(certificates.obtain(&options, false, false).await?))
}
