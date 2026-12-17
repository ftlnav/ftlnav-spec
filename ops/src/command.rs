use crate::{
    certificate::{self, Certificates, Method, Options, Paths},
    instance::{Layout, read_secret},
    lifecycle::{self, Services},
    setup::{Prompts, Setup},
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

pub async fn finish_setup(layout: &Layout, install: bool) -> Value {
    let managed = if install {
        match service(
            layout,
            ServiceAction::Install {
                enable: true,
                start: true,
            },
        )
        .await
        {
            Ok(value) => value,
            Err(error) => {
                json!({"status":"failed", "error":error.to_string(), "next":"service status"})
            }
        }
    } else {
        json!({"status":"configured", "next":"service install --enable --start"})
    };
    let certificates = Certificates::new(layout);
    let renewal = match certificates.renewable() {
        Ok(true) if managed.get("active") == Some(&Value::Bool(true)) => {
            match certificates.install_timer().await {
                Ok(timer) => json!({"timer": timer}),
                Err(error) => {
                    json!({"status": "failed", "error": error.to_string(), "next": "cert schedule"})
                }
            }
        }
        Ok(true) => json!({"status": "pending", "next": "cert schedule"}),
        Ok(false) => json!({"status": "external_or_not_applicable"}),
        Err(error) => json!({"status":"unknown", "error":error.to_string()}),
    };
    json!({"service": managed, "renewal": renewal})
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
    Setup {
        #[arg(long)]
        host: String,
    },
    Renew,
    Schedule,
    RotateCredential,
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
    prompts: Option<&Prompts>,
) -> Result<Value> {
    certificate_command(layout, profile, action, prompts, true, None).await
}

/// Publish verified material without restarting the enclosing service.
/// The calling product is responsible for activating the affected listener,
/// compensating any failed activation and serializing that transaction.
/// Pass the configured hostname when a listener already uses these paths.
pub async fn certificate_for_endpoint(
    layout: &Layout,
    profile: Option<&Path>,
    action: CertificateAction,
    prompts: Option<&Prompts>,
    expected_host: Option<&str>,
) -> Result<Value> {
    ensure!(
        matches!(
            action,
            CertificateAction::Import { .. }
                | CertificateAction::Issue(_)
                | CertificateAction::Setup { .. }
                | CertificateAction::Renew
        ),
        "expected an endpoint certificate publication action"
    );
    certificate_command(layout, profile, action, prompts, false, expected_host).await
}

async fn certificate_command(
    layout: &Layout,
    profile: Option<&Path>,
    action: CertificateAction,
    prompts: Option<&Prompts>,
    reload: bool,
    expected_host: Option<&str>,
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
                (true, None) => Some(certificate::expiration(&paths.certificate).await?),
                (false, None) => None,
            };
            let renewal = if certificates.renewable()? {
                Services::new(layout)?.renewal_status().await?
            } else {
                None
            };
            return Ok(
                json!({"managed": present, "expires_at": expiry, "paths": paths, "renewal": renewal}),
            );
        }
        CertificateAction::Issue(explicit) => {
            let settings = layout.profiles(profile)?.section("cert")?;
            let options = explicit.apply(settings);
            certificate::check_listener(expected_host, options.domain.as_deref())?;
            certificates.obtain(&options, reload).await?
        }
        CertificateAction::Setup { host } => {
            certificate::check_listener(expected_host, Some(&host))?;
            let prompt = prompts.context("cert setup requires an interactive terminal")?;
            let Some(setup) = crate::setup::ask(layout, profile, &host, prompt).await? else {
                return Ok(json!({"updated":false}));
            };
            if (prompt.confirm)("Apply this certificate configuration to the selected instance?")?
                != Some(true)
            {
                return Ok(json!({"updated":false}));
            }
            setup.apply(layout, &host, reload).await?
        }
        CertificateAction::Renew => match certificates.renew_for(reload, expected_host).await? {
            Some(paths) => paths,
            None => return Ok(json!({"renewed": false, "reason": "external_pem"})),
        },
        CertificateAction::RotateCredential => {
            let prompts =
                prompts.context("cert rotate-credential requires an interactive terminal")?;
            let options = certificates.renewal_options()?;
            let changed = crate::setup::rotate(layout, &options, prompts).await?;
            return Ok(json!({"credential_updated": changed}));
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
            certificate::check_listener(expected_host, Some(&host))?;
            certificates
                .import(&certificate, &key, trust_ca.as_deref(), &host, reload)
                .await?
        }
    };
    Ok(serde_json::to_value(paths)?)
}

#[test]
fn live_certificate_must_match_the_bound_listener() {
    let name = Some("edge.example.test");
    assert!(certificate::check_listener(name, Some("EDGE.example.test")).is_ok());
    assert!(certificate::check_listener(name, Some("other.example.test")).is_err());
    assert!(certificate::check_listener(name, None).is_err());
    assert!(certificate::check_listener(None, Some("initial.example.test")).is_ok());
}

pub async fn prepare_certificate(
    layout: &Layout,
    profile: Option<&Path>,
    default_domain: &str,
    guided: Option<Setup>,
) -> Result<Option<Paths>> {
    let certificates = Certificates::new(layout);
    let existing = certificates.managed_paths();
    if existing.certificate.is_file() && existing.key.is_file() {
        return Ok(Some(existing));
    }
    if let Some(plan) = guided {
        return plan.apply(layout, default_domain, false).await.map(Some);
    }
    let mut options: Options = layout.profiles(profile)?.section("cert")?;
    ensure!(
        !options.staging || options.method.is_none(),
        "staging certificates cannot activate a service; run cert issue --staging to test separately"
    );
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
    Ok(Some(certificates.obtain(&options, false).await?))
}
