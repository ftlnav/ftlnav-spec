//! Exact RFC2136 updates for Lego's loopback DNS-01 hook.
use crate::{dns, private};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    routing::post,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use hickory_net::{
    DnsMultiplexer, client::ClientHandle, runtime::TokioRuntimeProvider, tcp::TcpClientStream,
    xfer::DnsExchange,
};
use hickory_proto::{
    op::ResponseCode,
    rr::{
        DNSClass, Name, RData, Record, RecordType, TSigner,
        rdata::{TXT, tsig::TsigAlgorithm},
    },
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, process::Command, sync::Mutex, task::JoinHandle};

const LIMIT: Duration = Duration::from_secs(5);

struct Authority {
    address: SocketAddr,
    challenge: Name,
    zones: Vec<Name>,
    signer: Option<TSigner>,
}

impl Authority {
    async fn connect(&self) -> Result<(DnsExchange<TokioRuntimeProvider>, Worker)> {
        let (stream, sender) = TcpClientStream::new(
            self.address,
            None,
            Some(LIMIT),
            TokioRuntimeProvider::default(),
        );
        let mut transport = DnsMultiplexer::new(stream.await?, sender).with_timeout(LIMIT);
        if let Some(signer) = &self.signer {
            transport = transport.with_signer(signer.clone());
        }
        let (client, worker) = DnsExchange::<TokioRuntimeProvider>::from_stream(transport);
        Ok((client, Worker(tokio::spawn(worker))))
    }

    async fn update(&self, change: &str, publish: bool) -> Result<()> {
        let zone = if let Some(zone) = self.zones.iter().find(|name| name.zone_of(&self.challenge))
        {
            zone.clone()
        } else {
            let (mut client, _worker) = self.connect().await?;
            let response = client
                .query(self.challenge.clone(), DNSClass::IN, RecordType::SOA)
                .await?;
            ensure!(
                response.authoritative,
                "the update server is not authoritative for the challenge"
            );
            response
                .answers
                .iter()
                .chain(&response.authorities)
                .find_map(|record| {
                    (record.record_type() == RecordType::SOA
                        && record.name.zone_of(&self.challenge))
                    .then(|| record.name.clone())
                })
                .context("the update server did not return the challenge zone SOA")?
        };
        // An authority may close the TCP connection after answering the SOA query.
        let (mut client, _worker) = self.connect().await?;
        let record = Record::from_rdata(
            self.challenge.clone(),
            120,
            RData::TXT(TXT::try_new(std::iter::once(change.as_bytes()))?),
        );
        let response = if publish {
            client.append(record, zone, false).await?
        } else {
            client.delete_by_rdata(record, zone).await?
        };
        ensure!(
            response.response_code == ResponseCode::NoError,
            "the RFC2136 authority rejected the exact TXT update"
        );
        Ok(())
    }
}

struct Worker(JoinHandle<()>);

impl Drop for Worker {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Deserialize)]
struct Request {
    fqdn: String,
    value: String,
}

#[derive(Serialize, Deserialize)]
struct Pending {
    server: SocketAddr,
    name: String,
    value: String,
}

struct Hook {
    authority: Authority,
    authorization: String,
    pending: PathBuf,
    operations: Mutex<()>,
}

impl Hook {
    fn authorized(&self, header: &HeaderMap) -> bool {
        header
            .get(AUTHORIZATION)
            .is_some_and(|value| bool::from(value.as_bytes().ct_eq(self.authorization.as_bytes())))
    }

    fn pending(&self) -> Result<Option<Pending>> {
        match fs::symlink_metadata(&self.pending) {
            Ok(_) => {
                let stored: Pending =
                    serde_json::from_str(&private::read_secret(&self.pending, 4096)?)
                        .map_err(|_| anyhow::anyhow!("invalid pending RFC2136 challenge state"))?;
                ensure!(
                    stored.server == self.authority.address
                        && stored.name == self.authority.challenge.to_ascii()
                        && valid_value(&stored.value),
                    "pending RFC2136 challenge belongs to different authorization or DNS settings"
                );
                Ok(Some(stored))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    async fn recover(&self) -> Result<()> {
        let _lock = self.operations.lock().await;
        if let Some(pending) = self.pending()? {
            self.authority.update(&pending.value, false).await?;
            fs::remove_file(&self.pending)?;
        }
        Ok(())
    }

    async fn apply(&self, request: Request, publish: bool) -> Result<()> {
        let name = Name::from_ascii(&request.fqdn)?;
        ensure!(
            name == self.authority.challenge && valid_value(&request.value),
            "unexpected challenge name or value"
        );
        let _lock = self.operations.lock().await;
        let pending = self.pending()?;
        if publish {
            if let Some(pending) = pending {
                ensure!(
                    pending.value == request.value,
                    "another RFC2136 challenge needs cleanup"
                );
            } else {
                let pending = Pending {
                    server: self.authority.address,
                    name: self.authority.challenge.to_ascii(),
                    value: request.value.clone(),
                };
                private::atomic_new(&self.pending, &serde_json::to_vec(&pending)?)?;
            }
        } else {
            let Some(pending) = pending else {
                return Ok(());
            };
            ensure!(
                pending.value == request.value,
                "cleanup does not match the recorded RFC2136 challenge"
            );
        }
        self.authority.update(&request.value, publish).await?;
        if !publish {
            fs::remove_file(&self.pending)?;
        }
        Ok(())
    }
}

fn valid_value(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

async fn handle(
    state: Arc<Hook>,
    headers: HeaderMap,
    request: Request,
    publish: bool,
) -> StatusCode {
    if !state.authorized(&headers) {
        return StatusCode::UNAUTHORIZED;
    }
    match state.apply(request, publish).await {
        Ok(()) => StatusCode::OK,
        Err(_) => StatusCode::BAD_GATEWAY,
    }
}

pub(crate) struct Challenge {
    hook: Arc<Hook>,
    _server: Worker,
}

impl Challenge {
    pub async fn start(
        command: &mut Command,
        configured: &BTreeMap<String, PathBuf>,
        host: &str,
        pending: &Path,
    ) -> Result<Self> {
        let setting = |name: &str| -> Result<Option<String>> {
            configured
                .get(name)
                .map(|path| private::read_secret(path, 8192))
                .transpose()
        };
        for name in configured.keys() {
            ensure!(
                matches!(
                    name.as_str(),
                    "DNSUPDATE_NAMESERVER"
                        | "DNSUPDATE_ZONES"
                        | "DNSUPDATE_TSIG_KEY"
                        | "DNSUPDATE_TSIG_SECRET"
                        | "DNSUPDATE_TSIG_ALGORITHM"
                ),
                "this RFC2136 path supports an update server, zones and HMAC-SHA256/384/512 TSIG"
            );
        }
        let address = dns::server(
            &setting("DNSUPDATE_NAMESERVER")?
                .context("RFC2136 requires a DNSUPDATE_NAMESERVER file")?,
        )?;
        let key = setting("DNSUPDATE_TSIG_KEY")?;
        let secret = setting("DNSUPDATE_TSIG_SECRET")?;
        let algorithm = setting("DNSUPDATE_TSIG_ALGORITHM")?;
        let signer = match (key, secret) {
            (Some(key), Some(secret)) => {
                let algorithm = match algorithm
                    .as_deref()
                    .unwrap_or("hmac-sha256")
                    .trim()
                    .trim_end_matches('.')
                {
                    "hmac-sha256" => TsigAlgorithm::HmacSha256,
                    "hmac-sha384" => TsigAlgorithm::HmacSha384,
                    "hmac-sha512" => TsigAlgorithm::HmacSha512,
                    _ => bail!("choose HMAC-SHA256, SHA384 or SHA512 for RFC2136 TSIG"),
                };
                let key = Name::from_ascii(format!("{}.", key.trim().trim_end_matches('.')))?;
                let secret = STANDARD
                    .decode(secret.trim())
                    .context("the RFC2136 TSIG secret must be base64")?;
                Some(TSigner::new(secret, algorithm, key, 300)?)
            }
            (None, None) if address.ip().is_loopback() && algorithm.is_none() => None,
            _ => bail!("an RFC2136 authority outside loopback requires TSIG key and secret files"),
        };
        let mut zones = setting("DNSUPDATE_ZONES")?
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|zone| Name::from_ascii(format!("{}.", zone.trim_end_matches('.'))))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        zones.sort_by_key(|name| std::cmp::Reverse(name.num_labels()));
        let challenge =
            Name::from_ascii(format!("_acme-challenge.{}.", host.trim_end_matches('.')))?;
        ensure!(
            zones.is_empty() || zones.iter().any(|zone| zone.zone_of(&challenge)),
            "the configured RFC2136 zones do not cover the challenge"
        );
        let mut entropy = [0u8; 32];
        fs::File::open("/dev/urandom")?.read_exact(&mut entropy)?;
        let password = hex::encode(entropy);
        let authorization = format!("Basic {}", STANDARD.encode(format!("ftlnav:{password}")));
        let hook = Arc::new(Hook {
            authority: Authority {
                address,
                challenge,
                zones,
                signer,
            },
            authorization,
            pending: pending.to_owned(),
            operations: Mutex::new(()),
        });
        hook.recover()
            .await
            .context("recover the previous RFC2136 challenge before starting a new order")?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let app = Router::new()
            .route(
                "/present",
                post(|State(state), headers, Json(request)| handle(state, headers, request, true)),
            )
            .route(
                "/cleanup",
                post(|State(state), headers, Json(request)| handle(state, headers, request, false)),
            )
            .with_state(hook.clone());
        let server = Worker(tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        }));
        command
            .env("HTTPREQ_ENDPOINT", endpoint)
            .env("HTTPREQ_USERNAME", "ftlnav")
            .env("HTTPREQ_PASSWORD", password)
            .env("HTTPREQ_POLLING_INTERVAL", "5")
            .env("HTTPREQ_PROPAGATION_TIMEOUT", "720");
        Ok(Self {
            hook,
            _server: server,
        })
    }

    pub async fn cleanup(self) -> Result<()> {
        self.hook
            .recover()
            .await
            .context("RFC2136 challenge cleanup failed; retained only the exact record for retry")
    }
}
