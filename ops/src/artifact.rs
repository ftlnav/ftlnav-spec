use crate::private;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, BufReader, IsTerminal, Read},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::AsyncWriteExt;

const MAX_ARCHIVE: u64 = 128 * 1024 * 1024;
const MAX_BINARY: u64 = 96 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct Release {
    pub command: &'static str,
    pub version: &'static str,
    pub url: &'static str,
    pub sha256: &'static str,
    format: Format,
    member: &'static str,
}

#[derive(Clone, Copy)]
enum Format {
    Raw,
    Zip,
    TarGzip,
}

pub const HYSTERIA: Release = Release {
    command: "hysteria",
    version: "2.14.0",
    url: "https://github.com/apernet/hysteria/releases/download/app/v2.14.0/hysteria-linux-amd64",
    sha256: "fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2",
    format: Format::Raw,
    member: "",
};

pub const XRAY: Release = Release {
    command: "xray",
    version: "26.11.9",
    url: "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip",
    sha256: "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
    format: Format::Zip,
    member: "xray",
};

pub const LEGO: Release = Release {
    command: "lego",
    version: "5.8.1",
    url: "https://github.com/go-acme/lego/releases/download/v5.8.1/lego_v5.8.1_linux_amd64.tar.gz",
    sha256: "0f0c1448b100e240772077bb426d268120eaf68082744349b65c9aae1bb4f005",
    format: Format::TarGzip,
    member: "lego",
};

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    release_sha256: String,
    executable_sha256: String,
}

impl Release {
    pub fn installed(self, cache: &Path) -> Result<Option<PathBuf>> {
        let root = self.directory(cache);
        if !root.try_exists()? {
            return Ok(None);
        }
        let metadata = fs::symlink_metadata(&root)?;
        ensure!(
            metadata.is_dir(),
            "managed release path must be a real directory"
        );
        private::owned(&root, &metadata)?;
        let manifest = private::read_secret(&root.join("manifest.toml"), 4096)?;
        let manifest =
            toml::from_str::<Manifest>(&manifest).context("invalid managed release manifest")?;
        ensure!(
            manifest.release_sha256 == self.sha256,
            "managed release provenance mismatch"
        );
        let executable = root.join(self.command);
        let metadata = fs::symlink_metadata(&executable)?;
        ensure!(
            metadata.is_file() && metadata.permissions().mode() & 0o111 != 0,
            "managed executable is invalid"
        );
        ensure!(
            checksum(&executable)? == manifest.executable_sha256,
            "managed executable integrity check failed"
        );
        Ok(Some(executable))
    }

    pub async fn install(self, cache: &Path, input: Option<&Path>) -> Result<PathBuf> {
        ensure!(
            cfg!(target_arch = "x86_64"),
            "managed releases require Linux x86_64"
        );
        if input.is_none()
            && let Some(path) = self.installed(cache)?
        {
            return Ok(path);
        }
        private::private_dir(cache)?;
        let staging = tempfile::tempdir_in(cache)?;
        let blob = staging.path().join("release");
        match input {
            Some(source) => {
                let mut source =
                    File::open(source).context("open the supplied release artifact")?;
                let mut destination = private::create_private(&blob)?;
                copy_bounded(&mut source, &mut destination, MAX_ARCHIVE)?;
            }
            None => {
                if io::stderr().is_terminal() {
                    eprintln!("Downloading {} {}", self.command, self.version);
                }
                download(self.url, &blob).await?;
            }
        }
        verify_checksum(&blob, self.sha256)?;
        if let Some(path) = self.installed(cache)? {
            return Ok(path);
        }
        let output = staging.path().join("verified");
        private::private_dir(&output)?;
        let executable = output.join(self.command);
        let mut destination = private::create_private(&executable)?;
        let verified = File::open(blob)?;
        match self.format {
            Format::Raw => {
                copy_bounded(&mut BufReader::new(verified), &mut destination, MAX_BINARY)?
            }
            Format::Zip => unpack_zip(verified, self.member, &mut destination)?,
            Format::TarGzip => unpack_tar(
                verified,
                |name| name == Path::new(self.member),
                &mut destination,
            )?,
        }
        executable_permissions(&destination)?;
        let manifest = Manifest {
            release_sha256: self.sha256.to_owned(),
            executable_sha256: checksum(&executable)?,
        };
        private::atomic(
            &output.join("manifest.toml"),
            toml::to_string(&manifest)?.as_bytes(),
            0o600,
        )?;
        let final_directory = self.directory(cache);
        if let Err(error) = fs::rename(output, &final_directory) {
            if let Some(path) = self.installed(cache)? {
                return Ok(path);
            }
            return Err(error).context("publish verified release");
        }
        File::open(cache)?.sync_all()?;
        Ok(final_directory.join(self.command))
    }

    fn directory(self, cache: &Path) -> PathBuf {
        cache.join(format!("{}-{}", self.command, self.version))
    }
}

pub fn verify_checksum(path: &Path, expected: &str) -> Result<()> {
    ensure!(
        expected.len() == 64 && expected.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "expected a 64-digit SHA-256"
    );
    ensure!(
        checksum(path)?.eq_ignore_ascii_case(expected),
        "artifact SHA-256 mismatch"
    );
    Ok(())
}

pub(crate) fn unpack_product(artifact: &Path, product: &str, output: &Path) -> Result<()> {
    let input = File::open(artifact)?;
    let mut destination = private::create_private(output)?;
    unpack_tar(
        input,
        |name| {
            let mut parts = name.components();
            let root = parts.next().and_then(|part| part.as_os_str().to_str());
            let binary = parts.next().and_then(|part| part.as_os_str().to_str());
            root.is_some_and(|root| root.starts_with(&format!("{product}-linux-x86_64-")))
                && binary == Some(product)
                && parts.next().is_none()
        },
        &mut destination,
    )?;
    executable_permissions(&destination)
}

fn executable_permissions(file: &File) -> Result<()> {
    file.set_permissions(fs::Permissions::from_mode(0o700))?;
    file.sync_all()?;
    Ok(())
}

fn checksum(path: &Path) -> Result<String> {
    let file = File::open(path)?;
    ensure!(
        file.metadata()?.len() <= MAX_ARCHIVE,
        "artifact exceeds size limit"
    );
    let mut hash = Sha256::new();
    let length = io::copy(&mut BufReader::new(file).take(MAX_ARCHIVE + 1), &mut hash)?;
    ensure!(length <= MAX_ARCHIVE, "artifact exceeds size limit");
    Ok(hex::encode(hash.finalize()))
}

async fn download(url: &str, path: &Path) -> Result<()> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(900))
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent("ftlnav-ops")
        .build()?;
    match download_once(&client, url, path).await {
        Err(error)
            if error
                .downcast_ref::<reqwest::Error>()
                .is_some_and(retryable) =>
        {
            fs::remove_file(path).context("discard interrupted release download")?;
            tokio::time::sleep(Duration::from_millis(750)).await;
            download_once(&client, url, path)
                .await
                .context("retry the interrupted release download")
        }
        result => result,
    }
}

fn retryable(error: &reqwest::Error) -> bool {
    error.is_connect()
        || error.is_timeout()
        || error.is_body()
        || error.is_decode()
        || error
            .status()
            .is_some_and(|status| status.is_server_error())
}

async fn download_once(client: &reqwest::Client, url: &str, path: &Path) -> Result<()> {
    let file = private::create_private(path)?;
    let mut file = tokio::fs::File::from_std(file);
    let mut response = client.get(url).send().await?.error_for_status()?;
    ensure!(
        response
            .content_length()
            .is_none_or(|size| size <= MAX_ARCHIVE),
        "release exceeds size limit"
    );
    let mut count = 0_u64;
    while let Some(bytes) = response.chunk().await? {
        count += bytes.len() as u64;
        ensure!(count <= MAX_ARCHIVE, "release exceeds size limit");
        file.write_all(&bytes).await?;
    }
    file.sync_all().await?;
    Ok(())
}

fn unpack_zip(input: File, member: &str, output: &mut File) -> Result<()> {
    let mut archive = zip::ZipArchive::new(input)?;
    let mut entry = archive.by_name(member)?;
    ensure!(
        entry.is_file() && !entry.is_symlink(),
        "expected a regular executable in upstream archive"
    );
    copy_bounded(&mut entry, output, MAX_BINARY)
}

fn unpack_tar(input: File, matches: impl Fn(&Path) -> bool, output: &mut File) -> Result<()> {
    let decoded = flate2::read::GzDecoder::new(input).take(MAX_ARCHIVE + 1);
    let mut archive = tar::Archive::new(decoded);
    let mut found = false;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = entry.path()?;
        if !matches(&name) {
            continue;
        }
        ensure!(
            !found && entry.header().entry_type().is_file(),
            "expected exactly one regular executable in upstream archive"
        );
        copy_bounded(&mut entry, output, MAX_BINARY)?;
        found = true;
    }
    if !found {
        bail!("verified archive did not contain the expected executable");
    }
    Ok(())
}

fn copy_bounded(input: &mut impl Read, output: &mut File, cap: u64) -> Result<()> {
    let size = io::copy(&mut input.take(cap + 1), output)?;
    ensure!(
        (1..=cap).contains(&size),
        "artifact is empty or exceeds size limit"
    );
    Ok(())
}
