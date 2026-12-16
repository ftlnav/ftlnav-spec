use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

pub(crate) fn owned(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    ensure!(
        metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0,
        "{} must be owned by the current user with group and other access disabled",
        path.display()
    );
    Ok(())
}

pub(crate) fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .with_context(|| format!("create {}", path.display()))?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(metadata.is_dir(), "{} must be a directory", path.display());
    owned(path, &metadata)
}

pub(crate) fn open(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file(),
        "{} must be a regular file",
        path.display()
    );
    owned(path, &metadata)?;
    Ok(file)
}

pub fn read_secret(path: &Path, max: u64) -> Result<String> {
    let file = open(path)?;
    ensure!(
        file.metadata()?.len() <= max,
        "secret file exceeds size limit"
    );
    let mut raw = String::new();
    file.take(max + 1).read_to_string(&mut raw)?;
    ensure!(
        raw.len() as u64 <= max && !raw.trim().is_empty(),
        "invalid secret file"
    );
    Ok(raw)
}

pub(crate) fn atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().context("expected a destination directory")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    temporary.write_all(data)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(crate) fn atomic_new(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path.parent().context("expected a destination directory")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(data)?;
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(crate) fn create_private(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}
