use crate::{
    artifact,
    instance::{Layout, home, xdg},
    private,
};
use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt;
use serde::Serialize;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::process::Command;

pub struct Services<'a> {
    layout: &'a Layout,
    unit: String,
    unit_path: PathBuf,
    runtime: PathBuf,
    binary: PathBuf,
}

#[derive(Serialize)]
pub struct ServiceStatus {
    pub unit: String,
    pub installed: bool,
    pub enabled: Option<bool>,
    pub active: Option<bool>,
    pub pid: Option<u32>,
    pub memory_bytes: Option<u64>,
    pub cpu_nanoseconds: Option<u64>,
}

impl<'a> Services<'a> {
    pub fn new(layout: &'a Layout) -> Result<Self> {
        let systemd = xdg("XDG_CONFIG_HOME", home()?.join(".config")).join("systemd/user");
        let name = layout.product.executable();
        let unit = format!("{name}-{}.service", layout.name);
        let runtime = layout.state.join("ops-runtime");
        let binary = runtime.join(name);
        Ok(Self {
            layout,
            unit_path: systemd.join(&unit),
            unit,
            runtime,
            binary,
        })
    }

    pub fn executable(&self) -> &Path {
        &self.binary
    }

    pub async fn install(&self) -> Result<()> {
        let progress = crate::progress::Progress::stage(
            "Installing the named user service",
            "安装具名用户服务",
        );
        private::open(&self.layout.state.join("instance.json"))?;
        private::private_dir(&self.runtime)?;
        let _lock = self.lock()?;
        let definition = self.definition()?;
        if self.unit_path.try_exists()? {
            self.require_owned_unit()?;
        } else {
            ensure!(
                !self.layout.state.join("admin.sock").exists(),
                "stop the foreground or legacy instance before installing its managed service"
            );
        }
        if !self.binary.try_exists()? {
            let current = std::env::current_exe()?;
            private::atomic(&self.binary, &fs::read(current)?, 0o700)?;
        }
        fs::create_dir_all(
            self.unit_path
                .parent()
                .context("missing systemd directory")?,
        )?;
        if !self.unit_path.try_exists()? {
            private::atomic(&self.unit_path, definition.as_bytes(), 0o600)?;
        }
        systemctl(&["daemon-reload"]).await?;
        progress.finish();
        Ok(())
    }

    pub async fn enable(&self) -> Result<()> {
        let progress =
            crate::progress::Progress::stage("Enabling the user service", "启用用户服务");
        self.require_owned_unit()?;
        systemctl(&["enable", &self.unit]).await?;
        progress.finish();
        Ok(())
    }

    pub async fn start(&self) -> Result<()> {
        let progress = crate::progress::Progress::stage(
            "Starting the service and checking readiness",
            "启动服务并等待就绪",
        );
        self.require_owned_unit()?;
        systemctl(&["start", &self.unit]).await?;
        self.wait_ready().await?;
        progress.finish();
        Ok(())
    }

    pub async fn stop(&self) -> Result<()> {
        self.require_owned_unit()?;
        systemctl(&["stop", &self.unit]).await?;
        Ok(())
    }

    pub async fn restart(&self) -> Result<()> {
        self.require_owned_unit()?;
        systemctl(&["restart", &self.unit]).await?;
        self.wait_ready().await
    }

    pub async fn install_renewal(&self) -> Result<String> {
        self.install_certificate_timer(false).await
    }

    pub async fn install_beacon_renewal(&self) -> Result<String> {
        self.install_certificate_timer(true).await
    }

    async fn install_certificate_timer(&self, beacon: bool) -> Result<String> {
        let progress = crate::progress::Progress::stage(
            "Enabling the certificate renewal timer",
            "启用证书续期定时器",
        );
        self.require_owned_unit()?;
        let _lock = self.lock()?;
        let (unit, timer) = self.renewal_variant(beacon)?;
        for (name, definition) in [&unit, &timer] {
            let path = self.unit_path.with_file_name(name);
            if path.try_exists()? {
                ensure!(
                    private::read_secret(&path, 8192)? == *definition,
                    "an unrelated renewal unit already exists"
                );
            } else {
                private::atomic(&path, definition.as_bytes(), 0o600)?;
            }
        }
        systemctl(&["daemon-reload"]).await?;
        systemctl(&["enable", "--now", &timer.0]).await?;
        progress.finish();
        Ok(timer.0)
    }

    pub async fn renewal_status(&self) -> Result<Option<String>> {
        let (_, timer) = self.renewal()?;
        let path = self.unit_path.with_file_name(&timer.0);
        if !path.try_exists()? {
            return Ok(None);
        }
        ensure!(
            private::read_secret(&path, 8192)? == timer.1,
            "unrelated renewal timer"
        );
        let result = systemctl(&[
            "show",
            &timer.0,
            "--property=NextElapseUSecRealtime",
            "--value",
        ])
        .await?;
        let next = result.trim();
        Ok((!next.is_empty() && next != "n/a").then(|| next.to_owned()))
    }

    fn renewal(&self) -> Result<((String, String), (String, String))> {
        self.renewal_variant(false)
    }

    fn renewal_variant(&self, beacon: bool) -> Result<((String, String), (String, String))> {
        let stem = self.unit.trim_end_matches(".service");
        let suffix = if beacon { "beacon-renewal" } else { "renewal" };
        let service = format!("{stem}-{suffix}.service");
        let timer = format!("{stem}-{suffix}.timer");
        let bin = systemd_argument(&self.binary)?;
        let state = systemd_argument(&self.layout.state)?;
        let definition = format!(
            "[Unit]\nDescription=Renew the FTL Nav certificate for {}\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStart={bin} --instance {name} --data-dir {state} {command}\nUMask=0077\nNoNewPrivileges=yes\nTimeoutStartSec=40min\n",
            self.layout.name,
            name = self.layout.name,
            command = if beacon { "beacon renew" } else { "cert renew" }
        );
        let schedule = format!(
            "[Unit]\nDescription=Check the FTL Nav certificate for renewal\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=4h\nPersistent=true\nUnit={service}\n\n[Install]\nWantedBy=timers.target\n"
        );
        Ok(((service, definition), (timer, schedule)))
    }
    pub async fn uninstall(&self) -> Result<()> {
        self.require_owned_unit()?;
        let _lock = self.lock()?;
        let (beacon_renewal, beacon_timer) = self.renewal_variant(true)?;
        let (renewal, timer) = self.renewal()?;
        for (name, definition) in [&timer, &renewal, &beacon_timer, &beacon_renewal] {
            let path = self.unit_path.with_file_name(name);
            if path.try_exists()? {
                ensure!(
                    private::read_secret(&path, 8192)? == *definition,
                    "refusing to touch an unrelated renewal unit"
                );
            }
        }
        for (renewal, timer) in [(&renewal, &timer), (&beacon_renewal, &beacon_timer)] {
            if self.unit_path.with_file_name(&timer.0).try_exists()? {
                systemctl(&["disable", "--now", &timer.0]).await?;
                fs::remove_file(self.unit_path.with_file_name(&timer.0))?;
            }
            let renewal_path = self.unit_path.with_file_name(&renewal.0);
            if renewal_path.try_exists()? {
                systemctl(&["stop", &renewal.0]).await?;
                fs::remove_file(renewal_path)?;
            }
        }
        systemctl(&["disable", "--now", &self.unit]).await?;
        fs::remove_file(&self.unit_path)?;
        systemctl(&["daemon-reload"]).await?;
        Ok(())
    }

    pub async fn status(&self) -> Result<ServiceStatus> {
        let present = self.unit_path.try_exists()?;
        let mut result = ServiceStatus {
            unit: self.unit.clone(),
            installed: present,
            enabled: None,
            active: None,
            pid: None,
            memory_bytes: None,
            cpu_nanoseconds: None,
        };
        if present {
            self.require_owned_unit()?;
            let response = systemctl(&[
                "show",
                &self.unit,
                "--property=ActiveState,UnitFileState,MainPID,MemoryCurrent,CPUUsageNSec",
            ])
            .await?;
            for line in response.lines() {
                match line.split_once('=') {
                    Some(("ActiveState", value)) => result.active = Some(value == "active"),
                    Some(("UnitFileState", value)) => result.enabled = Some(value == "enabled"),
                    Some(("MainPID", value)) => {
                        result.pid = value.parse().ok().filter(|pid| *pid != 0)
                    }
                    Some(("MemoryCurrent", value)) => {
                        result.memory_bytes = value.parse().ok().filter(|v| *v != u64::MAX)
                    }
                    Some(("CPUUsageNSec", value)) => {
                        result.cpu_nanoseconds = value.parse().ok().filter(|v| *v != u64::MAX)
                    }
                    _ => {}
                }
            }
        }
        Ok(result)
    }

    pub async fn update(&self, source: Option<(&Path, &str)>) -> Result<String> {
        self.require_owned_unit()?;
        let _lock = self.lock()?;
        let previous = self.runtime.join("previous");
        let staged = tempfile::tempdir_in(&self.runtime)?;
        let candidate = staged.path().join(self.layout.product.executable());
        let current = fs::read(&self.binary)?;
        match source {
            Some((archive, expected)) => {
                // Copy first so extracting cannot race a change to a user-supplied archive.
                let checked = staged.path().join("candidate.tar.gz");
                let mut input = File::open(archive)?;
                let mut output = private::create_private(&checked)?;
                let size =
                    std::io::copy(&mut (&mut input).take(128 * 1024 * 1024 + 1), &mut output)?;
                ensure!(
                    size <= 128 * 1024 * 1024,
                    "candidate archive exceeds size limit"
                );
                artifact::verify_checksum(&checked, expected)?;
                artifact::unpack_product(&checked, self.layout.product.executable(), &candidate)?;
            }
            None => private::atomic(
                &candidate,
                &fs::read(&previous).context("no previous executable")?,
                0o700,
            )?,
        }
        let version = run_checked(
            Command::new(&candidate).arg("--version"),
            "candidate --version",
        )
        .await?;
        ensure!(
            version.starts_with(&format!("{} ", self.layout.product.executable())),
            "candidate binary reports the wrong product"
        );
        run_checked(
            Command::new(&candidate)
                .arg("--data-dir")
                .arg(&self.layout.state)
                .arg("doctor"),
            "candidate configuration validation",
        )
        .await?;
        let was_active = self.status().await?.active == Some(true);
        let desired = fs::read(&candidate)?;
        private::atomic(&previous, &current, 0o700)?;
        private::atomic(&self.binary, &desired, 0o700)?;
        if was_active && let Err(problem) = self.restart().await {
            private::atomic(&self.binary, &current, 0o700)?;
            self.restart()
                .await
                .context("candidate and restored executable both failed to start")?;
            bail!("candidate failed and the prior service was restored: {problem}");
        }
        Ok(version.trim().to_owned())
    }

    async fn wait_ready(&self) -> Result<()> {
        for _ in 0..40 {
            if self.layout.state.join("admin.sock").exists() {
                let mut status = Command::new(&self.binary);
                status
                    .arg("--instance")
                    .arg(&self.layout.name)
                    .arg("--data-dir")
                    .arg(&self.layout.state)
                    .args(["--json", "status"]);
                if run_checked(&mut status, "instance status").await.is_ok() {
                    return Ok(());
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        bail!("the service did not expose a responsive local administration socket")
    }

    fn definition(&self) -> Result<String> {
        let bin = systemd_argument(&self.binary)?;
        let state = systemd_argument(&self.layout.state)?;
        Ok(format!(
            "[Unit]\nDescription=FTL Nav managed instance {}\nAfter=network-online.target\nWants=network-online.target\n\n\
             [Service]\nType=simple\nExecStart={bin} --instance {name} --data-dir {state} serve\nRestart=on-failure\nRestartSec=2\n\
             UMask=0077\nNoNewPrivileges=yes\nLimitCORE=0\nTimeoutStopSec=15\n\n\
             [Install]\nWantedBy=default.target\n",
            self.layout.name,
            name = self.layout.name
        ))
    }

    fn require_owned_unit(&self) -> Result<()> {
        let mut file =
            private::open(&self.unit_path).context("install this instance's managed unit first")?;
        let mut value = String::new();
        (&mut file).take(8192).read_to_string(&mut value)?;
        ensure!(
            value == self.definition()?,
            "the installed unit does not belong to this instance configuration"
        );
        Ok(())
    }

    pub fn lock(&self) -> Result<File> {
        private::private_dir(&self.runtime)?;
        let path = self.runtime.join("manage.lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        private::owned(&path, &lock.metadata()?)?;
        FileExt::try_lock_exclusive(&lock)
            .context("another operation is managing this instance")?;
        Ok(lock)
    }
}

pub fn backup_config(layout: &Layout, output: &Path) -> Result<()> {
    let input = layout.state.join("instance.json");
    let data = private::read_secret(&input, 256 * 1024)?;
    let mut file = private::create_private(output).context("create a new private backup file")?;
    file.write_all(data.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

async fn systemctl(args: &[&str]) -> Result<String> {
    run_checked(
        Command::new("systemctl").arg("--user").args(args),
        "systemd user operation",
    )
    .await
}

async fn run_checked(cmd: &mut Command, action: &str) -> Result<String> {
    cmd.stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let result = tokio::time::timeout(Duration::from_secs(25), cmd.output())
        .await
        .with_context(|| format!("{action} timed out"))?
        .with_context(|| format!("run {action}"))?;
    ensure!(
        result.status.success(),
        "{action} failed ({})",
        result.status
    );
    String::from_utf8(result.stdout).context("command did not return UTF-8")
}

fn systemd_argument(path: &Path) -> Result<String> {
    let text = path.to_str().context("systemd paths must be UTF-8")?;
    ensure!(
        !text.chars().any(char::is_control),
        "systemd path contains control characters"
    );
    let value = text
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$");
    Ok(format!("\"{value}\""))
}
