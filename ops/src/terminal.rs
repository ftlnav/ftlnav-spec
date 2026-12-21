//! Shared interactive entry points. Structured command results remain product-owned.

use crate::{certificate, instance, private, terminal_text};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::{
    env, fs,
    future::Future,
    io::{self, IsTerminal},
    net::{IpAddr, SocketAddr},
    os::unix::fs::MetadataExt,
    path::Path,
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
};
use terminal_ui_cliclack::{
    Choice, ColorLevel, LocaleInputs, LocaleSource, PromptOutcome, PromptSession, PromptTheme,
    RailMode, resolve_locale,
};

pub use terminal_ui_cliclack::{Locale, RailMode as TerminalRailMode};

static LANGUAGE: AtomicU8 = AtomicU8::new(0);
static RAIL_MODE: AtomicU8 = AtomicU8::new(0);
static HANDLES_INTERRUPT: AtomicBool = AtomicBool::new(false);
static DNS_OPERATION: AtomicBool = AtomicBool::new(false);
static CANCEL_PENDING: AtomicBool = AtomicBool::new(false);

pub(crate) struct DnsOperation;

impl DnsOperation {
    pub(crate) fn begin() -> Self {
        DNS_OPERATION.store(true, Ordering::Relaxed);
        Self
    }
}

impl Drop for DnsOperation {
    fn drop(&mut self) {
        DNS_OPERATION.store(false, Ordering::Relaxed);
    }
}

pub(crate) fn cancellation_pending() -> bool {
    CANCEL_PENDING.load(Ordering::Relaxed)
}

pub(crate) fn handles_interrupt() -> bool {
    HANDLES_INTERRUPT.load(Ordering::Relaxed)
}

#[derive(Debug)]
pub(crate) struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("cancelled after DNS challenge cleanup")
    }
}

impl std::error::Error for Cancelled {}

pub async fn interruptible(
    operation: impl Future<Output = Result<Option<Value>>>,
) -> Result<Option<Value>> {
    CANCEL_PENDING.store(false, Ordering::Relaxed);
    HANDLES_INTERRUPT.store(true, Ordering::Relaxed);
    tokio::pin!(operation);
    let result = tokio::select! {
        result = &mut operation => result,
        signal = tokio::signal::ctrl_c() => {
            if let Err(error) = signal {
                Err(error.into())
            } else if DNS_OPERATION.load(Ordering::Relaxed) {
                CANCEL_PENDING.store(true, Ordering::Relaxed);
                crate::progress::announce_cancellation();
                match operation.await {
                    Err(error) if error.is::<Cancelled>() => Ok(None),
                    result => result,
                }
            } else {
                Ok(None)
            }
        }
    };
    CANCEL_PENDING.store(false, Ordering::Relaxed);
    HANDLES_INTERRUPT.store(false, Ordering::Relaxed);
    result
}

pub fn parse_cli<T: clap::Parser + clap::CommandFactory>() -> T {
    let arguments: Vec<_> = env::args_os().collect();
    let cli = arguments
        .iter()
        .zip(arguments.iter().skip(1))
        .find_map(|(arg, value)| (arg == "--lang").then(|| value.to_str()).flatten())
        .or_else(|| {
            arguments
                .iter()
                .find_map(|arg| arg.to_str()?.strip_prefix("--lang="))
        });
    let _ = initialize(cli, false);
    let mut command = T::command();
    if locale() == Locale::ZhCn {
        command = chinese_help(command);
    }
    let mut matches = command.get_matches_from(arguments);
    T::from_arg_matches_mut(&mut matches).unwrap_or_else(|error| error.exit())
}

fn chinese_help(mut command: clap::Command) -> clap::Command {
    if let Some(about) = command.get_about().map(ToString::to_string) {
        command = command.about(terminal_text::chinese(about.trim_end_matches('.')).to_owned());
    }
    command
        .help_template("{about-with-newline}\n用法：{usage}\n\n{all-args}\n")
        .mut_subcommands(chinese_help)
}

#[derive(Deserialize)]
struct Preferences {
    language: String,
    #[serde(default)]
    rail: Option<String>,
}

pub fn interactive() -> bool {
    io::stdout().is_terminal()
        && terminal_ui_cliclack::interactive_capable(
            io::stdin().is_terminal(),
            io::stderr().is_terminal(),
            env::var("TERM").ok().as_deref(),
        )
}

pub fn locale() -> Locale {
    if LANGUAGE.load(Ordering::Relaxed) == 1 {
        Locale::ZhCn
    } else {
        Locale::EnUs
    }
}

fn set_locale(value: Locale) {
    LANGUAGE.store(u8::from(value == Locale::ZhCn), Ordering::Relaxed);
}

pub fn rail_mode() -> RailMode {
    match RAIL_MODE.load(Ordering::Relaxed) {
        1 => RailMode::Off,
        2 => RailMode::OuterOnly,
        3 => RailMode::InnerOnly,
        _ => RailMode::On,
    }
}

fn set_rail_mode(value: RailMode) {
    let code = match value {
        RailMode::On => 0,
        RailMode::Off => 1,
        RailMode::OuterOnly => 2,
        RailMode::InnerOnly => 3,
    };
    RAIL_MODE.store(code, Ordering::Relaxed);
}

fn check_rail(value: &str) -> Result<RailMode> {
    RailMode::parse(value)
        .context("choose on, off, outer-only or inner-only for the FTL Nav rail mode")
}

fn os_locale() -> Option<String> {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .find_map(|name| {
            let value = env::var(name).ok()?;
            let language = value.split(['.', '@']).next()?;
            Locale::parse(language).map(|_| language.to_owned())
        })
}

fn read_preferences() -> Result<Option<(String, Option<RailMode>)>> {
    let Ok(directory) = instance::config_home() else {
        return Ok(None);
    };
    let path = directory.join("preferences.toml");
    if !path.try_exists()? {
        return Ok(None);
    }
    let text = private::read_secret(&path, 4096)?;
    let settings: Preferences = toml::from_str(&text)
        .map_err(|_| anyhow::anyhow!("invalid FTL Nav language preference"))?;
    check_locale(&settings.language)?;
    let rail = match settings.rail.as_deref() {
        Some(raw) => Some(check_rail(raw)?),
        None => None,
    };
    Ok(Some((settings.language, rail)))
}

fn check_locale(value: &str) -> Result<Locale> {
    Locale::parse(value).context("choose en-US or zh-CN for the FTL Nav language")
}

/// Select language and rail mode once per interactive command. Explicit switches never become defaults.
pub fn initialize(cli: Option<&str>, ask: bool) -> Result<bool> {
    let environment = env::var("FTLNAV_LANG").ok();
    if let Some(explicit) = cli.or(environment.as_deref()) {
        check_locale(explicit)?;
    }
    let stored_prefs = read_preferences()?;
    let rail_env = env::var("FTLNAV_RAIL").ok();
    let resolved_rail = if let Some(raw) = rail_env.as_deref() {
        check_rail(raw)?
    } else if let Some((_, Some(saved_rail))) = &stored_prefs {
        *saved_rail
    } else {
        RailMode::On
    };
    set_rail_mode(resolved_rail);
    let stored = if cli.is_none() && environment.is_none() {
        stored_prefs.map(|(lang, _)| lang)
    } else {
        None
    };
    let operating_system = os_locale();
    let resolution = resolve_locale(LocaleInputs {
        cli,
        environment: environment.as_deref(),
        preference: stored.as_deref(),
        operating_system: operating_system.as_deref(),
    });
    set_locale(resolution.locale);
    if ask
        && matches!(
            resolution.source,
            LocaleSource::OperatingSystem | LocaleSource::Fallback
        )
    {
        let Some(chosen) = choose_language()? else {
            return Ok(false);
        };
        store_language(chosen)?;
    }
    Ok(true)
}

pub fn change_language(value: Option<&str>, prompt: bool) -> Result<Option<Value>> {
    let chosen = if let Some(value) = value {
        Some(check_locale(value)?)
    } else {
        ensure!(
            prompt,
            "specify en-US or zh-CN without an interactive terminal"
        );
        choose_language()?
    };
    chosen
        .map(|value| {
            store_language(value)?;
            Ok(serde_json::json!({"language": value.as_str()}))
        })
        .transpose()
}

fn choose_language() -> Result<Option<Locale>> {
    let choices = [
        Choice::new(Locale::EnUs, "English", ""),
        Choice::new(Locale::ZhCn, "简体中文", ""),
    ];
    submitted(session(locale())?.select("Language / 语言", &choices, &locale()))
}

fn store_preferences(language: Locale, rail: Option<RailMode>) -> Result<()> {
    let directory = instance::config_home()?;
    fs::create_dir_all(&directory)?;
    let metadata = fs::symlink_metadata(&directory)?;
    let uid = fs::metadata("/proc/self")?.uid();
    ensure!(
        metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o022 == 0,
        "FTL Nav configuration must be in an owned, non-writable-by-others directory"
    );
    let mut body = format!("language = \"{}\"\n", language.as_str());
    if let Some(mode) = rail {
        body.push_str(&format!("rail = \"{}\"\n", mode.as_str()));
    }
    private::atomic(&directory.join("preferences.toml"), body.as_bytes(), 0o600)?;
    set_locale(language);
    if let Some(mode) = rail {
        set_rail_mode(mode);
    }
    Ok(())
}

fn store_language(value: Locale) -> Result<()> {
    let existing_rail = read_preferences()?.and_then(|(_, r)| r);
    store_preferences(value, existing_rail)
}

pub fn change_rail(value: Option<&str>, prompt: bool) -> Result<Option<Value>> {
    let chosen = if let Some(value) = value {
        Some(check_rail(value)?)
    } else {
        ensure!(
            prompt,
            "specify on, off, outer-only or inner-only without an interactive terminal"
        );
        let choices = [
            Choice::new(RailMode::On, translate(locale(), "All rails (on)", "全部显示 (on)"), "on"),
            Choice::new(RailMode::Off, translate(locale(), "No rails (off)", "全部隐藏 (off)"), "off"),
            Choice::new(
                RailMode::OuterOnly,
                translate(locale(), "Outer rail only (outer-only)", "仅外侧边线 (outer-only)"),
                "outer-only",
            ),
            Choice::new(
                RailMode::InnerOnly,
                translate(locale(), "Inner rail only (inner-only)", "仅内侧边线 (inner-only)"),
                "inner-only",
            ),
        ];
        submitted(session(locale())?.select(
            translate(locale(), "Side rail", "侧边线显示"),
            &choices,
            &rail_mode(),
        ))?
    };
    chosen
        .map(|value| {
            let lang = read_preferences()?
                .and_then(|(l, _)| Locale::parse(&l))
                .unwrap_or_else(locale);
            store_preferences(lang, Some(value))?;
            Ok(serde_json::json!({
                "rail": value.as_str(),
                "show_outer": value.show_outer(),
                "show_inner": value.show_inner(),
            }))
        })
        .transpose()
}

pub fn translate<'a>(locale: Locale, en: &'a str, zh: &'a str) -> &'a str {
    if locale == Locale::ZhCn { zh } else { en }
}

pub fn text(label: &str) -> &str {
    if locale() == Locale::ZhCn {
        terminal_text::chinese(label)
    } else {
        label
    }
}

pub fn session(locale: Locale) -> Result<PromptSession> {
    Ok(PromptSession::with_rail(
        PromptTheme {
            locale,
            color_level: ColorLevel::Ansi16,
        },
        rail_mode(),
    )?)
}

pub fn submitted<T>(outcome: PromptOutcome<T>) -> Result<Option<T>> {
    match outcome {
        PromptOutcome::Submitted(value) => Ok(Some(value)),
        PromptOutcome::Cancelled => Ok(None),
        PromptOutcome::Error(error) => Err(error.into()),
    }
}

pub fn confirm(label: &str) -> Result<Option<bool>> {
    submitted(session(locale())?.confirm(text(label), false))
}

pub fn secret(label: &str) -> Result<Option<String>> {
    submitted(session(locale())?.secret(text(label)))
}

pub fn choose(
    title: &str,
    tasks: &[(&'static str, &'static str, &'static str)],
) -> Result<Option<&'static str>> {
    let Some(first) = tasks.first() else {
        return Ok(None);
    };
    let language = locale();
    let choices = tasks
        .iter()
        .map(|(id, en, zh)| Choice::new(*id, translate(language, en, zh), ""))
        .collect::<Vec<_>>();
    let title = title.strip_prefix("Manage ").map_or_else(
        || text(title).to_owned(),
        |name| format!("{} {name}", text("Manage instance")),
    );
    submitted(session(language)?.select(&title, &choices, &first.0))
}

#[derive(Clone, Copy)]
pub enum Field {
    Text,
    Instance,
    Name,
    Host,
    Port,
    Bind,
    Target,
    Origin,
    HttpsUrl,
    File,
    Email,
}

fn field_error(field: Field, value: &str) -> Option<(&'static str, &'static str)> {
    let host = |value: &str| {
        let value = value.trim_start_matches('[').trim_end_matches(']');
        value.parse::<IpAddr>().is_ok() || certificate::validate_domain(value).is_ok()
    };
    let port = |value: &str| value.parse::<u16>().is_ok_and(|port| port != 0);
    let url = |origin: bool| {
        reqwest::Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.port() != Some(0)
                && url.username().is_empty()
                && url.password().is_none()
                && (!origin
                    || (url.path() == "/" && url.query().is_none() && url.fragment().is_none()))
        })
    };
    match field {
        Field::Text => None,
        Field::Instance if instance::validate_name(value).is_err() => Some((
            "Use 1–48 letters, digits, hyphens or underscores. Start with a letter or digit.",
            "请输入 1–48 位字母、数字、短横线或下划线，首位须为字母或数字。",
        )),
        Field::Name if value.chars().count() > 48 || value.chars().any(char::is_control) => Some((
            "Enter a name of no more than 48 characters.",
            "请输入不超过 48 个字符的名称。",
        )),
        Field::Host if !host(value) => Some((
            "Enter a valid hostname or IP address.",
            "请输入有效的域名或 IP 地址。",
        )),
        Field::Port if !port(value) => Some((
            "Enter a port from 1 to 65535.",
            "请输入 1 到 65535 之间的端口。",
        )),
        Field::Bind
            if !value
                .parse::<SocketAddr>()
                .is_ok_and(|address| address.port() != 0) =>
        {
            Some((
                "Enter a local IP address and nonzero port.",
                "请输入本地 IP 地址和非零端口。",
            ))
        }
        Field::Target
            if !value.rsplit_once(':').is_some_and(|(address, number)| {
                host(address)
                    && port(number)
                    && (!address.contains(':')
                        || (address.starts_with('[') && address.ends_with(']')))
            }) =>
        {
            Some((
                "Enter host:port, using brackets for IPv6.",
                "请输入主机:端口，IPv6 地址须加方括号。",
            ))
        }
        Field::Origin if !url(true) => Some((
            "Enter an HTTPS origin without a path, credentials or query.",
            "请输入 HTTPS 源地址，省略路径、凭据和查询参数。",
        )),
        Field::HttpsUrl if !url(false) => {
            Some(("Enter a valid HTTPS URL.", "请输入有效的 HTTPS URL。"))
        }
        Field::File if !Path::new(value).is_absolute() || !Path::new(value).is_file() => Some((
            "Enter an absolute path to an existing file.",
            "请输入现有文件的绝对路径。",
        )),
        Field::Email if certificate::validate_email(value).is_err() => Some((
            "Enter a valid ACME contact email.",
            "请输入有效的 ACME 联系邮箱。",
        )),
        _ => None,
    }
}

pub fn read(
    prompt: &mut PromptSession,
    label: &str,
    default: Option<&str>,
    required: bool,
    field: Field,
) -> Result<Option<String>> {
    let locale = locale();
    let hint = if required {
        translate(locale, "Required", "必填")
    } else {
        translate(locale, "Optional — leave blank to skip", "可选，留空跳过")
    };
    let value = submitted(
        prompt.input_checked(label, default, false, hint, move |value| {
            let value = value.trim();
            let message = if value.is_empty() {
                required.then_some(("This field is required.", "此项为必填。"))
            } else {
                field_error(field, value)
            };
            message.map_or(Ok(()), |(english, chinese)| {
                Err(translate(locale, english, chinese).to_owned())
            })
        }),
    )?;
    Ok(value.map(|value| value.trim().to_owned()))
}

pub fn input(label: &str, default: &str, required: bool) -> Result<Option<String>> {
    let field = match label {
        "Instance name" => Field::Instance,
        "ACME contact email" => Field::Email,
        "HTTP-01 bind address" => Field::Bind,
        "Cloudflare zone" => Field::Host,
        "HTTPS ACME directory URL" => Field::HttpsUrl,
        "Certificate chain (absolute path)"
        | "Private key (absolute path)"
        | "Private CA bundle (optional)"
        | "ACME server trust bundle (absolute path)"
        | "Issued certificate trust bundle (absolute path)"
        | "Original pinned Lego archive for offline use (optional)" => Field::File,
        _ => Field::Text,
    };
    read(
        &mut session(locale())?,
        text(label),
        Some(default),
        required,
        field,
    )
}

pub fn intro(title: &str) -> Result<()> {
    Ok(session(locale())?.intro(text(title))?)
}

pub fn info(message: &str) {
    if interactive() {
        if let Ok(mut prompt) = session(locale()) {
            let _ = prompt.info(message);
        }
    } else {
        eprintln!("{message}");
    }
}

pub fn outro(message: &str, success: bool) -> Result<()> {
    Ok(session(locale())?.outro(text(message), success)?)
}

pub fn human_result(result: Result<Option<Value>>) -> Result<()> {
    match result {
        Ok(Some(value)) => {
            summary(&value);
            outro("Complete", true)
        }
        Ok(None) => outro("Cancelled", false),
        Err(error) => {
            let detail = error.to_string();
            info(&format!("{} · {}", text("Failed"), text(&detail)));
            outro("Failed", false)?;
            std::process::exit(1)
        }
    }
}

pub fn preview_field(value: &Value, key: &str, title: &str) -> String {
    if let Some(source) = value
        .pointer(&format!("/fields/init.{key}/source"))
        .and_then(Value::as_str)
    {
        format!("{title} [{}]", text(source))
    } else {
        title.to_owned()
    }
}

pub fn summary(value: &Value) {
    let mut lines = Vec::new();
    append_summary(value, "", 0, &mut lines);
    if !lines.is_empty() {
        info(&lines.join("\n"));
    }
}

fn append_summary(value: &Value, key: &str, depth: usize, lines: &mut Vec<String>) {
    let pad = "  ".repeat(depth);
    let profile_field = key.strip_prefix("init.").unwrap_or(key);
    let translated = text(profile_field);
    let label = if translated == profile_field {
        key
    } else {
        translated
    };
    let sensitive = matches!(
        key,
        "token"
            | "api_token"
            | "secret"
            | "private_key"
            | "password"
            | "invitation"
            | "subscription_url"
            | "url"
    );
    if sensitive && !value.is_null() && !value.is_boolean() {
        lines.push(format!("{pad}{label}  ****"));
        return;
    }
    match value {
        Value::Object(fields) => {
            if !key.is_empty() {
                lines.push(format!("{pad}{label}"));
            }
            for (key, value) in fields {
                append_summary(value, key, depth + usize::from(!label.is_empty()), lines);
            }
        }
        Value::Array(rows) => {
            if !key.is_empty() {
                lines.push(format!("{pad}{label}  ({})", rows.len()));
            }
            for value in rows {
                if let ("observation", Value::String(status)) = (key, value) {
                    lines.push(format!("{pad}    {}", text(status)));
                } else {
                    append_summary(value, "", depth + 1, lines);
                }
            }
        }
        Value::String(value) => {
            let display = match key {
                "action" | "certificate" | "health" | "next" | "next_steps" | "phase"
                | "service" | "service_state" | "source" | "state" | "status" => text(value),
                _ => value,
            };
            lines.push(format!("{pad}{label}  {display}"));
        }
        Value::Bool(_) | Value::Number(_) => {
            lines.push(format!("{pad}{label}  {}", text(&value.to_string())))
        }
        Value::Null => {}
    }
}
