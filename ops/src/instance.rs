use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    env, fs,
    io::Read,
    path::{Path, PathBuf},
};
use toml::{Table, Value};

pub use crate::private::read_secret;

#[derive(Clone, Copy, Debug)]
pub enum Product {
    Outpost,
    Hub,
}

impl Product {
    pub fn key(self) -> &'static str {
        match self {
            Self::Outpost => "outpost",
            Self::Hub => "hub",
        }
    }

    pub fn executable(self) -> &'static str {
        match self {
            Self::Outpost => "ftlnav-outpost",
            Self::Hub => "ftlnav-hub",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Layout {
    pub product: Product,
    pub name: String,
    pub state: PathBuf,
    pub config: PathBuf,
    pub cache: PathBuf,
    pub legacy: bool,
}

impl Layout {
    pub fn resolve(product: Product, name: Option<&str>, state: Option<PathBuf>) -> Result<Self> {
        let home = home()?;
        let state_home = xdg("XDG_STATE_HOME", home.join(".local/state"));
        let config = config_home()?;
        let name = name.unwrap_or("default");
        validate_name(name)?;
        let root = state_home.join(product.executable());
        let current = root.join(name);
        let legacy = home
            .join(".local/share")
            .join(product.executable())
            .join(name);
        let (state, legacy) = match state {
            Some(path) => (std::path::absolute(path)?, false),
            None => {
                let old_root = name == "default" && root.join("instance.json").try_exists()?;
                // XDG_STATE_HOME can itself be ~/.local/share. Count that path once.
                let old_share = legacy != current && legacy.join("instance.json").try_exists()?;
                let new = current.join("instance.json").try_exists()?;
                ensure!(
                    [old_root, old_share, new]
                        .iter()
                        .filter(|&&present| present)
                        .count()
                        <= 1,
                    "multiple locations contain this instance; select its existing state explicitly with --data-dir"
                );
                if old_root {
                    (root, true)
                } else if old_share {
                    (legacy, true)
                } else {
                    (current, false)
                }
            }
        };
        Ok(Self {
            product,
            name: name.to_owned(),
            state,
            config,
            cache: xdg("XDG_CACHE_HOME", home.join(".cache")).join("ftlnav"),
            legacy,
        })
    }

    pub fn profiles(&self, explicit: Option<&Path>) -> Result<Profile> {
        let shared = self.config.join("setup.toml");
        let implicit = self
            .config
            .join("profiles")
            .join(format!("{}.toml", self.name));
        let layers = [
            ("shared_default", shared.as_path(), false),
            if let Some(path) = explicit {
                ("explicit_profile", path, true)
            } else {
                ("named_profile", implicit.as_path(), false)
            },
        ];
        let mut profile = Profile::default();
        for (source, path, required) in layers {
            let values = read_product(path, required, self.product)?;
            profile.files.push(ProfileFile {
                path: path.to_owned(),
                source,
                loaded: values.is_some(),
            });
            if let Some(values) = values {
                for (section, fields) in &values {
                    if let Some(fields) = fields.as_table() {
                        for key in fields.keys() {
                            profile.origins.insert(format!("{section}.{key}"), source);
                        }
                    }
                }
                merge(&mut profile.values, values);
            }
        }
        Ok(profile)
    }

    pub fn list(&self) -> Result<Vec<Instance>> {
        let home = home()?;
        let state_home = xdg("XDG_STATE_HOME", home.join(".local/state"));
        let root = state_home.join(self.product.executable());
        let legacy = home.join(".local/share").join(self.product.executable());
        let mut instances = Vec::new();
        if root.join("instance.json").try_exists()? {
            instances.push(Instance {
                name: "default".to_owned(),
                state: root.clone(),
                legacy: true,
            });
        }
        discover(&root, false, &mut instances)?;
        if legacy != root {
            discover(&legacy, true, &mut instances)?;
        }
        instances.sort_by(|a, b| a.name.cmp(&b.name).then(a.state.cmp(&b.state)));
        Ok(instances)
    }
}

#[derive(Serialize)]
pub struct Instance {
    pub name: String,
    pub state: PathBuf,
    pub legacy: bool,
}

#[derive(Serialize)]
struct ProfileFile {
    path: PathBuf,
    source: &'static str,
    loaded: bool,
}

#[derive(Default)]
pub struct Profile {
    values: Table,
    files: Vec<ProfileFile>,
    origins: BTreeMap<String, &'static str>,
}

impl Profile {
    pub fn review<T: Serialize>(
        &self,
        mut preview: serde_json::Value,
        draft: &T,
    ) -> Result<serde_json::Value> {
        let draft: Table = Value::try_from(draft)?.try_into()?;
        if let Some(fields) = preview
            .get_mut("fields")
            .and_then(serde_json::Value::as_object_mut)
        {
            for (key, value) in draft {
                let field = format!("init.{key}");
                let value = safe_preview("init", &key, value);
                if fields.get(&field).and_then(|row| row.get("value")) != Some(&value) {
                    fields.insert(
                        field,
                        serde_json::json!({"source": "wizard_input", "value": value}),
                    );
                }
            }
        }
        Ok(preview)
    }

    /// Resolve a safe preview using the same merge order as initialization.
    pub fn inspect<T: Serialize, D: Serialize>(
        &self,
        explicit: &T,
        defaults: &D,
    ) -> Result<serde_json::Value> {
        let explicit: Table = Value::try_from(explicit)?.try_into()?;
        let mut init: Table = Value::try_from(defaults)?.try_into()?;
        let from_profile = self.table("init")?;
        merge(&mut init, from_profile);
        merge(&mut init, explicit.clone());
        let mut fields = BTreeMap::new();
        for (section, values) in [("init", init), ("cert", self.table("cert")?)] {
            for (key, value) in values {
                let field = format!("{section}.{key}");
                let source = if section == "init" && explicit.contains_key(&key) {
                    "cli"
                } else {
                    self.origins
                        .get(&field)
                        .copied()
                        .unwrap_or("program_default")
                };
                fields.insert(field, serde_json::json!({"source": source, "value": safe_preview(section, &key, value)}));
            }
        }
        Ok(serde_json::json!({"files": self.files, "fields": fields}))
    }

    pub fn init<T: Serialize + DeserializeOwned>(&self, explicit: T) -> Result<T> {
        let mut result = self.table("init")?;
        let values = Value::try_from(explicit)?.try_into()?;
        merge(&mut result, values);
        Value::Table(result)
            .try_into()
            .context("invalid initialization profile")
    }

    pub fn section<T: DeserializeOwned>(&self, name: &str) -> Result<T> {
        Value::Table(self.table(name)?)
            .try_into()
            .with_context(|| format!("invalid {name} profile"))
    }

    fn table(&self, name: &str) -> Result<Table> {
        match self.values.get(name) {
            Some(Value::Table(value)) => Ok(value.clone()),
            Some(_) => anyhow::bail!("profile section {name} must be a TOML table"),
            None => Ok(Table::new()),
        }
    }
}

fn safe_preview(section: &str, key: &str, value: Value) -> serde_json::Value {
    let visible = match section {
        "init" => matches!(
            key,
            "name"
                | "protocols"
                | "advertise_host"
                | "hysteria_bind"
                | "hysteria_port"
                | "xray_bind"
                | "xray_port"
                | "reality_target"
                | "reality_server_name"
                | "tls_server_name"
                | "bind"
                | "origin"
                | "default_policy"
                | "sync_secs"
                | "lease_secs"
                | "lease_max_secs"
        ),
        "cert" => matches!(
            key,
            "method"
                | "provider"
                | "domain"
                | "cloudflare_zone"
                | "staging"
                | "http_address"
                | "dns_tcp_only"
                | "share_account"
        ),
        _ => false,
    };
    match value {
        Value::String(ref text)
            if visible
                && !text.chars().any(char::is_control)
                && (key != "origin"
                    || reqwest::Url::parse(text).is_ok_and(|url| {
                        url.username().is_empty()
                            && url.password().is_none()
                            && url.query().is_none()
                            && url.fragment().is_none()
                    })) =>
        {
            serde_json::json!(text)
        }
        Value::Integer(_) | Value::Boolean(_) if visible => serde_json::json!(value),
        Value::Array(ref values)
            if key == "protocols"
                && values.iter().all(|value| {
                    value
                        .as_str()
                        .is_some_and(|name| matches!(name, "hysteria2" | "reality"))
                }) =>
        {
            serde_json::json!(value)
        }
        _ => serde_json::json!({"configured": true}),
    }
}

pub fn validate_name(name: &str) -> Result<()> {
    ensure!(
        (1..=48).contains(&name.len())
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "instance name must use 1 to 48 letters, digits, hyphens or underscores and begin with a letter or digit"
    );
    Ok(())
}

pub(crate) fn config_home() -> Result<PathBuf> {
    Ok(xdg("XDG_CONFIG_HOME", home()?.join(".config")).join("ftlnav"))
}

pub fn home() -> Result<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .context("HOME must be absolute")
}

pub(crate) fn xdg(key: &str, fallback: PathBuf) -> PathBuf {
    env::var_os(key)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or(fallback)
}

fn discover(root: &Path, legacy: bool, output: &mut Vec<Instance>) -> Result<()> {
    let children = match fs::read_dir(root) {
        Ok(children) => children,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for child in children {
        let child = child?;
        let Some(name) = child.file_name().into_string().ok() else {
            continue;
        };
        if child.file_type()?.is_dir()
            && validate_name(&name).is_ok()
            && child.path().join("instance.json").try_exists()?
        {
            output.push(Instance {
                name,
                state: child.path(),
                legacy,
            });
        }
    }
    Ok(())
}

fn read_product(path: &Path, required: bool, product: Product) -> Result<Option<Table>> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if !required && error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => return Err(error).with_context(|| format!("open {}", path.display())),
    };
    const MAX: u64 = 128 * 1024;
    let mut content = String::new();
    file.take(MAX + 1).read_to_string(&mut content)?;
    ensure!(content.len() as u64 <= MAX, "profile exceeds size limit");
    // Do not include parser source excerpts in diagnostics. Profiles are intended to contain paths.
    let mut root = content
        .parse::<Table>()
        .map_err(|_| anyhow::anyhow!("invalid TOML in {}", path.display()))?;
    match root.remove(product.key()) {
        Some(Value::Table(section)) => Ok(Some(section)),
        Some(_) => anyhow::bail!("profile section {} must be a table", product.key()),
        None => Ok(Some(Table::new())),
    }
}

fn merge(base: &mut Table, overlay: Table) {
    for (key, value) in overlay {
        match (base.get_mut(&key), value) {
            (Some(Value::Table(base)), Value::Table(overlay)) => merge(base, overlay),
            (_, value) => {
                base.insert(key, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Default, Serialize, Deserialize)]
    struct Options {
        name: Option<String>,
        port: Option<u16>,
    }

    #[test]
    fn explicit_options_override_profile_without_erasing_omissions() {
        let profile = Profile {
            values: "[init]\nname = 'sample'\nport = 8443\n".parse().unwrap(),
            files: Vec::new(),
            origins: BTreeMap::new(),
        };
        let result = profile
            .init(Options {
                name: None,
                port: Some(28444),
            })
            .unwrap();
        assert_eq!(result.name.as_deref(), Some("sample"));
        assert_eq!(result.port, Some(28444));
    }

    #[test]
    fn unsafe_instance_names_are_rejected() {
        for name in ["", "../other", "a/b", ".hidden", "a\n"] {
            assert!(validate_name(name).is_err(), "{name:?}");
        }
        assert!(validate_name("home-2").is_ok());
    }
}
