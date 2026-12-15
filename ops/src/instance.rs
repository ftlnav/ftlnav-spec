use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::{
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
        let config_home = xdg("XDG_CONFIG_HOME", home.join(".config"));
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
                let old_share = legacy.join("instance.json").try_exists()?;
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
            config: config_home.join("ftlnav"),
            cache: xdg("XDG_CACHE_HOME", home.join(".cache")).join("ftlnav"),
            legacy,
        })
    }

    pub fn profiles(&self, explicit: Option<&Path>) -> Result<Profile> {
        let mut merged = read_product(&self.config.join("setup.toml"), false, self.product)?;
        let implicit = self
            .config
            .join("profiles")
            .join(format!("{}.toml", self.name));
        merge(
            &mut merged,
            read_product(
                explicit.unwrap_or(&implicit),
                explicit.is_some(),
                self.product,
            )?,
        );
        Ok(Profile(merged))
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

pub struct Profile(Table);

impl Profile {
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
        match self.0.get(name) {
            Some(Value::Table(value)) => Ok(value.clone()),
            Some(_) => anyhow::bail!("profile section {name} must be a TOML table"),
            None => Ok(Table::new()),
        }
    }
}

pub(crate) fn validate_name(name: &str) -> Result<()> {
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

fn read_product(path: &Path, required: bool, product: Product) -> Result<Table> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if !required && error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Table::new());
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
        Some(Value::Table(section)) => Ok(section),
        Some(_) => anyhow::bail!("profile section {} must be a table", product.key()),
        None => Ok(Table::new()),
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
        let profile = Profile("[init]\nname = 'sample'\nport = 8443\n".parse().unwrap());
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
