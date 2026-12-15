use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invitation {
    pub format: u16,
    pub origin: String,
    pub hub_id: String,
    pub token: String,
}

impl Invitation {
    pub const FORMAT: u16 = 1;

    pub fn parse(source: &str) -> Result<Option<Self>> {
        if !source.trim_start().starts_with('{') {
            return Ok(None);
        }
        let invite: Self = serde_json::from_str(source)
            .map_err(|_| anyhow::anyhow!("invalid invitation bundle"))?;
        ensure!(
            invite.format == Self::FORMAT,
            "unsupported invitation bundle format"
        );
        ensure!(!invite.token.is_empty(), "invitation bundle has no token");
        Ok(Some(invite))
    }

    pub fn read(file: &Path) -> Result<(Option<Self>, String)> {
        let raw =
            crate::private::read_secret(file, 4096).context("read private invitation file")?;
        Ok((Self::parse(&raw)?, raw))
    }
}
