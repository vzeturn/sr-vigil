//! Signed remote rule packs (`docs/03 §8.1`): `{kid, payload, sig}` signed with the project keys in
//! `rules/catalogue_keys.toml`. The payload is `{v, type: "rulepack", issued, pack}` where `pack`
//! is override TOML that may only add score-lowering signals ([`RulePack::with_remote`]). The
//! `type` tag keeps a catalogue snapshot from ever being read as a rule pack and vice versa.

use serde::Deserialize;

use super::{EMBEDDED_DEFAULT, RuleError, RulePack};
use crate::analysis::catalogue;

const FORMAT: u32 = 1;
const TYPE: &str = "rulepack";

/// A verified remote pack, already checked against the embedded defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePack {
    /// ISO-8601 UTC issue time (orders correctly as text).
    pub issued: String,
    /// Override TOML (`[[rule]]` entries only).
    pub text: String,
}

/// Why a remote pack was refused.
#[derive(Debug, thiserror::Error)]
pub enum RemoteError {
    #[error(transparent)]
    Envelope(#[from] catalogue::Error),
    #[error("payload is not a rule pack")]
    Malformed,
    #[error("unsupported rule pack format")]
    UnsupportedFormat,
    #[error("rule pack is older than the one in use")]
    Rollback,
    #[error(transparent)]
    Rule(#[from] RuleError),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    v: u32,
    #[serde(rename = "type")]
    kind: String,
    issued: String,
    pack: String,
}

/// `2026-11-13T00:00:00Z` or with milliseconds: digits and `-:.TZ` only, so it is safe in a
/// version string and compares correctly as text.
fn plain_time(s: &str) -> bool {
    (20..=24).contains(&s.len())
        && s.ends_with('Z')
        && s.as_bytes()[10] == b'T'
        && s.chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '-' | ':' | '.' | 'T' | 'Z'))
}

fn from_payload(text: &str) -> Result<RemotePack, RemoteError> {
    let p: Payload = serde_json::from_str(text).map_err(|_| RemoteError::Malformed)?;
    if p.kind != TYPE || !plain_time(&p.issued) {
        return Err(RemoteError::Malformed);
    }
    if p.v != FORMAT {
        return Err(RemoteError::UnsupportedFormat);
    }
    let base = RulePack::parse("embedded:default.toml", EMBEDDED_DEFAULT)?;
    base.with_remote("remote", &p.issued, &p.pack)?;
    Ok(RemotePack {
        issued: p.issued,
        text: p.pack,
    })
}

/// Verify a downloaded or cached rule pack. `current` is the issue time of the pack in use; an
/// older one is refused so a replayed download cannot undo a newer pack.
///
/// # Errors
/// See [`RemoteError`]; on any error nothing from the bytes may be used.
pub fn verify(bytes: &[u8], current: Option<&str>) -> Result<RemotePack, RemoteError> {
    check_issue(from_payload(&catalogue::open(bytes)?)?, current)
}

fn check_issue(pack: RemotePack, current: Option<&str>) -> Result<RemotePack, RemoteError> {
    if current.is_some_and(|c| pack.issued.as_str() < c) {
        return Err(RemoteError::Rollback);
    }
    Ok(pack)
}
