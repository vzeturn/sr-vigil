//! Recognition of well-known desktop software (`rules/known_software.toml`).

use std::sync::OnceLock;

use serde::Deserialize;

use super::catalogue::{self, Release};
use crate::rules::VersionStatus;

const EMBEDDED: &str = include_str!("../../../../rules/known_software.toml");

/// One catalogue entry.
#[derive(Debug, Clone, Deserialize)]
pub struct Known {
    pub label: String,
    pub what: String,
    names: Vec<String>,
    #[serde(default)]
    vendors: Vec<String>,
    /// Newest known release (`docs/16`); all version fields are optional catalogue data.
    #[serde(default)]
    latest: Option<String>,
    /// Oldest release still supported by the vendor: older is `far_behind`.
    #[serde(default)]
    min_supported: Option<String>,
    /// Releases below this carry a serious known vulnerability: `vulnerable`.
    #[serde(default)]
    vulnerable_below: Option<String>,
    /// Vendor download page, used when the signed snapshot has none.
    #[serde(default)]
    download_page: Option<String>,
}

impl Known {
    /// How far `installed` is behind this entry's release data. Anything unparsable, or an entry
    /// without release data, reports `Unknown` so no penalty can fire on guesswork.
    #[must_use]
    pub fn version_status(&self, installed: &str) -> VersionStatus {
        Self::status_against(installed, &self.release())
    }

    /// Release data: the signed snapshot wins over what is embedded, field by field.
    fn release(&self) -> Release {
        let live = catalogue::release(&self.label).unwrap_or_default();
        let pick = |own: &Option<String>, fresh: Option<String>| fresh.or_else(|| own.clone());
        Release {
            latest: pick(&self.latest, live.latest),
            min_supported: pick(&self.min_supported, live.min_supported),
            vulnerable_below: pick(&self.vulnerable_below, live.vulnerable_below),
            download_page: pick(&self.download_page, live.download_page),
            ..live
        }
    }

    fn status_against(installed: &str, rel: &Release) -> VersionStatus {
        let Some(have) = parse_version(installed) else {
            return VersionStatus::Unknown;
        };
        let below = |limit: &Option<String>| {
            limit
                .as_deref()
                .and_then(parse_version)
                .is_some_and(|l| cmp_version(&have, &l).is_lt())
        };
        if below(&rel.vulnerable_below) {
            VersionStatus::Vulnerable
        } else if below(&rel.min_supported) {
            VersionStatus::FarBehind
        } else if below(&rel.latest) {
            VersionStatus::Outdated
        } else {
            VersionStatus::Unknown
        }
    }
}

/// Leading dotted numbers of `text` (`"1.2.3 (build 9)"` → `[1, 2, 3]`); `None` without any.
fn parse_version(text: &str) -> Option<Vec<u64>> {
    let parts: Vec<u64> = text
        .trim()
        .split('.')
        .map_while(|p| {
            let digits: String = p.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        })
        .collect();
    (!parts.is_empty()).then_some(parts)
}

/// Numeric comparison where missing trailing components count as zero (`1.2` == `1.2.0`).
fn cmp_version(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    let n = a.len().max(b.len());
    (0..n)
        .map(|i| {
            a.get(i)
                .copied()
                .unwrap_or(0)
                .cmp(&b.get(i).copied().unwrap_or(0))
        })
        .find(|o| o.is_ne())
        .unwrap_or(std::cmp::Ordering::Equal)
}

#[derive(Deserialize)]
struct File {
    software: Vec<Known>,
}

fn catalogue() -> &'static [Known] {
    static CATALOGUE: OnceLock<Vec<Known>> = OnceLock::new();
    CATALOGUE.get_or_init(|| {
        toml::from_str::<File>(EMBEDDED)
            .map(|f| f.software)
            .unwrap_or_default()
    })
}

/// What the detail view shows about a recognised program's version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Freshness {
    pub label: String,
    pub installed: String,
    pub latest: String,
    pub status: VersionStatus,
    /// Vendor download page, only when [`catalogue::safe_link`] accepts it.
    pub download_page: Option<String>,
}

/// "Installed X, latest Y" for a recognised program that is behind. `None` when the program is
/// unknown, current, or there is no readable version or release data.
#[must_use]
pub fn freshness(file_name: &str, version_text: &[&str], installed: &str) -> Option<Freshness> {
    let known = lookup(file_name, version_text)?;
    let status = known.version_status(installed);
    let rel = known.release();
    let latest = rel.latest?;
    let download_page = rel
        .download_page
        .as_deref()
        .and_then(catalogue::safe_link)
        .map(str::to_owned);
    (status != VersionStatus::Unknown).then(|| Freshness {
        label: known.label.clone(),
        installed: installed.to_string(),
        latest,
        status,
        download_page,
    })
}

/// The catalogue entry for `file_name`, if its version text (when it has any) agrees.
#[must_use]
pub fn lookup(file_name: &str, version_text: &[&str]) -> Option<&'static Known> {
    let file = file_name.to_lowercase();
    let text = version_text.join(" ").to_lowercase();
    catalogue().iter().find(|k| {
        k.names.iter().any(|n| n.eq_ignore_ascii_case(&file))
            && (k.vendors.is_empty()
                || text.trim().is_empty()
                || k.vendors.iter().any(|v| text.contains(v.as_str())))
    })
}
