//! Application profiles (`rules/app_profiles.toml`, `docs/19`): which programs are browsers whose
//! tabs may be stopped one at a time, and where a uv/pip-installed tool says it comes from.
//! Everything here is pure: command lines and file contents are untrusted input.

use std::sync::OnceLock;

use serde::Deserialize;

const EMBEDDED: &str = include_str!("../../../rules/app_profiles.toml");

/// What a browser process is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// One tab (or a group of same-site tabs): the unit that may be stopped on its own.
    Tab,
    /// The browser itself or any helper process (GPU, network, utility, crashpad).
    Other,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Browser {
    pub label: String,
    names: Vec<String>,
    engine: String,
}

#[derive(Debug, Clone, Deserialize)]
struct DevSource {
    prefix: String,
}

#[derive(Debug, Deserialize)]
struct File {
    #[serde(default)]
    browser: Vec<Browser>,
    #[serde(default)]
    dev_source: Vec<DevSource>,
}

fn file() -> &'static File {
    static F: OnceLock<File> = OnceLock::new();
    F.get_or_init(|| toml::from_str(EMBEDDED).expect("rules/app_profiles.toml is valid"))
}

/// The browser profile for an executable file name.
#[must_use]
pub fn browser(exe_name: &str) -> Option<&'static Browser> {
    file()
        .browser
        .iter()
        .find(|b| b.names.iter().any(|n| n.eq_ignore_ascii_case(exe_name)))
}

impl Browser {
    /// Role of one process of this browser, from its command line.
    #[must_use]
    pub fn role(&self, cmdline: &str) -> Role {
        let tab = match self.engine.as_str() {
            "chromium" => cmdline.split_whitespace().any(|a| a == "--type=renderer"),
            // Firefox: `firefox.exe -contentproc <flags...> <pid> tab`.
            "gecko" => {
                cmdline.contains("-contentproc")
                    && cmdline.split_whitespace().next_back() == Some("tab")
            }
            _ => false,
        };
        if tab { Role::Tab } else { Role::Other }
    }
}

/// A package installed by uv/pip into its own environment: `...\Scripts\<name>.exe` next to
/// `...\Lib\site-packages\<name>-<version>.dist-info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevPackage {
    /// Normalised distribution name (lower case, `-` and `_` folded to `.`).
    pub name: String,
    /// Environment root (the folder holding `Scripts` and `Lib`).
    pub env: String,
}

/// Recognise a console-script launcher by its path. `None` for anything else.
#[must_use]
pub fn dev_package(image: &str) -> Option<DevPackage> {
    let parts: Vec<&str> = image.split(['\\', '/']).collect();
    let [.., env, scripts, file] = parts.as_slice() else {
        return None;
    };
    let stem = file
        .strip_suffix(".exe")
        .or_else(|| file.strip_suffix(".EXE"))?;
    if !scripts.eq_ignore_ascii_case("scripts") || env.is_empty() || stem.is_empty() {
        return None;
    }
    let cut = image.len() - file.len() - scripts.len() - 2;
    Some(DevPackage {
        name: norm(stem),
        env: image[..cut].to_owned(),
    })
}

/// Folder (with trailing `\`) holding a program's own bundled code: the environment root for a
/// uv/pip launcher (its modules live in `Lib\site-packages`, beside `Scripts`), else its directory.
#[must_use]
pub fn install_root(image: &str) -> Option<String> {
    if let Some(p) = dev_package(image) {
        return Some(format!("{}\\", p.env));
    }
    image
        .rsplit_once(['\\', '/'])
        .map(|(dir, _)| format!("{dir}\\"))
}

fn norm(s: &str) -> String {
    s.to_lowercase().replace(['-', '_'], ".")
}

impl DevPackage {
    /// Package family key (`docs/19 §5.1`): the trusted source prefix its metadata names plus the
    /// folder holding its environment (the uv/pipx tools folder), case-folded. Launchers share a
    /// family only when both match, so one trust decision cannot spread to another tools folder.
    #[must_use]
    pub fn family(&self, source: &str) -> Option<String> {
        let (tools, _) = self
            .env
            .trim_end_matches(['\\', '/'])
            .rsplit_once(['\\', '/'])?;
        (!tools.is_empty() && !source.is_empty())
            .then(|| format!("{source}|{}", tools.to_lowercase().replace('/', "\\")))
    }

    /// Whether a `.dist-info` folder name (`awslabs_aws_api_mcp_server-1.2.3.dist-info`) is this package's.
    #[must_use]
    pub fn owns_dist_info(&self, folder: &str) -> bool {
        folder
            .strip_suffix(".dist-info")
            .and_then(|f| f.rsplit_once('-'))
            .is_some_and(|(n, _)| norm(n) == self.name)
    }
}

/// Label prefix of the trusted source named by a package's `METADATA` (Home-page / Project-URL).
#[must_use]
pub fn trusted_source(metadata: &str) -> Option<&'static str> {
    // Only the header block (before the first blank line) is metadata; the rest is the README.
    let head = metadata.split("\n\n").next().unwrap_or("");
    head.lines().find_map(|l| {
        let (key, val) = l.split_once(':')?;
        if !matches!(key.trim(), "Home-page" | "Project-URL") {
            return None;
        }
        let url = val.find("http").map(|i| val[i..].trim().to_lowercase())?;
        file()
            .dev_source
            .iter()
            .find(|s| url.starts_with(&s.prefix))
            .map(|s| s.prefix.as_str())
    })
}

/// Share of one core above which a tab counts as runaway (`docs/19 §4`).
pub const HOT_SHARE_PERCENT: u64 = 90;
/// A tab hot this long is reported to the user.
pub const HOT_ALERT_SECS: u64 = 300;
/// A tab still hot this long is stopped in `enforce` mode.
pub const HOT_STOP_SECS: u64 = 900;

/// What a CPU sample of one tab asks the service to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotStep {
    Quiet,
    Alert,
    Stop,
}

/// CPU history of one tab process: the last sample and since when it has been running hot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotTab {
    ticks: u64,
    at_ms: u64,
    hot_since_ms: Option<u64>,
    alerted: bool,
}

impl HotTab {
    /// First sample: `ticks` is kernel + user time in 100 ns units.
    #[must_use]
    pub fn start(ticks: u64, at_ms: u64) -> Self {
        Self {
            ticks,
            at_ms,
            hot_since_ms: None,
            alerted: false,
        }
    }

    /// Next sample. One quiet interval resets the clock; the alert fires once per hot spell and
    /// the stop only when `enforce` is true.
    #[must_use]
    pub fn step(self, ticks: u64, at_ms: u64, enforce: bool) -> (Self, HotStep) {
        let elapsed = at_ms.saturating_sub(self.at_ms);
        if ticks < self.ticks || elapsed == 0 {
            return (Self::start(ticks, at_ms), HotStep::Quiet);
        }
        let busy_ms = (ticks - self.ticks) / 10_000;
        if busy_ms * 100 < elapsed * HOT_SHARE_PERCENT {
            return (Self::start(ticks, at_ms), HotStep::Quiet);
        }
        let since = self.hot_since_ms.unwrap_or(self.at_ms);
        let hot_secs = (at_ms - since) / 1000;
        let next = Self {
            ticks,
            at_ms,
            hot_since_ms: Some(since),
            alerted: self.alerted || hot_secs >= HOT_ALERT_SECS,
        };
        let step = if enforce && hot_secs >= HOT_STOP_SECS {
            HotStep::Stop
        } else if !self.alerted && hot_secs >= HOT_ALERT_SECS {
            HotStep::Alert
        } else {
            HotStep::Quiet
        };
        (next, step)
    }

    /// Whole minutes this tab has been running hot.
    #[must_use]
    pub fn hot_minutes(&self) -> u64 {
        self.hot_since_ms
            .map_or(0, |s| self.at_ms.saturating_sub(s) / 60_000)
    }
}
