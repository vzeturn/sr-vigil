//! Windows Event Log export of audit rows (`docs/09 §4.1`): one event per row, source `Vigil`,
//! Application log, so Windows Event Forwarding or any SIEM agent can collect them.
//!
//! The text is one JSON object with the row's `seq`, `hash` and fields. Host strings stay data:
//! JSON escapes quotes and control characters, and `%` is written as `\u0025` so Event Viewer
//! never treats `%1`/`%%1` inside a process name as an insertion or parameter reference.

use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::audit::{AuditEntry, AuditKind};

/// Event source registered under `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application`.
pub const SOURCE: &str = "Vigil";
/// Event ids are `BASE + position in AuditKind::ALL`; the message table maps 1..=1000 to `%1`.
pub const BASE: u32 = 100;
/// Largest text sent; longer `details` are replaced by a marker (the full row stays in the DB).
pub const MAX_TEXT: usize = 16 * 1024;

/// Event Log severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Information,
    Warning,
}

/// One event, ready for `ReportEventW`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub id: u32,
    pub level: Level,
    pub text: String,
}

/// Stable event id for `kind` (documented in `docs/09 §4.1`).
#[must_use]
pub fn event_id(kind: AuditKind) -> u32 {
    let pos = AuditKind::ALL.iter().position(|k| *k == kind).unwrap_or(0);
    BASE + u32::try_from(pos).unwrap_or(0)
}

fn level(kind: AuditKind) -> Level {
    match kind {
        AuditKind::Kill | AuditKind::RespawnKill | AuditKind::Panic | AuditKind::Health => {
            Level::Warning
        }
        _ => Level::Information,
    }
}

fn text(e: &AuditEntry, details: &Value) -> String {
    let hash = e.hash.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    });
    json!({
        "seq": e.seq, "ts": e.ts, "actor": e.actor, "kind": e.kind.as_str(),
        "target": e.target, "details": details, "hash": hash,
    })
    .to_string()
    .replace('%', "\\u0025")
}

/// The event for one audit row.
#[must_use]
pub fn event(e: &AuditEntry) -> Event {
    let mut t = text(e, &e.details);
    if t.len() > MAX_TEXT {
        t = text(e, &json!({ "truncated": true }));
    }
    Event {
        id: event_id(e.kind),
        level: level(e.kind),
        text: t,
    }
}
