//! Audit hash chain (docs/09 section 4): entry kinds, canonical JSON, hashing and chain verification.
//!
//! `hash_n = SHA-256(prev || seq_be64 || field(ts) || field(actor) || field(kind) || opt(target) ||
//! field(canonical_json(details)))`. Text fields are length-prefixed (u32 big-endian) so field
//! boundaries are unambiguous; `target` carries a presence byte so `None` and `""` differ.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Hash of the (non-existent) row before `seq = 1`.
pub const GENESIS_HASH: [u8; 32] = [0; 32];

/// Audit entry kinds; mirrors the `CHECK` list of `audit_log.kind` in `schemas/db.sql`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    ServiceStart,
    ServiceStop,
    ModeChange,
    Verdict,
    Decision,
    DecisionRevoked,
    Kill,
    RespawnKill,
    FilterAdd,
    FilterRemove,
    Panic,
    AiDecision,
    AiConfig,
    RuleChange,
    TrustChange,
    PersistenceAction,
    ClientConnect,
    ConfigChange,
    Health,
    /// Written by retention purge so the chain stays verifiable.
    AuditCheckpoint,
}

impl AuditKind {
    pub const ALL: [AuditKind; 20] = [
        Self::ServiceStart,
        Self::ServiceStop,
        Self::ModeChange,
        Self::Verdict,
        Self::Decision,
        Self::DecisionRevoked,
        Self::Kill,
        Self::RespawnKill,
        Self::FilterAdd,
        Self::FilterRemove,
        Self::Panic,
        Self::AiDecision,
        Self::AiConfig,
        Self::RuleChange,
        Self::TrustChange,
        Self::PersistenceAction,
        Self::ClientConnect,
        Self::ConfigChange,
        Self::Health,
        Self::AuditCheckpoint,
    ];

    /// The `snake_case` wire/database name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ServiceStart => "service_start",
            Self::ServiceStop => "service_stop",
            Self::ModeChange => "mode_change",
            Self::Verdict => "verdict",
            Self::Decision => "decision",
            Self::DecisionRevoked => "decision_revoked",
            Self::Kill => "kill",
            Self::RespawnKill => "respawn_kill",
            Self::FilterAdd => "filter_add",
            Self::FilterRemove => "filter_remove",
            Self::Panic => "panic",
            Self::AiDecision => "ai_decision",
            Self::AiConfig => "ai_config",
            Self::RuleChange => "rule_change",
            Self::TrustChange => "trust_change",
            Self::PersistenceAction => "persistence_action",
            Self::ClientConnect => "client_connect",
            Self::ConfigChange => "config_change",
            Self::Health => "health",
            Self::AuditCheckpoint => "audit_checkpoint",
        }
    }

    /// Parse the `snake_case` name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// One stored audit row.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts: String,
    pub actor: String,
    pub kind: AuditKind,
    pub target: Option<String>,
    pub details: Value,
    pub prev_hash: [u8; 32],
    pub hash: [u8; 32],
}

/// Canonical JSON (RFC 8785 style): object keys sorted by UTF-16 code units, no whitespace,
/// `serde_json` string/number rendering (shortest round-trip numbers, minimal escapes).
#[must_use]
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                write_canonical(&map[k], out);
            }
            out.push('}');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

fn put_text(h: &mut Sha256, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    h.update(len.to_be_bytes());
    h.update(s.as_bytes());
}

/// Hash of one entry given the previous entry's hash.
#[must_use]
pub fn hash_entry(
    prev: [u8; 32],
    seq: u64,
    ts: &str,
    actor: &str,
    kind: AuditKind,
    target: Option<&str>,
    details: &Value,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(seq.to_be_bytes());
    put_text(&mut h, ts);
    put_text(&mut h, actor);
    put_text(&mut h, kind.as_str());
    match target {
        Some(t) => {
            h.update([1u8]);
            put_text(&mut h, t);
        }
        None => h.update([0u8]),
    }
    put_text(&mut h, &canonical_json(details));
    h.finalize().into()
}

/// Verify consecutive entries. `start_prev` is the hash of the row before the first entry
/// ([`GENESIS_HASH`] when the first entry is `seq = 1`). Returns the first bad `seq`: a gap,
/// a wrong `prev_hash`, or a `hash` that does not match the content.
pub fn verify_chain(start_prev: [u8; 32], entries: &[AuditEntry]) -> Result<(), u64> {
    let mut prev = start_prev;
    let mut expect_seq = entries.first().map(|e| e.seq);
    for e in entries {
        let computed = hash_entry(
            prev,
            e.seq,
            &e.ts,
            &e.actor,
            e.kind,
            e.target.as_deref(),
            &e.details,
        );
        if Some(e.seq) != expect_seq || e.prev_hash != prev || e.hash != computed {
            return Err(e.seq);
        }
        prev = e.hash;
        expect_seq = Some(e.seq + 1);
    }
    Ok(())
}
