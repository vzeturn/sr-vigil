#![forbid(unsafe_code)]
#![allow(clippy::missing_errors_doc)]
//! SQLite persistence: connection setup, schema migrations and repositories.

pub mod ai;
pub mod audit;
pub mod baselines;
pub mod blocks;
pub mod decisions;
pub mod persistence;
pub mod repo;

use rusqlite::{Connection, OptionalExtension};

/// Migration 0001 (`schemas/db.sql`), embedded.
pub const SCHEMA_0001: &str = include_str!("../../../schemas/db.sql");

/// Migration 0002 (`schemas/db-0002.sql`): local baselines.
pub const SCHEMA_0002: &str = include_str!("../../../schemas/db-0002.sql");

/// Migration 0003 (`schemas/db-0003.sql`): package-family decisions.
pub const SCHEMA_0003: &str = include_str!("../../../schemas/db-0003.sql");

/// Schema version this build expects (`PRAGMA user_version`).
pub const SCHEMA_VERSION: i64 = 3;

/// Store failures.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database schema version {found} is newer than supported version {SCHEMA_VERSION}")]
    TooNew { found: i64 },
    #[error("stored value is invalid: {0}")]
    Corrupt(String),
    #[error("timestamp error: {0}")]
    Time(String),
}

/// Open an in-memory database with connection pragmas applied and the schema migrated.
pub fn open_in_memory() -> Result<Connection, StoreError> {
    let mut conn = Connection::open_in_memory()?;
    configure(&conn)?;
    migrate(&mut conn)?;
    Ok(conn)
}

/// Open (or create) the database file, apply pragmas and migrate.
pub fn open(path: &std::path::Path) -> Result<Connection, StoreError> {
    let mut conn = Connection::open(path)?;
    configure(&conn)?;
    migrate(&mut conn)?;
    Ok(conn)
}

/// Connection-level pragmas, set on every open (not part of the migration).
pub fn configure(conn: &Connection) -> Result<(), StoreError> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    Ok(())
}

/// Bring the database to [`SCHEMA_VERSION`], transactionally. No-op when already current.
pub fn migrate(conn: &mut Connection) -> Result<(), StoreError> {
    let found: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if found > SCHEMA_VERSION {
        return Err(StoreError::TooNew { found });
    }
    if found < 1 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_0001)?;
        tx.commit()?;
    }
    if found < 2 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_0002)?;
        tx.commit()?;
    }
    if found < 3 {
        // Rebuilding `decisions` drops a table other rows reference: foreign keys must be off,
        // which SQLite only honours outside a transaction. The check afterwards proves nothing broke.
        conn.pragma_update(None, "foreign_keys", "OFF")?;
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_0003)?;
        let broken: Option<String> = tx
            .query_row("PRAGMA foreign_key_check", [], |r| r.get(0))
            .optional()?;
        if let Some(table) = broken {
            return Err(StoreError::Corrupt(format!("foreign key in {table}")));
        }
        tx.commit()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
    }
    Ok(())
}
