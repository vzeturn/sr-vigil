//! Persistence findings and reversible-change backups (`docs/04 §5`).

use rusqlite::{Connection, OptionalExtension, params};

use crate::StoreError;

/// A stored finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub id: i64,
    pub kind: String,
    pub location: String,
    pub image_path: Option<String>,
    pub command: Option<String>,
    pub status: String,
    pub risk_note: Option<String>,
    pub first_seen: String,
}

/// A finding as reported by a scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub kind: String,
    pub location: String,
    pub image_path: Option<String>,
    pub command: Option<String>,
    pub risk_note: Option<String>,
}

const COLS: &str = "id, kind, location, image_path, command, status, risk_note, first_seen";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Item> {
    Ok(Item {
        id: r.get(0)?,
        kind: r.get(1)?,
        location: r.get(2)?,
        image_path: r.get(3)?,
        command: r.get(4)?,
        status: r.get(5)?,
        risk_note: r.get(6)?,
        first_seen: r.get(7)?,
    })
}

/// Record a scan result. A known `(kind, location)` keeps its `first_seen`; an item that was
/// already disabled/deleted keeps its stored details so Restore stays exact.
pub fn upsert(conn: &Connection, f: &Found, now: &str) -> Result<Item, StoreError> {
    conn.execute(
        "INSERT INTO persistence_items (kind, location, image_path, command, risk_note, first_seen, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
         ON CONFLICT (kind, location) DO UPDATE SET
           image_path = excluded.image_path, command = excluded.command,
           risk_note = excluded.risk_note, updated_at = excluded.updated_at
         WHERE status IN ('found', 'restored')",
        params![f.kind, f.location, f.image_path, f.command, f.risk_note, now],
    )?;
    Ok(conn.query_row(
        &format!("SELECT {COLS} FROM persistence_items WHERE kind = ?1 AND location = ?2"),
        params![f.kind, f.location],
        row,
    )?)
}

pub fn get(conn: &Connection, id: i64) -> Result<Option<Item>, StoreError> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM persistence_items WHERE id = ?1"),
            params![id],
            row,
        )
        .optional()?)
}

pub fn set_status(conn: &Connection, id: i64, status: &str, now: &str) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE persistence_items SET status = ?2, updated_at = ?3 WHERE id = ?1",
        params![id, status, now],
    )?;
    Ok(())
}

pub fn add_backup(conn: &Connection, id: i64, json: &str, now: &str) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO persistence_backups (item_id, backup_json, created_at) VALUES (?1, ?2, ?3)",
        params![id, json, now],
    )?;
    Ok(())
}

pub fn latest_backup(conn: &Connection, id: i64) -> Result<Option<String>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT backup_json FROM persistence_backups WHERE item_id = ?1 ORDER BY id DESC LIMIT 1",
            params![id],
            |r| r.get(0),
        )
        .optional()?)
}

/// Whether this image is listed as an autostart entry (any kind that is not deleted).
pub fn is_autostart_image(conn: &Connection, path: &str) -> Result<bool, StoreError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM persistence_items
                        WHERE lower(image_path) = lower(?1) AND status != 'deleted')",
        [path],
        |r| r.get(0),
    )?)
}
