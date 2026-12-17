//! The index: the manifest as an SQLite database, with the directory tree,
//! the errors and how the run went, for queries such as "every JPEG larger
//! than 5 MB modified in March".

use crate::errlog::Log;
use crate::manifest::{Row, Status};
use crate::unpack::Problem;
use crate::walk::ScanError;
use rusqlite::types::Value;
use rusqlite::{params, Connection};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const SCHEMA: &str = "
CREATE TABLE run (key TEXT PRIMARY KEY, value TEXT) WITHOUT ROWID;
CREATE TABLE nodes (
    id INTEGER PRIMARY KEY,   -- inode in the view; 1 is the root
    parent INTEGER NOT NULL,  -- id of its directory
    name,                     -- name in the view (TEXT, or BLOB if not UTF-8)
    path,                     -- path below the mount point
    kind TEXT NOT NULL,       -- file dir part stream note image_file symlink
    original_path,            -- the source file the data comes from
    size INTEGER,
    mode INTEGER,             -- with the file type bits, as in stat
    uid INTEGER,
    gid INTEGER,
    mtime INTEGER,
    mtime_ns INTEGER,
    ctime INTEGER,            -- ctime, dev, ino, nlink: of the source file
    ctime_ns INTEGER,
    dev INTEGER,
    ino INTEGER,
    nlink INTEGER,
    content_type TEXT,
    offset INTEGER,           -- of a part, in the data it was cut from
    detail TEXT,
    link_target
);
CREATE TABLE errors (
    phase TEXT,               -- scan or unpack
    kind TEXT,                -- error, or limit
    path,
    source,
    message TEXT
);
";

const INDEXES: &str = "
CREATE INDEX nodes_by_parent ON nodes (parent, name);
CREATE INDEX nodes_by_path ON nodes (path);
";

/// TEXT when the bytes are UTF-8, so that the sqlite3 shell shows them;
/// BLOB otherwise, so nothing is lost.
fn text(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(s) => Value::Text(s.to_owned()),
        Err(_) => Value::Blob(bytes.to_vec()),
    }
}

/// Write the index to `path`, a new empty file made before the scan, and
/// check it.
pub fn write(
    path: &Path,
    rows: impl Iterator<Item = Row>,
    status: &Status,
    scan: &mut Log<ScanError>,
    unpack: &mut Log<Problem>,
) -> rusqlite::Result<()> {
    let mut db = Connection::open(path)?;
    // Written once, from scratch: no journal needed while filling it.
    db.execute_batch("PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;")?;
    write_into(&mut db, None, rows, status, scan, unpack)
}

/// Write the index into an open database. With `store_root`, the database
/// is the SQLite store, and the files of its `files` table, found below
/// that source directory, are added as nodes first.
pub fn write_into(
    db: &mut Connection,
    store_root: Option<&Path>,
    rows: impl Iterator<Item = Row>,
    status: &Status,
    scan: &mut Log<ScanError>,
    unpack: &mut Log<Problem>,
) -> rusqlite::Result<()> {
    db.execute_batch(SCHEMA)?;
    let tx = db.transaction()?;
    if let Some(root) = store_root {
        // names and paths as TEXT; SQLite keeps their bytes as they are
        tx.execute(
            "INSERT INTO nodes (id, parent, name, path, kind, original_path, size, mode, uid, \
             gid, mtime, mtime_ns, ctime, ctime_ns, dev, ino, nlink, content_type)
             SELECT ?1 + id, 1, CAST(name AS TEXT), CAST(name AS TEXT), 'file',
                 CAST(?2 || '/' || CAST(rel AS TEXT) AS TEXT), size, mode, uid, gid, mtime,
                 mtime_ns, ctime, ctime_ns, dev, ino, nlink, content_type
             FROM files ORDER BY id",
            params![crate::store::INO_BASE as i64, root.as_os_str().as_bytes()],
        )?;
    }
    {
        let mut run = tx.prepare("INSERT INTO run (key, value) VALUES (?1, ?2)")?;
        for (k, v) in status.fields() {
            run.execute(params![k, v])?;
        }
        let argv: Vec<String> = std::env::args_os()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        run.execute(params!["command", argv.join(" ")])?;

        let mut node = tx.prepare(
            "INSERT INTO nodes (id, parent, name, path, kind, original_path, size, mode, uid, \
             gid, mtime, mtime_ns, ctime, ctime_ns, dev, ino, nlink, content_type, offset, \
             detail, link_target) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, \
             ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
        )?;
        for r in rows {
            let s = r.stat.as_ref();
            node.execute(params![
                r.id as i64,
                r.parent as i64,
                text(&r.name),
                text(&r.path),
                r.kind,
                text(&r.original_path),
                r.size as i64,
                r.mode,
                r.uid,
                r.gid,
                r.mtime.0,
                r.mtime.1,
                s.map(|s| s.ctime.0),
                s.map(|s| s.ctime.1),
                s.map(|s| s.dev as i64),
                s.map(|s| s.ino as i64),
                s.map(|s| s.nlink as i64),
                (!r.content_type.is_empty()).then_some(&r.content_type),
                r.offset.map(|o| o as i64),
                (!r.detail.is_empty()).then_some(&r.detail),
                r.link_target.as_deref().map(text),
            ])?;
        }

        let mut err = tx.prepare(
            "INSERT INTO errors (phase, kind, path, source, message) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        // read back from the error log's file, maybe: its errors are I/O ones
        let io = |r: rusqlite::Result<usize>| r.map(drop).map_err(std::io::Error::other);
        let sql = |e: std::io::Error| rusqlite::Error::ToSqlConversionFailure(Box::new(e));
        scan.for_each(|e| {
            let p = text(e.path.as_os_str().as_bytes());
            io(err.execute(params!["scan", "error", p, p, e.message]))
        })
        .map_err(sql)?;
        unpack
            .for_each(|p| {
                io(err.execute(params![
                    "unpack",
                    if p.limit { "limit" } else { "error" },
                    text(&p.path),
                    text(p.source.as_os_str().as_bytes()),
                    p.message
                ]))
            })
            .map_err(sql)?;
    }
    tx.commit()?;
    db.execute_batch(INDEXES)?;
    check(db)
}

/// SQLite's own check of the finished database (the structure, not every
/// index entry: quick enough for millions of rows).
fn check(db: &Connection) -> rusqlite::Result<()> {
    let result: String = db.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    if result == "ok" {
        Ok(())
    } else {
        Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
            Some(format!("the written index fails SQLite's check: {result}")),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::SourceStat;

    #[test]
    fn writes_queryable_index() {
        let path = std::env::temp_dir().join(format!("peeptree-index-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let row = |id, name: &[u8], kind| Row {
            id,
            parent: 1,
            path: name.to_vec(),
            name: name.to_vec(),
            kind,
            original_path: b"/src/a".to_vec(),
            size: 3,
            mode: 0o100644,
            uid: 0,
            gid: 0,
            mtime: (1_700_000_000, 5),
            stat: Some(SourceStat {
                ctime: (1, 2),
                dev: 3,
                ino: 4,
                nlink: 1,
            }),
            content_type: "image/png".into(),
            offset: None,
            detail: String::new(),
            link_target: None,
        };
        let status = Status {
            store: "memory".into(),
            source: b"/src".to_vec(),
            scan_errors: 0,
            unpack_errors: None,
            unpack_limits: 0,
            strict_limits: false,
            symlinks: "text",
            report: None,
        };
        let rows = vec![row(2, b"a.png", "file"), row(3, b"bad\xff", "file")];
        write(
            &path,
            rows.into_iter(),
            &status,
            &mut Log::default(),
            &mut Log::default(),
        )
        .unwrap();
        let db = Connection::open(&path).unwrap();
        let n: i64 = db
            .query_row(
                "SELECT count(*) FROM nodes WHERE content_type = 'image/png'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 2);
        // not UTF-8: kept as a BLOB
        let t: String = db
            .query_row("SELECT typeof(name) FROM nodes WHERE id = 3", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(t, "blob");
        let s: String = db
            .query_row("SELECT value FROM run WHERE key = 'status'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(s, "complete");
        std::fs::remove_file(&path).unwrap();
    }
}
