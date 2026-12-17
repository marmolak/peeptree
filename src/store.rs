//! `--store sqlite`: the files found by the scan kept in an SQLite database
//! (the index file) instead of memory, for trees with millions of files.
//! The scan writes them there as it finds them, names are assigned with SQL
//! (exactly as naming::assign does it in memory), and the mounted view looks
//! them up in the database. Only the directories --unpack makes stay in
//! memory.

use crate::naming::{self, fold, NameMode};
use crate::stat::Stat;
use crate::walk::Found;
use rusqlite::{params, Connection, OptionalExtension};
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::Mutex;
use std::thread::JoinHandle;

/// Inodes of files in the store start here; below are the in-memory nodes.
pub const INO_BASE: u64 = 1 << 40;

/// Batches waiting for the index writer: the scan waits for the database
/// rather than piling files up in memory. A batch is at most walk::BATCH
/// files of about walk::BATCH_BYTES.
const QUEUE: usize = 4;

/// Files named at a time in the last naming pass (small in tests, so that
/// they go over pages).
const NAMING_PAGE: usize = if cfg!(test) { 3 } else { 4096 };

const SCHEMA: &str = "
CREATE TABLE scan (
    rel BLOB NOT NULL, base BLOB NOT NULL, view_base BLOB NOT NULL,
    generated INTEGER NOT NULL, content_type TEXT,
    dev INTEGER, ino INTEGER, mode INTEGER, nlink INTEGER, uid INTEGER, gid INTEGER,
    size INTEGER, blocks INTEGER, blksize INTEGER,
    atime INTEGER, atime_ns INTEGER, mtime INTEGER, mtime_ns INTEGER,
    ctime INTEGER, ctime_ns INTEGER, crtime INTEGER, crtime_ns INTEGER
);
";

/// A file of the store as the view needs it.
pub struct Entry {
    pub id: u64,
    pub name: OsString,
    pub found: Found,
    pub content_type: Option<String>,
}

pub struct Store {
    db: Mutex<Connection>,
    root: PathBuf,
    fold_case: bool,
}

/// Open the (empty, new) index file as a store.
pub fn create(path: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open(path)?;
    db.execute_batch(
        "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF; PRAGMA temp_store = FILE;",
    )?;
    db.execute_batch(SCHEMA)?;
    Ok(db)
}

/// A thread that writes what the scan finds; send batches, then drop the
/// sender and join to get the connection back.
#[allow(clippy::type_complexity)]
pub fn writer(
    db: Connection,
    add_ext: bool,
) -> std::io::Result<(
    SyncSender<Vec<Found>>,
    JoinHandle<rusqlite::Result<Connection>>,
)> {
    let (tx, rx) = sync_channel::<Vec<Found>>(QUEUE);
    let handle = std::thread::Builder::new()
        .name("index writer".into())
        .spawn(move || {
            let mut db = db;
            let t = db.transaction()?;
            {
                let mut ins = t.prepare(
                "INSERT INTO scan VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, \
                 ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
            )?;
                for batch in rx {
                    for f in batch {
                        let base = f.path.file_name().unwrap_or_default().as_bytes();
                        let added = match (&f.content, add_ext) {
                            (Some(t), true) => crate::ext::content_ext(base, t),
                            _ => None,
                        };
                        let view_base = match added {
                            Some(e) => naming::with_ext(base, e),
                            None => base.to_vec(),
                        };
                        let m = &f.meta;
                        ins.execute(params![
                            f.rel.as_os_str().as_bytes(),
                            base,
                            view_base,
                            added.is_some(),
                            f.content.map(|t| t.mime_type()),
                            m.dev as i64,
                            m.ino as i64,
                            m.mode,
                            m.nlink as i64,
                            m.uid,
                            m.gid,
                            m.size as i64,
                            m.blocks as i64,
                            m.blksize as i64,
                            m.atime.0,
                            m.atime.1,
                            m.mtime.0,
                            m.mtime.1,
                            m.ctime.0,
                            m.ctime.1,
                            m.crtime.map(|c| c.0),
                            m.crtime.map(|c| c.1),
                        ])?;
                    }
                }
            }
            t.commit()?;
            Ok(db)
        })?;
    Ok((tx, handle))
}

/// After the scan: the files in relative-path order (ids 1, 2, ...), named
/// by `mode`. Returns the store, ready for the view.
pub fn finish(
    db: Connection,
    root: PathBuf,
    fold_case: bool,
    mode: NameMode,
) -> rusqlite::Result<Store> {
    db.execute_batch(
        "CREATE TABLE files (
            id INTEGER PRIMARY KEY, rel BLOB NOT NULL, base BLOB NOT NULL,
            view_base BLOB NOT NULL, generated INTEGER NOT NULL, content_type TEXT,
            dev INTEGER, ino INTEGER, mode INTEGER, nlink INTEGER, uid INTEGER, gid INTEGER,
            size INTEGER, blocks INTEGER, blksize INTEGER,
            atime INTEGER, atime_ns INTEGER, mtime INTEGER, mtime_ns INTEGER,
            ctime INTEGER, ctime_ns INTEGER, crtime INTEGER, crtime_ns INTEGER,
            name BLOB, key BLOB, cand BLOB, ckey BLOB, best BLOB
         );
         -- BLOBs compare like bytes, the order naming::assign expects
         INSERT INTO files (rel, base, view_base, generated, content_type, dev, ino, mode,
             nlink, uid, gid, size, blocks, blksize, atime, atime_ns, mtime, mtime_ns, ctime,
             ctime_ns, crtime, crtime_ns, best)
         SELECT rel, base, view_base, generated, content_type, dev, ino, mode, nlink, uid, gid,
             size, blocks, blksize, atime, atime_ns, mtime, mtime_ns, ctime, ctime_ns, crtime,
             crtime_ns, view_base
         FROM scan ORDER BY rel;
         DROP TABLE scan;
         CREATE INDEX files_by_ckey ON files (ckey);
         CREATE INDEX files_by_key ON files (key);",
    )?;
    assign_names(&db, fold_case, mode)?;
    db.execute_batch(
        "DROP INDEX files_by_ckey;
         UPDATE files SET cand = NULL, ckey = NULL, best = NULL;",
    )?;
    Ok(Store {
        db: Mutex::new(db),
        root,
        fold_case,
    })
}

/// naming::assign, level by level, with the counting done by SQLite.
fn assign_names(db: &Connection, fold_case: bool, mode: NameMode) -> rusqlite::Result<()> {
    let any_generated: bool = db.query_row(
        "SELECT EXISTS (SELECT 1 FROM files WHERE generated)",
        [],
        |r| r.get(0),
    )?;
    for (level, real_only) in naming::passes(mode, any_generated) {
        let tx = db.unchecked_transaction()?;
        tx.execute("UPDATE files SET cand = NULL, ckey = NULL", [])?;
        {
            let filter = if real_only { "AND NOT generated" } else { "" };
            let mut q = tx.prepare(&format!(
                "SELECT id, rel, view_base FROM files WHERE name IS NULL {filter}"
            ))?;
            let mut set =
                tx.prepare("UPDATE files SET cand = ?2, ckey = ?3, best = ?2 WHERE id = ?1")?;
            let mut rows = q.query([])?;
            while let Some(r) = rows.next()? {
                let id: i64 = r.get(0)?;
                let rel: Vec<u8> = r.get(1)?;
                let base: Vec<u8> = r.get(2)?;
                if let Some(cand) = level(&rel, &base) {
                    let key = fold(&cand, fold_case);
                    set.execute(params![id, cand, key])?;
                }
            }
        }
        // a candidate no other file shares, and no file is named yet
        tx.execute(
            "UPDATE files SET name = cand, key = ckey
             WHERE ckey IN (SELECT ckey FROM files WHERE ckey IS NOT NULL
                            GROUP BY ckey HAVING count(*) = 1)
               AND ckey NOT IN (SELECT key FROM files WHERE key IS NOT NULL)",
            [],
        )?;
        tx.commit()?;
    }
    // the rest: the most specific candidate with a hash tag, in path order
    let tx = db.unchecked_transaction()?;
    {
        // a page at a time: when most names are shared, these are most files
        let mut q = tx.prepare(
            "SELECT id, rel, best FROM files WHERE name IS NULL AND id > ?1 ORDER BY id LIMIT ?2",
        )?;
        let mut taken = tx.prepare("SELECT EXISTS (SELECT 1 FROM files WHERE key = ?1)")?;
        let mut set = tx.prepare("UPDATE files SET name = ?2, key = ?3 WHERE id = ?1")?;
        let mut after = i64::MIN;
        loop {
            let page: Vec<(i64, Vec<u8>, Vec<u8>)> = q
                .query_map(params![after, NAMING_PAGE as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<Result<_, _>>()?;
            let Some(&(last, ..)) = page.last() else {
                break;
            };
            after = last;
            for (id, rel, best) in page {
                for cand in naming::tag_attempts(&rel, &best) {
                    let key = fold(&cand, fold_case);
                    if !taken.query_row([&key], |r| r.get::<_, bool>(0))? {
                        set.execute(params![id, cand, key])?;
                        break;
                    }
                }
            }
        }
    }
    tx.commit()?;
    db.execute_batch("CREATE UNIQUE INDEX IF NOT EXISTS files_by_name ON files (key);")
}

impl Store {
    fn entry(&self, r: &rusqlite::Row) -> rusqlite::Result<Entry> {
        let rel: Vec<u8> = r.get("rel")?;
        let rel = PathBuf::from(OsString::from_vec(rel));
        let crtime: Option<i64> = r.get("crtime")?;
        let meta = Stat {
            dev: r.get::<_, i64>("dev")? as u64,
            ino: r.get::<_, i64>("ino")? as u64,
            mode: r.get("mode")?,
            nlink: r.get::<_, i64>("nlink")? as u64,
            uid: r.get("uid")?,
            gid: r.get("gid")?,
            size: r.get::<_, i64>("size")? as u64,
            blocks: r.get::<_, i64>("blocks")? as u64,
            blksize: r.get::<_, i64>("blksize")? as u64,
            atime: (r.get("atime")?, r.get("atime_ns")?),
            mtime: (r.get("mtime")?, r.get("mtime_ns")?),
            ctime: (r.get("ctime")?, r.get("ctime_ns")?),
            crtime: match crtime {
                Some(s) => Some((s, r.get("crtime_ns")?)),
                None => None,
            },
        };
        Ok(Entry {
            id: r.get::<_, i64>("id")? as u64,
            name: OsString::from_vec(r.get("name")?),
            found: Found {
                path: self.root.join(&rel),
                rel,
                meta,
                content: None,
            },
            content_type: r.get("content_type")?,
        })
    }

    // Every query returns the database's error, never an empty result in
    // its place: "no such file" must mean that the file is not there, and a
    // listing or the manifest must not end early unnoticed.

    fn one(&self, sql: &str, p: impl rusqlite::Params) -> rusqlite::Result<Option<Entry>> {
        let db = crate::lock(&self.db);
        let mut s = db.prepare_cached(sql)?;
        s.query_row(p, |r| self.entry(r)).optional()
    }

    /// The file named `name` in the root of the view.
    pub fn lookup(&self, name: &[u8]) -> rusqlite::Result<Option<Entry>> {
        let key = fold(name, self.fold_case);
        self.one("SELECT * FROM files WHERE key = ?1", [key])
    }

    pub fn get(&self, id: u64) -> rusqlite::Result<Option<Entry>> {
        self.one("SELECT * FROM files WHERE id = ?1", [id as i64])
    }

    /// Whether a name is taken in the root (folded as the view folds it).
    pub fn taken(&self, name: &[u8]) -> rusqlite::Result<bool> {
        let key = fold(name, self.fold_case);
        let db = crate::lock(&self.db);
        let mut s = db.prepare_cached("SELECT EXISTS (SELECT 1 FROM files WHERE key = ?1)")?;
        s.query_row([key], |r| r.get(0))
    }

    /// Up to `limit` (id, name) pairs after `after`, in id order.
    pub fn list(&self, after: u64, limit: usize) -> rusqlite::Result<Vec<(u64, OsString)>> {
        let db = crate::lock(&self.db);
        let mut s =
            db.prepare_cached("SELECT id, name FROM files WHERE id > ?1 ORDER BY id LIMIT ?2")?;
        let rows = s.query_map(params![after as i64, limit as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u64, OsString::from_vec(r.get(1)?)))
        })?;
        rows.collect()
    }

    /// Every file, in id order, `batch` at a time; stops at the first error.
    pub fn for_each(&self, batch: usize, mut f: impl FnMut(Vec<Entry>)) -> rusqlite::Result<()> {
        let mut after = 0;
        loop {
            let mut chunk = Vec::with_capacity(batch);
            self.for_each_after(after, batch, |e| chunk.push(e))?;
            let Some(last) = chunk.last() else {
                return Ok(());
            };
            after = last.id;
            f(chunk);
        }
    }

    /// How many files, how many named differently from their basename, and
    /// how many got an extension from their content.
    pub fn counts(&self) -> rusqlite::Result<(u64, u64, u64)> {
        let db = crate::lock(&self.db);
        db.query_row(
            "SELECT count(*), coalesce(sum(name != base), 0), coalesce(sum(generated), 0)
             FROM files",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, i64>(2)? as u64,
                ))
            },
        )
    }

    /// The manifest rows of every file, in id order, fetched in batches. An
    /// error ends them, as the last item.
    pub fn rows(&self) -> impl Iterator<Item = rusqlite::Result<crate::manifest::Row>> + '_ {
        let mut after = 0;
        let mut buf = std::collections::VecDeque::new();
        let mut failed = false;
        std::iter::from_fn(move || {
            if failed {
                return None;
            }
            if buf.is_empty() {
                let mut chunk = Vec::new();
                if let Err(e) = self.for_each_after(after, 4096, |e| chunk.push(e)) {
                    failed = true;
                    return Some(Err(e));
                }
                if let Some(last) = chunk.last() {
                    after = last.id;
                }
                buf.extend(chunk.into_iter().map(row));
            }
            buf.pop_front().map(Ok)
        })
    }

    fn for_each_after(
        &self,
        after: u64,
        limit: usize,
        mut f: impl FnMut(Entry),
    ) -> rusqlite::Result<()> {
        let db = crate::lock(&self.db);
        let mut s = db.prepare_cached("SELECT * FROM files WHERE id > ?1 ORDER BY id LIMIT ?2")?;
        let mut rows = s.query(params![after as i64, limit as i64])?;
        while let Some(r) = rows.next()? {
            f(self.entry(r)?);
        }
        Ok(())
    }

    /// Run `f` on the database (writing the index into the same file).
    pub fn with_db<T>(&self, f: impl FnOnce(&mut Connection) -> T) -> T {
        f(&mut crate::lock(&self.db))
    }
}

/// A file of the store as a manifest row.
fn row(e: Entry) -> crate::manifest::Row {
    let m = e.found.meta;
    crate::manifest::Row {
        id: INO_BASE + e.id,
        parent: 1,
        path: e.name.as_bytes().to_vec(),
        name: e.name.as_bytes().to_vec(),
        kind: "file",
        original_path: e.found.path.as_os_str().as_bytes().to_vec(),
        size: m.size,
        mode: m.mode,
        uid: m.uid,
        gid: m.gid,
        mtime: m.mtime,
        stat: Some(crate::manifest::SourceStat {
            ctime: m.ctime,
            dev: m.dev,
            ino: m.ino,
            nlink: m.nlink,
        }),
        content_type: e.content_type.unwrap_or_default(),
        offset: None,
        detail: String::new(),
        link_target: None,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A store of `n` files, f0 .. f(n-1), with every column set.
    pub fn sample(n: usize) -> Store {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        for i in 0..n {
            let name = format!("f{i}");
            db.execute(
                "INSERT INTO scan VALUES (?1, ?2, ?2, 0, NULL, 1, ?3, 33188, 1, 0, 0, 5, 1, \
                 4096, 0, 0, 0, 0, 0, 0, NULL, NULL)",
                params![
                    format!("d/{name}").as_bytes(),
                    name.as_bytes(),
                    i as i64 + 10
                ],
            )
            .unwrap();
        }
        finish(db, PathBuf::from("/src"), false, NameMode::Parent).unwrap()
    }

    #[test]
    fn errors_are_errors_not_missing_files() {
        let store = sample(3);
        assert_eq!(store.lookup(b"f1").unwrap().unwrap().found.meta.ino, 11);
        assert!(store.lookup(b"nope").unwrap().is_none());
        assert!(store.get(1).unwrap().is_some());
        assert!(store.taken(b"f2").unwrap());
        assert_eq!(store.list(0, 10).unwrap().len(), 3);
        assert_eq!(store.counts().unwrap().0, 3);
        assert_eq!(store.rows().filter(|r| r.is_ok()).count(), 3);
        let mut seen = 0;
        store.for_each(2, |b| seen += b.len()).unwrap();
        assert_eq!(seen, 3);

        // the index broken under it, as by a damaged file or disk
        store.with_db(|db| db.execute_batch("DROP TABLE files").unwrap());
        assert!(store.lookup(b"f1").is_err());
        assert!(store.get(1).is_err());
        assert!(store.taken(b"f2").is_err());
        assert!(store.list(0, 10).is_err());
        assert!(store.counts().is_err());
        assert!(store.for_each(2, |_| panic!("no batch")).is_err());
        let rows: Vec<_> = store.rows().collect();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].is_err());
    }

    #[test]
    fn a_panic_holding_the_store_does_not_break_it() {
        let store = sample(2);
        // a view call that panics while it holds the database
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.with_db(|_| panic!("a bug in a FUSE call"))
        }));
        assert!(r.is_err());
        // the next calls are served, not panics
        assert_eq!(store.lookup(b"f1").unwrap().unwrap().found.meta.ino, 11);
        assert_eq!(store.list(0, 10).unwrap().len(), 2);
    }

    /// The SQL naming must give exactly what naming::assign gives.
    #[test]
    fn names_like_memory() {
        // a small deterministic random generator
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut rnd = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for round in 0..30 {
            let dirs = ["a", "b", "A", "photos/1", "x/y/z", "d\u{17e}", "1"];
            let names = [
                "IMG.JPG",
                "img.jpg",
                "large.jpg",
                "x",
                "README",
                "readme",
                "a.screen",
            ];
            let mut rels: Vec<String> = (0..60)
                .map(|_| {
                    let d = dirs[rnd(dirs.len() as u64) as usize];
                    let n = names[rnd(names.len() as u64) as usize];
                    if rnd(5) == 0 {
                        n.to_string()
                    } else {
                        format!("{d}/{n}")
                    }
                })
                .collect();
            rels.sort();
            rels.dedup();
            let generated: Vec<bool> = rels.iter().map(|_| rnd(4) == 0).collect();
            let bases: Vec<Vec<u8>> = rels
                .iter()
                .zip(&generated)
                .map(|(r, &g)| {
                    let b = r.rsplit('/').next().unwrap().as_bytes();
                    if g {
                        naming::with_ext(b, "png")
                    } else {
                        b.to_vec()
                    }
                })
                .collect();
            for mode in [NameMode::Hash, NameMode::Parent, NameMode::Path] {
                for fold_case in [false, true] {
                    let pairs: Vec<(&[u8], &[u8])> = rels
                        .iter()
                        .zip(&bases)
                        .map(|(r, b)| (r.as_bytes(), b.as_slice()))
                        .collect();
                    let want = naming::assign(&pairs, &generated, fold_case, mode);

                    let db = Connection::open_in_memory().unwrap();
                    db.execute_batch(SCHEMA).unwrap();
                    for ((r, b), g) in rels.iter().zip(&bases).zip(&generated) {
                        let base = r.rsplit('/').next().unwrap();
                        db.execute(
                            "INSERT INTO scan (rel, base, view_base, generated) VALUES (?1, ?2, ?3, ?4)",
                            params![r.as_bytes(), base.as_bytes(), b, g],
                        )
                        .unwrap();
                    }
                    let store = finish(db, PathBuf::from("/src"), fold_case, mode).unwrap();
                    let got: Vec<Vec<u8>> = store.with_db(|db| {
                        let mut s = db.prepare("SELECT name FROM files ORDER BY id").unwrap();
                        s.query_map([], |r| r.get(0))
                            .unwrap()
                            .collect::<Result<_, _>>()
                            .unwrap()
                    });
                    assert_eq!(got, want, "round {round}, {mode:?}, fold {fold_case}");
                }
            }
        }
    }
}
