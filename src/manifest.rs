//! TSV mapping of flat names back to the original files.

use crate::errlog::Log;
use crate::tree::{Kind, Tree};
use crate::unpack::Problem;
use crate::walk::ScanError;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;

/// Escape so every value is one printable TSV cell; raw bytes become \xNN.
pub fn escape(bytes: &[u8]) -> String {
    fn put(c: char, out: &mut String) {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {
                let mut b = [0; 4];
                for byte in c.encode_utf8(&mut b).bytes() {
                    let _ = write!(out, "\\x{byte:02x}");
                }
            }
            c => out.push(c),
        }
    }
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            put(c, &mut out);
        }
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

/// One row per file in the view, in tree order. Parts found by --unpack have
/// the path of the source file their data comes from, their offset in the
/// data they were cut from (the file, or a decompressed stream), and
/// binwalk's description; decompressed streams say how they were made.
/// Files from a SquashFS image have the owner, mode and mtime the image
/// records, and no ctime, dev, ino or nlink.
/// One entry of the view, as the manifest and the index record it.
pub struct Row {
    /// Inode in the view, and that of its directory (1 is the root).
    pub id: u64,
    pub parent: u64,
    pub path: Vec<u8>,
    pub name: Vec<u8>,
    /// file, dir, part, stream, note, image_file or symlink
    pub kind: &'static str,
    /// The source file the data comes from.
    pub original_path: Vec<u8>,
    pub size: u64,
    /// With the file type bits, as in stat.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: (i64, u32),
    /// Of the source file the data comes from; None for entries of an
    /// image and for directories.
    pub stat: Option<SourceStat>,
    pub content_type: String,
    /// Offset in the data a part was cut from.
    pub offset: Option<u64>,
    pub detail: String,
    pub link_target: Option<Vec<u8>>,
}

pub struct SourceStat {
    pub ctime: (i64, u32),
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
}

/// S_IFDIR, S_IFREG, S_IFLNK: POSIX values (libc's type differs between
/// Linux and macOS).
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

/// The rows of every node of `tree` but the root, in tree order;
/// directories too (the TSV manifest leaves them out).
pub fn tree_rows(tree: &Tree) -> impl Iterator<Item = Row> + '_ {
    tree.nodes
        .iter()
        .enumerate()
        .skip(1)
        .filter_map(move |(idx, node)| {
            // a node outside the tree (see Tree::add_detached) is not shown
            if !tree.is_attached(idx) {
                return None;
            }
            let f = tree.source(idx);
            let mut detail = String::new();
            let mut offset = None;
            let mut content_type = String::new();
            let mut link_target = None;
            let kind = match &node.kind {
                Kind::Dir { .. } => "dir",
                Kind::File(found) => {
                    content_type = found.content.map_or("", |t| t.mime_type()).into();
                    "file"
                }
                Kind::Slice {
                    offset: o,
                    description,
                    ..
                } => {
                    detail.push_str(description);
                    offset = Some(*o);
                    "part"
                }
                Kind::Blob { description, .. } => {
                    detail.push_str(description);
                    "stream"
                }
                Kind::Note { text, .. } => {
                    detail.push_str(text.trim_end());
                    content_type = "text/plain".into();
                    "note"
                }
                Kind::FsFile { .. } => "image_file",
                Kind::Symlink { target, .. } => {
                    detail = format!("symlink to {}", String::from_utf8_lossy(target));
                    link_target = Some(target.clone());
                    "symlink"
                }
            };
            // An entry of an image renamed in the view (a name too long, or
            // one that collides) says where it is in the image.
            if let Kind::FsFile {
                container, fs_path, ..
            }
            | Kind::Symlink {
                container, fs_path, ..
            } = &node.kind
            {
                if tree.path_in_view_of_image(idx, *container) != *fs_path {
                    if !detail.is_empty() {
                        detail.push_str("; ");
                    }
                    detail.push_str("path in the image: ");
                    detail.push_str(&String::from_utf8_lossy(fs_path));
                }
            }
            let size = match &node.kind {
                Kind::Symlink { target, .. } => target.len() as u64,
                _ => tree.data(idx).map_or(0, |d| d.len()),
            };
            // Entries of an image have the owner, mode and time it records; the
            // rest those of the source file their data comes from.
            let image_meta = match &node.kind {
                Kind::FsFile { meta, .. } => Some((S_IFREG, meta)),
                Kind::Symlink { meta, .. } => Some((S_IFLNK, meta)),
                Kind::Dir {
                    meta: Some(meta), ..
                } => Some((S_IFDIR, meta)),
                _ => None,
            };
            let (mode, uid, gid, mtime, stat) = match (image_meta, f) {
                (Some((t, m)), _) => (t | m.mode as u32, m.uid, m.gid, (m.mtime as i64, 0), None),
                (None, Some(f)) => {
                    let m = &f.meta;
                    let mode = match node.kind {
                        Kind::Dir { .. } => S_IFDIR | 0o555,
                        Kind::File(_) => m.mode(),
                        _ => S_IFREG | (m.mode() & 0o7777),
                    };
                    // parts and streams too: the source file's inode
                    let stat = (!matches!(node.kind, Kind::Dir { .. })).then(|| SourceStat {
                        ctime: (m.ctime(), m.ctime_nsec() as u32),
                        dev: m.dev(),
                        ino: m.ino(),
                        nlink: m.nlink(),
                    });
                    (
                        mode,
                        m.uid(),
                        m.gid(),
                        (m.mtime(), m.mtime_nsec() as u32),
                        stat,
                    )
                }
                (None, None) => (S_IFDIR | 0o555, 0, 0, (0, 0), None),
            };
            Some(Row {
                id: idx as u64 + 1,
                parent: node.parent as u64 + 1,
                path: tree.path(idx),
                name: node.name.as_bytes().to_vec(),
                kind,
                original_path: f
                    .map(|f| f.path.as_os_str().as_bytes().to_vec())
                    .unwrap_or_default(),
                size,
                mode,
                uid,
                gid,
                mtime,
                stat,
                content_type,
                offset,
                detail,
                link_target,
            })
        })
}

/// The TSV manifest: the status line, a header, then one line per file
/// (directories are left out). A row that cannot be read (the SQLite
/// store) ends it with that error.
pub fn write(
    mut w: impl Write,
    rows: impl Iterator<Item = io::Result<Row>>,
    status: &Status,
) -> io::Result<()> {
    writeln!(w, "{}", status.line())?;
    writeln!(
        w,
        "name\toriginal_path\tsize\tmode\tuid\tgid\tmtime\tctime\tdev\tino\tnlink\tcontent_type\toffset\tdetail"
    )?;
    for r in rows {
        let r = r?;
        if r.kind == "dir" {
            continue;
        }
        let stat = match &r.stat {
            Some(s) => format!(
                "{}.{:09}\t{}\t{}\t{}",
                s.ctime.0, s.ctime.1, s.dev, s.ino, s.nlink
            ),
            None => "\t\t\t".into(),
        };
        writeln!(
            w,
            "{}\t{}\t{}\t{:o}\t{}\t{}\t{}.{:09}\t{}\t{}\t{}\t{}",
            escape(&r.path),
            escape(&r.original_path),
            r.size,
            r.mode,
            r.uid,
            r.gid,
            r.mtime.0,
            r.mtime.1,
            stat,
            r.content_type,
            r.offset.map(|o| o.to_string()).unwrap_or_default(),
            escape(r.detail.as_bytes()),
        )?;
    }
    w.flush()
}

/// How complete a run was: the first line of the manifest.
pub struct Status {
    /// Where the list of files was kept (only in the index, so that
    /// manifests do not depend on it).
    pub store: String,
    pub source: Vec<u8>,
    pub scan_errors: usize,
    /// None when --unpack was not used.
    pub unpack_errors: Option<usize>,
    pub unpack_limits: usize,
    /// --strict-limits: what limits left out counts as missing.
    pub strict_limits: bool,
    /// How symlinks in images are shown (--symlinks).
    pub symlinks: &'static str,
    /// Where the error report is, or None when it went to stderr only.
    pub report: Option<Vec<u8>>,
}

impl Status {
    /// Errors mean the manifest does not list everything; so do limits
    /// with --strict-limits.
    pub fn complete(&self) -> bool {
        self.scan_errors == 0
            && self.unpack_errors.unwrap_or(0) == 0
            && !(self.strict_limits && self.unpack_limits > 0)
    }

    /// The status as key/value pairs, as in the status line.
    pub fn fields(&self) -> Vec<(&'static str, String)> {
        let lossy = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let mut f = vec![
            ("version", env!("CARGO_PKG_VERSION_MAJOR").to_string()),
            (
                "status",
                if self.complete() {
                    "complete"
                } else {
                    "INCOMPLETE"
                }
                .into(),
            ),
            ("scan_errors", self.scan_errors.to_string()),
            ("store", self.store.clone()),
        ];
        match self.unpack_errors {
            Some(n) => {
                f.push(("unpack_errors", n.to_string()));
                f.push(("unpack_limits", self.unpack_limits.to_string()));
                f.push((
                    "limits",
                    if self.strict_limits {
                        "incomplete"
                    } else {
                        "allowed"
                    }
                    .into(),
                ));
                f.push(("symlinks", self.symlinks.into()));
            }
            None => f.push(("unpack", "off".into())),
        }
        f.push(("source", lossy(&self.source)));
        f.push((
            "error_report",
            self.report.as_deref().map_or("stderr".into(), lossy),
        ));
        f
    }

    /// `#peeptree-manifest` and tab-separated key=value pairs, so that a
    /// reader can tell a complete manifest from an incomplete one without
    /// the error report; TSV readers skip it as a comment.
    pub fn line(&self) -> String {
        let mut l = format!(
            "#peeptree-manifest\tversion={}\tstatus={}\tscan_errors={}",
            env!("CARGO_PKG_VERSION_MAJOR"),
            if self.complete() {
                "complete"
            } else {
                "INCOMPLETE"
            },
            self.scan_errors
        );
        match self.unpack_errors {
            Some(n) => l.push_str(&format!(
                "\tunpack_errors={n}\tunpack_limits={}\tlimits={}\tsymlinks={}",
                self.unpack_limits,
                if self.strict_limits {
                    "incomplete"
                } else {
                    "allowed"
                },
                self.symlinks
            )),
            None => l.push_str("\tunpack=off"),
        }
        l.push_str(&format!("\tsource={}", escape(&self.source)));
        match &self.report {
            Some(r) => l.push_str(&format!("\terror_report={}", escape(r))),
            None => l.push_str("\terror_report=stderr"),
        }
        l
    }
}

/// The error report: one row per path that could not be scanned, or shown
/// in full by --unpack, with the reason. `kind` is `error`, or `limit` for
/// what --unpack-max-mib or --unpack-mem-mib left out.
pub fn write_report(
    mut w: impl Write,
    status: &Status,
    scan: &mut Log<ScanError>,
    unpack: &mut Log<Problem>,
) -> io::Result<()> {
    writeln!(
        w,
        "{}",
        status
            .line()
            .replace("#peeptree-manifest", "#peeptree-errors")
    )?;
    writeln!(w, "phase\tkind\tpath\tsource\tmessage")?;
    scan.for_each(|e| {
        let path = escape(e.path.as_os_str().as_bytes());
        writeln!(
            w,
            "scan\terror\t{path}\t{path}\t{}",
            escape(e.message.as_bytes())
        )
    })?;
    unpack.for_each(|p| {
        writeln!(
            w,
            "unpack\t{}\t{}\t{}\t{}",
            if p.limit { "limit" } else { "error" },
            escape(&p.path),
            escape(p.source.as_os_str().as_bytes()),
            escape(p.message.as_bytes())
        )
    })?;
    w.flush()
}

#[cfg(test)]
mod tests {
    use super::escape;

    #[test]
    fn escaping() {
        assert_eq!(escape(b"a\tb\\c\n"), "a\\tb\\\\c\\n");
        assert_eq!(escape("žluť".as_bytes()), "žluť");
        assert_eq!(escape(b"x\xffy\x01"), "x\\xffy\\x01");
    }
}
