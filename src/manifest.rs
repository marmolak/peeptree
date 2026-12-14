//! TSV mapping of flat names back to the original files.

use crate::tree::{Kind, Tree};
use crate::unpack::Problem;
use crate::walk::ScanError;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;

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
pub fn write(mut w: impl Write, tree: &Tree, status: &Status) -> io::Result<()> {
    writeln!(w, "{}", status.line())?;
    writeln!(
        w,
        "name\toriginal_path\tsize\tmode\tuid\tgid\tmtime\tctime\tdev\tino\tnlink\tcontent_type\toffset\tdetail"
    )?;
    for (idx, node) in tree.nodes.iter().enumerate() {
        let mut detail = String::new();
        let (offset, content_type) = match &node.kind {
            Kind::Dir { .. } => continue,
            Kind::File(f) => (String::new(), f.content.map_or("", |t| t.mime_type())),
            // offset in the data the part was cut from: the original file,
            // or the decompressed stream its directory unpacks
            Kind::Slice {
                offset,
                description,
                ..
            } => {
                detail.push_str(description);
                (offset.to_string(), "")
            }
            Kind::Blob { description, .. } => {
                detail.push_str(description);
                (String::new(), "")
            }
            Kind::Note { text, .. } => {
                detail.push_str(text.trim_end());
                (String::new(), "text/plain")
            }
            Kind::FsFile { .. } => (String::new(), ""),
            Kind::Symlink { target, .. } => {
                detail = format!("symlink to {}", String::from_utf8_lossy(target));
                (String::new(), "")
            }
        };
        let Some(f) = tree.source(idx) else {
            continue;
        };
        let size = match &node.kind {
            Kind::Symlink { target, .. } => target.len() as u64,
            _ => tree.data(idx).map_or(0, |d| d.len()),
        };
        // Entries of a SquashFS image have the owner, mode and time the image
        // records (mode with the file type, as in stat); the rest those of
        // the source file their data comes from.
        let stat = match &node.kind {
            Kind::FsFile { meta, .. } | Kind::Symlink { meta, .. } => {
                // S_IFLNK and S_IFREG (POSIX values; libc's type differs
                // between Linux and macOS)
                let file_type: u32 = match node.kind {
                    Kind::Symlink { .. } => 0o120000,
                    _ => 0o100000,
                };
                format!(
                    "{:o}\t{}\t{}\t{}.000000000\t\t\t\t",
                    file_type | meta.mode as u32,
                    meta.uid,
                    meta.gid,
                    meta.mtime
                )
            }
            _ => {
                let m = &f.meta;
                format!(
                    "{:o}\t{}\t{}\t{}.{:09}\t{}.{:09}\t{}\t{}\t{}",
                    m.mode(),
                    m.uid(),
                    m.gid(),
                    m.mtime(),
                    m.mtime_nsec(),
                    m.ctime(),
                    m.ctime_nsec(),
                    m.dev(),
                    m.ino(),
                    m.nlink()
                )
            }
        };
        writeln!(
            w,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            escape(&tree.path(idx)),
            escape(f.path.as_os_str().as_bytes()),
            size,
            stat,
            content_type,
            offset,
            escape(detail.as_bytes()),
        )?;
    }
    w.flush()
}

/// How complete a run was: the first line of the manifest.
pub struct Status {
    pub source: Vec<u8>,
    pub scan_errors: usize,
    /// None when --unpack was not used.
    pub unpack_errors: Option<usize>,
    pub unpack_limits: usize,
    /// Where the error report is, or None when it went to stderr only.
    pub report: Option<Vec<u8>>,
}

impl Status {
    /// Errors (not limits) mean the manifest does not list everything.
    pub fn complete(&self) -> bool {
        self.scan_errors == 0 && self.unpack_errors.unwrap_or(0) == 0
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
                "\tunpack_errors={n}\tunpack_limits={}",
                self.unpack_limits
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
    scan: &[ScanError],
    unpack: &[Problem],
) -> io::Result<()> {
    writeln!(
        w,
        "{}",
        status
            .line()
            .replace("#peeptree-manifest", "#peeptree-errors")
    )?;
    writeln!(w, "phase\tkind\tpath\tsource\tmessage")?;
    for e in scan {
        let path = escape(e.path.as_os_str().as_bytes());
        writeln!(
            w,
            "scan\terror\t{path}\t{path}\t{}",
            escape(e.message.as_bytes())
        )?;
    }
    for p in unpack {
        writeln!(
            w,
            "unpack\t{}\t{}\t{}\t{}",
            if p.limit { "limit" } else { "error" },
            escape(&p.path),
            escape(p.source.as_os_str().as_bytes()),
            escape(p.message.as_bytes())
        )?;
    }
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
