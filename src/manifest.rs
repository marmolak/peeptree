//! TSV mapping of flat names back to the original files.

use crate::tree::{Kind, Tree};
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
pub fn write(mut w: impl Write, tree: &Tree) -> io::Result<()> {
    writeln!(
        w,
        "name\toriginal_path\tsize\tmode\tuid\tgid\tmtime\tctime\tdev\tino\tnlink\tcontent_type\toffset\tdetail"
    )?;
    for (idx, node) in tree.nodes.iter().enumerate() {
        let (offset, detail, content_type) = match &node.kind {
            Kind::Dir { .. } => continue,
            Kind::File(f) => (String::new(), "", f.content.map_or("", |t| t.mime_type())),
            // offset in the data the part was cut from: the original file,
            // or the decompressed stream its directory unpacks
            Kind::Slice {
                offset,
                description,
                ..
            } => (offset.to_string(), description.as_str(), ""),
            Kind::Blob { description, .. } => (String::new(), description.as_str(), ""),
            Kind::Note { text, .. } => (String::new(), text.trim_end(), "text/plain"),
        };
        let len = tree.data(idx).map_or(0, |d| d.len());
        let Some(f) = tree.source(idx) else {
            continue;
        };
        let m = &f.meta;
        writeln!(
            w,
            "{}\t{}\t{}\t{:o}\t{}\t{}\t{}.{:09}\t{}.{:09}\t{}\t{}\t{}\t{}\t{}\t{}",
            escape(&tree.path(idx)),
            escape(f.path.as_os_str().as_bytes()),
            len,
            m.mode(),
            m.uid(),
            m.gid(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
            m.dev(),
            m.ino(),
            m.nlink(),
            content_type,
            offset,
            escape(detail.as_bytes()),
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
