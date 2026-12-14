//! TSV mapping of flat names back to the original files.

use crate::flatfs::Entry;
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

pub fn write(mut w: impl Write, entries: &[Entry]) -> io::Result<()> {
    writeln!(
        w,
        "name\toriginal_path\tsize\tmode\tuid\tgid\tmtime\tctime\tdev\tino\tnlink\tcontent_type"
    )?;
    for e in entries {
        let m = &e.found.meta;
        writeln!(
            w,
            "{}\t{}\t{}\t{:o}\t{}\t{}\t{}.{:09}\t{}.{:09}\t{}\t{}\t{}\t{}",
            escape(e.name.as_bytes()),
            escape(e.found.path.as_os_str().as_bytes()),
            m.len(),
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
            e.found.content.map_or("", |t| t.mime_type()),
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
