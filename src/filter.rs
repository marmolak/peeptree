//! Selecting files by extension, with ready-made groups.
//!
//! By default matching is by name (case-insensitive suffix). With
//! `--match content` or `--match any` the first bytes of each file are read
//! and its type is recognised by signature (magic bytes), so renamed files are
//! found too.

use clap::ValueEnum;
use std::io;
use std::path::Path;

/// How many leading bytes are read to recognise a file type. Enough for tar
/// (offset 257) and for finding the parts of an Office/OpenDocument zip.
const SNIFF_LEN: usize = 8192;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MatchMode {
    /// by extension only (fast, nothing is read)
    Name,
    /// by content only (file signature)
    Content,
    /// by extension or by content
    Any,
}

pub const PRESETS: &[(&str, &[&str])] = &[
    (
        "images",
        &[
            "jpg", "jpeg", "jpe", "jfif", "png", "gif", "bmp", "tif", "tiff", "webp", "heic",
            "heif", "avif", "jxl", "jp2", "j2k", "svg", "ico", "tga", "psd", "dng", "cr2", "cr3",
            "crw", "nef", "nrw", "arw", "srf", "sr2", "orf", "rw2", "raf", "srw", "pef", "x3f",
            "jxr", "djvu",
        ],
    ),
    (
        "videos",
        &[
            "mp4", "m4v", "mov", "qt", "avi", "mkv", "webm", "wmv", "asf", "flv", "f4v", "vob",
            "mpg", "mpeg", "mpe", "m2v", "ts", "mts", "m2ts", "3gp", "3g2", "ogv", "rm", "rmvb",
            "divx", "mxf", "dv",
        ],
    ),
    (
        "audio",
        &[
            "mp3", "wav", "flac", "aac", "m4a", "ogg", "oga", "opus", "wma", "aif", "aiff", "amr",
            "ape", "mid", "midi", "dsf",
        ],
    ),
    (
        "documents",
        &[
            "pdf", "doc", "docx", "rtf", "odt", "xls", "xlsx", "ods", "csv", "ppt", "pptx", "odp",
            "txt", "md", "pages", "numbers", "key", "epub", "mobi",
        ],
    ),
    (
        "archives",
        &[
            "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "tbz2", "xz", "txz", "zst", "iso",
            "dmg", "cab", "bz3", "lz", "lz4", "z", "cpio",
        ],
    ),
];

pub fn preset_names() -> Vec<&'static str> {
    PRESETS.iter().map(|(name, _)| *name).collect()
}

pub struct ExtFilter {
    /// Lowercase ".ext" suffixes, e.g. ".jpg" or ".tar.gz".
    suffixes: Vec<Vec<u8>>,
    /// Whole content classes accepted when matching by content.
    classes: Vec<infer::MatcherType>,
}

impl ExtFilter {
    /// None when neither presets nor extensions were asked for (= no filtering).
    pub fn new(types: &[String], exts: &[String]) -> Option<Self> {
        let mut suffixes: Vec<Vec<u8>> = Vec::new();
        let mut add = |ext: &str| {
            let ext = ext.trim().trim_start_matches('.').to_ascii_lowercase();
            if !ext.is_empty() {
                suffixes.push(format!(".{ext}").into_bytes());
            }
        };
        let mut classes = Vec::new();
        for t in types {
            match t.as_str() {
                "images" => classes.push(infer::MatcherType::Image),
                "videos" => classes.push(infer::MatcherType::Video),
                "audio" => classes.push(infer::MatcherType::Audio),
                _ => {}
            }
            // names were validated by the CLI parser
            if let Some((_, list)) = PRESETS.iter().find(|(name, _)| name == t) {
                list.iter().for_each(|e| add(e));
            }
        }
        exts.iter().for_each(|e| add(e));
        if suffixes.is_empty() {
            return None;
        }
        suffixes.sort();
        suffixes.dedup();
        Some(Self { suffixes, classes })
    }

    /// Does a recognised content type belong to the selection?
    pub fn matches_type(&self, t: &infer::Type) -> bool {
        let ext = format!(".{}", t.extension().to_ascii_lowercase());
        self.suffixes.iter().any(|s| s == ext.as_bytes())
            || self.classes.contains(&t.matcher_type())
    }

    pub fn matches(&self, name: &[u8]) -> bool {
        let lower = name.to_ascii_lowercase();
        // `>`: a file named just ".jpg" has no extension
        self.suffixes
            .iter()
            .any(|s| lower.len() > s.len() && lower.ends_with(s))
    }
}

/// Recognise a file's type from its first bytes. None: not a known type.
pub fn sniff(path: &Path) -> io::Result<Option<infer::Type>> {
    let file = crate::ro::open_readonly(path)?;
    let mut buf = vec![0u8; SNIFF_LEN];
    let n = crate::ro::read_full_at(&file, &mut buf, 0)?;
    Ok(infer::get(&buf[..n]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(types: &[&str], exts: &[&str]) -> ExtFilter {
        let t: Vec<String> = types.iter().map(|s| s.to_string()).collect();
        let e: Vec<String> = exts.iter().map(|s| s.to_string()).collect();
        ExtFilter::new(&t, &e).unwrap()
    }

    #[test]
    fn presets_and_case() {
        let images = f(&["images"], &[]);
        assert!(images.matches(b"IMG_0001.JPG"));
        assert!(images.matches(b"a.heic"));
        assert!(!images.matches(b"clip.mp4"));
        assert!(!images.matches(b"jpg"));
        assert!(!images.matches(b".jpg"));
        assert!(!images.matches(b"notes.jpg.txt"));
    }

    #[test]
    fn custom_and_combined() {
        let x = f(&["videos"], &[".E01", "tar.gz"]);
        assert!(x.matches(b"disk.e01"));
        assert!(x.matches(b"backup.TAR.GZ"));
        assert!(x.matches(b"VTS_01_1.VOB"));
        assert!(!x.matches(b"backup.gz"));
    }

    #[test]
    fn nothing_requested_means_no_filter() {
        assert!(ExtFilter::new(&[], &[]).is_none());
        assert!(ExtFilter::new(&[], &[" ".into(), ".".into()]).is_none());
    }

    #[test]
    fn content_types() {
        let jpeg =
            infer::get(&[0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, b'J', b'F', b'I', b'F', 0]).unwrap();
        let mpeg_ps = infer::get(&[0, 0, 1, 0xBA, 0x44, 0, 4, 0, 4, 1]).unwrap();
        let pdf = infer::get(b"%PDF-1.7\n").unwrap();
        assert!(f(&["images"], &[]).matches_type(&jpeg));
        assert!(!f(&["images"], &[]).matches_type(&mpeg_ps));
        assert!(f(&["videos"], &[]).matches_type(&mpeg_ps)); // e.g. a .vob
        assert!(f(&["documents"], &[]).matches_type(&pdf));
        assert!(f(&[], &["PDF"]).matches_type(&pdf));
        assert!(!f(&["archives"], &[]).matches_type(&pdf));
    }

    #[test]
    fn non_utf8_names() {
        assert!(f(&[], &["png"]).matches(b"bad\xffname.PNG"));
    }
}
