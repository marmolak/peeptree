//! `--add-ext`: which extension to append when a file's content does not
//! match its name, e.g. `5624435017017415970.screen` holding a PNG is shown as
//! `5624435017017415970.screen.png`. The original extension stays visible.

/// Groups of extensions that all fit one format. The first entry of each
/// group is what `infer` reports; the rest are other names for the same
/// format, or formats built on it (TIFF-based camera RAW, zip-based office
/// files), which must not get an extension appended. A detected type fits a
/// name if any group containing the type contains the name's extension.
const SAME: &[&[&str]] = &[
    // images
    &["jpg", "jpeg", "jpe", "jfif", "jfi", "jif"],
    &["png", "apng"],
    &["gif"],
    &["webp"],
    &["bmp", "dib"],
    &[
        "tif", "tiff", "dng", "nef", "nrw", "arw", "srf", "sr2", "pef", "srw", "3fr", "erf", "kdc",
        "mos", "mef", "iiq", "rwl",
    ],
    &["cr2"],
    &["heif", "heic", "hif"],
    &["avif"],
    &["jxl"],
    &["jp2", "j2k", "jpf", "jpx", "jpm", "mj2"],
    &["jxr", "wdp", "hdp"],
    &["psd", "psb"],
    &["ico"],
    &["ora"],
    &["djvu", "djv"],
    &["dwg"],
    // video and audio: ISO base media files share one structure and are often
    // named after any of these, so they count as one family
    &[
        "mp4", "m4v", "m4a", "m4b", "m4p", "f4v", "3gp", "3g2", "mov", "qt",
    ],
    &["mkv", "webm", "mka", "mks", "mk3d"],
    &["avi", "divx"],
    &["wmv", "wma", "asf"],
    &["mpg", "mpeg", "mpe", "m2v", "m2p", "mpv", "vob"],
    &["flv"],
    &["ogg", "opus", "oga", "ogv", "ogx", "spx"],
    &["mp3", "mp2", "mpga"],
    &["aac", "adts"],
    &["wav", "wave"],
    &["aiff", "aif", "aifc"],
    &["flac"],
    &["midi", "mid", "kar", "rmi"],
    &["amr"],
    &["ape"],
    &["dsf"],
    // documents
    &["pdf", "ai"],
    &["ps", "eps"],
    &["rtf"],
    &["doc", "dot"],
    &["xls", "xlt", "xla"],
    &["ppt", "pot", "pps"],
    &["docx", "docm", "dotx", "dotm"],
    &["xlsx", "xlsm", "xltx", "xltm"],
    &["pptx", "pptm", "potx", "ppsx"],
    &["odt", "ott"],
    &["ods", "ots"],
    &["odp", "otp"],
    &["epub"],
    &["mobi", "azw", "azw3", "prc"],
    // archives
    &[
        "zip", "jar", "war", "ear", "apk", "aab", "ipa", "xpi", "kmz", "cbz", "pages", "numbers",
        "key", "docx", "xlsx", "pptx", "odt", "ods", "odp", "odg", "epub", "whl", "nupkg", "vsix",
        "3mf", "xps", "oxps", "appx", "msix", "sketch", "aar",
    ],
    &["tar"],
    &["gz", "tgz"],
    &["bz2", "tbz2", "tbz"],
    &["bz3"],
    &["xz", "txz"],
    &["zst", "tzst"],
    &["lz", "tlz"],
    &["lz4"],
    &["Z", "taz"],
    &["7z", "cb7"],
    &["rar", "cbr"],
    &["cab"],
    &["cpio"],
    &["par2"],
    &["deb", "udeb"],
    &["rpm"],
    &["ar", "a", "lib"],
    &["crx"],
    &[
        "sqlite",
        "sqlite3",
        "db",
        "db3",
        "sqlitedb",
        "sdb",
        "storedata",
        "abcddb",
    ],
    &["dcm", "dicom"],
    &["swf"],
    &["eot"],
    &["nes"],
    // programs
    &[
        "exe", "dll", "sys", "scr", "ocx", "cpl", "efi", "drv", "mui", "ax",
    ],
    &["elf", "so", "o", "ko", "axf", "bin", "prx", "mod", "out"],
    &["mach", "dylib", "bundle", "so", "o"],
    &["obj", "o"],
    &["class"],
    &["dex"],
    &["dey"],
    &["wasm"],
    &["bc"],
    &["der", "cer", "crt"],
    &["pem", "crt", "cer", "key", "csr"],
    &["qcow2", "qcow"],
    // fonts
    &["woff"],
    &["woff2"],
    &["ttf", "ttc"],
    &["otf"],
];

/// The extension to append to `name`, or None when the name already fits the
/// content (or the type says too little to rename anything).
pub fn content_ext(name: &[u8], t: &infer::Type) -> Option<&'static str> {
    let detected = t.extension();
    // Text types (html, xml, shell scripts) are guessed from a few bytes and
    // XML covers svg, plist and many more; "msi" is any OLE compound file
    // (Outlook .msg, Thumbs.db, ...). Neither is sure enough for a new name.
    if t.matcher_type() == infer::MatcherType::Text || detected == "msi" {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    let has = |ext: &str| {
        let ext = ext.to_ascii_lowercase();
        let n = ext.len();
        lower.len() > n + 1 && lower.ends_with(ext.as_bytes()) && lower[lower.len() - n - 1] == b'.'
    };
    // Every group naming the detected type counts (a zip-based .docx is fine
    // as .docx and as .zip).
    let fits = has(detected)
        || SAME
            .iter()
            .filter(|g| g.contains(&detected))
            .any(|g| g.iter().any(|e| has(e)));
    if fits {
        return None;
    }
    // versioned shared libraries: libfoo.so.1.2
    if matches!(detected, "elf" | "mach") && lower.windows(4).any(|w| w == b".so.") {
        return None;
    }
    Some(detected)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x02\0\0\0";
    const JPEG: &[u8] = &[0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, b'J', b'F', b'I', b'F', 0];
    const TIFF: &[u8] = b"II*\0\x08\0\0\0\0\0\0\0";
    // infer wants more than 52 bytes (a whole ELF header)
    const ELF: &[u8] = &[
        0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0x3e, 0, 1, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    const HTML: &[u8] = b"<!DOCTYPE html><html></html>";

    fn ext(name: &str, content: &[u8]) -> Option<&'static str> {
        content_ext(name.as_bytes(), &infer::get(content).expect("known type"))
    }

    #[test]
    fn appends_when_the_name_does_not_fit() {
        assert_eq!(ext("5624435017017415970.screen", PNG), Some("png"));
        assert_eq!(ext("IMG_0001.jpg", PNG), Some("png"));
        assert_eq!(ext("noextension", JPEG), Some("jpg"));
        assert_eq!(ext(".png", JPEG), Some("jpg"));
    }

    #[test]
    fn keeps_names_that_fit() {
        assert_eq!(ext("a.png", PNG), None);
        assert_eq!(ext("A.PNG", PNG), None);
        assert_eq!(ext("a.JPEG", JPEG), None);
        assert_eq!(ext("a.jfif", JPEG), None);
        assert_eq!(ext("DSC_0001.NEF", TIFF), None);
        assert_eq!(ext("scan.tiff", TIFF), None);
    }

    #[test]
    fn extension_must_be_a_whole_suffix() {
        assert_eq!(ext("photo_png", PNG), Some("png"));
        assert_eq!(ext("photo.apng", PNG), None);
        assert_eq!(ext("photo.xpng", PNG), Some("png"));
    }

    #[test]
    fn versioned_shared_libraries() {
        assert_eq!(ext("libc.so.6", ELF), None);
        assert_eq!(ext("ls", ELF), Some("elf"));
    }

    #[test]
    fn related_formats_fit() {
        let mov = infer::get(b"\0\0\0\x14ftypqt  \0\0\0\0qt  ").expect("mov");
        assert_eq!(mov.extension(), "mov");
        assert_eq!(content_ext(b"clip.mp4", &mov), None);
        assert_eq!(content_ext(b"clip.MOV", &mov), None);
        assert_eq!(content_ext(b"clip.avi", &mov), Some("mov"));
    }

    #[test]
    fn unsure_types_rename_nothing() {
        assert_eq!(ext("index.txt", HTML), None);
    }

    #[test]
    fn every_group_starts_with_an_infer_extension() {
        for g in SAME {
            assert!(
                ALL_INFER.contains(&g[0]),
                "{} is not reported by infer",
                g[0]
            );
        }
    }

    /// Extensions infer 0.22 reports (see infer's map.rs).
    const ALL_INFER: &[&str] = &[
        "wasm", "elf", "exe", "dll", "class", "bc", "mach", "dex", "dey", "der", "obj", "pem",
        "qcow2", "epub", "mobi", "jpg", "jp2", "png", "gif", "webp", "cr2", "tif", "bmp", "jxr",
        "psd", "ico", "heif", "avif", "jxl", "ora", "djvu", "dwg", "mp4", "m4v", "mkv", "webm",
        "mov", "avi", "wmv", "mpg", "flv", "midi", "mp3", "m4a", "opus", "ogg", "flac", "wav",
        "amr", "aac", "aiff", "dsf", "ape", "woff", "woff2", "ttf", "otf", "doc", "docx", "xls",
        "xlsx", "ppt", "pptx", "odt", "ods", "odp", "zip", "tar", "par2", "rar", "gz", "bz2",
        "bz3", "7z", "xz", "pdf", "swf", "rtf", "eot", "ps", "sqlite", "nes", "crx", "cab", "deb",
        "ar", "Z", "lz", "rpm", "dcm", "zst", "lz4", "msi", "cpio", "html", "xml", "sh",
    ];
}
