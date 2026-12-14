//! Decompressing parts found by binwalk, in memory and with a size limit.

use std::io::Read;

/// How a part's data can be decompressed, by binwalk's signature name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Gzip,
    Zlib,
    Xz,
    /// LZMA with the 13-byte "lzma_alone" header, as in most router kernels.
    Lzma,
    Bzip2,
    /// U-Boot image: 64-byte header, payload compressed as the header says.
    Uimage,
}

impl Method {
    pub fn for_signature(name: &str) -> Option<Self> {
        Some(match name {
            "gzip" => Method::Gzip,
            "zlib" => Method::Zlib,
            "xz" => Method::Xz,
            "lzma" => Method::Lzma,
            "bzip2" => Method::Bzip2,
            "uimage" => Method::Uimage,
            _ => return None,
        })
    }
}

pub struct Decoded {
    pub data: Vec<u8>,
    /// What was done, e.g. "lzma" or "uImage payload, lzma".
    pub how: String,
    /// Set when the output is incomplete: an error part way, or the limit.
    pub problem: Option<String>,
    /// The problem is the size limit, not damaged data.
    pub limited: bool,
}

const CUT_OFF: &str = "cut off at the ";

fn limited(problem: &Option<String>) -> bool {
    problem.as_deref().is_some_and(|p| p.starts_with(CUT_OFF))
}

const UIMAGE_HEADER: usize = 64;

/// Decompress `input`, producing at most `limit` bytes. Err when nothing at
/// all could be decompressed.
pub fn decode(method: Method, input: &[u8], limit: u64) -> Result<Decoded, String> {
    match method {
        Method::Uimage => uimage(input, limit),
        m => {
            let (data, problem) = run(m, input, limit);
            match (data.is_empty(), problem) {
                (true, Some(p)) => Err(p),
                (_, problem) => Ok(Decoded {
                    data,
                    how: name(m).into(),
                    limited: limited(&problem),
                    problem,
                }),
            }
        }
    }
}

fn name(m: Method) -> &'static str {
    match m {
        Method::Gzip => "gzip",
        Method::Zlib => "zlib",
        Method::Xz => "xz",
        Method::Lzma => "lzma",
        Method::Bzip2 => "bzip2",
        Method::Uimage => "uImage",
    }
}

/// Read a decoder to the end or to `limit` bytes; an error keeps what was
/// produced before it.
fn drain(mut r: impl Read, limit: u64) -> (Vec<u8>, Option<String>) {
    let mut out = Vec::new();
    // one byte more than allowed tells whether the limit cut it short
    match (&mut r).take(limit.saturating_add(1)).read_to_end(&mut out) {
        Ok(_) if out.len() as u64 > limit => {
            out.truncate(limit as usize);
            let mib = limit >> 20;
            (out, Some(format!("{CUT_OFF}{mib} MiB limit")))
        }
        Ok(_) => (out, None),
        Err(e) => (out, Some(format!("stopped by an error: {e}"))),
    }
}

fn run(m: Method, input: &[u8], limit: u64) -> (Vec<u8>, Option<String>) {
    match m {
        Method::Gzip => drain(flate2::read::MultiGzDecoder::new(input), limit),
        Method::Zlib => drain(flate2::read::ZlibDecoder::new(input), limit),
        Method::Xz => drain(liblzma::read::XzDecoder::new_multi_decoder(input), limit),
        Method::Lzma => match liblzma::stream::Stream::new_lzma_decoder(u64::MAX) {
            Ok(s) => drain(liblzma::read::XzDecoder::new_stream(input, s), limit),
            Err(e) => (Vec::new(), Some(e.to_string())),
        },
        Method::Bzip2 => drain(bzip2::read::MultiBzDecoder::new(input), limit),
        Method::Uimage => unreachable!("handled by uimage()"),
    }
}

/// uImage: data size at byte 12, compression at byte 31 (both big endian
/// header fields), payload after the 64-byte header.
fn uimage(input: &[u8], limit: u64) -> Result<Decoded, String> {
    if input.len() < UIMAGE_HEADER {
        return Err("uImage shorter than its header".into());
    }
    let size = u32::from_be_bytes(input[12..16].try_into().unwrap()) as usize;
    let end = (UIMAGE_HEADER + size).min(input.len());
    let payload = &input[UIMAGE_HEADER..end];
    let short = (end < UIMAGE_HEADER + size).then(|| "payload cut short by the file".to_string());
    let method = match input[31] {
        0 => {
            let n = (payload.len() as u64).min(limit) as usize;
            let cut = n < payload.len();
            return Ok(Decoded {
                data: payload[..n].to_vec(),
                how: "uImage payload, not compressed".into(),
                limited: cut,
                problem: if cut {
                    Some(format!("{CUT_OFF}{} MiB limit", limit >> 20))
                } else {
                    short
                },
            });
        }
        1 => Method::Gzip,
        2 => Method::Bzip2,
        3 => Method::Lzma,
        c => return Err(format!("uImage compression {c} is not supported")),
    };
    let (data, problem) = run(method, payload, limit);
    if data.is_empty() {
        return Err(problem.unwrap_or_else(|| "empty uImage payload".into()));
    }
    Ok(Decoded {
        data,
        how: format!("uImage payload, {}", name(method)),
        limited: limited(&problem),
        problem: problem.or(short),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn decode_io(method: Method, input: &[u8], limit: u64) -> Result<Vec<u8>, String> {
        decode(method, input, limit).map(|d| d.data)
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn lzma(data: &[u8]) -> Vec<u8> {
        let opts = liblzma::stream::LzmaOptions::new_preset(6).unwrap();
        let s = liblzma::stream::Stream::new_lzma_encoder(&opts).unwrap();
        let mut e = liblzma::write::XzEncoder::new_stream(Vec::new(), s);
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn gzip_and_lzma() {
        let text = b"hello, router\n".repeat(100);
        assert_eq!(
            decode_io(Method::Gzip, &gzip(&text), 1 << 20).unwrap(),
            text
        );
        assert_eq!(
            decode_io(Method::Lzma, &lzma(&text), 1 << 20).unwrap(),
            text
        );
    }

    #[test]
    fn limit_cuts_and_says_so() {
        let text = vec![b'a'; 10_000];
        let d = decode(Method::Gzip, &gzip(&text), 1000).unwrap();
        assert_eq!(d.data.len(), 1000);
        assert!(d.limited);
        assert!(d.problem.unwrap().contains("limit"));
    }

    #[test]
    fn garbage_is_an_error_and_a_cut_stream_keeps_its_start() {
        assert!(decode(Method::Xz, b"not xz at all", 1 << 20).is_err());
        let text: Vec<u8> = (0..200_000u32).flat_map(|i| i.to_le_bytes()).collect();
        let gz = gzip(&text);
        let d = decode(Method::Gzip, &gz[..gz.len() / 2], 1 << 30).unwrap();
        assert!(!d.data.is_empty() && d.data.len() < text.len());
        assert_eq!(d.data[..], text[..d.data.len()]);
        assert!(d.problem.is_some());
    }

    #[test]
    fn uimage_with_lzma_payload() {
        let kernel = b"\x7fELF fake kernel".repeat(50);
        let payload = lzma(&kernel);
        let mut img = vec![0u8; UIMAGE_HEADER];
        img[..4].copy_from_slice(&[0x27, 0x05, 0x19, 0x56]);
        img[12..16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        img[31] = 3;
        img.extend_from_slice(&payload);
        let d = decode(Method::Uimage, &img, 1 << 20).unwrap();
        assert_eq!(d.data, kernel);
        assert_eq!(d.how, "uImage payload, lzma");
        assert!(d.problem.is_none());
    }
}
