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

#[derive(Debug)]
pub struct Decoded {
    pub data: Vec<u8>,
    /// What was done, e.g. "lzma" or "uImage payload, lzma".
    pub how: String,
    /// Set when the output is incomplete: an error part way, or a limit.
    pub problem: Option<String>,
    /// The problem is a limit chosen by the user, not damaged data.
    pub limited: bool,
}

/// Why something could not be done, and whether only a limit stopped it.
#[derive(Debug)]
pub struct Failure {
    pub message: String,
    pub limit: bool,
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Failure {
            message,
            limit: false,
        }
    }
}

/// Asked before output is kept: `take(n)` reserves `n` more bytes of the
/// memory budget, or says why not.
pub type Take<'a> = &'a dyn Fn(u64) -> Result<(), String>;

const UIMAGE_HEADER: usize = 64;

/// Output is read and paid for in pieces of this size, so the budget is
/// never overdrawn by more than one piece.
const CHUNK: usize = 64 << 10;

/// Memory the xz and lzma decoders may use (mostly the dictionary), at least
/// this much: `xz -9` needs 65 MiB.
const MIN_DECODER_MEM: u64 = 128 << 20;

/// Decompress `input`, producing at most `limit` bytes, each paid for with
/// `take`. Err when nothing at all could be decompressed.
pub fn decode(method: Method, input: &[u8], limit: u64, take: Take) -> Result<Decoded, Failure> {
    match method {
        Method::Uimage => uimage(input, limit, take),
        m => {
            let d = run(m, input, limit, take);
            match (d.data.is_empty(), d.problem) {
                (true, Some(p)) => Err(Failure {
                    message: p,
                    limit: d.limited,
                }),
                (_, problem) => Ok(Decoded {
                    data: d.data,
                    how: name(m).into(),
                    limited: d.limited,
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

struct Drained {
    data: Vec<u8>,
    problem: Option<String>,
    limited: bool,
}

fn cut_off(limit: u64) -> String {
    format!("cut off at the {} MiB limit", limit >> 20)
}

/// Read a decoder to the end, to `limit` bytes or until `take` refuses; an
/// error keeps what was produced before it.
fn drain(mut r: impl Read, limit: u64, take: Take) -> Drained {
    let mut out = Vec::new();
    let mut buf = vec![0u8; CHUNK];
    let (problem, limited) = loop {
        let room = limit - out.len() as u64;
        // one byte more than allowed tells whether the limit cut it short
        let want = (CHUNK as u64).min(room.saturating_add(1)) as usize;
        let n = match r.read(&mut buf[..want]) {
            Ok(0) => break (None, false),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let memlimit = e
                    .get_ref()
                    .and_then(|i| i.downcast_ref::<liblzma::stream::Error>())
                    .is_some_and(|i| matches!(i, liblzma::stream::Error::MemLimit));
                break if memlimit {
                    (
                        Some(format!(
                            "the decoder would need more than {} MiB of memory",
                            decoder_mem(limit) >> 20
                        )),
                        true,
                    )
                } else {
                    (Some(format!("stopped by an error: {e}")), false)
                };
            }
        };
        let over = n as u64 > room;
        let keep = if over { room as usize } else { n };
        if let Err(why) = take(keep as u64) {
            break (Some(why), true);
        }
        out.extend_from_slice(&buf[..keep]);
        if over {
            break (Some(cut_off(limit)), true);
        }
    };
    // what was paid for is what is kept
    out.shrink_to_fit();
    Drained {
        data: out,
        problem,
        limited,
    }
}

fn decoder_mem(limit: u64) -> u64 {
    limit.max(MIN_DECODER_MEM)
}

fn run(m: Method, input: &[u8], limit: u64, take: Take) -> Drained {
    use liblzma::stream::{Stream, CONCATENATED};
    let lzma = |s: Result<Stream, liblzma::stream::Error>| match s {
        Ok(s) => drain(liblzma::read::XzDecoder::new_stream(input, s), limit, take),
        Err(e) => Drained {
            data: Vec::new(),
            problem: Some(e.to_string()),
            limited: false,
        },
    };
    match m {
        Method::Gzip => drain(flate2::read::MultiGzDecoder::new(input), limit, take),
        Method::Zlib => drain(flate2::read::ZlibDecoder::new(input), limit, take),
        Method::Xz => lzma(Stream::new_stream_decoder(decoder_mem(limit), CONCATENATED)),
        Method::Lzma => lzma(Stream::new_lzma_decoder(decoder_mem(limit))),
        Method::Bzip2 => drain(bzip2::read::MultiBzDecoder::new(input), limit, take),
        Method::Uimage => unreachable!("handled by uimage()"),
    }
}

/// uImage: data size at byte 12, compression at byte 31 (both big endian
/// header fields), payload after the 64-byte header.
fn uimage(input: &[u8], limit: u64, take: Take) -> Result<Decoded, Failure> {
    if input.len() < UIMAGE_HEADER {
        return Err("uImage shorter than its header".to_string().into());
    }
    let size = u32::from_be_bytes(input[12..16].try_into().unwrap()) as usize;
    let end = UIMAGE_HEADER.saturating_add(size).min(input.len());
    let payload = &input[UIMAGE_HEADER..end];
    let short = (end - UIMAGE_HEADER < size).then(|| "payload cut short by the file".to_string());
    let method = match input[31] {
        0 => {
            let n = (payload.len() as u64).min(limit) as usize;
            let cut = n < payload.len();
            take(n as u64).map_err(|why| Failure {
                message: why,
                limit: true,
            })?;
            return Ok(Decoded {
                data: payload[..n].to_vec(),
                how: "uImage payload, not compressed".into(),
                limited: cut,
                problem: if cut { Some(cut_off(limit)) } else { short },
            });
        }
        1 => Method::Gzip,
        2 => Method::Bzip2,
        3 => Method::Lzma,
        c => return Err(format!("uImage compression {c} is not supported").into()),
    };
    let d = run(method, payload, limit, take);
    if d.data.is_empty() {
        return Err(Failure {
            message: d.problem.unwrap_or_else(|| "empty uImage payload".into()),
            limit: d.limited,
        });
    }
    Ok(Decoded {
        data: d.data,
        how: format!("uImage payload, {}", name(method)),
        limited: d.limited,
        problem: d.problem.or(short),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn free(_: u64) -> Result<(), String> {
        Ok(())
    }

    fn dec(method: Method, input: &[u8], limit: u64) -> Result<Decoded, Failure> {
        decode(method, input, limit, &free)
    }

    fn decode_io(method: Method, input: &[u8], limit: u64) -> Result<Vec<u8>, String> {
        dec(method, input, limit)
            .map(|d| d.data)
            .map_err(|f| f.message)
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
        let d = dec(Method::Gzip, &gzip(&text), 1000).unwrap();
        assert_eq!(d.data.len(), 1000);
        assert!(d.limited);
        assert!(d.problem.unwrap().contains("limit"));
    }

    #[test]
    fn garbage_is_an_error_and_a_cut_stream_keeps_its_start() {
        assert!(dec(Method::Xz, b"not xz at all", 1 << 20).is_err());
        let text: Vec<u8> = (0..200_000u32).flat_map(|i| i.to_le_bytes()).collect();
        let gz = gzip(&text);
        let d = dec(Method::Gzip, &gz[..gz.len() / 2], 1 << 30).unwrap();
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
        let d = dec(Method::Uimage, &img, 1 << 20).unwrap();
        assert_eq!(d.data, kernel);
        assert_eq!(d.how, "uImage payload, lzma");
        assert!(d.problem.is_none());
    }

    #[test]
    fn budget_is_paid_piece_by_piece_and_never_overdrawn() {
        use std::cell::Cell;
        let text = vec![b'a'; 1 << 20];
        let left = Cell::new(300_000u64);
        let take = |n: u64| match left.get().checked_sub(n) {
            Some(rest) => {
                left.set(rest);
                Ok(())
            }
            None => Err("the memory limit is used up".to_string()),
        };
        let d = decode(Method::Gzip, &gzip(&text), 1 << 30, &take).unwrap();
        assert!(d.limited && d.data.len() as u64 <= 300_000);
        assert_eq!(d.data.len() as u64 + left.get(), 300_000);
        assert!(d.problem.unwrap().contains("used up"));
        // nothing left: an error that says it is the limit
        let f = decode(Method::Gzip, &gzip(&text), 1 << 30, &take)
            .err()
            .unwrap();
        assert!(f.limit);
    }

    #[test]
    fn lzma_dictionary_beyond_the_decoder_memory_is_refused() {
        // lzma_alone header: properties, 4 GiB - 1 dictionary, unknown size
        let mut bomb = vec![0x5D, 0xFF, 0xFF, 0xFF, 0xFF];
        bomb.extend_from_slice(&[0xFF; 8]);
        bomb.extend_from_slice(&[0; 64]);
        let f = dec(Method::Lzma, &bomb, 1 << 20).err().unwrap();
        assert!(f.limit, "{}", f.message);
        assert!(f.message.contains("memory"), "{}", f.message);
    }

    #[test]
    fn uimage_size_field_cannot_overflow() {
        let mut img = vec![0u8; UIMAGE_HEADER + 4];
        img[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
        let d = dec(Method::Uimage, &img, 1 << 20).unwrap();
        assert_eq!(d.data.len(), 4);
        assert!(d.problem.unwrap().contains("cut short"));
    }
}
