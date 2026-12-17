//! Reassembling the volumes of a UBI image found by --unpack (the format NAND
//! flash firmware uses, e.g. TP-Link Archer AX53 v2). UBI stores each
//! volume as logical erase blocks scattered over the physical ones; putting
//! them back in order gives the volume's contents, typically a kernel image
//! and a SquashFS root file system. UBIFS (a file system on top of UBI) is
//! not read.

use std::collections::BTreeMap;

const EC_MAGIC: &[u8] = b"UBI#";
const VID_MAGIC: &[u8] = b"UBI!";
const HDR_LEN: usize = 64;
const LAYOUT_VOLUME: u32 = 0x7FFF_EFFF;
const LAYOUT_RECORD: usize = 172;
/// Physical erase block sizes tried, smallest first.
const PEB_SIZES: &[usize] = &[
    16 << 10,
    32 << 10,
    64 << 10,
    128 << 10,
    256 << 10,
    512 << 10,
    1 << 20,
    2 << 20,
];

pub struct Volume {
    pub id: u32,
    /// From the layout volume; empty when it has none.
    pub name: String,
    pub dynamic: bool,
    pub data: Vec<u8>,
    /// Logical blocks found, and how many were missing in between (shown
    /// as 0xFF, what unwritten flash reads as).
    pub lebs: usize,
    pub missing: usize,
}

pub struct Ubi {
    pub peb_size: usize,
    pub volumes: Vec<Volume>,
    /// Physical blocks skipped: bad or missing headers.
    pub skipped: usize,
    /// Volumes not read because of a limit, with the reason.
    pub omitted: Vec<String>,
    /// What the end of the data holds that is not read: a block cut short,
    /// or data that is not a block of the image (an error, not a limit).
    pub cut_short: Option<String>,
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

/// UBI's CRC32: the usual polynomial, started at all ones, not inverted at
/// the end.
fn ubi_crc(b: &[u8]) -> u32 {
    !crc32fast::hash(b)
}

fn header_ok(h: &[u8], magic: &[u8]) -> bool {
    h.len() >= HDR_LEN && &h[..4] == magic && ubi_crc(&h[..60]) == be32(h, 60)
}

fn peb_size(data: &[u8], data_offset: usize) -> Option<usize> {
    PEB_SIZES
        .iter()
        .copied()
        .filter(|&p| p > data_offset)
        .find(|&p| data.len() >= p + HDR_LEN && header_ok(&data[p..p + HDR_LEN], EC_MAGIC))
        .or_else(|| {
            // a single block: the image itself is one PEB
            PEB_SIZES.iter().copied().find(|&p| p == data.len())
        })
}

/// How far the UBI image at the start of `data` reaches: every block that
/// begins with an erase counter header, erased ones too (binwalk measures
/// by the written blocks only, and ends an image at the first erased one).
/// A last block cut short by the end of the data is included, for
/// [`read`] to report, even when only its magic is left of its header (a
/// shorter end is not told from other data). None: no UBI image starts here.
pub fn extent(data: &[u8]) -> Option<usize> {
    if !header_ok(&data[..data.len().min(HDR_LEN)], EC_MAGIC) {
        return None;
    }
    let peb = peb_size(data, be32(data, 20) as usize)?;
    let mut end = 0;
    while end < data.len() && header_ok(&data[end..data.len().min(end + HDR_LEN)], EC_MAGIC) {
        end = data.len().min(end + peb);
    }
    if cut_in_header(&data[end..]) {
        end = data.len();
    }
    Some(end)
}

/// The end of the data is a block cut short inside its header: too short
/// to check, but it starts as one.
fn cut_in_header(rest: &[u8]) -> bool {
    rest.len() < HDR_LEN && rest.starts_with(EC_MAGIC)
}

struct Leb {
    peb: usize,
    sqnum: u64,
    data_size: usize,
    data_pad: usize,
    dynamic: bool,
}

/// Names of the volumes from the layout volume: record index = volume id.
fn names(layout: &[u8]) -> BTreeMap<u32, String> {
    let mut out = BTreeMap::new();
    for (i, rec) in layout
        .as_chunks::<LAYOUT_RECORD>()
        .0
        .iter()
        .take(128)
        .enumerate()
    {
        let len = u16::from_be_bytes([rec[14], rec[15]]) as usize;
        if len > 0 && len <= 127 && be32(rec, 0) > 0 {
            out.insert(
                i as u32,
                String::from_utf8_lossy(&rec[16..16 + len]).into_owned(),
            );
        }
    }
    out
}

/// Memory the index of the blocks takes while volumes are assembled, per
/// physical block, at most: a `BTreeMap` entry of 48 bytes (key and
/// [`Leb`]) in nodes that may be only half full, and its place in a
/// volume's list (16 bytes, in a `Vec` up to twice as large as needed).
pub const INDEX_COST: u64 = 160;

/// And the volume names, at most: 128 of up to 127 bytes, each in a
/// `BTreeMap` entry (key and `String`, 32 bytes) in a node that may be only
/// half full.
pub const NAMES_COST: u64 = 128 * (127 + 2 * 32);

/// What the index of `blocks` blocks is paid for with.
pub fn index_cost(blocks: usize) -> u64 {
    blocks as u64 * INDEX_COST + NAMES_COST
}

/// Read the image in `data`. `take(n)` is asked before each volume of `n`
/// bytes is assembled and says whether it may be (memory limits); the index
/// of the blocks is paid for with it first, and given back with `give` when
/// it is dropped.
pub fn read(
    data: &[u8],
    mut take: impl FnMut(u64) -> Result<(), String>,
    give: impl FnOnce(u64),
) -> Result<Ubi, String> {
    if !header_ok(&data[..data.len().min(HDR_LEN)], EC_MAGIC) {
        return Err("no valid UBI erase counter header at the start".into());
    }
    let vid_offset = be32(data, 16) as usize;
    let data_offset = be32(data, 20) as usize;
    let peb = peb_size(data, data_offset)
        .ok_or("cannot tell the erase block size (no second block header found)")?;
    if vid_offset + HDR_LEN > peb || data_offset >= peb {
        return Err(format!(
            "header offsets {vid_offset}/{data_offset} do not fit a {peb}-byte block"
        ));
    }
    let blocks = data.len() / peb;
    let index = index_cost(blocks);
    if let Err(why) = take(index) {
        return Ok(Ubi {
            peb_size: peb,
            volumes: Vec::new(),
            skipped: 0,
            cut_short: None,
            omitted: vec![format!(
                "none read: {why} (the index of the {blocks} erase blocks)"
            )],
        });
    }
    // given back when the index is dropped, also should reading it panic
    // (a panic while unpacking is caught and the run goes on)
    let paid = Paid(index, Some(give));
    let mut ubi = assemble(data, peb, vid_offset, data_offset, take);
    drop(paid);
    // what is left after the last whole block is not read: a block cut
    // short by the end of the data (its volume lacks it), or data the image
    // was measured to hold that is not a block of it (erased flash is not
    // worth a word)
    let rest = &data[blocks * peb..];
    let why = if header_ok(&rest[..rest.len().min(HDR_LEN)], EC_MAGIC) {
        Some(format!(
            "the last erase block is cut short ({} of {peb} bytes) and not read: \
             a volume may lack it",
            rest.len()
        ))
    } else if cut_in_header(rest) {
        Some(format!(
            "the last erase block is cut short inside its header ({} of {peb} bytes) and \
             not read: a volume may lack it",
            rest.len()
        ))
    } else if rest.iter().any(|&b| b != 0xff) {
        Some(format!(
            "{} bytes after the last erase block are not a block of the image and are not read",
            rest.len()
        ))
    } else {
        None
    };
    if let Some(why) = why {
        match &mut ubi {
            Ok(u) => u.cut_short = Some(why),
            Err(e) => *e = format!("{e}; {why}"),
        }
    }
    ubi
}

/// Memory paid for, given back when this is dropped.
struct Paid<F: FnOnce(u64)>(u64, Option<F>);

impl<F: FnOnce(u64)> Drop for Paid<F> {
    fn drop(&mut self) {
        if let Some(give) = self.1.take() {
            give(self.0);
        }
    }
}

/// The volumes of `data`, once the index is paid for.
fn assemble(
    data: &[u8],
    peb: usize,
    vid_offset: usize,
    data_offset: usize,
    mut take: impl FnMut(u64) -> Result<(), String>,
) -> Result<Ubi, String> {
    let leb_size = peb - data_offset;

    // (volume, lnum) -> newest copy
    let mut lebs: BTreeMap<(u32, u32), Leb> = BTreeMap::new();
    let mut skipped = 0;
    for i in 0..data.len() / peb {
        let block = &data[i * peb..(i + 1) * peb];
        if !header_ok(&block[..HDR_LEN], EC_MAGIC) {
            skipped += 1;
            continue;
        }
        let vid = &block[vid_offset..vid_offset + HDR_LEN];
        if !header_ok(vid, VID_MAGIC) {
            // an erased block has an EC header but no VID header: not skipped
            if vid.iter().any(|&b| b != 0xFF) {
                skipped += 1;
            }
            continue;
        }
        let leb = Leb {
            peb: i,
            sqnum: u64::from_be_bytes(vid[40..48].try_into().unwrap()),
            data_size: be32(vid, 20) as usize,
            data_pad: be32(vid, 28) as usize,
            dynamic: vid[5] == 1,
        };
        let key = (be32(vid, 8), be32(vid, 12));
        if lebs.get(&key).is_none_or(|old| leb.sqnum > old.sqnum) {
            lebs.insert(key, leb);
        }
    }

    let block_data = |l: &Leb| &data[l.peb * peb + data_offset..(l.peb + 1) * peb];
    let layout = lebs
        .get(&(LAYOUT_VOLUME, 0))
        .map(|l| names(block_data(l)))
        .unwrap_or_default();

    let mut by_volume: BTreeMap<u32, Vec<(u32, &Leb)>> = BTreeMap::new();
    for ((vol, lnum), leb) in &lebs {
        if *vol != LAYOUT_VOLUME {
            by_volume.entry(*vol).or_default().push((*lnum, leb));
        }
    }
    let mut volumes = Vec::new();
    let mut omitted = Vec::new();
    for (id, blocks) in by_volume {
        let name = layout.get(&id).cloned().unwrap_or_default();
        let dynamic = blocks[0].1.dynamic;
        let usable = leb_size - blocks[0].1.data_pad.min(leb_size);
        let last = blocks.last().map_or(0, |b| b.0) as usize;
        // static volumes record how much of each block holds data
        let size: usize = if dynamic {
            (last + 1) * usable
        } else {
            blocks.iter().map(|(_, l)| l.data_size.min(usable)).sum()
        };
        if let Err(why) = take(size as u64) {
            omitted.push(format!("volume {id} ({name}): {why}"));
            continue;
        }
        let mut out = vec![0xFF; if dynamic { size } else { 0 }];
        for (lnum, leb) in &blocks {
            let bytes = &block_data(leb)[..usable];
            if dynamic {
                let at = *lnum as usize * usable;
                out[at..at + usable].copy_from_slice(bytes);
            } else {
                out.extend_from_slice(&bytes[..leb.data_size.min(usable)]);
            }
        }
        volumes.push(Volume {
            id,
            name,
            dynamic,
            data: out,
            lebs: blocks.len(),
            missing: if dynamic { last + 1 - blocks.len() } else { 0 },
        });
    }
    if volumes.is_empty() && omitted.is_empty() {
        return Err("no volumes with data".into());
    }
    Ok(Ubi {
        peb_size: peb,
        volumes,
        skipped,
        omitted,
        cut_short: None,
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const PEB: usize = 16 << 10;
    const VID: usize = 512;
    pub const DATA: usize = 2048;

    fn seal(h: &mut [u8]) {
        let c = ubi_crc(&h[..60]);
        h[60..64].copy_from_slice(&c.to_be_bytes());
    }

    /// One physical block holding `lnum` of volume `vol`.
    pub fn block(vol: u32, lnum: u32, sqnum: u64, dynamic: bool, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0xFFu8; PEB];
        let ec = &mut b[..HDR_LEN];
        ec.fill(0);
        ec[..4].copy_from_slice(EC_MAGIC);
        ec[4] = 1;
        ec[16..20].copy_from_slice(&(VID as u32).to_be_bytes());
        ec[20..24].copy_from_slice(&(DATA as u32).to_be_bytes());
        seal(ec);
        let v = &mut b[VID..VID + HDR_LEN];
        v.fill(0);
        v[..4].copy_from_slice(VID_MAGIC);
        v[4] = 1;
        v[5] = if dynamic { 1 } else { 2 };
        v[8..12].copy_from_slice(&vol.to_be_bytes());
        v[12..16].copy_from_slice(&lnum.to_be_bytes());
        v[20..24].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        v[40..48].copy_from_slice(&sqnum.to_be_bytes());
        seal(v);
        b[DATA..DATA + payload.len()].copy_from_slice(payload);
        b
    }

    /// An erased block in use by UBI: an erase counter header, no volume.
    pub fn erased() -> Vec<u8> {
        let mut b = block(0, 0, 0, false, b"");
        b[VID..].fill(0xFF);
        b
    }

    pub fn layout(names: &[(u32, &str)]) -> Vec<u8> {
        let mut l = vec![0u8; LAYOUT_RECORD * 128];
        for (id, name) in names {
            let r = &mut l[*id as usize * LAYOUT_RECORD..][..LAYOUT_RECORD];
            r[..4].copy_from_slice(&10u32.to_be_bytes());
            r[14..16].copy_from_slice(&(name.len() as u16).to_be_bytes());
            r[16..16 + name.len()].copy_from_slice(name.as_bytes());
        }
        l.truncate(PEB - DATA);
        l
    }

    #[test]
    fn reassembles_volumes_in_order() {
        let usable = PEB - DATA;
        let mut img = Vec::new();
        img.extend(block(
            LAYOUT_VOLUME,
            0,
            1,
            true,
            &layout(&[(0, "kernel"), (1, "rootfs")]),
        ));
        // rootfs blocks out of order, lnum 1 written twice (newer wins)
        img.extend(block(1, 1, 5, true, &vec![b'B'; usable]));
        img.extend(block(0, 0, 2, false, b"KERNEL"));
        img.extend(block(1, 0, 3, true, &vec![b'A'; usable]));
        img.extend(block(1, 1, 9, true, &vec![b'C'; usable]));
        img.extend(vec![0xFFu8; PEB]); // erased, no headers at all
        let ubi = read(&img, |_| Ok(()), |_| {}).unwrap();
        assert_eq!(ubi.peb_size, PEB);
        assert_eq!(ubi.skipped, 1);
        let k = &ubi.volumes[0];
        assert_eq!((k.id, k.name.as_str(), k.dynamic), (0, "kernel", false));
        assert_eq!(k.data, b"KERNEL");
        let r = &ubi.volumes[1];
        assert_eq!(r.name, "rootfs");
        assert_eq!(r.data.len(), 2 * usable);
        assert!(r.data[..usable].iter().all(|&b| b == b'A'));
        assert!(r.data[usable..].iter().all(|&b| b == b'C'));
    }

    #[test]
    fn the_extent_covers_erased_blocks_and_a_cut_tail() {
        let usable = PEB - DATA;
        let mut img = block(0, 0, 1, true, &vec![b'A'; usable]);
        img.extend(erased());
        img.extend(erased());
        img.extend(block(0, 1, 2, true, &vec![b'B'; usable]));
        let whole = img.len();
        img.extend(vec![0x55; PEB]); // what follows the image
        assert_eq!(extent(&img), Some(whole));
        assert_eq!(extent(&img[PEB / 2..]), None);
        // the end of the data cuts the last block short: in the extent, and
        // reported, not left out in silence
        let mut cut = block(0, 0, 1, true, &vec![b'A'; usable]);
        cut.extend(block(0, 1, 2, true, &vec![b'B'; usable]));
        cut.extend(&block(0, 2, 3, true, &vec![b'C'; usable])[..PEB / 2]);
        assert_eq!(extent(&cut), Some(cut.len()));
        let ubi = read(&cut, |_| Ok(()), |_| {}).unwrap();
        assert_eq!(ubi.volumes[0].lebs, 2);
        assert_eq!(
            ubi.cut_short.as_deref(),
            Some(
                "the last erase block is cut short (8192 of 16384 bytes) and not read: \
                 a volume may lack it"
            )
        );
        // what follows an image is not a block of it
        let ubi = read(&img, |_| Ok(()), |_| {}).unwrap();
        assert!(ubi.cut_short.is_none());
    }

    #[test]
    fn the_end_of_an_image_is_told_apart() {
        let usable = PEB - DATA;
        let mut whole = block(0, 0, 1, true, &vec![b'A'; usable]);
        whole.extend(block(0, 1, 2, true, &vec![b'B'; usable]));
        let end = |tail: &[u8]| {
            let mut img = whole.clone();
            img.extend(tail);
            (
                extent(&img),
                read(&img, |_| Ok(()), |_| {}).unwrap().cut_short,
            )
        };
        // a block cut short inside its header: only its magic is left
        let (ext, why) = end(&block(0, 2, 3, true, b"C")[..20]);
        assert_eq!(ext, Some(2 * PEB + 20));
        assert!(why.unwrap().contains("cut short inside its header (20 of"));
        // erased flash: nothing to say
        assert_eq!(end(&[0xff; 100]), (Some(2 * PEB), None));
        // data the image was measured to hold, but not a block of it: not
        // in the extent, and reported when it is in the data read
        let (ext, why) = end(&[0x55; 100]);
        assert_eq!(ext, Some(2 * PEB));
        assert_eq!(
            why.as_deref(),
            Some("100 bytes after the last erase block are not a block of the image and are not read")
        );
        // too little left to tell: not in the extent
        assert_eq!(end(b"UB").0, Some(2 * PEB));
    }

    #[test]
    fn the_index_is_paid_for_first_and_given_back() {
        let mut img = block(0, 0, 1, false, b"ok");
        img.extend(block(0, 1, 2, false, b"!"));
        let index = index_cost(2);
        let asked = std::cell::RefCell::new(Vec::new());
        let given = std::cell::Cell::new(0);
        let ubi = read(
            &img,
            |n| {
                asked.borrow_mut().push(n);
                Ok(())
            },
            |n| given.set(given.get() + n),
        )
        .unwrap();
        assert_eq!(ubi.volumes[0].data, b"ok!");
        assert_eq!(*asked.borrow(), [index, 3]);
        assert_eq!(given.get(), index);
        // no room for the index: nothing is read, and it is a limit
        let ubi = read(
            &img,
            |n| {
                if n == index {
                    Err("no room".into())
                } else {
                    Ok(())
                }
            },
            |_| panic!("nothing was paid"),
        )
        .unwrap();
        assert!(ubi.volumes.is_empty());
        assert_eq!(
            ubi.omitted,
            ["none read: no room (the index of the 2 erase blocks)"]
        );
    }

    #[test]
    fn the_index_is_given_back_when_reading_panics() {
        let mut img = block(0, 0, 1, false, b"ok");
        img.extend(block(0, 1, 2, false, b"!"));
        let given = std::cell::Cell::new(0);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            read(
                &img,
                |n| match n {
                    n if n == index_cost(2) => Ok(()),
                    _ => panic!("a parser bug while the volumes are put together"),
                },
                |n| given.set(given.get() + n),
            )
        }));
        assert!(r.is_err());
        assert_eq!(given.get(), index_cost(2));
    }

    #[test]
    fn bad_crc_and_limits() {
        let mut b = block(0, 0, 1, false, b"x");
        b[VID + 8] ^= 1; // volume id changed after the CRC was made
        let mut img = b;
        img.extend(block(0, 0, 1, false, b"ok"));
        let ubi = read(&img, |_| Ok(()), |_| {}).unwrap();
        assert_eq!(ubi.skipped, 1);
        assert_eq!(ubi.volumes[0].data, b"ok");
        let ubi = read(
            &img,
            // the index (two blocks) fits, the volume does not
            |n| {
                if n != index_cost(2) {
                    Err("too big".into())
                } else {
                    Ok(())
                }
            },
            |_| {},
        )
        .unwrap();
        assert!(ubi.volumes.is_empty());
        assert!(ubi.omitted[0].contains("too big"));
        assert!(read(
            b"not ubi at all, not even close.....................................",
            |_| Ok(()),
            |_| {}
        )
        .is_err());
    }
}
