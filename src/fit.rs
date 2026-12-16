//! Reading flattened device trees found by --unpack: U-Boot FIT images (a
//! device tree whose /images node holds the kernel, device trees and
//! ramdisks of a firmware, each with its type, compression and load
//! address; image data is either inside the tree, `data`, or after it,
//! `data-offset`, `data-position`), and plain device trees, which are
//! turned into source text like `dtc -I dtb -O dts` does.

const MAGIC: u32 = 0xD00D_FEED;
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt::{self, Write};

/// Nodes nested deeper than this are refused: real device trees stay well
/// below ten levels, and a hostile one must not exhaust the stack (the tree
/// is written out recursively).
const MAX_NODE_DEPTH: usize = 64;
/// Nor are trees with more nodes or properties than this: real ones have
/// hundreds. With these, a parsed tree takes at most about 30 MB, however
/// the data is made.
const MAX_NODES: usize = 100_000;
const MAX_PROPS: usize = 1_000_000;
/// Text fields of a FIT image (description, type, ...) are cut to this
/// many bytes: they end up in the manifest.
const MAX_TEXT: usize = 256;
/// The .dts text is paid for from the memory budget in pieces of this size.
const DTS_CHUNK: usize = 64 * 1024;
/// Property names longer than this are refused (the format allows 31
/// characters): a name is looked for up to its NUL, and a tree must not be
/// able to make that a long search.
const MAX_PROP_NAME: usize = 256;
/// Memory a FIT image record takes besides its texts: the record, twice
/// (the list of them grows by doubling).
const IMAGE_COST: u64 = 2 * std::mem::size_of::<FitImage>() as u64;
/// The text and number properties of an image that its description holds.
const FIELDS: [&str; 5] = ["description", "type", "arch", "os", "compression"];
const NUMBERS: [&str; 2] = ["load", "entry"];

/// Length of `{v:#x}`.
fn hex_len(v: u64) -> usize {
    2 + (64 - (v | 1).leading_zeros() as usize).div_ceil(4)
}

pub struct FitImage {
    /// Node name under /images, e.g. "kernel@1".
    pub name: String,
    /// Where its data is, relative to the start of the FIT.
    pub offset: u64,
    pub len: u64,
    /// "lzma", "gzip", "none", ...
    pub compression: String,
    /// "kernel", "flat_dt", "ramdisk", ...
    pub kind: String,
    pub description: String,
}

/// A node of a device tree. Nothing is copied: names and values are
/// ranges of the blob, so a tree takes memory by its number of nodes and
/// properties only, not by what they hold.
struct Node {
    /// Where its name is in the blob, and how long it is.
    name: (usize, usize),
    /// Its properties: `props[props.0..props.1]`.
    props: (usize, usize),
    /// Nodes are kept in the order of the blob: the node's descendants are
    /// `nodes[index + 1..end]`.
    end: usize,
}

struct Prop {
    /// Offset of the name in the strings block.
    name: usize,
    at: usize,
    len: usize,
}

/// A parsed device tree: node 0 is the root.
struct Fdt<'a> {
    data: &'a [u8],
    strings: &'a [u8],
    nodes: Vec<Node>,
    props: Vec<Prop>,
    total: usize,
    /// Where the memory reservation map starts, and its entries (without
    /// the terminating one).
    reservations: (usize, usize),
    /// What the arrays above were paid (see `parse`).
    paid: u64,
}

impl<'a> Fdt<'a> {
    fn name(&self, n: usize) -> &'a [u8] {
        let (at, len) = self.nodes[n].name;
        &self.data[at..at + len]
    }

    /// The name of a property (checked by `parse` to end with a NUL within
    /// MAX_PROP_NAME bytes).
    fn prop_name(&self, p: &Prop) -> &'a [u8] {
        until_nul(&self.strings[p.name..])
    }

    fn props(&self, n: usize) -> &[Prop] {
        let (a, b) = self.nodes[n].props;
        &self.props[a..b]
    }

    fn prop(&self, n: usize, key: &str) -> Option<&'a [u8]> {
        self.props(n)
            .iter()
            .find(|p| self.prop_name(p) == key.as_bytes())
            .map(|p| &self.data[p.at..p.at + p.len])
    }

    fn children(&self, n: usize) -> impl Iterator<Item = usize> + '_ {
        let end = self.nodes[n].end;
        let mut next = n + 1;
        std::iter::from_fn(move || {
            (next < end).then(|| {
                let c = next;
                next = self.nodes[c].end;
                c
            })
        })
    }

    fn child(&self, n: usize, name: &str) -> Option<usize> {
        self.children(n).find(|&c| self.name(c) == name.as_bytes())
    }
}

fn be32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        d.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Up to the first NUL.
fn until_nul(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]
}

/// A text property as it is kept: up to its NUL, with bytes that are not
/// UTF-8 written as `\xNN` and `\` as `\\` (so nothing is lost and nothing
/// is ambiguous), and at most [`MAX_TEXT`] bytes long; a text cut short ends
/// with "...". [`text_len`] tells its length before it is made.
fn text(b: &[u8]) -> String {
    let mut s = String::with_capacity(text_len(b));
    render(b, &mut |p| s.push_str(p));
    s
}

fn text_len(b: &[u8]) -> usize {
    render(b, &mut |_| {})
}

const CUT: &str = "...";

/// Passes the pieces of the kept form of `b` to `out`; returns its length.
fn render(b: &[u8], out: &mut dyn FnMut(&str)) -> usize {
    let b = until_nul(b);
    let mut all = 0;
    pieces(b, &mut |p| {
        all += p.len();
        all <= MAX_TEXT
    });
    let room = if all <= MAX_TEXT {
        MAX_TEXT
    } else {
        MAX_TEXT - CUT.len()
    };
    let mut len = 0;
    pieces(b, &mut |p| {
        if len + p.len() > room {
            return false;
        }
        len += p.len();
        out(p);
        true
    });
    if all > MAX_TEXT {
        out(CUT);
        len += CUT.len();
    }
    len
}

/// The pieces (characters and escapes) of the kept form of `b`, until
/// `f` says no more.
fn pieces(b: &[u8], f: &mut dyn FnMut(&str) -> bool) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 4];
    for chunk in b.utf8_chunks() {
        for c in chunk.valid().chars() {
            let p = if c == '\\' {
                "\\\\"
            } else {
                c.encode_utf8(&mut buf)
            };
            if !f(p) {
                return;
            }
        }
        for &x in chunk.invalid() {
            let e = [
                b'\\',
                b'x',
                HEX[usize::from(x >> 4)],
                HEX[usize::from(x & 15)],
            ];
            if !f(std::str::from_utf8(&e).unwrap_or_default()) {
                return;
            }
        }
    }
}

/// A property value as a number (32 or 64 bit), e.g. load addresses.
fn number(v: &[u8]) -> Option<u64> {
    match v.len() {
        4 => Some(u32::from_be_bytes(v.try_into().ok()?) as u64),
        8 => Some(u64::from_be_bytes(v.try_into().ok()?)),
        _ => None,
    }
}

/// Why a device tree could not be read; `limit` when it is too large for
/// the limits above rather than damaged.
#[derive(Debug)]
pub struct Refused {
    pub message: String,
    pub limit: bool,
}

impl From<&str> for Refused {
    fn from(message: &str) -> Self {
        message.to_string().into()
    }
}

impl From<String> for Refused {
    fn from(message: String) -> Self {
        Refused {
            message,
            limit: false,
        }
    }
}

/// Room for one more element in `v`, its memory paid for with `take` as
/// the vector grows; `paid` counts it.
fn room<T>(
    v: &mut Vec<T>,
    take: &mut dyn FnMut(u64) -> Result<(), String>,
    paid: &mut u64,
) -> Result<(), Refused> {
    if v.len() == v.capacity() {
        let more = v.capacity().max(64);
        let n = (more * std::mem::size_of::<T>()) as u64;
        take(n).map_err(|why| Refused {
            message: format!("the nodes and properties of the device tree: {why}"),
            limit: true,
        })?;
        *paid += n;
        v.reserve_exact(more);
    }
    Ok(())
}

/// The newest version of the format peeptree reads (and dtc writes).
const LAST_VERSION: u32 = 17;
/// The oldest: before 16, node names were whole paths.
const FIRST_VERSION: u32 = 16;

/// Size of the header of a version of the format: version 17 added
/// size_dt_struct.
fn header_size(version: u32) -> usize {
    if version >= 17 {
        40
    } else {
        36
    }
}

/// Whether a tree of `version`, readable by readers of `last_comp` and
/// later, can be read as one of the versions peeptree knows: a later
/// version must say it is still readable as one of them.
fn check_version(version: u32, last_comp: u32) -> Result<(), Refused> {
    if version < FIRST_VERSION {
        Err(format!("version {version}: versions before {FIRST_VERSION} are not supported").into())
    } else if last_comp > version {
        Err(format!("version {version} says it is readable only as version {last_comp}").into())
    } else if last_comp > LAST_VERSION {
        Err(format!("version {version} is not readable as version {LAST_VERSION} (last compatible version {last_comp})").into())
    } else {
        Ok(())
    }
}

/// The device tree at the start of `data`, checked as the Devicetree
/// Specification (chapter 5) lays it out; see docs/device-tree.md. The
/// memory its nodes and properties take is paid for with `take`; the caller
/// gives `paid` back when the tree is dropped; when it is refused, `give`
/// gets back what was paid at once.
fn parse<'a>(
    data: &'a [u8],
    take: &mut dyn FnMut(u64) -> Result<(), String>,
    give: &mut dyn FnMut(u64),
) -> Result<Fdt<'a>, Refused> {
    let mut paid = 0;
    let fdt = read_tree(data, take, &mut paid);
    if fdt.is_err() {
        give(paid);
    }
    fdt
}

fn read_tree<'a>(
    data: &'a [u8],
    take: &mut dyn FnMut(u64) -> Result<(), String>,
    paid: &mut u64,
) -> Result<Fdt<'a>, Refused> {
    if be32(data, 0) != Some(MAGIC) {
        return Err("no device tree magic".into());
    }
    let short = || Refused::from("short header");
    let total = be32(data, 4).ok_or_else(short)? as usize;
    let off_struct = be32(data, 8).ok_or_else(short)? as usize;
    let off_strings = be32(data, 12).ok_or_else(short)? as usize;
    let off_rsvmap = be32(data, 16).ok_or_else(short)? as usize;
    let version = be32(data, 20).ok_or_else(short)?;
    check_version(version, be32(data, 24).ok_or_else(short)?)?;
    let header = header_size(version);
    if total < header || data.len() < header {
        return Err("short header".into());
    }
    // A tree cut short is refused, also when what is missing is only free
    // space after its blocks: what is read is the whole tree, or nothing.
    if total > data.len() {
        return Err(format!(
            "cut short: the header says {total} bytes, {} are there",
            data.len()
        )
        .into());
    }
    // Read only what the header says the tree takes; property values are
    // ranges of this.
    let data = &data[..total];
    if !off_rsvmap.is_multiple_of(8) || !off_struct.is_multiple_of(4) {
        return Err("a block is not aligned (reservation map to 8 bytes, structure to 4)".into());
    }
    // The strings block's size is in the header: it must fit, never
    // stretched to the end of the data.
    let strings_end = be32(data, 32)
        .and_then(|n| off_strings.checked_add(n as usize))
        .filter(|&end| end <= data.len())
        .ok_or("strings block out of range")?;
    let strings = data
        .get(off_strings..strings_end)
        .ok_or("strings block out of range")?;
    // and the structure block's since version 17: no token may lie past it
    let struct_end = match be32(data, 36).filter(|_| version >= 17) {
        Some(n) => off_struct
            .checked_add(n as usize)
            .filter(|&end| end <= data.len())
            .ok_or("structure block out of range")?,
        None => data.len(),
    };
    // The memory reservation map: 16-byte entries ended by an all-zero one,
    // which must come before the next block (or the end of the tree).
    let rsv_limit = [off_struct, off_strings, data.len()]
        .into_iter()
        .filter(|&o| o > off_rsvmap)
        .min()
        .unwrap_or(off_rsvmap);
    let mut entries = 0;
    loop {
        let at = off_rsvmap + 16 * entries;
        let entry = data
            .get(at..at + 16)
            .filter(|_| at + 16 <= rsv_limit)
            .ok_or("the memory reservation map has no terminating entry before the next block")?;
        if entry.iter().all(|&b| b == 0) {
            break;
        }
        entries += 1;
    }
    let rsv_end = off_rsvmap + 16 * (entries + 1);
    let st = &data[..struct_end];
    let past_end = || Refused::from("structure runs past its end");

    let mut nodes: Vec<Node> = Vec::new();
    let mut props: Vec<Prop> = Vec::new();
    // open nodes, innermost last
    let mut open: Vec<usize> = Vec::new();
    let mut pos = off_struct;
    loop {
        let token = be32(st, pos).ok_or_else(past_end)?;
        pos += 4;
        match token {
            BEGIN_NODE => {
                if open.len() >= MAX_NODE_DEPTH {
                    return Err(format!("nodes nested deeper than {MAX_NODE_DEPTH} levels").into());
                }
                if nodes.len() >= MAX_NODES {
                    return Err(Refused {
                        message: format!("more than {MAX_NODES} nodes"),
                        limit: true,
                    });
                }
                if open.is_empty() && !nodes.is_empty() {
                    return Err("more than one root node".into());
                }
                let name = until_nul(st.get(pos..).ok_or_else(past_end)?);
                // the root is "/": its name in the blob is empty
                if nodes.is_empty() && !name.is_empty() {
                    return Err("the root node has a name".into());
                }
                room(&mut nodes, take, paid)?;
                nodes.push(Node {
                    name: (pos, name.len()),
                    props: (props.len(), props.len()),
                    end: 0,
                });
                open.push(nodes.len() - 1);
                pos = align4(pos + name.len() + 1);
            }
            END_NODE => {
                let n = open.pop().ok_or("unbalanced nodes")?;
                nodes[n].end = nodes.len();
            }
            PROP => {
                let len = be32(st, pos).ok_or_else(past_end)? as usize;
                let name = be32(st, pos + 4).ok_or_else(past_end)? as usize;
                let at = pos + 8;
                if at + len > st.len() {
                    return Err("property runs past the end of the structure".into());
                }
                // a name must end, with a NUL, inside the strings block
                let ends = strings
                    .get(name..)
                    .and_then(|s| s.iter().take(MAX_PROP_NAME + 1).position(|&c| c == 0));
                if ends.is_none() {
                    return Err(format!(
                        "a property name at {name} in the strings block is not NUL-terminated \
                         within it, or longer than {MAX_PROP_NAME} bytes"
                    )
                    .into());
                }
                let &n = open.last().ok_or("property outside a node")?;
                // properties come before subnodes, so a node's are in a row
                if nodes.len() != n + 1 {
                    return Err("property after a subnode".into());
                }
                if props.len() >= MAX_PROPS {
                    return Err(Refused {
                        message: format!("more than {MAX_PROPS} properties"),
                        limit: true,
                    });
                }
                room(&mut props, take, paid)?;
                props.push(Prop { name, at, len });
                nodes[n].props.1 = props.len();
                pos = align4(at + len);
            }
            NOP => {}
            END => break,
            t => return Err(format!("unknown structure token {t}").into()),
        }
    }
    if nodes.is_empty() || !open.is_empty() {
        return Err("no complete root node".into());
    }
    // The header, the reservation map and the structure block (as far as
    // its END token, for versions that do not give its size) and the
    // strings block must not overlap: no byte may be read as two things.
    let struct_end = if version >= 17 { struct_end } else { pos };
    let blocks = [
        ("header", 0, header),
        ("memory reservation map", off_rsvmap, rsv_end),
        ("structure block", off_struct, struct_end),
        ("strings block", off_strings, strings_end),
    ];
    for (i, a) in blocks.iter().enumerate() {
        for b in &blocks[i + 1..] {
            let empty = a.1 == a.2 || b.1 == b.2;
            if !empty && a.1 < b.2 && b.1 < a.2 {
                return Err(format!("the {} and the {} overlap", a.0, b.0).into());
            }
        }
    }
    Ok(Fdt {
        data,
        strings,
        nodes,
        props,
        total,
        reservations: (off_rsvmap, entries),
        paid: *paid,
    })
}

/// The images of a FIT, and the size of its tree.
pub struct Fit {
    pub images: Vec<FitImage>,
    pub total: u64,
    /// Images whose data could not be found, each as `image "NAME": why`:
    /// errors, so the result is not complete.
    pub skipped: Vec<String>,
    /// What `skipped` was paid (with the `take` given to [`images`]).
    pub skipped_paid: u64,
}

impl Fit {
    /// Where the FIT ends, external data included.
    pub fn extent(&self) -> u64 {
        self.images
            .iter()
            .map(|i| i.offset + i.len)
            .max()
            .unwrap_or(self.total)
            .max(self.total)
    }
}

/// The images of the FIT at the start of `data`; Err when it is not a FIT
/// (a plain device tree has no /images node). Each image record is paid
/// for with `take` before it is made; what reading the tree took is given
/// back with `give` when it is done.
pub fn images(
    data: &[u8],
    take: &mut dyn FnMut(u64) -> Result<(), String>,
    give: &mut dyn FnMut(u64),
) -> Result<Fit, Refused> {
    let fdt = parse(data, take, give)?;
    let fit = fit_images(&fdt, data, take);
    // given back once the tree is gone, not while another reader could
    // take it with the tree still held
    let paid = fdt.paid;
    drop(fdt);
    give(paid);
    fit
}

fn fit_images(
    fdt: &Fdt,
    data: &[u8],
    take: &mut dyn FnMut(u64) -> Result<(), String>,
) -> Result<Fit, Refused> {
    let images = fdt
        .child(0, "images")
        .filter(|&n| fdt.children(n).next().is_some())
        .ok_or("a device tree, not a FIT image (no /images)")?;
    let mut out = Vec::new();
    let (mut skipped, mut skipped_paid) = (Vec::new(), 0);
    for node in fdt.children(images) {
        let get = |key: &str| fdt.prop(node, key);
        let (offset, len) = match locate(fdt, node, data.len() as u64) {
            Ok(range) => range,
            Err(why) => {
                // kept as an error, paid for like the records
                let len = "image \"\": ".len() + text_len(fdt.name(node)) + why.len();
                let cost = 2 * std::mem::size_of::<String>() as u64 + len as u64;
                if let Err(e) = take(cost) {
                    return Err(Refused {
                        message: format!("the images of the FIT: {e}"),
                        limit: true,
                    });
                }
                skipped_paid += cost;
                let mut m = String::with_capacity(len);
                m.push_str("image \"");
                render(fdt.name(node), &mut |p| m.push_str(p));
                m.push_str("\": ");
                m.push_str(&why);
                skipped.push(m);
                continue;
            }
        };
        // Everything kept is paid for before it is made, by its exact
        // length (each string is made with that capacity).
        let texts = FIELDS.map(get);
        let numbers = NUMBERS.map(|k| get(k).and_then(number));
        let name_len = text_len(fdt.name(node));
        let mut desc_len = "FIT image \"\"".len() + name_len;
        for (i, v) in texts.iter().enumerate() {
            let n = v.map_or(0, text_len);
            if n > 0 {
                desc_len += if i == 0 {
                    ": ".len()
                } else {
                    "; ".len() + FIELDS[i].len() + 1
                } + n;
            }
        }
        for (i, v) in numbers.iter().enumerate() {
            if let Some(v) = v {
                desc_len += "; ".len() + NUMBERS[i].len() + 1 + hex_len(*v);
            }
        }
        let field_len = |i: usize| texts[i].map_or(0, text_len);
        let cost = IMAGE_COST + (name_len + desc_len + field_len(1) + field_len(4)) as u64;
        if let Err(why) = take(cost) {
            return Err(Refused {
                message: format!("the images of the FIT: {why}"),
                limit: true,
            });
        }
        let name = text(fdt.name(node));
        let mut description = String::with_capacity(desc_len);
        description.push_str("FIT image \"");
        description.push_str(&name);
        description.push('"');
        for (i, v) in texts.iter().enumerate() {
            let Some(v) = v.filter(|v| text_len(v) > 0) else {
                continue;
            };
            if i == 0 {
                description.push_str(": ");
            } else {
                description.push_str("; ");
                description.push_str(FIELDS[i]);
                description.push(' ');
            }
            render(v, &mut |p| description.push_str(p));
        }
        for (i, v) in numbers.iter().enumerate() {
            if let Some(v) = v {
                let _ = write!(description, "; {} {v:#x}", NUMBERS[i]);
            }
        }
        debug_assert_eq!(description.len(), desc_len);
        let field = |i: usize| texts[i].map(text).unwrap_or_default();
        out.push(FitImage {
            name,
            offset,
            len,
            compression: field(4),
            kind: field(1),
            description,
        });
    }
    Ok(Fit {
        images: out,
        total: fdt.total as u64,
        skipped,
        skipped_paid,
    })
}

/// Where the data of image `node` is in `len` bytes of data: its `data`
/// property, or external data at `data-offset` (from the end of the tree)
/// or `data-position` (from the start of the FIT), `data-size` long. Why
/// not, when it cannot be found there.
fn locate(fdt: &Fdt, node: usize, len: u64) -> Result<(u64, u64), String> {
    if let Some(p) = fdt.props(node).iter().find(|p| fdt.prop_name(p) == b"data") {
        // (inside the structure block: checked when it was read)
        return Ok((p.at as u64, p.len as u64));
    }
    let get = |key: &str| fdt.prop(node, key);
    let tree_end = align4(fdt.total) as u64;
    let start = match (get("data-offset"), get("data-position")) {
        (None, None) => return Err("no data, data-offset or data-position".into()),
        (Some(o), _) => number(o)
            .ok_or("data-offset is not a 32 or 64-bit number")?
            .checked_add(tree_end)
            .ok_or("data-offset past the end of the address space")?,
        (None, Some(p)) => number(p).ok_or("data-position is not a 32 or 64-bit number")?,
    };
    let size = get("data-size").ok_or("external data without data-size")?;
    let size = number(size).ok_or("data-size is not a 32 or 64-bit number")?;
    // external data lies after the tree, never in it
    if start < tree_end {
        return Err(format!(
            "data at {start:#x} lies inside the device tree (which ends at {tree_end:#x})"
        ));
    }
    // the sizes come from the data: they may be anything
    match start.checked_add(size) {
        Some(end) if end <= len => Ok((start, size)),
        _ => Err(format!(
            "data at {start:#x}, {size} bytes long, runs past the end of the data ({len} bytes)"
        )),
    }
}

/// Device tree source text, and why it was cut short if it was.
pub struct Dts {
    pub text: String,
    pub cut: Option<String>,
    /// Names DTS cannot hold, written under another name (see `write_name`).
    pub renamed: usize,
}

/// Room kept, paid and within the limit, for the comment that ends text
/// cut short.
const CUT_ROOM: usize = 256;

/// Text written as it is paid for: `take` is asked for each piece of
/// [`DTS_CHUNK`] bytes (less for the last one up to `max`), and the text
/// gets exactly that capacity, so what it holds is what was paid. The
/// text with [`CUT_ROOM`] after it stays within `max` bytes. When either
/// says no, writing stops with fmt::Error and `cut` says why.
struct Paid<T> {
    text: String,
    paid: usize,
    max: usize,
    take: T,
    cut: Option<String>,
}

impl<T: FnMut(u64) -> Result<(), String>> Write for Paid<T> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let need = self.text.len() + s.len() + CUT_ROOM;
        if need > self.max {
            self.cut = Some(format!(
                "the text would be larger than --unpack-max-mib ({} MiB)",
                self.max >> 20
            ));
            return Err(fmt::Error);
        }
        if need > self.paid {
            while need > self.paid {
                let n = DTS_CHUNK.min(self.max - self.paid);
                if let Err(why) = (self.take)(n as u64) {
                    self.cut = Some(why);
                    return Err(fmt::Error);
                }
                self.paid += n;
            }
            self.text.reserve_exact(self.paid - self.text.len());
        }
        self.text.push_str(s);
        Ok(())
    }
}

impl<T> Paid<T> {
    /// The text, ended with a comment saying why when it was cut short (in
    /// the room kept for it), and as small as it is: what was paid beyond
    /// its capacity is given back with `give`.
    fn finish(self, cut: Option<&str>, mut give: impl FnMut(u64)) -> String {
        let mut text = self.text;
        if let Some(why) = cut {
            let (open, close) = ("\n/* cut here: ", " */\n");
            let mut room = CUT_ROOM - open.len() - close.len();
            text.push_str(open);
            for c in why.chars() {
                // (nothing in it may end the comment)
                let c = if c == '/' { '|' } else { c };
                if c.len_utf8() > room {
                    break;
                }
                room -= c.len_utf8();
                text.push(c);
            }
            text.push_str(close);
        }
        text.shrink_to_fit();
        give(self.paid.saturating_sub(text.capacity()) as u64);
        text
    }
}

/// The device tree at the start of `data` as source text, in the form of
/// `dtc -I dtb -O dts`: strings as strings, whole 32-bit words as cells,
/// anything else as bytes. Phandle references are shown as numbers. Names
/// that DTS cannot hold are replaced (see [`write_name`]), so the text is
/// always valid DTS. The text is paid for with `text` as it is written,
/// what it does not need is given back with `text_back` when it is done,
/// and it is at most `max` bytes long; text cut short by either ends with
/// a comment saying so. What reading the tree takes is paid for with
/// `take` and given back with `give`.
pub fn to_dts(
    data: &[u8],
    take: &mut dyn FnMut(u64) -> Result<(), String>,
    give: &mut dyn FnMut(u64),
    text: impl FnMut(u64) -> Result<(), String>,
    text_back: impl FnMut(u64),
    max: usize,
) -> Result<Dts, Refused> {
    let fdt = parse(data, take, give)?;
    let mut out = Paid {
        text: String::new(),
        paid: 0,
        max,
        take: text,
        cut: None,
    };
    let mut ctx = Ctx {
        fdt: &fdt,
        renamed: 0,
        next: 1,
        take,
        give,
        cut: None,
    };
    let _ = write_dts(&mut out, &mut ctx);
    let renamed = ctx.renamed;
    let cut = out.cut.take().or(ctx.cut);
    let paid = fdt.paid;
    drop(fdt);
    give(paid);
    let text = out.finish(cut.as_deref(), text_back);
    Ok(Dts { text, cut, renamed })
}

/// What writing a tree out needs besides the text.
struct Ctx<'c, 'd> {
    fdt: &'c Fdt<'d>,
    /// Names replaced so far, and the number of the next replacement.
    renamed: usize,
    next: usize,
    take: &'c mut dyn FnMut(u64) -> Result<(), String>,
    give: &'c mut dyn FnMut(u64),
    cut: Option<String>,
}

/// Characters of node names (with `@` before the unit address) and of
/// property names, as the Devicetree Specification allows them.
fn node_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b",._+-@".contains(&b)
}

fn prop_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b",._+?#-".contains(&b)
}

/// Memory a name takes in the set of names seen in a node.
const SEEN_COST: u64 = 48;

/// Write a name from the tree. A name DTS cannot hold (characters the
/// syntax does not allow, such as a newline, `{` or `;`, or no name at all)
/// or that a sibling already has is written as `peeptree-name-N`, after a
/// comment with the name in the tree, so the text is valid DTS and still
/// shows the tree's real structure.
fn write_name<'d>(
    out: &mut impl Write,
    ctx: &mut Ctx<'_, 'd>,
    name: &'d [u8],
    allowed: fn(u8) -> bool,
    seen: &mut HashSet<Cow<'d, [u8]>>,
) -> fmt::Result {
    let valid = !name.is_empty() && name.iter().all(|&b| allowed(b));
    if valid && seen.insert(Cow::Borrowed(name)) {
        // all ASCII
        return out.write_str(std::str::from_utf8(name).unwrap_or_default());
    }
    ctx.renamed += 1;
    out.write_str("/* peeptree: renamed, the name in the tree is \"")?;
    for &b in name {
        match b {
            b'*' | b'/' | b'\\' | b'"' => write!(out, "\\x{b:02x}")?,
            0x20..0x7f => out.write_char(b as char)?,
            _ => write!(out, "\\x{b:02x}")?,
        }
    }
    let why = if valid {
        "a duplicate"
    } else {
        "not valid in DTS"
    };
    write!(out, "\" ({why}) */ ")?;
    loop {
        let new = format!("peeptree-name-{}", ctx.next);
        ctx.next += 1;
        if seen.insert(Cow::Owned(new.clone().into_bytes())) {
            return out.write_str(&new);
        }
    }
}

fn write_dts(out: &mut impl Write, ctx: &mut Ctx<'_, '_>) -> fmt::Result {
    out.write_str("/dts-v1/;\n\n")?;
    // memory reservations: pairs of address and size (checked by parse)
    let (start, entries) = ctx.fdt.reservations;
    for i in 0..entries {
        let at = start + 16 * i;
        let addr = number(&ctx.fdt.data[at..at + 8]).unwrap_or(0);
        let size = number(&ctx.fdt.data[at + 8..at + 16]).unwrap_or(0);
        writeln!(out, "/memreserve/ {addr:#x} {size:#x};")?;
    }
    out.write_str("/ {\n")?;
    write_node(out, ctx, 0, 0)
}

/// The properties and children of node `n` (its own line is written by the
/// caller), and its closing brace.
fn write_node<'d>(
    out: &mut impl Write,
    ctx: &mut Ctx<'_, 'd>,
    n: usize,
    depth: usize,
) -> fmt::Result {
    let fdt = ctx.fdt;
    let indent = || "\t".repeat(depth);
    let props = fdt.props(n);
    // the names of this node's properties and children, to tell duplicates
    let count = (props.len() + fdt.children(n).count()) as u64;
    if let Err(why) = (ctx.take)(count * SEEN_COST) {
        ctx.cut = Some(why);
        return Err(fmt::Error);
    }
    let result = (|| {
        let mut seen_props = HashSet::new();
        let mut seen_nodes = HashSet::new();
        for p in props {
            let value = &fdt.data[p.at..p.at + p.len];
            write!(out, "{}\t", indent())?;
            write_name(out, ctx, fdt.prop_name(p), prop_char, &mut seen_props)?;
            if !value.is_empty() {
                out.write_str(" = ")?;
                write_value(out, value)?;
            }
            out.write_str(";\n")?;
        }
        for (i, child) in fdt.children(n).enumerate() {
            if i > 0 || !props.is_empty() {
                out.write_str("\n")?;
            }
            out.write_str(&"\t".repeat(depth + 1))?;
            write_name(out, ctx, fdt.name(child), node_char, &mut seen_nodes)?;
            out.write_str(" {\n")?;
            write_node(out, ctx, child, depth + 1)?;
        }
        Ok(())
    })();
    (ctx.give)(count * SEEN_COST);
    result?;
    if depth == 0 {
        out.write_str("};\n")
    } else {
        writeln!(out, "{}}};", indent())
    }
}

/// How dtc shows a property value, written straight to `out`.
fn write_value(out: &mut impl Write, v: &[u8]) -> fmt::Result {
    // one or more NUL-terminated printable strings
    let strings = v.last() == Some(&0)
        && v[..v.len() - 1]
            .split(|&b| b == 0)
            .all(|s| !s.is_empty() && s.iter().all(|&b| (0x20..0x7f).contains(&b)));
    if strings {
        for (i, s) in v[..v.len() - 1].split(|&b| b == 0).enumerate() {
            out.write_str(if i == 0 { "\"" } else { ", \"" })?;
            for &b in s {
                match b {
                    b'\\' => out.write_str("\\\\")?,
                    b'"' => out.write_str("\\\"")?,
                    b => out.write_char(b as char)?,
                }
            }
            out.write_str("\"")?;
        }
        return Ok(());
    }
    if v.len().is_multiple_of(4) {
        out.write_str("<")?;
        for (i, c) in v.as_chunks::<4>().0.iter().enumerate() {
            if i > 0 {
                out.write_str(" ")?;
            }
            write!(out, "{:#x}", u32::from_be_bytes(*c))?;
        }
        return out.write_str(">");
    }
    out.write_str("[")?;
    for (i, b) in v.iter().enumerate() {
        if i > 0 {
            out.write_str(" ")?;
        }
        write!(out, "{b:02x}")?;
    }
    out.write_str("]")
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A FIT with a kernel inside the tree and a ramdisk after it.
    pub fn sample(kernel: &[u8], ramdisk: &[u8]) -> Vec<u8> {
        let mut strings: Vec<u8> = Vec::new();
        let mut name_off = |n: &str| {
            let at = strings.len() as u32;
            strings.extend_from_slice(n.as_bytes());
            strings.push(0);
            at
        };
        let mut st: Vec<u8> = Vec::new();
        let begin = |st: &mut Vec<u8>, name: &str| {
            st.extend(BEGIN_NODE.to_be_bytes());
            st.extend(name.as_bytes());
            st.push(0);
            while !st.len().is_multiple_of(4) {
                st.push(0);
            }
        };
        let prop = |st: &mut Vec<u8>, off: u32, v: &[u8]| {
            st.extend(PROP.to_be_bytes());
            st.extend((v.len() as u32).to_be_bytes());
            st.extend(off.to_be_bytes());
            st.extend(v);
            while !st.len().is_multiple_of(4) {
                st.push(0);
            }
        };
        let (desc, data, typ, comp, load, size, doff) = (
            name_off("description"),
            name_off("data"),
            name_off("type"),
            name_off("compression"),
            name_off("load"),
            name_off("data-size"),
            name_off("data-offset"),
        );
        begin(&mut st, "");
        prop(&mut st, desc, b"test FIT\0");
        begin(&mut st, "images");
        begin(&mut st, "kernel-1");
        prop(&mut st, desc, b"Linux\0");
        prop(&mut st, data, kernel);
        prop(&mut st, typ, b"kernel\0");
        prop(&mut st, comp, b"lzma\0");
        prop(&mut st, load, &0x8000_8000u32.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        begin(&mut st, "ramdisk-1");
        prop(&mut st, typ, b"ramdisk\0");
        prop(&mut st, comp, b"none\0");
        prop(&mut st, size, &(ramdisk.len() as u32).to_be_bytes());
        prop(&mut st, doff, &0u32.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        st.extend(END.to_be_bytes());
        let off_struct = 40 + 16; // header + empty reservation map
        let off_strings = off_struct + st.len();
        let total = off_strings + strings.len();
        let mut fit = Vec::new();
        for v in [
            MAGIC,
            total as u32,
            off_struct as u32,
            off_strings as u32,
            40,
            17,
            16,
            0,
        ] {
            fit.extend(v.to_be_bytes());
        }
        fit.extend((strings.len() as u32).to_be_bytes());
        fit.extend((st.len() as u32).to_be_bytes());
        fit.extend([0u8; 16]);
        fit.extend(&st);
        fit.extend(&strings);
        while !fit.len().is_multiple_of(4) {
            fit.push(0);
        }
        fit.extend(ramdisk);
        fit
    }

    #[test]
    fn finds_inline_and_external_images() {
        let fit = sample(b"KERNELDATA", b"RAMDISK");
        let f = images(&fit, &mut free, &mut nothing).unwrap();
        let imgs = &f.images;
        assert_eq!(imgs.len(), 2);
        let k = &imgs[0];
        assert_eq!(
            (k.name.as_str(), k.kind.as_str(), k.compression.as_str()),
            ("kernel-1", "kernel", "lzma")
        );
        assert_eq!(&fit[k.offset as usize..][..k.len as usize], b"KERNELDATA");
        assert!(k.description.contains("Linux") && k.description.contains("load 0x80008000"));
        let r = &imgs[1];
        assert_eq!(&fit[r.offset as usize..][..r.len as usize], b"RAMDISK");
        assert_eq!(f.extent(), fit.len() as u64);
    }

    #[test]
    fn dts_text() {
        let fit = sample(b"KERNELDATA", b"RAMDISK");
        let dts = to_dts(&fit, &mut free, &mut nothing, free, nothing, 1 << 20).unwrap();
        assert!(dts.cut.is_none());
        let dts = dts.text;
        assert!(dts.starts_with("/dts-v1/;\n"), "{dts}");
        assert!(dts.contains("/ {\n\tdescription = \"test FIT\";"), "{dts}");
        assert!(dts.contains("\t\tkernel-1 {\n"), "{dts}");
        assert!(dts.contains("load = <0x80008000>;"), "{dts}");
        // not NUL-terminated, 10 bytes: shown as bytes
        assert!(
            dts.contains("data = [4b 45 52 4e 45 4c 44 41 54 41];"),
            "{dts}"
        );
        let value = |v: &[u8]| {
            let mut s = String::new();
            write_value(&mut s, v).unwrap();
            s
        };
        assert_eq!(value(b"a\0bc\0"), "\"a\", \"bc\"");
        assert_eq!(value(&[0, 0, 0, 1, 0, 0, 0, 2]), "<0x1 0x2>");
        assert_eq!(value(&[1, 2, 3]), "[01 02 03]");
        assert_eq!(value(b"say \"hi\"\0"), "\"say \\\"hi\\\"\"");
    }

    #[test]
    fn plain_device_tree_is_not_a_fit() {
        let mut fit = sample(b"K", b"R");
        // rename "images" so there is no /images node
        let at = fit.windows(6).position(|w| w == b"images").unwrap();
        fit[at] = b'x';
        assert!(images(&fit, &mut free, &mut nothing).is_err());
        assert!(images(b"not a tree", &mut free, &mut nothing).is_err());
    }

    #[test]
    fn huge_external_offsets_are_skipped_not_a_panic() {
        // An image claiming data at 2^64 - 16, 32 bytes long: the end
        // wraps around to 16, which once passed the range check.
        let mut strings: Vec<u8> = Vec::new();
        let mut name_off = |n: &str| {
            let at = strings.len() as u32;
            strings.extend_from_slice(n.as_bytes());
            strings.push(0);
            at
        };
        let (pos, size) = (name_off("data-position"), name_off("data-size"));
        let mut st: Vec<u8> = Vec::new();
        for name in ["", "images", "evil"] {
            st.extend(BEGIN_NODE.to_be_bytes());
            st.extend(name.as_bytes());
            st.push(0);
            while !st.len().is_multiple_of(4) {
                st.push(0);
            }
        }
        for (off, v) in [(pos, u64::MAX - 15), (size, 32)] {
            st.extend(PROP.to_be_bytes());
            st.extend(8u32.to_be_bytes());
            st.extend(off.to_be_bytes());
            st.extend(v.to_be_bytes());
        }
        for _ in 0..3 {
            st.extend(END_NODE.to_be_bytes());
        }
        st.extend(END.to_be_bytes());
        let mut fit = Vec::new();
        let off_struct = 40 + 16;
        let off_strings = off_struct + st.len();
        let total = off_strings + strings.len();
        for v in [
            MAGIC,
            total as u32,
            off_struct as u32,
            off_strings as u32,
            40,
            17,
            16,
            0,
        ] {
            fit.extend(v.to_be_bytes());
        }
        fit.extend((strings.len() as u32).to_be_bytes());
        fit.extend((st.len() as u32).to_be_bytes());
        fit.extend([0u8; 16]);
        fit.extend(&st);
        fit.extend(&strings);
        fit.extend([0u8; 64]);
        let f = images(&fit, &mut free, &mut nothing).unwrap();
        assert!(f.images.is_empty());
        // not shown, and said so
        assert_eq!(f.skipped.len(), 1);
        assert!(
            f.skipped[0].starts_with("image \"evil\": "),
            "{}",
            f.skipped[0]
        );
        assert!(
            f.skipped[0].contains("runs past the end"),
            "{}",
            f.skipped[0]
        );
    }

    /// A FIT with image "good" (data inside) and image "bad" with the
    /// external data properties `bad` (name, big-endian value).
    pub fn fit_with_bad_image(bad: &[(&str, &[u8])]) -> Vec<u8> {
        let strings = b"data\0data-offset\0data-position\0data-size\0";
        let at = |k: &str| {
            let k = [k.as_bytes(), b"\0"].concat();
            strings.windows(k.len()).position(|w| w == k).unwrap() as u32
        };
        let mut st = Vec::new();
        begin(&mut st, b"");
        begin(&mut st, b"images");
        begin(&mut st, b"good");
        prop(&mut st, at("data"), b"GOODDATA");
        st.extend(END_NODE.to_be_bytes());
        begin(&mut st, b"bad");
        for (k, v) in bad {
            prop(&mut st, at(k), v);
        }
        st.extend(END_NODE.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        let mut fit = blob(st, strings);
        fit.resize(fit.len().next_multiple_of(4) + 64, 0xAB);
        fit
    }

    #[test]
    fn images_whose_data_cannot_be_found_are_errors() {
        let n = |v: u32| v.to_be_bytes();
        type Props<'a> = &'a [(&'a str, &'a [u8])];
        let cases: [(Props, &str); 8] = [
            (&[], "no data, data-offset or data-position"),
            (&[("data-offset", &n(0))], "without data-size"),
            (&[("data-size", &n(4))], "no data, data-offset"),
            (
                &[("data-offset", b"xyz"), ("data-size", &n(4))],
                "data-offset is not",
            ),
            (
                &[("data-offset", &n(0)), ("data-size", b"xy")],
                "data-size is not",
            ),
            (
                &[("data-offset", &n(1 << 20)), ("data-size", &n(4))],
                "runs past the end",
            ),
            // at 0x20: inside the header of the tree
            (
                &[("data-position", &n(0x20)), ("data-size", &n(4))],
                "inside the device tree",
            ),
            (
                &[
                    ("data-position", &n(64)),
                    ("data-size", &u64::MAX.to_be_bytes()),
                ],
                "inside the device tree",
            ),
        ];
        for (bad, why) in cases {
            let f = images(&fit_with_bad_image(bad), &mut free, &mut nothing).unwrap();
            assert_eq!(f.images.len(), 1, "{why}");
            assert_eq!(f.images[0].name, "good");
            assert_eq!(f.skipped.len(), 1, "{why}");
            assert!(f.skipped[0].starts_with("image \"bad\": "));
            assert!(f.skipped[0].contains(why), "{why}: {}", f.skipped[0]);
        }
        // right after the tree, and at its position: found
        let placed = fit_with_bad_image(&[("data-position", &n(0)), ("data-size", &n(64))]);
        let tree_end = (align4(be32(&placed, 4).unwrap() as usize) as u32).to_be_bytes();
        for bad in [
            [("data-offset", &n(0)[..]), ("data-size", &n(64)[..])],
            [("data-position", &tree_end[..]), ("data-size", &n(64)[..])],
        ] {
            let f = images(&fit_with_bad_image(&bad), &mut free, &mut nothing).unwrap();
            assert_eq!((f.images.len(), f.skipped.len()), (2, 0), "{:?}", f.skipped);
            assert_eq!(f.images[1].len, 64);
        }
        // what is kept of the errors is paid for, and given with the Fit
        let (mut paid, mut back) = (0, 0);
        let f = images(
            &fit_with_bad_image(&[]),
            &mut |x| {
                paid += x;
                Ok(())
            },
            &mut |x| back += x,
        )
        .unwrap();
        assert_eq!(paid - back, held(&f.images) + f.skipped_paid);
        let kept: usize = f
            .skipped
            .iter()
            .map(|m| m.capacity() + 2 * std::mem::size_of::<String>())
            .sum();
        assert_eq!(f.skipped_paid as usize, kept);
    }

    #[test]
    fn the_root_node_has_no_name() {
        let mut st = Vec::new();
        begin(&mut st, b"evil-root");
        st.extend(END_NODE.to_be_bytes());
        assert_eq!(refused(&blob(st, b"")), "the root node has a name");
    }

    #[test]
    fn deep_nesting_is_refused() {
        // 100,000 nested nodes: would overflow the stack if written out
        let depth = 100_000;
        let mut st: Vec<u8> = Vec::new();
        for _ in 0..depth {
            st.extend(BEGIN_NODE.to_be_bytes());
            st.extend([0u8; 4]);
        }
        for _ in 0..depth {
            st.extend(END_NODE.to_be_bytes());
        }
        st.extend(END.to_be_bytes());
        let off_struct = 40 + 16;
        let total = off_struct + st.len();
        let mut dt = Vec::new();
        for v in [
            MAGIC,
            total as u32,
            off_struct as u32,
            total as u32,
            40,
            17,
            16,
            0,
            0,
        ] {
            dt.extend(v.to_be_bytes());
        }
        dt.extend((st.len() as u32).to_be_bytes());
        dt.extend([0u8; 16]);
        dt.extend(&st);
        let e = to_dts(&dt, &mut free, &mut nothing, free, nothing, 1 << 30)
            .err()
            .unwrap();
        assert!(e.message.contains("deeper"), "{}", e.message);
        assert!(images(&dt, &mut free, &mut nothing).is_err());
    }

    fn free(_: u64) -> Result<(), String> {
        Ok(())
    }

    pub const MAX_NODES_FOR_TESTS: usize = MAX_NODES;

    /// A version 17 tree of structure block `st` and strings `strings`.
    pub fn blob_for_tests(st: Vec<u8>, strings: &[u8]) -> Vec<u8> {
        blob(st, strings)
    }

    fn nothing(_: u64) {}

    fn pad(v: &mut Vec<u8>) {
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
    }

    fn begin(st: &mut Vec<u8>, name: &[u8]) {
        st.extend(BEGIN_NODE.to_be_bytes());
        st.extend(name);
        st.push(0);
        pad(st);
    }

    fn prop(st: &mut Vec<u8>, name: u32, v: &[u8]) {
        st.extend(PROP.to_be_bytes());
        st.extend((v.len() as u32).to_be_bytes());
        st.extend(name.to_be_bytes());
        st.extend(v);
        pad(st);
    }

    /// A version 17 device tree of structure block `st` (END is added)
    /// and strings block `strings`.
    fn blob(mut st: Vec<u8>, strings: &[u8]) -> Vec<u8> {
        st.extend(END.to_be_bytes());
        let off_struct = 40 + 16;
        let off_strings = off_struct + st.len();
        let total = off_strings + strings.len();
        let mut dt = Vec::new();
        for v in [
            MAGIC,
            total as u32,
            off_struct as u32,
            off_strings as u32,
            40,
            17,
            16,
            0,
            strings.len() as u32,
            st.len() as u32,
        ] {
            dt.extend(v.to_be_bytes());
        }
        dt.extend([0u8; 16]);
        dt.extend(&st);
        dt.extend(strings);
        dt
    }

    #[test]
    fn property_names_must_end_within_the_strings_block() {
        // 2,000 properties all named by one 1 MiB string: 2 GiB when every
        // property kept a copy of its name, and a long search for each
        // name's end; such a name is refused
        let mut strings = vec![b'x'; 1 << 20];
        strings.push(0);
        let mut st = Vec::new();
        begin(&mut st, b"");
        for _ in 0..2000 {
            prop(&mut st, 0, b"");
        }
        st.extend(END_NODE.to_be_bytes());
        let r = parse(&blob(st.clone(), &strings), &mut free, &mut nothing)
            .err()
            .unwrap();
        assert!(r.message.contains("longer than 256"), "{}", r.message);
        // names up to 256 bytes are fine, and not copied
        let mut strings = vec![b'x'; 256];
        strings.push(0);
        let dt = blob(st.clone(), &strings);
        let fdt = parse(&dt, &mut free, &mut nothing).ok().unwrap();
        assert_eq!(fdt.props.len(), 2000);
        assert_eq!(fdt.prop_name(&fdt.props[0]).len(), 256);
        // a name without its NUL in the block
        let r = parse(&blob(st, b"name"), &mut free, &mut nothing)
            .err()
            .unwrap();
        assert!(r.message.contains("not NUL-terminated"), "{}", r.message);
    }

    #[test]
    fn a_bad_strings_block_size_is_refused() {
        let mut st = Vec::new();
        begin(&mut st, b"");
        prop(&mut st, 0, b"");
        st.extend(END_NODE.to_be_bytes());
        let mut dt = blob(st, b"p\0");
        assert!(parse(&dt, &mut free, &mut nothing).is_ok());
        // size_dt_strings past the end: refused, not stretched to the end
        dt[32..36].copy_from_slice(&1000u32.to_be_bytes());
        assert_eq!(
            parse(&dt, &mut free, &mut nothing).err().unwrap().message,
            "strings block out of range"
        );
    }

    #[test]
    fn names_dts_cannot_hold_are_renamed() {
        let mut st = Vec::new();
        begin(&mut st, b"");
        prop(&mut st, 0, b"\0\0\0\x01");
        prop(&mut st, 0, b"\0\0\0\x02");
        begin(&mut st, b"evil\n};\n/ {");
        prop(&mut st, 0, b"\0\0\0\x01");
        st.extend(END_NODE.to_be_bytes());
        begin(&mut st, b"");
        st.extend(END_NODE.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        let dt = blob(st, b"a=b;\0");
        let dts = to_dts(&dt, &mut free, &mut nothing, free, nothing, 1 << 20).unwrap();
        // the property twice in the root, the node, its property, the
        // nameless node
        assert_eq!(dts.renamed, 5);
        let t = &dts.text;
        assert!(
            t.contains(
                "\t/* peeptree: renamed, the name in the tree is \"a=b;\" (not valid in DTS) */ \
                 peeptree-name-1 = <0x1>;\n"
            ),
            "{t}"
        );
        assert!(
            t.contains("\"evil\\x0a};\\x0a\\x2f {\" (not valid in DTS) */ peeptree-name-3 {\n"),
            "{t}"
        );
        assert!(
            t.contains("\"\" (not valid in DTS) */ peeptree-name-5 {\n"),
            "{t}"
        );
        // real names are written as they are
        let fit = sample(b"K", b"R");
        assert_eq!(
            to_dts(&fit, &mut free, &mut nothing, free, nothing, 1 << 20)
                .unwrap()
                .renamed,
            0
        );
    }

    #[test]
    fn duplicate_names_are_renamed() {
        let mut st = Vec::new();
        begin(&mut st, b"");
        prop(&mut st, 0, b"\0\0\0\x01");
        prop(&mut st, 0, b"\0\0\0\x02");
        begin(&mut st, b"n");
        st.extend(END_NODE.to_be_bytes());
        begin(&mut st, b"n");
        st.extend(END_NODE.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        let dt = blob(st, b"p\0");
        let dts = to_dts(&dt, &mut free, &mut nothing, free, nothing, 1 << 20).unwrap();
        assert_eq!(dts.renamed, 2);
        assert!(dts.text.contains("\tp = <0x1>;\n"), "{}", dts.text);
        assert!(
            dts.text
                .contains("\"p\" (a duplicate) */ peeptree-name-1 = <0x2>;"),
            "{}",
            dts.text
        );
        assert!(
            dts.text
                .contains("\"n\" (a duplicate) */ peeptree-name-2 {"),
            "{}",
            dts.text
        );
    }

    /// `dtc` from PATH, if there is one.
    fn dtc() -> Option<std::path::PathBuf> {
        std::env::var_os("PATH")?
            .to_str()?
            .split(':')
            .map(|d| std::path::Path::new(d).join("dtc"))
            .find(|p| p.is_file())
    }

    /// Text dtc makes of a tree, and the tree it makes of a text.
    fn run_dtc(
        dtc: &std::path::Path,
        from: &str,
        to: &str,
        input: &[u8],
    ) -> Result<Vec<u8>, String> {
        use std::io::Write as _;
        let mut child = std::process::Command::new(dtc)
            .args(["-q", "-I", from, "-O", to, "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        if out.status.success() {
            Ok(out.stdout)
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }

    /// Our text, read back by the real dtc, gives the same tree (as dtc
    /// shows it) as the blob we read. Skipped without dtc in PATH, unless
    /// PEEPTREE_REQUIRE_DTC is set (the nix dev shell sets it, and has dtc).
    #[test]
    fn dtc_reads_our_dts_back() {
        let Some(dtc) = dtc() else {
            assert!(
                std::env::var_os("PEEPTREE_REQUIRE_DTC").is_none(),
                "dtc not in PATH, and PEEPTREE_REQUIRE_DTC is set"
            );
            eprintln!("dtc not in PATH: skipped");
            return;
        };
        let source = r#"/dts-v1/;
/memreserve/ 0x10000000 0x4000;
/ {
	model = "Test board";
	compatible = "vendor,board", "vendor,soc";
	#address-cells = <1>;
	#size-cells = <1>;
	empty;
	bytes = [01 02 03];
	quote = "say \"hi\" \\ back";
	memory@80000000 {
		device_type = "memory";
		reg = <0x80000000 0x8000000>;
	};
	soc {
		serial@1000 {
			reg = <0x1000 0x100>;
			status = "okay";
			linux,phandle = <0x1>;
			this-property-name-is-longer-than-thirty-one = <0x2>;
		};
	};
};
"#;
        let blob = run_dtc(&dtc, "dts", "dtb", source.as_bytes()).unwrap();
        let ours = to_dts(&blob, &mut free, &mut nothing, free, nothing, 1 << 20).unwrap();
        assert_eq!(ours.renamed, 0);
        let again = run_dtc(&dtc, "dts", "dtb", ours.text.as_bytes())
            .unwrap_or_else(|e| panic!("dtc refused our text: {e}\n{}", ours.text));
        let text = |b: &[u8]| run_dtc(&dtc, "dtb", "dts", b).unwrap();
        assert_eq!(text(&again), text(&blob));
        // the FIT sample, and trees with names DTS cannot hold
        for blob in [sample(b"KERNEL", b"RAMDISK"), hostile_names()] {
            let ours = to_dts(&blob, &mut free, &mut nothing, free, nothing, 1 << 20).unwrap();
            run_dtc(&dtc, "dts", "dtb", ours.text.as_bytes())
                .unwrap_or_else(|e| panic!("dtc refused our text: {e}\n{}", ours.text));
        }
    }

    /// A tree whose names DTS cannot hold: bad characters, duplicates, a
    /// node without a name, a property named like a replacement.
    fn hostile_names() -> Vec<u8> {
        let mut st = Vec::new();
        begin(&mut st, b"");
        prop(&mut st, 0, b"\0\0\0\x01");
        prop(&mut st, 0, b"\0\0\0\x02");
        prop(&mut st, 7, b"x\0");
        begin(&mut st, b"node{name");
        st.extend(END_NODE.to_be_bytes());
        begin(&mut st, b"n");
        st.extend(END_NODE.to_be_bytes());
        begin(&mut st, b"n");
        st.extend(END_NODE.to_be_bytes());
        begin(&mut st, b"");
        st.extend(END_NODE.to_be_bytes());
        begin(&mut st, &[b'q'; 256]);
        st.extend(END_NODE.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        blob(st, b"a=b;*/\0peeptree-name-2\0")
    }

    #[test]
    fn fit_images_are_paid_for() {
        let fit = sample(b"K", b"R");
        let mut paid = 0;
        let mut back = 0;
        let f = images(
            &fit,
            &mut |n| {
                paid += n;
                Ok(())
            },
            &mut |n| back += n,
        )
        .unwrap();
        assert_eq!(f.images.len(), 2);
        // the records are kept, the parsed tree given back
        assert!(paid - back >= 2 * IMAGE_COST && back > 0);
        let r = images(&fit, &mut |_| Err("used up".into()), &mut nothing)
            .err()
            .unwrap();
        assert!(r.limit && r.message.ends_with("used up"));
    }

    #[test]
    fn too_many_nodes_or_properties_are_a_limit() {
        let mut st = Vec::new();
        begin(&mut st, b"");
        for _ in 0..MAX_NODES {
            begin(&mut st, b"n");
            st.extend(END_NODE.to_be_bytes());
        }
        st.extend(END_NODE.to_be_bytes());
        let r = parse(&blob(st, b"p\0"), &mut free, &mut nothing)
            .err()
            .unwrap();
        assert!(r.limit && r.message.contains("nodes"), "{}", r.message);

        let mut st = Vec::new();
        begin(&mut st, b"");
        for _ in 0..=MAX_PROPS {
            prop(&mut st, 0, b"");
        }
        st.extend(END_NODE.to_be_bytes());
        let r = parse(&blob(st, b"p\0"), &mut free, &mut nothing)
            .err()
            .unwrap();
        assert!(r.limit && r.message.contains("properties"), "{}", r.message);
    }

    #[test]
    fn the_structure_block_ends_where_the_header_says() {
        let mut st = Vec::new();
        begin(&mut st, b"");
        prop(&mut st, 0, b"\0\0\0\x01");
        st.extend(END_NODE.to_be_bytes());
        let good = blob(st, b"p\0");
        assert!(parse(&good, &mut free, &mut nothing).is_ok());
        // size_dt_struct one word short: END lies outside the block
        let mut short = good.clone();
        let n = u32::from_be_bytes(short[36..40].try_into().unwrap());
        short[36..40].copy_from_slice(&(n - 4).to_be_bytes());
        assert!(parse(&short, &mut free, &mut nothing).is_err());
        // a block said to reach past the tree
        let mut long = good.clone();
        long[36..40].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            parse(&long, &mut free, &mut nothing).err().unwrap().message,
            "structure block out of range"
        );
    }

    /// A small valid tree, and a way to set one of its header fields.
    fn small() -> Vec<u8> {
        let mut st = Vec::new();
        begin(&mut st, b"");
        prop(&mut st, 0, b"\0\0\0\x01");
        st.extend(END_NODE.to_be_bytes());
        blob(st, b"p\0")
    }

    fn set(dt: &mut [u8], field: usize, v: u32) {
        dt[field..field + 4].copy_from_slice(&v.to_be_bytes());
    }

    fn refused(dt: &[u8]) -> String {
        parse(dt, &mut free, &mut nothing).err().unwrap().message
    }

    #[test]
    fn the_blocks_must_lie_apart_and_aligned() {
        let dt = small();
        assert!(parse(&dt, &mut free, &mut nothing).is_ok());
        // the strings block said to start inside the structure block
        let mut bad = dt.clone();
        set(&mut bad, 12, 40 + 16 + 4);
        set(&mut bad, 32, 4);
        assert!(refused(&bad).contains("overlap"), "{}", refused(&bad));
        // the structure block starting inside the header
        let mut bad = dt.clone();
        let len = u32::from_be_bytes(dt[36..40].try_into().unwrap());
        set(&mut bad, 8, 36);
        set(&mut bad, 36, len);
        assert!(!refused(&bad).is_empty());
        // misaligned blocks
        let mut bad = dt.clone();
        set(&mut bad, 16, 44);
        assert!(refused(&bad).contains("aligned"));
        let mut bad = dt.clone();
        set(&mut bad, 8, 58);
        assert!(refused(&bad).contains("aligned"));
        // a header shorter than its version says
        let mut bad = dt.clone();
        set(&mut bad, 4, 30);
        assert_eq!(refused(&bad), "short header");
    }

    #[test]
    fn the_reservation_map_must_end_before_the_next_block() {
        let dt = small();
        // its only entry (before the structure block at 56) not zero: no
        // terminating entry, it would run into the structure block
        let mut bad = dt.clone();
        bad[40] = 1;
        assert!(refused(&bad).contains("terminating"), "{}", refused(&bad));
        // a map placed at the end of the tree, running past it
        let mut bad = dt.clone();
        bad.resize(bad.len().next_multiple_of(8), 0);
        let total = bad.len() as u32;
        bad.extend([1u8; 8]);
        set(&mut bad, 4, total + 8);
        set(&mut bad, 16, total);
        assert!(refused(&bad).contains("terminating"), "{}", refused(&bad));
        // reservations are shown
        let mut st = Vec::new();
        begin(&mut st, b"");
        st.extend(END_NODE.to_be_bytes());
        let mut good = blob(st, b"");
        // one entry before the terminating one: the blocks after move on
        let mut moved = good[..40].to_vec();
        moved.extend(0x1000_0000u64.to_be_bytes());
        moved.extend(0x4000u64.to_be_bytes());
        moved.extend(&good[40..]);
        set(&mut moved, 4, good.len() as u32 + 16);
        set(&mut moved, 8, 56 + 16);
        let strings = u32::from_be_bytes(good[12..16].try_into().unwrap());
        set(&mut moved, 12, strings + 16);
        good = moved;
        let dts = to_dts(&good, &mut free, &mut nothing, free, nothing, 1 << 20).unwrap();
        assert!(
            dts.text.contains("/memreserve/ 0x10000000 0x4000;\n"),
            "{}",
            dts.text
        );
    }

    #[test]
    fn what_reading_takes_is_given_back() {
        // a tree refused for its size, and one read: either way all that
        // was paid for the parsed tree comes back
        let mut st = Vec::new();
        begin(&mut st, b"");
        for _ in 0..MAX_NODES {
            begin(&mut st, b"n");
            st.extend(END_NODE.to_be_bytes());
        }
        st.extend(END_NODE.to_be_bytes());
        for dt in [blob(st, b"p\0"), small(), sample(b"K", b"R")] {
            let (mut paid, mut back) = (0, 0);
            let _ = to_dts(
                &dt,
                &mut |n| {
                    paid += n;
                    Ok(())
                },
                &mut |n| back += n,
                free,
                nothing,
                1 << 20,
            );
            assert_eq!(paid, back);
            let (mut paid, mut back) = (0, 0);
            let kept = images(
                &dt,
                &mut |n| {
                    paid += n;
                    Ok(())
                },
                &mut |n| back += n,
            )
            .map_or(0, |f| held(&f.images));
            // only the image records stay paid
            assert_eq!(paid - back, kept);
        }
    }

    /// A tree with one property of `n` bytes.
    fn one_prop(n: usize) -> Vec<u8> {
        let mut st = Vec::new();
        begin(&mut st, b"");
        prop(&mut st, 0, &vec![1u8; n]);
        st.extend(END_NODE.to_be_bytes());
        blob(st, b"blob\0")
    }

    /// The text of `dt` written with `budget` bytes and at most `max`, and
    /// what stayed paid for it.
    fn dts_within(dt: &[u8], budget: u64, max: usize) -> (Dts, u64) {
        let (mut left, mut back) = (budget, 0);
        let dts = to_dts(
            dt,
            &mut free,
            &mut nothing,
            |n| {
                left = left.checked_sub(n).ok_or("used up")?;
                Ok(())
            },
            |n| back += n,
            max,
        )
        .unwrap();
        (dts, budget - left - back)
    }

    #[test]
    fn dts_is_paid_for_by_what_it_holds() {
        // small and large texts, a piece or many: what stays paid is the
        // text's capacity, its length (none is given back unpaid)
        for n in [1, 1000, 20_000, 30_000, 100_000, 300_001] {
            let (dts, kept) = dts_within(&one_prop(n), 1 << 30, 1 << 30);
            assert!(dts.cut.is_none());
            assert_eq!(kept as usize, dts.text.capacity(), "{n}");
            assert_eq!(dts.text.capacity(), dts.text.len(), "{n}");
        }
    }

    #[test]
    fn dts_is_cut_when_the_budget_or_the_limit_ends() {
        let dt = one_prop(300_001);
        // the budget: 3 characters a byte, cut after two pieces
        let (dts, kept) = dts_within(&dt, 2 * DTS_CHUNK as u64, 1 << 30);
        assert_eq!(dts.cut.as_deref(), Some("used up"));
        assert!(dts.text.len() <= 2 * DTS_CHUNK && dts.text.len() > DTS_CHUNK);
        assert!(dts.text.ends_with("/* cut here: used up */\n"));
        assert_eq!(kept as usize, dts.text.capacity());
        // the limit, with the comment within it
        for max in [1000, 70_000, 200_000] {
            let (dts, kept) = dts_within(&dt, 1 << 30, max);
            assert!(dts.cut.unwrap().contains("--unpack-max-mib"));
            assert!(dts.text.len() <= max, "{max}: {}", dts.text.len());
            assert!(dts.text.len() > max - CUT_ROOM - 100, "{max}");
            assert!(dts.text.ends_with(" */\n"));
            assert_eq!(kept as usize, dts.text.capacity());
        }
    }

    #[test]
    fn long_fit_texts_are_cut() {
        let long = vec![b'd'; 10_000];
        let mut st = Vec::new();
        begin(&mut st, b"");
        begin(&mut st, b"images");
        begin(&mut st, b"k");
        prop(&mut st, 0, &[long.as_slice(), b"\0"].concat());
        prop(&mut st, 12, b"KERNEL");
        st.extend(END_NODE.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        let fit = blob(st, b"description\0data\0");
        let imgs = images(&fit, &mut free, &mut nothing).unwrap().images;
        assert_eq!(imgs.len(), 1);
        assert!(
            imgs[0].description.len() < MAX_TEXT + 50,
            "{}",
            imgs[0].description.len()
        );
        assert!(imgs[0].description.ends_with("..."));
    }

    /// What the image records hold: what must have been paid for them.
    fn held(images: &[FitImage]) -> u64 {
        images
            .iter()
            .map(|i| {
                IMAGE_COST
                    + (i.name.capacity()
                        + i.kind.capacity()
                        + i.compression.capacity()
                        + i.description.capacity()) as u64
            })
            .sum()
    }

    /// A FIT of `n` images whose names and texts are `bytes` (and a
    /// number to tell them apart), with load and entry addresses.
    pub fn fit_of_texts(n: usize, bytes: &[u8]) -> Vec<u8> {
        let strings = b"description\0type\0arch\0os\0compression\0data\0load\0entry\0";
        let at = |k: &[u8]| strings.windows(k.len()).position(|w| w == k).unwrap() as u32;
        let mut st = Vec::new();
        begin(&mut st, b"");
        begin(&mut st, b"images");
        for i in 0..n {
            begin(&mut st, &[bytes, format!("{i}").as_bytes()].concat());
            for k in FIELDS {
                prop(&mut st, at(k.as_bytes()), bytes);
            }
            prop(&mut st, at(b"data"), b"xxxx");
            prop(&mut st, at(b"load"), &u32::MAX.to_be_bytes());
            prop(&mut st, at(b"entry"), &1u64.to_be_bytes());
            st.extend(END_NODE.to_be_bytes());
        }
        st.extend(END_NODE.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        blob(st, strings)
    }

    #[test]
    fn fit_texts_are_paid_for_as_they_are_kept() {
        // Bytes that are not UTF-8 take 4 bytes each once escaped; texts
        // of every kind, long and short, ASCII or not, cost what they hold.
        let samples: [&[u8]; 6] = [
            &[0xff; 300],
            &[0xff; 50],
            "žluťoučký kůň".as_bytes(),
            &[b'a'; 1000],
            b"back\\slash",
            &[0xe2, 0x82],
        ];
        for bytes in samples {
            let fit = fit_of_texts(100, bytes);
            let (mut paid, mut back) = (0, 0);
            let f = images(
                &fit,
                &mut |n| {
                    paid += n;
                    Ok(())
                },
                &mut |n| back += n,
            )
            .unwrap();
            assert_eq!(f.images.len(), 100);
            assert_eq!(paid - back, held(&f.images), "{bytes:?}");
            for i in &f.images {
                for t in [&i.name, &i.kind, &i.compression] {
                    assert!(t.len() <= MAX_TEXT);
                }
            }
        }
    }

    #[test]
    fn fit_texts_keep_every_byte_unambiguously() {
        assert_eq!(text(b"ab\xff\\c\0rest"), "ab\\xff\\\\c");
        assert_eq!(text(&[b'a', 0xff, 0xe2, 0x82]), "a\\xff\\xe2\\x82");
        assert_eq!(text("kůň".as_bytes()), "kůň");
        // cut on a whole piece, "..." included in the limit
        let t = text(&[0xff; 100]);
        assert!(t.len() <= MAX_TEXT && t.len() > MAX_TEXT - 4);
        assert!(t.ends_with("\\xff..."));
        assert_eq!(text(&[b'a'; MAX_TEXT]).len(), MAX_TEXT);
        assert!(!text(&[b'a'; MAX_TEXT]).ends_with("..."));
        assert_eq!(
            text(&[b'a'; MAX_TEXT + 1]),
            format!("{}...", "a".repeat(MAX_TEXT - 3))
        );
        for v in [0, 1, 15, 16, 255, 256, u32::MAX as u64, u64::MAX] {
            assert_eq!(hex_len(v), format!("{v:#x}").len());
        }
    }

    #[test]
    fn versions_are_checked() {
        let dt = small();
        let check = |version: u32, last_comp: u32| {
            let mut v = dt.clone();
            set(&mut v, 20, version);
            set(&mut v, 24, last_comp);
            parse(&v, &mut free, &mut nothing)
                .err()
                .map(|r| r.message)
                .unwrap_or_default()
        };
        assert_eq!(check(17, 16), "");
        assert_eq!(check(16, 16), "");
        assert_eq!(check(17, 17), "");
        // a later version still readable as 17
        assert_eq!(check(20, 17), "");
        assert!(check(17, 100).contains("readable only as version 100"));
        assert!(check(100, 100).contains("not readable as version 17"));
        assert!(check(15, 2).contains("before 16"));
        assert!(check(1, 1).contains("before 16"));
    }

    #[test]
    fn a_tree_cut_short_is_refused() {
        // free space after the blocks, cut off: every block is whole, but
        // the tree is not
        let mut dt = small();
        let whole = dt.len();
        dt.extend([0; 64]);
        let total = dt.len() as u32;
        set(&mut dt, 4, total);
        assert!(parse(&dt, &mut free, &mut nothing).is_ok());
        let cut = &dt[..whole];
        let why = parse(cut, &mut free, &mut nothing).err().unwrap().message;
        assert_eq!(
            why,
            format!(
                "cut short: the header says {} bytes, {whole} are there",
                whole + 64
            )
        );
    }
}
