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
/// Memory a FIT image record takes besides its texts.
const IMAGE_COST: u64 = 128;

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

/// A text property, cut to [`MAX_TEXT`] bytes.
fn text(b: &[u8]) -> String {
    let b = until_nul(b);
    let mut s = String::from_utf8_lossy(&b[..b.len().min(MAX_TEXT)]).into_owned();
    if b.len() > MAX_TEXT {
        s.push_str("...");
    }
    s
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
/// the vector grows.
fn room<T>(v: &mut Vec<T>, take: &mut dyn FnMut(u64) -> Result<(), String>) -> Result<(), Refused> {
    if v.len() == v.capacity() {
        let more = v.capacity().max(64);
        take((more * std::mem::size_of::<T>()) as u64).map_err(|why| Refused {
            message: format!("the nodes and properties of the device tree: {why}"),
            limit: true,
        })?;
        v.reserve_exact(more);
    }
    Ok(())
}

/// The device tree at the start of `data`; the memory its nodes and
/// properties take is paid for with `take`.
fn parse<'a>(
    data: &'a [u8],
    take: &mut dyn FnMut(u64) -> Result<(), String>,
) -> Result<Fdt<'a>, Refused> {
    if be32(data, 0) != Some(MAGIC) {
        return Err("no device tree magic".into());
    }
    let short = || Refused::from("short header");
    let total = be32(data, 4).ok_or_else(short)? as usize;
    let off_struct = be32(data, 8).ok_or_else(short)? as usize;
    let off_strings = be32(data, 12).ok_or_else(short)? as usize;
    let version = be32(data, 20).unwrap_or(0);
    // Read only what the header says the tree takes (all there is when the
    // data is cut short); property values are ranges of this.
    let data = &data[..total.min(data.len())];
    // The strings block's size is in the header since version 3: it must
    // fit, never stretched to the end of the data (older versions have
    // none, and their block ends with the tree).
    let strings_end = match be32(data, 32).filter(|_| version >= 3) {
        Some(n) => off_strings
            .checked_add(n as usize)
            .filter(|&end| end <= data.len())
            .ok_or("strings block out of range")?,
        None => data.len(),
    };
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
                room(&mut nodes, take)?;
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
                room(&mut props, take)?;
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
    Ok(Fdt {
        data,
        strings,
        nodes,
        props,
        total,
    })
}

/// The images of a FIT, and the size of its tree.
pub struct Fit {
    pub images: Vec<FitImage>,
    pub total: u64,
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
/// for with `take` before it is made.
pub fn images(
    data: &[u8],
    take: &mut dyn FnMut(u64) -> Result<(), String>,
) -> Result<Fit, Refused> {
    let fdt = parse(data, take)?;
    let images = fdt
        .child(0, "images")
        .filter(|&n| fdt.children(n).next().is_some())
        .ok_or("a device tree, not a FIT image (no /images)")?;
    let mut out = Vec::new();
    for node in fdt.children(images) {
        let get = |key: &str| fdt.prop(node, key);
        let field = |key: &str| get(key).map(text).unwrap_or_default();
        let (offset, len) = match fdt.props(node).iter().find(|p| fdt.prop_name(p) == b"data") {
            Some(p) => (p.at as u64, p.len as u64),
            None => {
                // external data, after the tree or at an absolute position
                let size = get("data-size").and_then(number);
                let start = match get("data-offset").and_then(number) {
                    Some(o) => (align4(fdt.total) as u64).checked_add(o),
                    None => get("data-position").and_then(number),
                };
                match (start, size) {
                    (Some(s), Some(n)) => (s, n),
                    _ => continue,
                }
            }
        };
        // the sizes come from the data: they may be anything
        match offset.checked_add(len) {
            Some(end) if end <= data.len() as u64 => {}
            _ => continue,
        }
        let name = text(fdt.name(node));
        // the texts below take at most this much
        let cost = IMAGE_COST + 9 * (MAX_TEXT as u64 + 16);
        if let Err(why) = take(cost) {
            return Err(Refused {
                message: format!("the images of the FIT: {why}"),
                limit: true,
            });
        }
        let mut description = format!("FIT image \"{name}\"");
        let desc = field("description");
        if !desc.is_empty() {
            description.push_str(&format!(": {desc}"));
        }
        for key in ["type", "arch", "os", "compression"] {
            let v = field(key);
            if !v.is_empty() {
                description.push_str(&format!("; {key} {v}"));
            }
        }
        for key in ["load", "entry"] {
            if let Some(v) = get(key).and_then(number) {
                description.push_str(&format!("; {key} {v:#x}"));
            }
        }
        out.push(FitImage {
            name,
            offset,
            len,
            compression: field("compression"),
            kind: field("type"),
            description,
        });
    }
    Ok(Fit {
        images: out,
        total: fdt.total as u64,
    })
}

/// Device tree source text, and why it was cut short if it was.
pub struct Dts {
    pub text: String,
    pub cut: Option<String>,
    /// Names with bytes the DTS syntax does not allow, written escaped.
    pub escaped: usize,
}

/// Text written as it is paid for: `take` is asked for each piece of
/// [`DTS_CHUNK`] bytes, and no more than `max` bytes are written. When it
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
        let need = self.text.len() + s.len();
        if need > self.max {
            self.cut = Some(format!(
                "the text would be larger than --unpack-max-mib ({} MiB)",
                self.max >> 20
            ));
            return Err(fmt::Error);
        }
        while need > self.paid {
            if let Err(why) = (self.take)(DTS_CHUNK as u64) {
                self.cut = Some(why);
                return Err(fmt::Error);
            }
            self.paid += DTS_CHUNK;
        }
        self.text.push_str(s);
        Ok(())
    }
}

/// The device tree at the start of `data` as source text, in the form of
/// `dtc -I dtb -O dts`: strings as strings, whole 32-bit words as cells,
/// anything else as bytes. Phandle references are shown as numbers. The
/// text is paid for with `take` as it is written, and at most `max` bytes
/// long; text cut short by either ends with a comment saying so.
pub fn to_dts(
    data: &[u8],
    mut take: impl FnMut(u64) -> Result<(), String>,
    max: usize,
) -> Result<Dts, Refused> {
    let fdt = parse(data, &mut take)?;
    let mut out = Paid {
        text: String::new(),
        paid: 0,
        max,
        take,
        cut: None,
    };
    let mut escaped = 0;
    let _ = write_dts(&mut out, &fdt, &mut escaped);
    let mut text = out.text;
    if let Some(why) = &out.cut {
        text.push_str(&format!("\n/* cut here: {why} */\n"));
    }
    Ok(Dts {
        text,
        cut: out.cut,
        escaped,
    })
}

/// Characters of node names (with `@` before the unit address) and of
/// property names, as the Devicetree Specification allows them.
fn node_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b",._+-@".contains(&b)
}

fn prop_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b",._+?#-".contains(&b)
}

/// Write a name from the tree; bytes the syntax does not allow (a newline,
/// `{`, `;`, ...) are written as `\xNN`, so that the text always shows the
/// tree's real structure. Counts the names that needed it.
fn write_name(
    out: &mut impl Write,
    name: &[u8],
    allowed: fn(u8) -> bool,
    escaped: &mut usize,
) -> fmt::Result {
    if !name.is_empty() && name.iter().all(|&b| allowed(b)) {
        // all ASCII
        return out.write_str(std::str::from_utf8(name).unwrap_or_default());
    }
    *escaped += 1;
    for &b in name {
        if allowed(b) {
            out.write_char(b as char)?;
        } else {
            write!(out, "\\x{b:02x}")?;
        }
    }
    Ok(())
}

fn write_dts(out: &mut impl Write, fdt: &Fdt, escaped: &mut usize) -> fmt::Result {
    out.write_str("/dts-v1/;\n")?;
    // memory reservations: pairs of address and size, ended by zeros
    if let Some(mut at) = be32(fdt.data, 16).map(|o| o as usize) {
        out.write_str("\n")?;
        while let (Some(a), Some(b)) = (fdt.data.get(at..at + 8), fdt.data.get(at + 8..at + 16)) {
            let (addr, size) = (number(a).unwrap_or(0), number(b).unwrap_or(0));
            if addr == 0 && size == 0 {
                break;
            }
            writeln!(out, "/memreserve/ {addr:#x} {size:#x};")?;
            at += 16;
        }
    }
    write_node(out, fdt, 0, 0, escaped)
}

fn write_node(
    out: &mut impl Write,
    fdt: &Fdt,
    n: usize,
    depth: usize,
    escaped: &mut usize,
) -> fmt::Result {
    let indent = || "\t".repeat(depth);
    if depth == 0 {
        out.write_str("/ {\n")?;
    } else {
        out.write_str(&indent())?;
        write_name(out, fdt.name(n), node_char, escaped)?;
        out.write_str(" {\n")?;
    }
    let props = fdt.props(n);
    for p in props {
        let value = &fdt.data[p.at..p.at + p.len];
        write!(out, "{}\t", indent())?;
        write_name(out, fdt.prop_name(p), prop_char, escaped)?;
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
        write_node(out, fdt, child, depth + 1, escaped)?;
    }
    writeln!(out, "{}}};", indent())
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
        let f = images(&fit, &mut free).unwrap();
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
        let dts = to_dts(&fit, free, 1 << 20).unwrap();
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
        assert!(images(&fit, &mut free).is_err());
        assert!(images(b"not a tree", &mut free).is_err());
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
        assert!(images(&fit, &mut free).unwrap().images.is_empty());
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
        let e = to_dts(&dt, free, 1 << 30).err().unwrap();
        assert!(e.message.contains("deeper"), "{}", e.message);
        assert!(images(&dt, &mut free).is_err());
    }

    fn free(_: u64) -> Result<(), String> {
        Ok(())
    }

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
        let r = parse(&blob(st.clone(), &strings), &mut free).err().unwrap();
        assert!(r.message.contains("longer than 256"), "{}", r.message);
        // names up to 256 bytes are fine, and not copied
        let mut strings = vec![b'x'; 256];
        strings.push(0);
        let dt = blob(st.clone(), &strings);
        let fdt = parse(&dt, &mut free).ok().unwrap();
        assert_eq!(fdt.props.len(), 2000);
        assert_eq!(fdt.prop_name(&fdt.props[0]).len(), 256);
        // a name without its NUL in the block
        let r = parse(&blob(st, b"name"), &mut free).err().unwrap();
        assert!(r.message.contains("not NUL-terminated"), "{}", r.message);
    }

    #[test]
    fn a_bad_strings_block_size_is_refused() {
        let mut st = Vec::new();
        begin(&mut st, b"");
        prop(&mut st, 0, b"");
        st.extend(END_NODE.to_be_bytes());
        let mut dt = blob(st, b"p\0");
        assert!(parse(&dt, &mut free).is_ok());
        // size_dt_strings past the end: refused, not stretched to the end
        dt[32..36].copy_from_slice(&1000u32.to_be_bytes());
        assert_eq!(
            parse(&dt, &mut free).err().unwrap().message,
            "strings block out of range"
        );
    }

    #[test]
    fn names_dts_cannot_hold_are_escaped() {
        let mut st = Vec::new();
        begin(&mut st, b"");
        begin(&mut st, b"evil\n};\n/ {");
        prop(&mut st, 0, b"\0\0\0\x01");
        st.extend(END_NODE.to_be_bytes());
        st.extend(END_NODE.to_be_bytes());
        let dt = blob(st, b"a=b;\0");
        let dts = to_dts(&dt, free, 1 << 20).unwrap();
        assert_eq!(dts.escaped, 2);
        assert!(
            dts.text
                .contains("\tevil\\x0a\\x7d\\x3b\\x0a\\x2f\\x20\\x7b {\n"),
            "{}",
            dts.text
        );
        assert!(
            dts.text.contains("\t\ta\\x3db\\x3b = <0x1>;"),
            "{}",
            dts.text
        );
        // real names are written as they are
        let fit = sample(b"K", b"R");
        assert_eq!(to_dts(&fit, free, 1 << 20).unwrap().escaped, 0);
    }

    #[test]
    fn fit_images_are_paid_for() {
        let fit = sample(b"K", b"R");
        let mut paid = 0;
        let f = images(&fit, &mut |n| {
            paid += n;
            Ok(())
        })
        .unwrap();
        assert_eq!(f.images.len(), 2);
        assert!(paid >= 2 * IMAGE_COST);
        let r = images(&fit, &mut |_| Err("used up".into())).err().unwrap();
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
        let r = parse(&blob(st, b"p\0"), &mut free).err().unwrap();
        assert!(r.limit && r.message.contains("nodes"), "{}", r.message);

        let mut st = Vec::new();
        begin(&mut st, b"");
        for _ in 0..=MAX_PROPS {
            prop(&mut st, 0, b"");
        }
        st.extend(END_NODE.to_be_bytes());
        let r = parse(&blob(st, b"p\0"), &mut free).err().unwrap();
        assert!(r.limit && r.message.contains("properties"), "{}", r.message);
    }

    #[test]
    fn the_structure_block_ends_where_the_header_says() {
        let mut st = Vec::new();
        begin(&mut st, b"");
        prop(&mut st, 0, b"\0\0\0\x01");
        st.extend(END_NODE.to_be_bytes());
        let good = blob(st, b"p\0");
        assert!(parse(&good, &mut free).is_ok());
        // size_dt_struct one word short: END lies outside the block
        let mut short = good.clone();
        let n = u32::from_be_bytes(short[36..40].try_into().unwrap());
        short[36..40].copy_from_slice(&(n - 4).to_be_bytes());
        assert!(parse(&short, &mut free).is_err());
        // a block said to reach past the tree
        let mut long = good.clone();
        long[36..40].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            parse(&long, &mut free).err().unwrap().message,
            "structure block out of range"
        );
    }

    #[test]
    fn dts_is_paid_for_and_cut_when_the_budget_ends() {
        let mut st = Vec::new();
        begin(&mut st, b"");
        prop(&mut st, 0, &[1u8; 300_001]);
        st.extend(END_NODE.to_be_bytes());
        let dt = blob(st, b"blob\0");
        let mut paid = 0;
        let dts = to_dts(
            &dt,
            |n| {
                paid += n;
                Ok(())
            },
            1 << 30,
        )
        .unwrap();
        // 3 characters a byte, paid in whole pieces
        assert!(dts.cut.is_none());
        assert!(paid as usize >= dts.text.len() && dts.text.len() > 900_000);
        assert!((paid as usize) < dts.text.len() + DTS_CHUNK);
        let mut left = 2 * DTS_CHUNK as u64;
        let dts = to_dts(
            &dt,
            |n| {
                left = left.checked_sub(n).ok_or("used up")?;
                Ok(())
            },
            1 << 30,
        )
        .unwrap();
        assert_eq!(dts.cut.as_deref(), Some("used up"));
        assert!(dts.text.len() <= 2 * DTS_CHUNK + 100);
        assert!(dts.text.ends_with("/* cut here: used up */\n"));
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
        let imgs = images(&fit, &mut free).unwrap().images;
        assert_eq!(imgs.len(), 1);
        assert!(
            imgs[0].description.len() < MAX_TEXT + 50,
            "{}",
            imgs[0].description.len()
        );
        assert!(imgs[0].description.ends_with("..."));
    }
}
