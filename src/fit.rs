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

/// Nodes nested deeper than this are refused: real device trees stay well
/// below ten levels, and a hostile one must not exhaust the stack (the tree
/// is written out, and freed, recursively).
const MAX_NODE_DEPTH: usize = 64;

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

/// A node of a device tree; property values are ranges of the blob.
struct Node {
    name: String,
    props: Vec<(String, usize, usize)>,
    children: Vec<Node>,
}

impl Node {
    fn prop<'a>(&self, data: &'a [u8], key: &str) -> Option<&'a [u8]> {
        self.props
            .iter()
            .find(|(n, _, _)| n == key)
            .map(|&(_, at, len)| &data[at..at + len])
    }

    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
}

fn be32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// A property value as a number (32 or 64 bit), e.g. load addresses.
fn number(v: &[u8]) -> Option<u64> {
    match v.len() {
        4 => Some(u32::from_be_bytes(v.try_into().ok()?) as u64),
        8 => Some(u64::from_be_bytes(v.try_into().ok()?)),
        _ => None,
    }
}

/// The device tree at the start of `data`: its root node and total size.
fn parse(data: &[u8]) -> Result<(Node, usize), String> {
    if be32(data, 0) != Some(MAGIC) {
        return Err("no device tree magic".into());
    }
    let short = || "short header".to_string();
    let total = be32(data, 4).ok_or_else(short)? as usize;
    let off_struct = be32(data, 8).ok_or_else(short)? as usize;
    let off_strings = be32(data, 12).ok_or_else(short)? as usize;
    // Read only what the header says the tree takes (all there is when the
    // data is cut short); property values are ranges of this.
    let data = &data[..total.min(data.len())];
    // the strings block's size is in the header since version 3
    let strings_end = be32(data, 32)
        .filter(|_| be32(data, 20).is_some_and(|v| v >= 3))
        .and_then(|n| off_strings.checked_add(n as usize))
        .filter(|&end| end <= data.len())
        .unwrap_or(data.len());
    let strings = data
        .get(off_strings..strings_end)
        .ok_or("strings block out of range")?;
    let past_end = || "structure runs past the end".to_string();

    let mut stack: Vec<Node> = Vec::new();
    let mut root = None;
    let mut pos = off_struct;
    loop {
        let token = be32(data, pos).ok_or_else(past_end)?;
        pos += 4;
        match token {
            BEGIN_NODE => {
                if stack.len() >= MAX_NODE_DEPTH {
                    return Err(format!("nodes nested deeper than {MAX_NODE_DEPTH} levels"));
                }
                let name = cstr(data.get(pos..).ok_or_else(past_end)?);
                pos = align4(pos + name.len() + 1);
                stack.push(Node {
                    name,
                    props: Vec::new(),
                    children: Vec::new(),
                });
            }
            END_NODE => {
                let node = stack.pop().ok_or("unbalanced nodes")?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => root = Some(node),
                }
            }
            PROP => {
                let len = be32(data, pos).ok_or_else(past_end)? as usize;
                let name_off = be32(data, pos + 4).ok_or_else(past_end)? as usize;
                let at = pos + 8;
                if at + len > data.len() {
                    return Err("property runs past the end".into());
                }
                pos = align4(at + len);
                let name = cstr(strings.get(name_off..).ok_or("bad property name")?);
                stack
                    .last_mut()
                    .ok_or("property outside a node")?
                    .props
                    .push((name, at, len));
            }
            NOP => {}
            END => break,
            t => return Err(format!("unknown structure token {t}")),
        }
    }
    Ok((root.ok_or("no root node")?, total))
}

/// The images of the FIT at the start of `data`; Err when it is not a FIT
/// (a plain device tree has no /images node).
pub fn images(data: &[u8]) -> Result<Vec<FitImage>, String> {
    let (root, total) = parse(data)?;
    let images = root
        .child("images")
        .filter(|n| !n.children.is_empty())
        .ok_or("a device tree, not a FIT image (no /images)")?;
    let mut out = Vec::new();
    for node in &images.children {
        let get = |key: &str| node.prop(data, key);
        let text = |key: &str| get(key).map(cstr).unwrap_or_default();
        let (offset, len) = match node.props.iter().find(|(n, _, _)| n == "data") {
            Some(&(_, at, len)) => (at as u64, len as u64),
            None => {
                // external data, after the tree or at an absolute position
                let size = get("data-size").and_then(number);
                let start = match get("data-offset").and_then(number) {
                    Some(o) => (align4(total) as u64).checked_add(o),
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
        let name = &node.name;
        let mut description = format!("FIT image \"{name}\"");
        let desc = text("description");
        if !desc.is_empty() {
            description.push_str(&format!(": {desc}"));
        }
        for key in ["type", "arch", "os", "compression"] {
            let v = text(key);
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
            name: name.clone(),
            offset,
            len,
            compression: text("compression"),
            kind: text("type"),
            description,
        });
    }
    Ok(out)
}

/// Where the FIT at the start of `data` ends, external data included.
pub fn extent(data: &[u8]) -> Option<u64> {
    let total = be32(data, 4)? as u64;
    let images = images(data).ok()?;
    Some(
        images
            .iter()
            .map(|i| i.offset + i.len)
            .max()
            .unwrap_or(total)
            .max(total),
    )
}

/// The device tree at the start of `data` as source text, in the form of
/// `dtc -I dtb -O dts`: strings as strings, whole 32-bit words as cells,
/// anything else as bytes. Phandle references are shown as numbers.
pub fn to_dts(data: &[u8]) -> Result<String, String> {
    let (root, _) = parse(data)?;
    let mut out = String::from("/dts-v1/;\n");
    // memory reservations: pairs of address and size, ended by zeros
    if let Some(mut at) = be32(data, 16).map(|o| o as usize) {
        out.push('\n');
        while let (Some(a), Some(b)) = (data.get(at..at + 8), data.get(at + 8..at + 16)) {
            let (addr, size) = (number(a).unwrap_or(0), number(b).unwrap_or(0));
            if addr == 0 && size == 0 {
                break;
            }
            out.push_str(&format!("/memreserve/ {addr:#x} {size:#x};\n"));
            at += 16;
        }
    }
    write_node(&mut out, data, &root, 0);
    Ok(out)
}

fn write_node(out: &mut String, data: &[u8], node: &Node, depth: usize) {
    let indent = "\t".repeat(depth);
    let name = if depth == 0 { "/" } else { node.name.as_str() };
    out.push_str(&format!("{indent}{name} {{\n"));
    for (key, at, len) in &node.props {
        let value = &data[*at..at + len];
        out.push_str(&format!("{indent}\t{key}"));
        if !value.is_empty() {
            out.push_str(" = ");
            out.push_str(&format_value(value));
        }
        out.push_str(";\n");
    }
    for (i, child) in node.children.iter().enumerate() {
        if i > 0 || !node.props.is_empty() {
            out.push('\n');
        }
        write_node(out, data, child, depth + 1);
    }
    out.push_str(&format!("{indent}}};\n"));
}

/// How dtc shows a property value.
fn format_value(v: &[u8]) -> String {
    // one or more NUL-terminated printable strings
    let strings = v.last() == Some(&0)
        && v[..v.len() - 1]
            .split(|&b| b == 0)
            .all(|s| !s.is_empty() && s.iter().all(|&b| (0x20..0x7f).contains(&b)));
    if strings {
        return v[..v.len() - 1]
            .split(|&b| b == 0)
            .map(|s| {
                let s = String::from_utf8_lossy(s)
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"");
                format!("\"{s}\"")
            })
            .collect::<Vec<_>>()
            .join(", ");
    }
    if v.len().is_multiple_of(4) {
        let cells: Vec<String> = v
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| format!("{:#x}", u32::from_be_bytes(*c)))
            .collect();
        return format!("<{}>", cells.join(" "));
    }
    let bytes: Vec<String> = v.iter().map(|b| format!("{b:02x}")).collect();
    format!("[{}]", bytes.join(" "))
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
        let imgs = images(&fit).unwrap();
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
        assert_eq!(extent(&fit), Some(fit.len() as u64));
    }

    #[test]
    fn dts_text() {
        let fit = sample(b"KERNELDATA", b"RAMDISK");
        let dts = to_dts(&fit).unwrap();
        assert!(dts.starts_with("/dts-v1/;\n"), "{dts}");
        assert!(dts.contains("/ {\n\tdescription = \"test FIT\";"), "{dts}");
        assert!(dts.contains("\t\tkernel-1 {\n"), "{dts}");
        assert!(dts.contains("load = <0x80008000>;"), "{dts}");
        // not NUL-terminated, 10 bytes: shown as bytes
        assert!(
            dts.contains("data = [4b 45 52 4e 45 4c 44 41 54 41];"),
            "{dts}"
        );
        assert_eq!(format_value(b"a\0bc\0"), "\"a\", \"bc\"");
        assert_eq!(format_value(&[0, 0, 0, 1, 0, 0, 0, 2]), "<0x1 0x2>");
        assert_eq!(format_value(&[1, 2, 3]), "[01 02 03]");
        assert_eq!(format_value(b"say \"hi\"\0"), "\"say \\\"hi\\\"\"");
    }

    #[test]
    fn plain_device_tree_is_not_a_fit() {
        let mut fit = sample(b"K", b"R");
        // rename "images" so there is no /images node
        let at = fit.windows(6).position(|w| w == b"images").unwrap();
        fit[at] = b'x';
        assert!(images(&fit).is_err());
        assert!(images(b"not a tree").is_err());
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
        assert!(images(&fit).unwrap().is_empty());
        assert!(extent(&fit).is_some());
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
        let e = to_dts(&dt).err().unwrap();
        assert!(e.contains("deeper"), "{e}");
        assert!(images(&dt).is_err());
    }
}
