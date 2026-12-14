//! Reading U-Boot FIT images (Flattened Image Tree) found by --unpack: a
//! device tree whose /images node holds the kernel, device trees and
//! ramdisks of a firmware, each with its type, compression and load
//! address. Image data is either inside the tree (`data`) or after it
//! (`data-offset`, `data-position`).

use std::collections::BTreeMap;

const MAGIC: u32 = 0xD00D_FEED;
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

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

type Prop = (String, usize, usize);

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

/// The images of the FIT at the start of `data`; Err when it is not a FIT
/// (a plain device tree has no /images node).
pub fn images(data: &[u8]) -> Result<Vec<FitImage>, String> {
    if be32(data, 0) != Some(MAGIC) {
        return Err("no device tree magic".into());
    }
    let total = be32(data, 4).ok_or("short header")? as usize;
    let off_struct = be32(data, 8).ok_or("short header")? as usize;
    let off_strings = be32(data, 12).ok_or("short header")? as usize;
    let strings = data
        .get(off_strings..)
        .ok_or("strings block out of range")?;

    // properties (name, value offset, value length) of each node under
    // /images, in order
    let mut nodes: BTreeMap<usize, (String, Vec<Prop>)> = BTreeMap::new();
    let mut path: Vec<String> = Vec::new();
    let mut pos = off_struct;
    let mut node_no = 0;
    loop {
        let token = be32(data, pos).ok_or("structure runs past the end")?;
        pos += 4;
        match token {
            BEGIN_NODE => {
                let rest = data.get(pos..).ok_or("structure runs past the end")?;
                let name = cstr(rest);
                pos = align4(pos + name.len() + 1);
                path.push(name.clone());
                if path.len() == 3 && path[1] == "images" {
                    node_no += 1;
                    nodes.insert(node_no, (name, Vec::new()));
                }
            }
            END_NODE => {
                path.pop().ok_or("unbalanced nodes")?;
            }
            PROP => {
                let len = be32(data, pos).ok_or("structure runs past the end")? as usize;
                let name_off = be32(data, pos + 4).ok_or("structure runs past the end")? as usize;
                let value_at = pos + 8;
                if value_at + len > data.len() {
                    return Err("property runs past the end".into());
                }
                pos = align4(value_at + len);
                if path.len() == 3 && path[1] == "images" {
                    let name = cstr(strings.get(name_off..).ok_or("bad property name")?);
                    if let Some((_, props)) = nodes.get_mut(&node_no) {
                        props.push((name, value_at, len));
                    }
                }
            }
            NOP => {}
            END => break,
            t => return Err(format!("unknown structure token {t}")),
        }
    }
    if node_no == 0 {
        return Err("a device tree, not a FIT image (no /images)".into());
    }

    let mut out = Vec::new();
    for (_, (name, props)) in nodes {
        let get = |key: &str| {
            props
                .iter()
                .find(|(n, _, _)| n == key)
                .map(|&(_, at, len)| &data[at..at + len])
        };
        let text = |key: &str| get(key).map(cstr).unwrap_or_default();
        let (offset, len) = if let Some((_, at, len)) = props.iter().find(|(n, _, _)| n == "data") {
            (*at as u64, *len as u64)
        } else {
            // external data, after the tree or at an absolute position
            let size = get("data-size").and_then(number);
            let start = get("data-offset")
                .and_then(number)
                .map(|o| align4(total) as u64 + o)
                .or_else(|| get("data-position").and_then(number));
            match (start, size) {
                (Some(s), Some(n)) => (s, n),
                _ => continue,
            }
        };
        if offset + len > data.len() as u64 {
            continue;
        }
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
            name,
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
    fn plain_device_tree_is_not_a_fit() {
        let mut fit = sample(b"K", b"R");
        // rename "images" so there is no /images node
        let at = fit.windows(6).position(|w| w == b"images").unwrap();
        fit[at] = b'x';
        assert!(images(&fit).is_err());
        assert!(images(b"not a tree").is_err());
    }
}
