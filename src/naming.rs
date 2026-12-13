//! Deterministic, collision-free names for the flat view.
//!
//! A basename that is unique in the whole tree is kept as is. Every file whose
//! basename occurs more than once gets a tag derived from its relative path:
//! `stem~1a2b3c4d.ext`. Given the same tree (sorted by relative path) the
//! result is always the same, so names can be quoted in reports.

use std::collections::{HashMap, HashSet};

const NAME_MAX: usize = 255;

/// Key used to decide whether two names collide.
pub fn fold(name: &[u8], fold_case: bool) -> Vec<u8> {
    if !fold_case {
        return name.to_vec();
    }
    match std::str::from_utf8(name) {
        Ok(s) => s.to_lowercase().into_bytes(),
        Err(_) => name.to_ascii_lowercase(),
    }
}

/// 64-bit FNV-1a, stable across platforms and versions.
pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn split_ext(name: &[u8]) -> (&[u8], &[u8]) {
    match name.iter().rposition(|&b| b == b'.') {
        // ".bashrc" has no extension; neither has "foo."
        Some(p) if p > 0 && p + 1 < name.len() && name.len() - p <= 16 => (&name[..p], &name[p..]),
        _ => (name, &[]),
    }
}

/// Cut to at most `max` bytes without splitting a UTF-8 character.
fn truncate(s: &[u8], max: usize) -> &[u8] {
    if s.len() <= max {
        return s;
    }
    if std::str::from_utf8(s).is_ok() {
        let mut end = max;
        while end > 0 && (s[end] & 0xC0) == 0x80 {
            end -= 1;
        }
        &s[..end]
    } else {
        &s[..max]
    }
}

fn tagged(base: &[u8], tag: &str) -> Vec<u8> {
    let (stem, ext) = split_ext(base);
    let room = NAME_MAX - 1 - tag.len() - ext.len();
    let mut out = truncate(stem, room).to_vec();
    out.push(b'~');
    out.extend_from_slice(tag.as_bytes());
    out.extend_from_slice(ext);
    out
}

/// `files` are (relative path, basename) pairs, already sorted by relative
/// path. Returns one name per input, unique under `fold`.
pub fn assign(files: &[(&[u8], &[u8])], fold_case: bool) -> Vec<Vec<u8>> {
    let mut count: HashMap<Vec<u8>, u32> = HashMap::new();
    for (_, base) in files {
        *count.entry(fold(base, fold_case)).or_default() += 1;
    }

    let mut used: HashSet<Vec<u8>> = HashSet::with_capacity(files.len());
    let mut out: Vec<Option<Vec<u8>>> = vec![None; files.len()];

    // Unique basenames first, so a generated name can never steal a real one.
    for (i, (_, base)) in files.iter().enumerate() {
        let key = fold(base, fold_case);
        if count[&key] == 1 {
            used.insert(key);
            out[i] = Some(base.to_vec());
        }
    }

    for (i, (rel, base)) in files.iter().enumerate() {
        if out[i].is_some() {
            continue;
        }
        let h = fnv1a64(rel);
        for attempt in 0u64.. {
            let tag = match attempt {
                0 => format!("{:08x}", h >> 32),
                1 => format!("{h:016x}"),
                n => format!("{h:016x}-{}", n - 1),
            };
            let cand = tagged(base, &tag);
            if used.insert(fold(&cand, fold_case)) {
                out[i] = Some(cand);
                break;
            }
        }
    }
    out.into_iter().map(Option::unwrap).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(rels: &[&str], fold_case: bool) -> Vec<String> {
        let pairs: Vec<(&[u8], &[u8])> = rels
            .iter()
            .map(|r| (r.as_bytes(), r.rsplit('/').next().unwrap().as_bytes()))
            .collect();
        assign(&pairs, fold_case)
            .into_iter()
            .map(|n| String::from_utf8(n).unwrap())
            .collect()
    }

    fn tag8(rel: &str) -> String {
        format!("{:08x}", fnv1a64(rel.as_bytes()) >> 32)
    }

    #[test]
    fn unique_names_are_kept() {
        assert_eq!(run(&["a/x.jpg", "b/y.jpg"], false), ["x.jpg", "y.jpg"]);
    }

    #[test]
    fn all_colliding_files_get_tagged() {
        let n = run(&["a/x.jpg", "b/x.jpg", "c.txt"], false);
        assert_eq!(n[0], format!("x~{}.jpg", tag8("a/x.jpg")));
        assert_eq!(n[1], format!("x~{}.jpg", tag8("b/x.jpg")));
        assert_eq!(n[2], "c.txt");
    }

    #[test]
    fn case_folding() {
        assert_eq!(run(&["a/X.jpg", "b/x.jpg"], false), ["X.jpg", "x.jpg"]);
        let n = run(&["a/X.jpg", "b/x.jpg"], true);
        assert!(n[0].starts_with("X~") && n[1].starts_with("x~"));
    }

    #[test]
    fn real_file_named_like_a_tag_wins() {
        let fake = format!("x~{}.jpg", tag8("a/x.jpg"));
        let rel = format!("z/{fake}");
        let n = run(&["a/x.jpg", "b/x.jpg", &rel], false);
        assert_eq!(n[2], fake);
        assert_eq!(n[0], format!("x~{:016x}.jpg", fnv1a64(b"a/x.jpg")));
        let mut all = n.clone();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn dotfiles_and_odd_extensions() {
        let n = run(&["a/.bashrc", "b/.bashrc", "a/foo.", "b/foo."], false);
        assert_eq!(n[0], format!(".bashrc~{}", tag8("a/.bashrc")));
        assert_eq!(n[2], format!("foo.~{}", tag8("a/foo.")));
    }

    #[test]
    fn long_names_stay_within_limit() {
        let long = "ž".repeat(125) + ".jpeg"; // exactly 255 bytes, must be cut when tagged
        let a = format!("a/{long}");
        let b = format!("b/{long}");
        for name in run(&[&a, &b], false) {
            assert!(name.len() <= NAME_MAX, "{}", name.len());
            assert!(name.ends_with(".jpeg"));
        }
    }

    #[test]
    fn deterministic() {
        let rels = ["a/x", "b/x", "c/x", "d/y"];
        assert_eq!(run(&rels, true), run(&rels, true));
    }
}
