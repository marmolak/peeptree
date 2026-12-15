//! Deterministic, collision-free names for the flat view.
//!
//! Depending on [`NameMode`], a file is named by its basename (kept when it is
//! unique in the tree), by its parent directory and basename, or by its whole
//! relative path. Whatever is still ambiguous gets a tag derived from the
//! relative path: `stem~1a2b3c4d.ext`. Given the same tree (sorted by relative
//! path) the result is always the same, so names can be quoted in reports.

use clap::ValueEnum;
use std::collections::{HashMap, HashSet};

/// The longest file name macOS and Linux take; FUSE refuses longer ones.
pub const NAME_MAX: usize = 255;
/// Joins directory names and the basename in `parent` and `path` names.
const SEP: &[u8] = b"__";

#[derive(Clone, Copy, PartialEq, Eq, Debug, ValueEnum)]
pub enum NameMode {
    /// colliding names get a hash of their path: large~1a2b3c4d.jpg
    Hash,
    /// colliding names get their parent directory: IMG_0001.JPG__large.jpg
    Parent,
    /// every file is named by its relative path: photos__1__IMG_0001.JPG__large.jpg
    Path,
}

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

/// `base.ext`, shortening `base` if needed so the name fits NAME_MAX.
pub fn with_ext(base: &[u8], ext: &str) -> Vec<u8> {
    let mut out = truncate(base, NAME_MAX - 1 - ext.len()).to_vec();
    out.push(b'.');
    out.extend_from_slice(ext.as_bytes());
    out
}

/// Cut from the left to at most `max` bytes without splitting a UTF-8 character.
fn truncate_left(s: &[u8], max: usize) -> &[u8] {
    if s.len() <= max {
        return s;
    }
    let mut start = s.len() - max;
    if std::str::from_utf8(s).is_ok() {
        while start < s.len() && (s[start] & 0xC0) == 0x80 {
            start += 1;
        }
    }
    &s[start..]
}

/// `prefix__base`, shortening the prefix from the left to fit NAME_MAX.
fn prefixed(prefix: &[u8], base: &[u8]) -> Vec<u8> {
    let room = NAME_MAX.saturating_sub(base.len() + SEP.len());
    if room == 0 || prefix.is_empty() {
        return base.to_vec();
    }
    let mut out = truncate_left(prefix, room).to_vec();
    out.extend_from_slice(SEP);
    out.extend_from_slice(base);
    out
}

/// Directory components of a relative path (everything but the basename).
fn dirs(rel: &[u8]) -> Vec<&[u8]> {
    let mut parts: Vec<&[u8]> = rel
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty())
        .collect();
    parts.pop();
    parts
}

/// A way to name a file from its relative path and basename.
pub type Candidate = fn(&[u8], &[u8]) -> Option<Vec<u8>>;

/// The levels names are tried at, in order, each with whether only files
/// with their real basename take part (see `assign`). Shared with the
/// SQLite store, which must name files exactly the same way.
pub fn passes(mode: NameMode, any_generated: bool) -> Vec<(Candidate, bool)> {
    let levels: &[Candidate] = match mode {
        NameMode::Hash => &[by_basename],
        NameMode::Parent => &[by_basename, by_parent],
        NameMode::Path => &[by_path],
    };
    let mut passes: Vec<(Candidate, bool)> = Vec::new();
    if mode != NameMode::Path && any_generated {
        passes.push((by_basename, true));
    }
    passes.extend(levels.iter().map(|&level| (level, false)));
    passes
}

/// Names for a file no level could name, in the order they are tried:
/// `best` with a tag from the hash of its relative path.
pub fn tag_attempts<'a>(rel: &[u8], best: &'a [u8]) -> impl Iterator<Item = Vec<u8>> + 'a {
    let h = fnv1a64(rel);
    (0u64..).map(move |attempt| {
        let tag = match attempt {
            0 => format!("{:08x}", h >> 32),
            1 => format!("{h:016x}"),
            n => format!("{h:016x}-{}", n - 1),
        };
        tagged(best, &tag)
    })
}

fn by_basename(_rel: &[u8], base: &[u8]) -> Option<Vec<u8>> {
    Some(base.to_vec())
}

fn by_parent(rel: &[u8], base: &[u8]) -> Option<Vec<u8>> {
    dirs(rel).last().map(|parent| prefixed(parent, base))
}

fn by_path(rel: &[u8], base: &[u8]) -> Option<Vec<u8>> {
    Some(prefixed(&dirs(rel).join(SEP), base))
}

/// `name` if it is at most `max` bytes long, else its start, `~`, a hash of
/// the whole name and its extension: `very_long_na~1a2b3c4d.bin`. Names
/// that differ only after the cut still differ.
pub fn fit(name: &[u8], max: usize) -> Vec<u8> {
    if name.len() <= max {
        return name.to_vec();
    }
    let tag = format!("{:08x}", fnv1a64(name) >> 32);
    let (stem, ext) = split_ext(name);
    let room = max.saturating_sub(1 + tag.len() + ext.len());
    let mut out = truncate(stem, room).to_vec();
    out.push(b'~');
    out.extend_from_slice(tag.as_bytes());
    out.extend_from_slice(ext);
    out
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
/// path. `generated[i]` marks a basename that is not the file's real one
/// (--add-ext); it may be shorter than `files`. Returns one name per input,
/// unique under `fold`.
///
/// Candidates are tried level by level (e.g. basename, then parent__basename);
/// a file takes the first candidate that no other file shares and that is not
/// taken yet. Names fixed at an earlier level are reserved first, so a later,
/// generated name can never steal a real file's name. Real basenames go
/// before generated ones for the same reason.
pub fn assign(
    files: &[(&[u8], &[u8])],
    generated: &[bool],
    fold_case: bool,
    mode: NameMode,
) -> Vec<Vec<u8>> {
    let is_generated = |i: usize| generated.get(i).copied().unwrap_or(false);
    let passes = passes(mode, generated.iter().any(|&g| g));
    let n = files.len();
    let mut out: Vec<Option<Vec<u8>>> = vec![None; n];
    let mut used: HashSet<Vec<u8>> = HashSet::with_capacity(n);
    // The most specific candidate seen, which gets the hash tag at the end.
    let mut best: Vec<Vec<u8>> = files.iter().map(|(_, base)| base.to_vec()).collect();

    for (level, real_only) in passes {
        let cands: Vec<Option<Vec<u8>>> = (0..n)
            .map(|i| match out[i] {
                None if !(real_only && is_generated(i)) => level(files[i].0, files[i].1),
                _ => None,
            })
            .collect();
        let mut count: HashMap<Vec<u8>, u32> = HashMap::new();
        for c in cands.iter().flatten() {
            *count.entry(fold(c, fold_case)).or_default() += 1;
        }
        for (i, cand) in cands.into_iter().enumerate() {
            let Some(cand) = cand else { continue };
            let key = fold(&cand, fold_case);
            if count[&key] == 1 && !used.contains(&key) {
                used.insert(key);
                out[i] = Some(cand);
            } else {
                best[i] = cand;
            }
        }
    }

    for (i, (rel, _)) in files.iter().enumerate() {
        if out[i].is_some() {
            continue;
        }
        for cand in tag_attempts(rel, &best[i]) {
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
        run_mode(rels, fold_case, NameMode::Hash)
    }

    fn run_mode(rels: &[&str], fold_case: bool, mode: NameMode) -> Vec<String> {
        let pairs: Vec<(&[u8], &[u8])> = rels
            .iter()
            .map(|r| (r.as_bytes(), r.rsplit('/').next().unwrap().as_bytes()))
            .collect();
        assign(&pairs, &[], fold_case, mode)
            .into_iter()
            .map(|n| String::from_utf8(n).unwrap())
            .collect()
    }

    fn tag8(rel: &str) -> String {
        format!("{:08x}", fnv1a64(rel.as_bytes()) >> 32)
    }

    #[test]
    fn generated_names_yield_to_real_ones() {
        // a/x.screen and b/x.screen are PNGs shown as x.screen.png; c holds a
        // real x.screen.png, which keeps its name.
        let files: Vec<(&[u8], &[u8])> = vec![
            (b"a/x.screen", b"x.screen.png"),
            (b"b/x.screen", b"x.screen.png"),
            (b"c/x.screen.png", b"x.screen.png"),
        ];
        let names = assign(&files, &[true, true, false], false, NameMode::Parent);
        assert_eq!(
            names,
            [&b"a__x.screen.png"[..], b"b__x.screen.png", b"x.screen.png"]
        );
        // a single generated name still gets the plain basename
        let names = assign(&files[..1], &[true], false, NameMode::Parent);
        assert_eq!(names, [b"x.screen.png"]);
    }

    #[test]
    fn with_ext_fits_name_max() {
        assert_eq!(with_ext(b"a.screen", "png"), b"a.screen.png");
        let long = "\u{17e}".repeat(127); // 254 bytes
        let n = with_ext(long.as_bytes(), "png");
        assert!(n.len() <= NAME_MAX);
        assert!(std::str::from_utf8(&n).is_ok());
        assert!(n.ends_with(b".png"));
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
    fn parent_mode() {
        let rels = [
            "photos/1/IMG_0001.JPG/large.jpg",
            "photos/1/IMG_0002.JPG/large.jpg",
            "photos/0.jpg",
            "photos/x/0.jpg",
        ];
        assert_eq!(
            run_mode(&rels, true, NameMode::Parent),
            [
                "IMG_0001.JPG__large.jpg",
                "IMG_0002.JPG__large.jpg",
                "photos__0.jpg",
                "x__0.jpg"
            ]
        );
    }

    #[test]
    fn parent_mode_still_ambiguous_gets_hash() {
        let rels = ["a/1/large.jpg", "b/1/large.jpg"];
        let n = run_mode(&rels, false, NameMode::Parent);
        assert_eq!(n[0], format!("1__large~{}.jpg", tag8("a/1/large.jpg")));
        assert_eq!(n[1], format!("1__large~{}.jpg", tag8("b/1/large.jpg")));
    }

    #[test]
    fn parent_mode_does_not_steal_real_names() {
        // a real file is literally called "a__x.jpg"
        let n = run_mode(
            &["a/x.jpg", "b/x.jpg", "c/a__x.jpg"],
            false,
            NameMode::Parent,
        );
        assert_eq!(n[2], "a__x.jpg");
        assert_eq!(n[1], "b__x.jpg");
        assert_eq!(n[0], format!("a__x~{}.jpg", tag8("a/x.jpg")));
    }

    #[test]
    fn path_mode() {
        assert_eq!(
            run_mode(&["a/b/c.jpg", "d.jpg"], false, NameMode::Path),
            ["a__b__c.jpg", "d.jpg"]
        );
    }

    #[test]
    fn long_prefix_is_cut_from_the_left() {
        let deep = format!("{}/{}/x.jpg", "p".repeat(200), "q".repeat(100));
        let name = &run_mode(&[&deep], false, NameMode::Path)[0];
        assert_eq!(name.len(), NAME_MAX);
        assert!(name.ends_with(&format!("{}__x.jpg", "q".repeat(100))));
    }

    #[test]
    fn deterministic() {
        let rels = ["a/x", "b/x", "c/x", "d/y"];
        assert_eq!(run(&rels, true), run(&rels, true));
    }

    #[test]
    fn long_names_fit_and_stay_apart() {
        let a = [b"x".repeat(400), b".bin".to_vec()].concat();
        let b = [b"x".repeat(401), b".bin".to_vec()].concat();
        let (fa, fb) = (fit(&a, NAME_MAX), fit(&b, NAME_MAX));
        assert!(fa.len() <= NAME_MAX && fb.len() <= NAME_MAX);
        assert_ne!(fa, fb);
        assert!(fa.ends_with(b".bin"));
        assert_eq!(fit(b"short.txt", NAME_MAX), b"short.txt");
        let z = "\u{17e}".repeat(200);
        let fz = fit(z.as_bytes(), 100);
        assert!(fz.len() <= 100 && std::str::from_utf8(&fz).is_ok());
    }
}
