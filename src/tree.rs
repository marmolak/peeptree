//! What the mount shows: the flat root with every selected file and, with
//! --unpack, a virtual `<name>.unpacked` directory next to each file that has
//! embedded parts. Nodes are never removed; a node's index + 1 is its inode.

use crate::naming::{self, fold};
use crate::walk::Found;
use std::collections::HashMap;
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;

/// Index of the root directory.
pub const ROOT: usize = 0;

pub enum Kind {
    Dir {
        /// In the order they were added.
        children: Vec<usize>,
        /// Folded name -> child.
        index: HashMap<Vec<u8>, usize>,
        /// The file this directory unpacks (None for the root), or the
        /// SquashFS image it belongs to.
        of: Option<usize>,
        /// Owner, mode and time from an image or archive.
        meta: Option<FsMeta>,
    },
    /// A regular file from the source.
    File(Found),
    /// `len` bytes at `offset` of another node's data, found by binwalk.
    Slice {
        container: usize,
        offset: u64,
        len: u64,
        /// binwalk's description of what was found.
        description: String,
    },
    /// The decompressed data of node `container` (a slice), held in memory.
    Blob {
        container: usize,
        data: Vec<u8>,
        /// How it was decompressed, and whether completely.
        description: String,
    },
    /// A short text made by peeptree about node `container`, such as why it
    /// could not be unpacked.
    Note { container: usize, text: String },
    /// A file inside the image or archive (SquashFS, cpio, tar) in node
    /// `container`, held in memory; hard links of a file share its data.
    FsFile {
        container: usize,
        data: Arc<Vec<u8>>,
        meta: FsMeta,
        /// Path inside the image.
        fs_path: Vec<u8>,
    },
    /// A symbolic link inside an image or archive. Never followed by peeptree;
    /// an absolute target points outside the view.
    Symlink {
        container: usize,
        target: Vec<u8>,
        meta: FsMeta,
        fs_path: Vec<u8>,
    },
}

pub use crate::image::Meta as FsMeta;

/// Where a node's bytes are.
pub enum Data<'a> {
    /// `len` bytes at `offset` of a file in the source.
    File {
        found: &'a Found,
        offset: u64,
        len: u64,
    },
    /// Bytes held in memory: decompressed data and notes.
    Mem(&'a [u8]),
}

impl Data<'_> {
    pub fn len(&self) -> u64 {
        match self {
            Data::File { len, .. } => *len,
            Data::Mem(b) => b.len() as u64,
        }
    }
}

pub struct Node {
    pub parent: usize,
    pub name: OsString,
    pub kind: Kind,
}

pub struct Tree {
    pub nodes: Vec<Node>,
    fold_case: bool,
    /// false for detached nodes; may be shorter than `nodes` (true beyond).
    attached: Vec<bool>,
}

impl Tree {
    pub fn new(fold_case: bool) -> Self {
        let root = Node {
            parent: ROOT,
            name: OsString::new(),
            kind: Kind::Dir {
                children: Vec::new(),
                index: HashMap::new(),
                of: None,
                meta: None,
            },
        };
        Self {
            nodes: vec![root],
            fold_case,
            attached: Vec::new(),
        }
    }

    pub fn fold_case(&self) -> bool {
        self.fold_case
    }

    /// Add a node under `parent`. The name must be free (see `free_name`).
    pub fn add(&mut self, parent: usize, name: OsString, kind: Kind) -> usize {
        let idx = self.nodes.len();
        let key = fold(name.as_bytes(), self.fold_case);
        match &mut self.nodes[parent].kind {
            Kind::Dir {
                children, index, ..
            } => {
                let old = index.insert(key, idx);
                assert!(old.is_none(), "duplicate name {name:?}");
                children.push(idx);
            }
            _ => panic!("parent {parent} is not a directory"),
        }
        self.nodes.push(Node { parent, name, kind });
        idx
    }

    /// Whether a node is reachable from the root: false for nodes added
    /// with `add_detached`.
    pub fn is_attached(&self, idx: usize) -> bool {
        idx == ROOT || self.attached.get(idx).copied().unwrap_or(true)
    }

    /// Add a node that is in no directory: a source file that only serves
    /// as the container of parts, when the file itself is listed elsewhere
    /// (the SQLite store).
    pub fn add_detached(&mut self, name: OsString, kind: Kind) -> usize {
        let idx = self.nodes.len();
        self.nodes.push(Node {
            parent: ROOT,
            name,
            kind,
        });
        if self.attached.len() < idx {
            self.attached.resize(idx, true);
        }
        self.attached.push(false);
        idx
    }

    /// The children of directory `idx`, in the order they were added.
    #[cfg(test)]
    pub fn children_of(&self, idx: usize) -> impl Iterator<Item = usize> + '_ {
        match &self.nodes[idx].kind {
            Kind::Dir { children, .. } => children.iter().copied(),
            _ => [].iter().copied(),
        }
    }

    pub fn child(&self, parent: usize, name: &[u8]) -> Option<usize> {
        match &self.nodes.get(parent)?.kind {
            Kind::Dir { index, .. } => index.get(&fold(name, self.fold_case)).copied(),
            _ => None,
        }
    }

    /// `wanted`, or `wanted~2`, `wanted~3`, ... whichever is free in `parent`;
    /// a name longer than NAME_MAX is shortened first ([`naming::fit`]).
    pub fn free_name(&self, parent: usize, wanted: &[u8]) -> OsString {
        self.free_name_with(parent, wanted, &|_| false)
    }

    /// As `free_name`, also avoiding names `taken` says are used elsewhere.
    pub fn free_name_with(
        &self,
        parent: usize,
        wanted: &[u8],
        taken: &dyn Fn(&[u8]) -> bool,
    ) -> OsString {
        let name = naming::fit(wanted, naming::NAME_MAX);
        let used = |name: &[u8]| self.child(parent, name).is_some() || taken(name);
        if !used(&name) {
            return OsString::from(std::ffi::OsStr::from_bytes(&name));
        }
        let with = |n: u64| {
            let suffix = format!("~{n}");
            let mut name = naming::fit(wanted, naming::NAME_MAX - suffix.len());
            name.extend_from_slice(suffix.as_bytes());
            name
        };
        // Suffixes are given out in order, so those in use are mostly
        // ~2..~k: a free one is found by doubling and then halving, in
        // about 2 log k tries, not k (a name repeated by a hostile image
        // would make that quadratic). Any free suffix will do; when ~2..~k
        // are all in use, it is ~k+1, as counting up would find.
        let (mut low, mut high) = (1, 2);
        while used(&with(high)) {
            (low, high) = (high, high * 2);
        }
        // low is in use (or 1, the plain name), high is free
        while high - low > 1 {
            let mid = low + (high - low) / 2;
            if used(&with(mid)) {
                low = mid;
            } else {
                high = mid;
            }
        }
        OsString::from(std::ffi::OsStr::from_bytes(&with(high)))
    }

    /// Path of node `idx` below the directory of image `container` that it
    /// is in, as shown in the view (names may differ from the image's).
    pub fn path_in_view_of_image(&self, idx: usize, container: usize) -> Vec<u8> {
        let in_image = |d: usize| matches!(self.nodes[d].kind, Kind::Dir { of: Some(c), .. } if c == container);
        let mut parts = vec![self.nodes[idx].name.as_bytes()];
        let mut d = self.nodes[idx].parent;
        while d != ROOT && in_image(d) && in_image(self.nodes[d].parent) {
            parts.push(self.nodes[d].name.as_bytes());
            d = self.nodes[d].parent;
        }
        parts.reverse();
        parts.join(&b'/')
    }

    /// Path below the mount point, e.g. `fw.bin.unpacked/0x00000040.uimage`.
    pub fn path(&self, mut idx: usize) -> Vec<u8> {
        let mut parts = Vec::new();
        while idx != ROOT {
            parts.push(self.nodes[idx].name.as_bytes());
            idx = self.nodes[idx].parent;
        }
        parts.reverse();
        parts.join(&b'/')
    }

    /// The source file a node's data is read from.
    pub fn source(&self, idx: usize) -> Option<&Found> {
        match &self.nodes.get(idx)?.kind {
            Kind::File(f) => Some(f),
            Kind::Slice { container, .. }
            | Kind::Blob { container, .. }
            | Kind::Note { container, .. }
            | Kind::FsFile { container, .. }
            | Kind::Symlink { container, .. } => self.source(*container),
            Kind::Dir { .. } => None,
        }
    }

    /// Where the bytes of a file node are; None for directories.
    pub fn data(&self, idx: usize) -> Option<Data<'_>> {
        Some(match &self.nodes.get(idx)?.kind {
            Kind::File(f) => Data::File {
                found: f,
                offset: 0,
                len: f.meta.len(),
            },
            Kind::Slice {
                container,
                offset,
                len,
                ..
            } => match self.data(*container)? {
                Data::File {
                    found,
                    offset: base,
                    ..
                } => Data::File {
                    found,
                    offset: base + offset,
                    len: *len,
                },
                Data::Mem(bytes) => {
                    let start = usize::try_from(*offset).ok()?;
                    Data::Mem(bytes.get(start..start.checked_add(*len as usize)?)?)
                }
            },
            Kind::Blob { data, .. } => Data::Mem(data),
            Kind::Note { text, .. } => Data::Mem(text.as_bytes()),
            Kind::FsFile { data, .. } => Data::Mem(data.as_slice()),
            Kind::Dir { .. } | Kind::Symlink { .. } => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> Kind {
        Kind::Dir {
            children: Vec::new(),
            index: HashMap::new(),
            of: None,
            meta: None,
        }
    }

    #[test]
    fn names_paths_and_folding() {
        let mut t = Tree::new(true);
        let d = t.add(ROOT, "Fw.bin.unpacked".into(), dir());
        assert_eq!(t.child(ROOT, b"fw.BIN.unpacked"), Some(d));
        assert_eq!(t.free_name(ROOT, b"FW.bin.unpacked"), "FW.bin.unpacked~2");
        assert_eq!(t.free_name(ROOT, b"other"), "other");
        let s = t.add(
            d,
            "0x00000040.uimage".into(),
            Kind::Slice {
                container: d,
                offset: 64,
                len: 10,
                description: String::new(),
            },
        );
        assert_eq!(t.path(s), b"Fw.bin.unpacked/0x00000040.uimage");
        assert_eq!(t.child(s, b"x"), None);
    }

    #[test]
    fn free_names_fit_name_max() {
        let mut t = Tree::new(false);
        let long = "a".repeat(254);
        let note = || Kind::Note {
            container: ROOT,
            text: String::new(),
        };
        let first = t.free_name(ROOT, long.as_bytes());
        assert_eq!(first.len(), 254);
        t.add(ROOT, first, note());
        // taken: "~2" would make it 256 bytes
        let second = t.free_name(ROOT, long.as_bytes());
        assert!(second.len() <= 255, "{}", second.len());
        assert!(second.as_bytes().ends_with(b"~2"));
        t.add(ROOT, second, note());
        let third = t.free_name(ROOT, long.as_bytes());
        assert!(third.len() <= 255 && third.as_bytes().ends_with(b"~3"));
    }

    #[test]
    fn many_equal_names_get_the_next_suffix_quickly() {
        let mut t = Tree::new(false);
        let note = || Kind::Note {
            container: ROOT,
            text: String::new(),
        };
        let tries = std::cell::Cell::new(0u64);
        let counting = |_: &[u8]| {
            tries.set(tries.get() + 1);
            false
        };
        for i in 1..=5000u64 {
            let name = t.free_name_with(ROOT, b"k", &counting);
            let want = if i == 1 {
                "k".to_string()
            } else {
                format!("k~{i}")
            };
            assert_eq!(name.to_str().unwrap(), want);
            t.add(ROOT, name, note());
        }
        // about 2 log k tries each, not k (12.5 million in all)
        assert!(tries.get() < 5000 * 30, "{}", tries.get());
        // a name already there out of order: still a free one
        let mut t = Tree::new(false);
        for n in ["k", "k~2", "k~4"] {
            t.add(ROOT, n.into(), note());
        }
        let name = t.free_name(ROOT, b"k");
        assert!(t.child(ROOT, name.as_bytes()).is_none() && name != "k");
    }
}
