//! The errors and limits a run meets, kept for the error report, the index
//! and stderr. Damaged media can give millions of them: the first ones are
//! kept in memory, the rest go to a temporary file that has no name (it is
//! deleted as soon as it is made, so nothing is left behind, whatever ends
//! the run), and they are read back in order when they are written out.
//! Should that file fail (a full disk), the rest are only counted, and one
//! record at the end says how many are missing: memory stays bounded when
//! things go wrong, which is when it matters.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};

/// What a log can hold: written to and read from the temporary file.
pub trait Record: Sized {
    fn put(&self, w: &mut dyn Write) -> io::Result<()>;
    fn get(r: &mut dyn Read) -> io::Result<Self>;
    /// The record that stands for the ones that could not be kept.
    fn lost(message: String) -> Self;
    /// A limit chosen by the user rather than an error.
    fn is_limit(&self) -> bool {
        false
    }
}

/// Records kept in memory before the rest go to the file.
pub const IN_MEMORY: usize = 4096;

/// Makes the temporary file (already without a name) when it is needed.
pub type Opener = std::sync::Arc<dyn Fn() -> io::Result<File> + Send + Sync>;

pub struct Log<T> {
    mem: Vec<T>,
    keep: usize,
    open: Option<Opener>,
    file: Option<File>,
    /// Records in the file, after the first `keep` in memory.
    in_file: usize,
    /// Why the file could not be made or written: the rest are only
    /// counted (said once on stderr).
    failed: Option<String>,
    /// Records not kept since.
    lost: usize,
    len: usize,
    limits: usize,
}

impl<T> Default for Log<T> {
    /// Memory only.
    fn default() -> Self {
        Log {
            mem: Vec::new(),
            keep: usize::MAX,
            open: None,
            file: None,
            in_file: 0,
            failed: None,
            lost: 0,
            len: 0,
            limits: 0,
        }
    }
}

impl<T: Record> Log<T> {
    /// `keep` records in memory, the rest in the file `open` makes.
    pub fn spilling(keep: usize, open: Opener) -> Self {
        Log {
            keep,
            open: Some(open),
            ..Log::default()
        }
    }

    pub fn push(&mut self, t: T) {
        self.len += 1;
        if t.is_limit() {
            self.limits += 1;
        }
        if self.mem.len() < self.keep {
            return self.mem.push(t);
        }
        if self.failed.is_some() {
            self.lost += 1;
            return;
        }
        if let Err(e) = self.spill(&t) {
            eprintln!(
                "peeptree: WARNING: cannot write errors to a temporary file ({e}); the rest \
                 are only counted"
            );
            self.failed = Some(e.to_string());
            self.lost += 1;
        }
    }

    /// One record, whole, at the end of the file.
    fn spill(&mut self, t: &T) -> io::Result<()> {
        let mut buf = Vec::new();
        t.put(&mut buf)?;
        let file = match &mut self.file {
            Some(f) => f,
            None => {
                let open = self.open.as_ref().ok_or(io::ErrorKind::Unsupported)?;
                self.file.insert(open()?)
            }
        };
        file.write_all(&buf)?;
        self.in_file += 1;
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// The ones kept in memory (all of them, below the count to keep).
    #[cfg(test)]
    pub fn in_memory(&self) -> &[T] {
        &self.mem
    }

    /// How many are limits; the others are errors.
    pub fn limits(&self) -> usize {
        self.limits
    }

    /// Every record, in the order they came, to `f`, and then one for those
    /// that could not be kept.
    pub fn for_each(&mut self, mut f: impl FnMut(&T) -> io::Result<()>) -> io::Result<()> {
        for t in &self.mem {
            f(t)?;
        }
        if let Some(file) = &mut self.file {
            let end = file.stream_position()?;
            file.seek(SeekFrom::Start(0))?;
            let mut r = BufReader::new(&mut *file);
            let read = (0..self.in_file).try_for_each(|_| f(&T::get(&mut r)?));
            drop(r);
            file.seek(SeekFrom::Start(end))?;
            read?;
        }
        if let Some(why) = &self.failed {
            f(&T::lost(format!(
                "{} more not kept: the temporary file for them could not \
                 be written ({why})",
                self.lost
            )))?;
        }
        Ok(())
    }
}

pub fn put_bytes(w: &mut dyn Write, b: &[u8]) -> io::Result<()> {
    w.write_all(&(b.len() as u64).to_le_bytes())?;
    w.write_all(b)
}

pub fn get_bytes(r: &mut dyn Read) -> io::Result<Vec<u8>> {
    let mut n = [0; 8];
    r.read_exact(&mut n)?;
    let mut b = Vec::new();
    r.take(u64::from_le_bytes(n)).read_to_end(&mut b)?;
    if b.len() as u64 != u64::from_le_bytes(n) {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(b)
}

pub fn get_string(r: &mut dyn Read) -> io::Result<String> {
    String::from_utf8(get_bytes(r)?).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq)]
    struct R(String, bool);

    impl Record for R {
        fn put(&self, w: &mut dyn Write) -> io::Result<()> {
            put_bytes(w, self.0.as_bytes())?;
            w.write_all(&[self.1 as u8])
        }
        fn get(r: &mut dyn Read) -> io::Result<Self> {
            let s = get_string(r)?;
            let mut l = [0];
            r.read_exact(&mut l)?;
            Ok(R(s, l[0] == 1))
        }
        fn lost(message: String) -> Self {
            R(message, false)
        }
        fn is_limit(&self) -> bool {
            self.1
        }
    }

    fn all(log: &mut Log<R>) -> Vec<String> {
        let mut out = Vec::new();
        log.for_each(|r| {
            out.push(r.0.clone());
            Ok(())
        })
        .unwrap();
        out
    }

    #[test]
    fn the_rest_goes_to_the_file_and_comes_back_in_order() {
        let opened = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let o = opened.clone();
        let mut log = Log::spilling(
            2,
            std::sync::Arc::new(move || {
                o.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tempfile()
            }),
        );
        for i in 0..5 {
            log.push(R(format!("e{i}"), i % 2 == 1));
        }
        assert_eq!(log.mem.len(), 2);
        assert_eq!((log.len(), log.limits()), (5, 2));
        let want = ["e0", "e1", "e2", "e3", "e4"];
        assert_eq!(all(&mut log), want);
        // read again, and more after it
        assert_eq!(all(&mut log), want);
        log.push(R("e5".into(), false));
        assert_eq!(all(&mut log).len(), 6);
        assert_eq!(opened.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn without_a_file_nothing_is_lost() {
        let mut log = Log::spilling(1, std::sync::Arc::new(|| Err(io::ErrorKind::Other.into())));
        for i in 0..1000 {
            log.push(R(format!("e{i}"), i % 2 == 1));
        }
        // counted, but not kept
        assert_eq!(log.mem.len(), 1);
        assert_eq!((log.len(), log.limits()), (1000, 500));
        let got = all(&mut log);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], "e0");
        assert!(got[1].starts_with("999 more not kept"), "{}", got[1]);
    }

    #[test]
    fn a_file_that_fails_later_keeps_the_order() {
        let mut log = Log::spilling(1, std::sync::Arc::new(tempfile));
        log.push(R("e0".into(), false));
        log.push(R("e1".into(), false));
        // the disk fills up: what comes next is only counted
        log.failed = Some("disk full".into());
        log.push(R("e2".into(), false));
        log.push(R("e3".into(), false));
        let got = all(&mut log);
        assert_eq!(got[..2], ["e0", "e1"]);
        assert!(got[2].starts_with("2 more not kept") && got[2].ends_with("(disk full)"));
        assert_eq!(got.len(), 3);
    }

    fn tempfile() -> io::Result<File> {
        let p = std::env::temp_dir().join(format!(
            "peeptree-errlog-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&p)?;
        std::fs::remove_file(&p)?;
        Ok(f)
    }
}
