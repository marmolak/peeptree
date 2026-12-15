# binwalk 3.1.0, trimmed for peeptree

This is the `binwalk` crate 3.1.0 from crates.io
(https://github.com/ReFirmLabs/binwalk, MIT, see LICENSE), used as a library
for finding embedded data in firmware images.

The crate as published cannot be built for peeptree's targets: its command
line tool pulls in `plotters` (needs the system's fontconfig, so no static
musl build) and `chrono` with its clock (links CoreFoundation, which zig
cannot link for macOS without an SDK). The library does not need either.

Changes against the published crate:

- removed the command line tool: `src/main.rs`, `src/cliparser.rs`,
  `src/display.rs`, `src/entropy.rs`, `src/json.rs`, the `[[bin]]` target;
- removed its dependencies from Cargo.toml: clap, colored, env_logger,
  plotters, termsize, threadpool;
- `chrono` with `default-features = false, features = ["std"]` (the library
  only formats timestamps, it never reads the clock);
- a `[lints.rust]` entry silencing a warning about comparing function
  pointers in a derive;
- the `xz2` dependency is the `liblzma` package (the maintained fork with the
  same API, renamed so the source still says `xz2`): only one crate in a build
  may link the liblzma C library, and backhand, which peeptree uses for
  SquashFS, depends on `liblzma`.

One library source file was changed, `src/binwalk.rs`: `scan` is now
`scan_while`, which asks a callback before each signature result is kept
and stops when it says no (returning the results so far and the offset of
the result refused); `scan` calls it with a callback that always says yes,
so it behaves as before. Peeptree pays for each result from its memory
budget this way: a file full of small valid signatures cannot fill memory
with results before any is paid for. Nothing else in the library changed.
