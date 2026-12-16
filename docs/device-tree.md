# How peeptree reads device trees

Device trees (DTB) are read by `src/fit.rs`: plain ones get their source
text (`.dts`), and U-Boot FIT images (a device tree with an `/images` node)
are shown as their images. This is what it accepts and refuses, so that a
change, or a review, can be checked against one list.

The format is the Flattened Devicetree format of the
[Devicetree Specification](https://www.devicetree.org/specifications/),
chapter 5; the rules below follow it. The reference implementation is
[dtc](https://git.kernel.org/pub/scm/utils/dtc/dtc.git): peeptree's text is
checked against it (see Tests).

## Header

| field (offset) | rule |
|---|---|
| magic (0) | `0xd00dfeed`, else not a device tree |
| totalsize (4) | at least the header's size, and no more than the data: a tree cut short is refused, also when only free space after its blocks is missing; only this much is read |
| version (20) | at least 16 (before 16, node names were whole paths); the header is 36 bytes, 40 from version 17 (`size_dt_struct`) |
| last_comp_version (24) | at most `version`, and at most 17: a later version is read as version 17 only when it says it is readable as one (`last_comp_version` 17 or less) |
| off_mem_rsvmap (16) | a multiple of 8 |
| off_dt_struct (8) | a multiple of 4 |
| size_dt_strings (32) | the strings block must fit in the tree; never stretched to its end |
| size_dt_struct (36), version 17 and later | the structure block must fit; no token may lie past it |

## Blocks

- The header, the memory reservation map, the structure block and the
  strings block must not overlap. For versions before 17, the structure
  block ends after its `FDT_END` token.
- The memory reservation map is 16-byte entries (address, size) ended by an
  all-zero entry, which must come before the next block (or the end of the
  tree). Its entries are shown as `/memreserve/` lines.

## Structure block

- Tokens: `BEGIN_NODE` (name, NUL, padding to 4 bytes), `END_NODE`, `PROP`
  (length, name offset, value, padding), `NOP`, `END`. Any other token is
  refused.
- One root node, with an empty name (it is `/`); nodes balanced; a
  property inside a node and before the node's subnodes, as the
  specification requires.
- A property's value must lie inside the structure block.
- A property name is an offset into the strings block; the name must end
  with a NUL inside the block, within 256 bytes (the specification allows
  31 characters; dtc accepts longer ones, and real trees have them).

## Limits

These count as limits, not errors, in the error report:

- at most 100,000 nodes, 1,000,000 properties, nesting 64 levels;
- the memory the parsed tree takes is paid for from `--unpack-mem-mib` as
  it grows, and given back when the tree is no longer needed (also when it
  is refused);
- `.dts` text is paid for as it is written, in pieces of 64 KiB that
  become its capacity; what it does not use is given back when it is
  done, so what stays paid is what it holds. It is at most
  `--unpack-max-mib`, the comment that ends text cut short included (256
  bytes are kept for it);
- the records of a FIT's images are paid for while they exist, by the
  exact length of what they hold, before it is made;
- the parsed tree's payment is given back only after the tree is dropped;
- a FIT whose reading is stopped by a limit is shown as a part with that
  limit, never left out (it is not known to be a plain device tree).

## FIT images

Each node under `/images` is an image. Its data is its `data` property,
or external data: `data-size` bytes at `data-offset` (counted from the end
of the tree, aligned to 4 bytes) or at `data-position` (counted from the
start of the FIT). External data must lie after the tree, never in it, and
within the data. An image whose data cannot be found (no data, a missing
or malformed size or position, data inside the tree or past the end) is
not shown; it is an error, not left out silently: the FIT gets a level of
its own (also when it is all the data) with a `_not_shown.txt` note
saying which images and why, each in the error report, and the run is not
complete. The note's texts are paid for like the image records.

A file, or a part, that is a plain device tree gets its source text, also
when it is all the data.

### Texts

The name of an image and its `description`, `type`, `arch`, `os` and
`compression` properties are kept as text up to their NUL: bytes that are
not UTF-8 are written `\xNN` and a backslash `\\`, so no byte is lost and
none is ambiguous. Each text is at most 256 bytes once written; a longer
one is cut on a whole character or escape and ends with `...`.

Nothing is copied while reading: names and values are ranges of the blob.

## Source text

As `dtc -I dtb -O dts` writes it: strings (NUL-terminated, printable) as
strings, whole 32-bit words as `<cells>`, anything else as `[bytes]`,
phandles as numbers.

A name DTS cannot hold is replaced, so the text is always valid DTS:

- characters outside the specification's sets (node names
  `A-Za-z0-9,._+-@`, property names `A-Za-z0-9,._+?#-`), or no name;
- a name a sibling already has (dtc refuses duplicates).

Such a name is written as `peeptree-name-N` (unique in the text), after a
comment with the name in the tree, non-printable bytes and `*`, `/`, `\`,
`"` as `\xNN`:

```
/* peeptree: renamed, the name in the tree is "evil\x0a{" (not valid in DTS) */ peeptree-name-1 {
```

The manifest's description of the `.dts` file says how many names were
replaced.

## Tests

- `src/fit.rs` has a test for each rule above.
- `dtc_reads_our_dts_back` compiles a sample with the real dtc, writes it
  out with peeptree, compiles that again and compares both trees as dtc
  shows them; also for trees with names DTS cannot hold. It runs when `dtc`
  is in `PATH` and is skipped otherwise, unless `PEEPTREE_REQUIRE_DTC` is
  set: then a missing dtc fails it. The nix dev shell (`nix develop`) has
  dtc and sets it.
- `fit_texts_are_paid_for_as_they_are_kept` checks that what image records
  hold is exactly what was paid, for texts that are not UTF-8, long, or
  non-ASCII; `a_fit_not_read_for_a_limit_is_reported` (in
  `src/hostile.rs`) that a FIT stopped by the memory limit is reported,
  never dropped.
- `a_tree_cut_short_is_refused`: a tree whose blocks are whole but whose
  free space at the end is cut off. (binwalk drops any find that runs past
  the end of the data, so such a tree never reaches peeptree from
  `--unpack`; it is seen as bytes not identified.)
- `images_whose_data_cannot_be_found_are_errors` has a case for each
  reason an image is not shown; `fit_images_not_found_are_errors_in_a_note`
  (in `src/hostile.rs`) checks the note and the error report.
- `dts_is_paid_for_by_what_it_holds` and
  `dts_is_cut_when_the_budget_or_the_limit_ends` check that what stays
  paid for a `.dts` is its capacity, and that cut text stays within the
  limit.
- `dump_device_trees` (ignored) writes every device tree found in a
  firmware file with peeptree's text, to be checked against dtc the same
  way:

  ```sh
  PEEPTREE_FW=fw.bin PEEPTREE_DUMP=out cargo test dump_device_trees -- --ignored
  for d in out/*.dtb; do
      n=${d%.dtb}
      dtc -q -I dts -O dtb -o $n.ours.dtb $n.dts &&
      cmp <(dtc -q -I dtb -O dts $d) <(dtc -q -I dtb -O dts $n.ours.dtb)
  done
  ```

  TP-Link Archer AX53 v2 (24 trees) and OpenWrt 23.05.5 for Archer C7 v5
  (1 tree): all the same tree.
