# Fuzz findings

What fuzzing Plank has found, and what is still open. Status as of 2026-11-18,
against Plank `master` at `3a6a28a`.

The detailed coverage and reachability notes that used to live here are in
[`notes/coverage-audit-2026-11.md`](notes/coverage-audit-2026-11.md). They are
lab notes, not findings; see [About the notes](#about-the-notes) before relying
on them.

## Round 2 (2026-12-12, Plank master b822735) — delta: code changed since 3a6a28a

**Status on Plank master 8bdd619 (2026-12-13, #307-#311 merged; delta's repros rerun):** fixed — page-scan-64bit-chunk
(#311), logical-reader-index-page (#307), truncated-bounds-interop FLBA half (#309: FLBA bounds now at the type
length, exact). Still open — truncated-bounds-interop STRING half (bounds still cut mid-codepoint, invalid UTF-8),
pruned-scan-ignores-row-count (needs #314), row-reader-trusts-chunk-start, append-latest-out-of-range,
dictionary-page-over-int-max (not rerun: needs ~6 GB; no related change), encoder-scratch-leak-on-rent-failure,
nanosecond-rounding-int64-vs-int96, nested-decimal-fixed-len-refused, oversize page buffer (6 HCK1 seeds, needs #315).
Corpus seeds of HCK1/RGL1/BSA1/CON1/MET1/TRN1/RRS1/RRD1 (121) and the 401 reader-foreign seeds on 8bdd619: only the
oversize-page class remains; no regression.

- **#292 follow-up: the page-location scan is still 32-bit** (`PageMetadataReader.ScanPageLocations`, behind
  `ParquetColumnChunkMetadata.OpenPages()` and the page pruner when a chunk has no offset index). #292 moved
  `ParquetPageCursor` to `long` but the scan keeps `(uint)(chunkLength - offset - HeaderLength)` and
  `int pageSize = HeaderLength + (int)CompressedPageSize`: (A) every **valid** chunk > 4 GiB whose remaining length mod
  2^32 drops below a page size is rejected as corrupt; (B) a data page whose header + payload exceeds Int32.MaxValue
  (legal: only compressed_page_size is an i32) throws `OverflowException`; (C) the same for a non-data page sends the
  scan offset backwards (wrapped, read at offset 2^64-2^31: `EndOfStreamException`; an aligned layout could rescan
  forever). Arrow reads all three files. Repro: [`repros/page-scan-64bit-chunk/`](repros/page-scan-64bit-chunk/)
  (virtual source + sparse files). Found by the new HCK1 route (32 of 80 random seeds).
  Root cause: two fixes interacting. #296 rewrote these two lines for a then-`int` chunk length (bound check in
  `uint`, unchecked `int pageSize`); #292, merged later, widened `chunkLength` to `long` without revisiting them.
- **Logical reader refuses INDEX_PAGE, other paths skip it.** Unpruned `Column<T>`/`NestedColumn<T>` throw
  `NotSupportedException` ("Page type 'IndexPage' ... cannot be decoded") on a valid chunk with an INDEX_PAGE; Plank's
  page scan, its pruned reader (same file, same column) and the physical cursor skip it, as Arrow does.
  Repro: [`repros/logical-reader-index-page/`](repros/logical-reader-index-page/) (165-byte file).
- **Appending to the latest row group decodes out-of-range values with other exceptions than the reader** (#298
  sibling): `LatestRowGroupValues` has its own TIME / DATE / TIMESTAMP / unsigned converters without the reader's
  range checks: ArgumentOutOfRange / Overflow where the reader reports CorruptParquetException (7/7 probed cases);
  out-of-range TIME(NANOS) values are even accepted and written into the new file (retained raw, never checked).
  Repro: [`repros/append-latest-out-of-range/`](repros/append-latest-out-of-range/). Low.
- **Row reader returns another chunk's values where the column readers reject the chunk** (MET1, metadata trust): a
  `dictionary_page_offset` pointing at an earlier chunk's data page makes `Column<T?>`/`NestedColumn<T>` throw
  CorruptParquetException (a page overruns the declared chunk) while the generated row reader stops after the row
  group's row count and silently returns the earlier chunk's values. Arrow follows the offset too. Detectable: the
  declared dictionary offset holds a data page and data_page_offset lies outside the declared chunk.
  Repro: [`repros/row-reader-trusts-chunk-start/`](repros/row-reader-trusts-chunk-start/). Medium.
- **Page-location scan ignores the row group's num_rows; pruned reads return extra or missing rows** (MET1): with a
  lying total_compressed_size and no offset index, the scan lists another chunk's pages (first_row beyond num_rows) or
  too few pages without error; a page-pruned read then returns 80 values for a 66-row row group, or silently misses
  rows, where the unpruned read throws CorruptParquetException (value count vs the chunk's declared count, a check the
  cursor skips under a pruner). Repro: [`repros/pruned-scan-ignores-row-count/`](repros/pruned-scan-ignores-row-count/). Medium.
- **#291 truncated bounds break Arrow readers** (TRN1): FIXED_LEN_BYTE_ARRAY bounds are cut to 4096 bytes, shorter
  than the type length; pyarrow reads the data but **aborts the process** (C++ terminate, "Unexpected end of stream") on
  any access to the chunk metadata or a filtered dataset read. STRING bounds are cut mid-codepoint (invalid UTF-8):
  pyarrow's `.statistics.min` raises UnicodeDecodeError. Repro: [`repros/truncated-bounds-interop/`](repros/truncated-bounds-interop/). High (FLBA), low (STRING).
- **No dictionary byte budget: a dictionary over Int32.MaxValue bytes throws OverflowException** (scale probe): the
  default strategy only drops a dictionary on the distinct ratio, so 450k distinct 5 KB values (each 4x) build a 2.25 GB
  dictionary page and `PlainEncoding.WriteRequiredByteArrayPayloads` throws OverflowException (file left at 4 bytes);
  1.9 GB still works (Plank and pyarrow read it back). Repro: [`repros/dictionary-page-over-int-max/`](repros/dictionary-page-over-int-max/). Medium.
- **Interop limitation: the decimal API refuses DECIMAL(38,x), Parquet.Net's encoding of .NET decimal** (reverse
  interop): Parquet.Net 6 writes every `System.Decimal` as FIXED_LEN_BYTE_ARRAY(16) DECIMAL(38,18); Plank's
  `Column<decimal>` / row API refuse any precision above 29 with NotSupportedException ("System.Decimal supports at most
  29 digits") even though every stored value came from a System.Decimal; Arrow reads them, and Plank's byte API does.
  By design, but it makes the decimal column of every Parquet.Net file unreadable through Plank's typed APIs; a per-value
  range check would accept them. Repro: any file from `fuzz/tools/foreign-parquetnet` (`reader-foreign-seeds/parquetnet-*`). Design/interop, medium.
- **Encoders leak a scratch buffer when a pool rent fails** (RGL1 fault injection): `DeltaByteArrayEncoding` rents
  its prefix- and suffix-length scratch buffers back to back before its try/finally (3 call sites), and
  `AlpEncoding` rents the vector offsets (pages > 262,144 values) before renting the encoded buffer and page writer,
  outside its try: when the second rent throws, the first buffer is never returned. Other encoders return everything;
  the writer still faults cleanly. Repro: [`repros/encoder-scratch-leak-on-rent-failure/`](repros/encoder-scratch-leak-on-rent-failure/). Low.
- **Nanosecond timestamps before 1970 round differently for INT64 NANOS and INT96** (logical limits): INT64
  `TIMESTAMP(NANOS)` truncates toward zero (raw / 100, deliberate per a code comment), INT96 floors; the same instant
  reads one tick apart (-1 ns is the epoch itself from INT64, 1969-12-31 23:59:59.9999999 from INT96 and pyarrow).
  Repro: [`repros/nanosecond-rounding-int64-vs-int96/`](repros/nanosecond-rounding-int64-vs-int96/). Low.
- **NestedColumn<decimal> refuses FIXED_LEN_BYTE_ARRAY decimals** (read-API refusal log over the foreign seeds):
  NotSupportedException for every FLBA/BYTE_ARRAY DECIMAL in a list/map/struct (Plank's own documented decimal
  mapping, pyarrow's and DuckDB's default) while the flat Column<decimal?> reads them and NestedColumn<decimal> reads
  INT32/INT64 decimals (`TryDecodeNestedPageIntoNative` has no bytes-to-decimal path).
  Repro: [`repros/nested-decimal-fixed-len-refused/`](repros/nested-decimal-fixed-len-refused/). Low-medium.
- Minor: a page of 2147479489..2147483647 bytes (legal) is refused with the pool's
  `ArgumentOutOfRangeException: Buffer length must be <= 2147479488 (minimumByteLength)` from the read API instead of
  a `NotSupportedException` like other oversize pages (HCK1, zero-filler pages near Int32.MaxValue; repro case B's cursor line).

## Round 2 (2026-12-12): Plank master b822735, every earlier finding fixed — exclusions removed

Plank-Lab now pins `library/Plank` at Plank master `b822735`. Every library finding below that was "open" is merged on
master, so the harness no longer excludes or tolerates any of them: a reappearance is reported as a fault (a
regression). What was removed:

| Finding | Fixed by | Exclusion / tolerance removed |
|---|---|---|
| Row-group row writer overrun | #276 | `KnownFindings` id `276`, `fuzz/coverage-skip.txt` entries, scale `RowGroupRowWriter` now draws groups above `RowApiInitialRowCapacity` |
| INT96 read-ahead decoded as INT64 | #278 | scale `evolve-int96`: read-ahead no longer forced to 0 (`SCALE_STRICT`) |
| `TargetDataPageSizeBytes = int.MaxValue` overflows the pool; `PendingRowCapacity = int.MaxValue` OOMs | #279 | `KnownFindings` ids `page-size-int-max`, `pending-row-capacity-oom`; OPT1 no longer counts the OOM, expects `ArgumentOutOfRangeException` above `Array.MaxLength` and above the pool's maximum rent (new boundary picks) |
| `default(...)` handle structs throw `NullReferenceException` | #280 | `KnownFindings` `default-struct-nre`; SRF1 `PLANK_FUZZ_STRICT_DEFAULT_STRUCTS` (an NRE is always a fault) |
| Narrow unsigned reads wrap | #281 | `ReadApiMatrix` wrap exclusion and `PLANK_FUZZ_STRICT_NARROWING` (only out-of-range data under an unsigned annotation is still tolerated: invalid input) |
| Unassigned scalar column keeps the previous row group's value | #282 (+#306) | `KnownFindings` `stale-scalar-slot-reuse`; `RUS1` is a regression probe |
| Missing required `Guid` column throws | #283 | scale `evolve-int96` now reads `row.Key` and expects `Guid.Empty` |
| Append to latest row group fails on converter columns | #285 | `KnownFindings` `dataset-append-latest-converter`; wide row routes and random-schema dataset routes draw `AppendToLatestRowGroup` again (`PLANK_FUZZ_APPEND_LATEST_CONVERTER` gone) |
| `ParquetColumnChunkInfo` equality throws | #286 | `KnownFindings` `chunk-info-equality`; SRF1/PHY1 `PLANK_FUZZ_STRICT_INLINEARRAY_EQUALITY` |
| `WorkerCount < 0` → `OverflowException` | #287 | `KnownFindings` `negative-workercount`; EXE no longer accepts `OverflowException` |
| LZ4 rejects an empty buffer | #288, #305 | WCD1 no longer accepts `LZ4 compression failed.` for empty input |
| uint/ulong statistics in unsigned order | #289 | `KnownFindings` `uint-ulong-signed-stats` |
| `distinct_count = 0` for unordered columns | #290 | `KnownFindings` `distinct-count-zero-unordered` |
| Binary min/max never truncated | #291 | scale `Verify.Arrow` no longer skips chunks with a > 16 MB page header: such a header is a finding |
| Chunks above 2 GB written but refused | #292 | scale big variant 2 now requires the read-back to succeed |
| `ScanPageLocations` overflow | #296 | `KnownFindings` `page-metadata-scan-overflow` |
| TIME(NANOS) -1..-99 read as 00:00 | #298 | scale `Types.Time` tolerance (`SCALE_STRICT`) |
| precision/scale without annotation read as DECIMAL | #299 | `FullValueOracle` logical-type comparison exception; `KnownFindings` `decimal-without-annotation` |
| per-row-group `SerializedColumn`s retained | #304 | scale `WriteGroups` per-group column budget no longer multiplied by the group count |

`PLANK_FUZZ_KNOWN_FINDINGS` now knows only `writer-oom-memory-cap` (a harness artifact, not a library finding).
Sweep results on b822735 are recorded below as they come in.

### Sweep results on b822735 (agent sweep)

- **REGRESSION (incomplete fix of #293): the generic dictionary-index decoder still accepts an empty bit-packed run.**
  `fuzz/repros/nested-path-accepts-what-flat-rejects/zero-length-rle-run.reader-input.bin` still reports the twin-path
  MISMATCH (`NestedColumn-as-flat accepts but Column<T?> rejects (RLE run length must be positive.)`). The mutant's index
  stream is bit width 0 then header `0x01` (zero literal groups): #293 added `runLength == 0` to the RLE branch of
  `DecodeDictionaryIndexesIntoBuffer<T>` but its literal branch has no zero / upper bound check on the group count.
  Details in the repro README. `required-level-bytes` (the other half of #293) now agrees on both paths.
- **STILL OPEN (not a regression): THE canary.** `DecodeDictionaryIndexesIntoBuffer<T>`'s literal branch still computes
  `(header >> 1) * 8U` and `literalCount * bitWidth` unchecked on b822735: `repros/dictionary-literal-group-overflow`
  gives `PLANK-OOB read of 2 byte(s) at offset 8 of a 8-byte span` (ColumnChunkReader.cs:3951) on the checked build
  (AVX2), `IndexOutOfRangeException` on SSE, and on the normal build the `ArgumentOutOfRangeException` escapes the
  twin-path oracle and aborts the replay process (CRASH). Same fix site as the item above.
- **NEW (low): a tiny `BufferChunkSizeBytes` makes each column `BufferWriter` reserve `InitialColumnBufferBytes / chunk`
  segment entries up front** (`BufferWriter.cs:30`): chunk = 1 with the default 40 MiB initial column buffer is a
  1.34 GB `Segment[]` per dictionary column, for a 20-value file. Untouched, so it only fails under a heap limit
  (container cap): `OutOfMemoryException` in the checked writer-mutant replay. Very likely the root cause of the
  `writer-oom-memory-cap` artifact. Repro: [`repros/buffer-chunk-segment-table/`](repros/buffer-chunk-segment-table/).
- Harness drift fixed after the first sweep pass (expected changes, not library bugs): `BWOV` buffer-capacity route now
  expects `Validate`'s `ArgumentOutOfRangeException` naming the option (#279); append-comparator cases 14/15 annotate
  the key as UINT_8/UINT_16 (#281 refuses byte/ushort reads of an unannotated INT32); case 31 (converter key) now
  appends (#285) and b822735 drops the sorting column for a converter key (conservative, allowed); `IMV1` and the
  `LGR1` external-source route accept a rejection only when Plank's reader independently rejects the embedded
  (mutated) file, and `LGR1` compares the append with the values Plank read from the source (a mutated value in the
  fixture was reported as "Replacement-offset append changed values").
- **Sweep coverage on b822735 (agent sweep; logs in `agents/sweep/results/` of the shared workspace, not committed).**
  - Every committed seed directory (8,682 reader inputs, 1,489 writer, 1,310 merger) through writer/reader/merger under
    the normal build, the checked-access build (default = AVX2, SSE, scalar tiers) and the guard build (end mode), plus
    fresh mutants: 7,000 reader, 19,800 writer/merger (`mutate-decoder-seeds.py`, `guard-mutate-writer.py`, 7 bases).
    Reader/merger side: only the canary and #293 above. Writer side after the harness fixes (d04d533, 1dbdea2, 9a3e01d):
    only delta's HCK1 findings and the segment-table OOM (6 mutants, all `chunk=1B`; in a long batch process without a
    heap limit it also OOM-killed one 8 GiB pod).
  - Structured page mutator with the twin-path + Arrow oracles: **~520k mutants** (243k normal build, 92k checked AVX2,
    61k each checked SSE, checked scalar, guard-arrays build; 5,205 seeds). Every SFINDING (~1,100, incl. 5 "values for
    impossible data") and every one of the 42 checked-build deaths (PLANK-OOB in `DecodeDictionaryLiteralIndexes*`, incl.
    the 11-bit Int32/Int64 and wide-scalar kernels, always under the generic `DecodeDictionaryIndexesIntoBuffer<T>`) is
    the canary class (`hybrid-overflow` on dictionary-index streams); the ~80 others are the #293 empty literal run
    (`v2-level-lengths` / `values-havoc` shifting the index stream to bit width 0 + header `0x01`). No other class; the
    guard-arrays build saw no death (the canary is an in-buffer over-read).
  - Scale driver tier 0, 40 seeds per mode: columnar, row, rollover, dataset, dataconc, concurrency, nested, append,
    arrow, rgwriter (groups now above `RowApiInitialRowCapacity`), types, nestedtypes, arrowtypes, evolve (read-ahead +
    Guid default now strict), rowtypes, datatypes, merge: **0 findings**. `big` (6 seeds incl. 3 x variant 2, a > 2 GB
    chunk now read back strictly, #292): 0 findings. `manyrows`: 38/40 pass; seeds 335003 and 335031 (2^27-row groups,
    up to 2^32+3 rows) hit `OutOfMemoryException` in an 8 GiB pod (the driver itself holds ~1.7 GB of per-group arrays;
    resource limit, rerun with 24 GiB below). Scale `repro` cases: untruncated statistics, per-row-group retention,
    TIME(NANOS), Guid default, INT96 read-ahead all behave as fixed.
- **NEW (low): BYTE_ARRAY DECIMAL with DELTA_LENGTH_BYTE_ARRAY / DELTA_BYTE_ARRAY is accepted, then
  `Serialize(decimal[])` throws** `InvalidOperationException: Column 'd' expects 'ByteArray' values, but got
  'System.Decimal'` (the delta byte-array encoders lack the decimal-to-bytes conversion PLAIN/RLE_DICTIONARY apply;
  required and optional). Found by PTY1. Repro: [`repros/decimal-bytearray-delta-encodings/`](repros/decimal-bytearray-delta-encodings/).
- **Pruning correctness on b822735 (PTY1, 0xD2, agent sweep): no library defect.** Every ordered type/layout (INT32/INT64
  signed + UINT 8/16/32/64, INT 8/16, FLOAT/DOUBLE with NaN/+-0/+-Inf, FLOAT16, DECIMAL INT32/INT64/FLBA/BYTE_ARRAY all
  precisions, DATE, TIME ms/us/ns, TIMESTAMP ms/us/ns UTC/local, UUID, FLBA 1-33, STRING incl. > 4096-byte values (#291
  truncated bounds), BYTE_ARRAY, BOOLEAN), page indexes on/off, bloom on/off, V1/V2, 4 codecs, 1-4 row groups, plain files
  and merger (2-3 files) / appender (plain and AppendToLatestRowGroup) outputs. Per file: FullValueOracle.VerifyWritten
  (statistics/column index/bloom vs Arrow values), unpruned NestedColumn == Column, typed `MightContain` overloads
  (int/uint/byte/ushort/long/ulong/float/double incl. -0 for +0/Guid/bytes) and the span overload on every present value,
  then probes at / just inside / just outside every page and row-group bound (+ NaN, +-0, is-null, not-null, is-NaN, = < <=
  > >=): row-group pruning on chunk statistics and page pruning through `ParquetPagePruner` (Column and NestedColumn scans,
  offset-index row ranges) never lose a matching row. 68,000 inputs (67k files; 60k normal build + 8k checked-access build,
  no PLANK-OOB) in ovh jobs: **1.03M probes, 26.6M pages and 1.0M row groups skipped, 22.7M Bloom checks, 187M matching
  rows, 0 faults**. Positive control `PLANK_PTY1_SELFTEST=1` (an off-by-one equality rule) is reported on 24 of 26 kinds.
  pyarrow 26.0.1 cross-check (`fuzz/tools/pty1-pyarrow.py`, `PLANK_PTY1_KEEP`): dataset filters (row-group pruning on Plank's
  statistics) vs in-memory filtering at every bound on 6,344 Plank-written files, 227,128 filters: **0 mismatches**
  (FLOAT16 and the UUID extension type are not filterable in pyarrow: skipped; ALP files unreadable by pyarrow).
  Observation, not Plank: pyarrow skips a row group with min == max == x for `v != x` although NaN rows (excluded from
  min/max by the specification) match; it does the same on files Arrow writes itself (36 occurrences, classified
  ARROW-NE-NAN). Library finding of the route: BYTE_ARRAY DECIMAL + delta encodings (below).
- **NEW (low-medium): ParquetFileMerger and the appender copy chunk and bloom-filter ranges they do not validate.** On
  inputs whose metadata lies (MET1: total_compressed_size, data/dictionary page offsets, file_offset, offset-index sizes,
  bloom offset into the data pages...), which Plank's own reader rejects, copy merge / in-place merge / append complete and
  write a fresh file that is just as unreadable; a lying bloom offset makes the output publish data-page bytes as its bloom
  filter. Readable inputs always merged/appended exactly (values, Arrow agreement). Found by MHI1 (0xD3). Repro:
  [`repros/merger-copies-unvalidated-ranges/`](repros/merger-copies-unvalidated-ranges/).
  MHI1 campaign (ovh jobs): 39,000 inputs (~13k MET1 metadata-lie files, 26k Plank-written files with 0-3 structured page
  mutations), 77,791 copy-merge / in-place-merge / append operations: on the 19,459 readable inputs every accepted
  operation reproduced the input rows (+ appended rows) exactly and Arrow read the output like Plank; 10,227 clean
  rejections; the only faults are the bloom-copy case above (252, all bloom-into-data). Operations accepted on unreadable
  inputs wrote unreadable outputs (29,275; page-content corruption copied raw is the merger's design, range lies are
  the finding above); never a readable output from an unreadable input.
- **Schema evolution of generated row readers over foreign files (EVF1, 0xDA): values always right; documentation gaps.**
  120 pyarrow / DuckDB / polars files (fuzz/tools/evolution-foreign.py, sidecar = pyarrow values) x 2 row types x 6
  policies: 1,440 reads, every outcome as the modelled rules predict (1,351 rejections, 89 accepted reads incl. INT96 ->
  timestamp, FLBA decimals, INT(32, signed) annotations, required -> optional, missing columns), 125,881 values equal to
  pyarrow's. Findings (low, docs/API): `AllowRequiredToOptionalAndOptionalToRequired` never allows optional-to-required as
  documented; `MaterializedTypes = AllowCompatible` has no effect. Interop (design): DateTime properties only take TIMESTAMP(MICROS, UTC) (naive / ms / ns timestamps from pyarrow,
  DuckDB, pandas rejected under every policy) and decimal properties only FLBA (DuckDB/Spark INT32/INT64 decimals
  rejected). Repro: [`repros/row-evolution-rules-vs-docs/`](repros/row-evolution-rules-vs-docs/).
- Every other committed repro of an earlier finding replays clean through writer/reader/merger on the normal build, and
  the scale driver's `repro` cases (untruncated statistics, per-row-group retention, TIME(NANOS)) behave as fixed.

### Round 2 coverage of the changed code (delta)

Changed lines 3a6a28a..b822735 in `Plank/` (689 lines, 29 files; `fuzz/tools/changed-line-coverage.py` over
coverlet reports of the committed seeds, writer + reader targets): **237/345 coverable lines (68.7%) before, 263/345
(76.2%) with the new routes**. What stays uncovered: the AVX-512 body of the 64-bit BSS decoder (#300; ovh has no
AVX-512 and Intel SDE hangs the .NET runtime in this container; the body is SSE2-only, so BSA1 runs a verbatim
generated copy, `BssMirror.g.cs`, of every tier against the scalar one), and error branches (corrupt-input checks of
#293/#297, option validation of #279, default-handle guards of #280, unreachable early returns).
New routes, all clean on b822735 apart from the findings above: **HCK1** 0xCB (huge chunks, #292), **RGL1** 0xCC
(Append / partial rows / Reset vs row-by-row bytes, recycled-slot zeroing with a positive control, row-group
SerializedColumn reuse across groups/files/threads incl. nested, poisoning pool; #303/#304/#306), **BSA1** 0xCE
(BSS/ALP round trips over drawn lengths, nulls, pages, bit widths, exceptions; three read APIs + Arrow; #300/#301).
The structured page mutator over 30 BSA1 BSS files (`PLANK_BSA1_BSS_ONLY=1 PLANK_BSA1_DUMP=<dir>`): 4,644 mutants,
0 findings. Checked-access build over the BSA1/RGL1/HCK1 seeds: 0 `PLANK-OOB`. Random sweep (3,300 fresh inputs):
RGL1 2,000 (2.5M rows, 2,967 files), BSA1 1,000 (48M values, 24k tier comparisons) clean; HCK1 300: only the #292 scan
findings (incl. 3 hits of case C). Open findings are known ids for AFL (`page-scan-32bit-chunk`, `oversize-page-buffer`,
HCK1 signatures only; the INDEX_PAGE refusal is tolerated inside HCK1 unless `PLANK_HCK1_STRICT_INDEX_PAGES=1`).
Overnight (2026-12-12, delta): HCK1 also merges (1-2 copies, offsets past 8 GiB) and appends the huge files into a
sparse destination and re-checks the output, and reads them through the generated row reader; RGL1 also drives the
nested pipeline `Append` (#303) against row-by-row bytes. Two more random shards (7,080 inputs: 3,660 RGL1 incl. 520
nested-append runs, 2,240 BSA1 / 112M values, 180 HCK1 incl. 80 merged/appended outputs): only the known findings.
Fix-sibling review with no new defect: #278 (read-ahead binding copy), #281, #283, #289-#291 (statistics; FullValueOracle
checks the column index), #294 (single nested level decoder), #295, #298, #299, #303x#306 (discarded Append rows are fully
cleared), #304x#218 (retained latest-row-group values cleared after use, repeated columns refused). Observation, not
reproduced: SchemaElement field 7 (scale) resets an earlier field 8 (precision), so out-of-id-order fields would lose
the precision (writers emit fields in id order). ALP (#301) now has an independent oracle: `ReferenceAlp.cs`, a decoder written from parquet-format AlpEncoding.md
(no Arrow/ParquetSharp reader supports ALP). (1) Every ALP page Plank writes decodes bit-exactly with it (BSA1:
17k pages, 16M values). (2) BSA1 "spec pages" (`AlpSpecPages.cs`) encode pages Plank never writes (vector sizes
2^3..2^15, bit widths 0..64/32 incl. all-ones deltas, wrapping frame of reference, 0..n exceptions, counts at vector
boundaries, 1-3 pages, REQUIRED/OPTIONAL) and Plank must read what the spec decoder reads: 3,000 files / 17.7M values
exact. (3) Half of them get one mutation (truncation, trailing bytes, num_elements, log2 vector size, mode bytes,
exponent/factor, exception count/position, bit width, vector offset, frame of reference, random byte): 1,514 mutants,
the 480 the spec decoder rejects are all CorruptParquetException in Plank, the 942 it accepts read identically.
Sibling audit (fix patterns of #276-#306, siblings probed): #276 every slot site grows; #280 every public struct's
default instance (129 members + 9 ref-struct members) refuses with InvalidOperation/ObjectDisposed; #282/#306 the dataset
writer clears its slots fully; #286 every metadata value type read twice compares equal; #287 readers treat
WorkerCount <= 0 as one worker; #289 unsigned 8/16/32/64 crossing the sign bit, 4 encodings x 4 orders x 2 page
versions through the full-value oracle (116 files, 6,608 pages) clean; #290 all remaining ColumnStatistics.Empty sites
are value-less; #298 sibling found in the appender (above). Structured mutator over Plank's OWN files across the writer option matrix (`Replay writer-matrix <dir> <n> <seed>`,
`WriterMatrixSeeds.cs`: 7 physical/logical types x every accepted encoding x 6 codecs x V1/V2 x page index/CRC/bloom x
required/optional x page sizes x 1-3 row groups, long binaries for #291): 360 seeds, 12,628 mutants, 24 mutation kinds.
23 kinds clean; the 39 findings are all `hybrid-overflow` in the generic `DecodeDictionaryLiteralIndexes<T>`
(IndexOutOfRange / ArgumentOutOfRange, and NestedColumn accepting what the flat path rejects), i.e. the still-open
canary class (round2-findings #0/#1), reproduced on Plank-written INT32/INT64/FLOAT/DOUBLE dictionary columns with
every codec and both page versions; binary/decimal dictionaries (the guarded `int` overload) never hit it.
Concurrency at scale, CON1 (0xCF, `ConcurrencyCases.cs`): 2-6 pipeline writers at once (RowApiMaxParallelism
1-16, GetRow + Append, jittering streams and onFlush callbacks, thread-pool pressure) and 2-6 row readers (WorkerCount
1-16, read-ahead 0/1) on ONE shared default or poisoning pool, over RowFuzzWide (all primitives, unsigned, ALP, four
decimal layouts, converter, Guid, temporal), RowFuzzWideNullable and RowFuzzDeep (lists/maps/structs); plus concurrent
partitioned dataset writers with a second session appending into the existing partition files. Oracles: every concurrent
output byte-identical to the single-threaded one, every row read back, Arrow full-value oracle on the reference and on
every partition file, pool fully returned, 5-minute deadlock watchdog. Dataset lifecycle kind: two sessions with
DatasetFilePath rollover (small TargetFileSizeBytes) in concurrent replicas vs serial bytes, every part through Arrow,
parts in order = partition rows, parts merged with ParquetFileMerger -> Arrow + full and projected read-back.
CON1 totals so far (5 local shards + lifecycle run, ovh queue saturated): 2,405 concurrent writes byte-identical to serial,
1,788 concurrent reads, 72 dataset partition files with appends, 22 lifecycles / 8,008 rolled-over parts / 68 merged
partitions: clean. Second shard (20 inputs x 8 iterations:
600 concurrent writes, 464 concurrent reads, 26 dataset files): clean. First shard (20 inputs x 3 iterations: 255
concurrent writes, 210 concurrent reads, 10 dataset partition files incl. appends): clean. HCK1 now also writes
split-block bloom filters past 4 GiB (MightContain for every present value, also after merge/append) and runs every
read path even when one fails: nothing beyond the #292 scan finding.
Metadata trust, MET1 (0xD0, `MetadataTrustCases.cs`): hand-built valid files (1-3 row groups, REQUIRED + OPTIONAL INT64,
PLAIN/dictionary pages, optional offset index, column index, bloom filters) with 1-2 lies among 21 kinds (offset-index
offset/size/first_row_index shifted, swapped, dropped, duplicated, into another chunk or the footer; column-index
null_pages/min/max/null_counts/boundary/short lists; dictionary/data page offsets, total_compressed_size, num_values,
file_offset; row-group and file num_rows; bloom offset into data). Every read path (Column<long?>, NestedColumn,
page-pruned reads, row reader, physical cursor, OpenPages, bloom) must throw CorruptParquetException or return the
pages' true values. 10,000 inputs / 185k path checks (normal build) and 3,000 / 55k (checked build: 0 PLANK-OOB): every
offset-index, column-index, num_values, num_rows, file_offset and bloom lie is either rejected cleanly or harmless; the
two findings above come from chunk-extent lies. Observation (not counted as a finding): a data_page_offset pointing into
another column's chunk makes the column readers decode that chunk's bytes (Arrow does the same; only a cross-chunk
overlap check could tell); the raw page cursor likewise reads whatever extent the footer declares.
TRN1 (0xD1, #291 truncated bounds): 3,000 inputs, 2,964 files / 48,642 column-index pages vs Arrow, 11,924 pruning
probes (equality and range predicates on the page and chunk bounds, 130k pages pruned): no matching row ever lost and
every inexact bound on the correct side; findings only the two interop rows above (FLBA truncation counted as known,
`PLANK_TRN1_STRICT=1` reports it). Scale probes (dictionary fallback / huge NDV): 2M distinct 50-200-byte strings,
3M rows switching from 1,000 to millions of distinct values mid-chunk, 1.2M distinct 1 KB strings (1.2 GB file): Plank
read-back exact, pyarrow digests identical, fallback declared correctly (PLAIN / PLAIN+RLE_DICTIONARY), 4 MB bloom
filters checked with an independent SBBF/xxHash64 implementation: 0 of 5M present values missing, 0.02-0.10% false
positives.
#291 interop/column index (probe): Plank reports every truncated column-index bound as inexact and keeps an un-incrementable
all-0xFF max whole; ParquetSharp throws a managed ParquetException on the FLBA statistics (pyarrow aborts); Parquet.Net
returns null FLBA statistics and decodes the mid-code-point STRING min with U+FFFD (a min greater than the real one).
Values larger than the page (3-9 MB strings, 64 KB page target, Snappy): required/optional x PLAIN, RLE_DICTIONARY,
DELTA_LENGTH_BYTE_ARRAY, DELTA_BYTE_ARRAY x V1/V2: Plank read-back exact, pyarrow digests identical (16/16).
Dictionary at the size limit: no byte budget exists (finding above); a 1.9 GB dictionary page round-trips through Plank and
pyarrow, 2.25 GB throws OverflowException.
External readers over Plank's own files (`PLANK_INTEROP_DUMP=<dir>` in FullValueOracle keeps every distinct file Plank
wrote and reads back; the whole writer corpus gives 943 files: every route, types/logical types, nested, every
encoding/codec/page version, page index, bloom, #291 truncation, key-value metadata, sorting columns, field ids,
dataset/merge/append outputs). `fuzz/tools/interop-check.py` (uv: pyarrow 26 with page-CRC verification and every
metadata accessor + dataset filters, DuckDB 2.0.1 read_parquet + parquet_metadata/parquet_schema, polars; values compared
with pyarrow on a canonical form, each file in its own process) and `fuzz/tools/interop-parquetnet` (Parquet.Net 6.0.3,
statistics + untyped deserialization). Classification:
- Plank defects: only the #291 FLBA truncation (4 files: pyarrow aborts) and invalid-UTF-8 STRING bounds (findings above).
- Expected: ALP (preview encoding, opt-in per column) unreadable by pyarrow/DuckDB/polars/Parquet.Net (312 files).
- Reader limitations/bugs (notes): polars panics (Rust unwrap) on the unknown ALP enum and on INTERVAL, has no GEOMETRY
  variant, rejects the Null logical type and FLBA BYTE_STREAM_SPLIT, and returns wrong values for extreme timestamps
  (sign flips where pyarrow and Plank agree); DuckDB lacks FLBA BYTE_STREAM_SPLIT and BSON, rejects out-of-range
  timestamps/dates, and parses GEOMETRY values as WKB; Parquet.Net lacks BYTE_ARRAY DECIMAL, FLOAT16, nested lists/maps
  (untyped), DELTA_BINARY_PACKED decimals/timestamps, extreme dates; pyarrow cannot convert ns-timestamp statistics to
  datetime.
- Observations (caller data, Plank passes it through unvalidated): raw byte[] into DECIMAL columns (an empty array is
  rejected by Arrow), raw bytes into ENUM columns (invalid UTF-8), arbitrary bytes into GEOMETRY.
All other values: pyarrow, DuckDB and polars agree with each other and with Plank on every readable column.
Scale shard (`agents/delta/campaign/interop.sh`: 200 random inputs x 9 writer routes -> 1,199 distinct Plank files):
46 pyarrow aborts (#291 FLBA truncation) and 38 UnicodeDecodeError (#291 STRING bounds) dominate; everything else is in
the reader-limitation / caller-data classes above; no new Plank defect.
Reverse interop (`fuzz/tools/foreign-writers.py`, uv: DuckDB 2.0 COPY TO across ROW_GROUP_SIZE / compression+levels /
PARQUET_VERSION / DICTIONARY_SIZE_LIMIT with unsigned, HUGEINT, DECIMAL(4/18/38), UUID, ENUM, INTERVAL, TIMESTAMPTZ/_NS/_MS/_S,
TIME, BLOB, STRUCT/LIST/MAP/LIST<STRUCT>; pyarrow 26 across version 1.0/2.4/2.6, data_page_version, per-column dictionary,
column_encoding PLAIN/DELTA_*/BYTE_STREAM_SPLIT/RLE, page index, statistics, page CRC, coerce_timestamps, non-compliant
nested names, store_schema, sorting_columns, size statistics; polars across compression+level, statistics, data_page_size,
row_group_size, use_pyarrow): 240 files through the reader target (every column, every read API and twin path vs Arrow):
0 value mismatches over 7,357 columns, 0 faults besides 5 harness memory-budget trips (polars files with one row per row
group x the target's dozens of read paths; one plain Plank pass allocates < 1 MB). Harness gap fixed on the way: fields
of optional groups (two or more definition levels, every foreign struct) were read only through the flat API, which
refuses them, so neither the reader target nor the Arrow value capture ever compared them (`ColumnTrace.IsNestedShape`:
accepted foreign files 182 -> 223, compared columns 4,787 -> 7,357; existing reader corpora unchanged). Structured mutator
over 208 foreign seeds (6,840 mutants): only the open canary class (hybrid-overflow in the generic dictionary literal
decoder, incl. its silent and twin-path variants). 219 foreign seeds <= 8 KB in `fuzz/reader-foreign-seeds`. Parquet.Net 6 writer (`fuzz/tools/foreign-parquetnet`: compression,
row-group size, dictionary threshold/sample, DateOnly/TimeOnly, INT96 DateTime, UUID, DECIMAL(38,18), lists, maps, structs):
80 files, all accepted after two more harness fixes (UUID columns were drained as Column<Guid>, which the columnar API refuses
by design, rejecting every UUID file; a DECIMAL wider than System.Decimal rejected the whole file instead of being read
physically): 43,312 columns / 148,671 values vs Arrow, 0 mismatches; foreign pyarrow/DuckDB/polars files now 240/240 accepted.
Real AVX-512 run of #300 (kuinox-desktop, `Avx512F.IsSupported` true, 2026-12-12): 3,000 BSA1 inputs through the
64-bit BYTE_STREAM_SPLIT AVX-512 loop and the 32-bit AVX-512 branch: 140M values checked across the three read APIs,
34M vs Arrow, 72k tier comparisons (all tiers natively), 3,000 spec ALP files + 1,475 mutants: 0 faults. (The
`DOTNET_EnableAVX512F=0` reference run still reported AVX-512 enabled on this runtime; the scalar reference comes from the
mirror tiers.) MET1 scale: 220,000 inputs / 3.9M path checks (ovh: 170k; kuinox-desktop AVX-512: 50k): only the counted known extent-trust
classes (one harness crash on the desktop shard: a deferred "offset index into the footer" lie indexing an entry a later
"oi-drop" lie removed; fixed). CON1 concurrency totals: 2,405 concurrent writes byte-identical to serial, 1,788 concurrent
reads: clean.
Failure paths of the new write code (RGL1 "faults" kind, `Plank.Fuzzing/FaultInjectionCases.cs`): an IOException or a
short write (half the bytes land) at the Nth stream write, a pool `Rent` failure at the Nth rent, or a throwing onFlush
callback / dataset route, during the parallel pipeline writer (Append batches mixed with GetRow, parallelism 1-16,
capacity 1-600), the per-row-group writer over several row groups (#304), the dataset writer and a nested pipeline writer
(lists/maps/records, #306), under a 120 s watchdog and a poisoning pool. ~4,950 fault runs (2,750 faults fired, 2,200
fault-free): every fault surfaced with the injected exception in its chain, no hang, no double return, nothing written to
the stream after the fault, every fault-free file and every fresh writer on the same pool afterwards read back exactly;
one library finding, the encoder scratch leak above (counted as `knownEncoderLeaks` unless `PLANK_RGL1_STRICT_FAULTS=1`).
Logical types at their limits on foreign files (`fuzz/tools/logical-limits.py`: pyarrow DECIMAL(1..38, scale 0..p) as
FLBA/INT32/INT64/dictionary with +-(10^p-1) and the smallest steps, DECIMAL256(76), TIMESTAMP ms/us/ns naive/UTC/offset
at int64 min/max, 0001/9999, pre-1970, INT96 at the ns range ends and at 9999 (us), DATE32 at int32 min/max, TIME32/64
at 0 / last tick / outside the day, UUID all-zero/all-FF, FLOAT16 extremes, INT8..UINT64 limits, DURATION; DuckDB
HUGEINT/UHUGEINT (written as DOUBLE), DECIMAL(38,0/10/38) incl. +-79228162514264337593543950335/6, TIMESTAMP/_S/_MS/_NS/TZ
at their ranges and +-infinity, DATE +-infinity, TIME 24:00:00, TIMETZ, UUID, INTERVAL, unsigned/signed limits, nested;
V1/V2/ZSTD; 135 files, all <= 8 KB, as `reader-foreign-seeds/limits-*`). `fuzz/tools/logical-limits-check` reads every
leaf through Column<T?> / NestedColumn<T> as int/long/double/float, DateTime, DateTimeOffset, DateOnly, TimeOnly,
TimeSpan, decimal, Guid, ulong, uint, Half, Int128, and `logical-limits-compare.py` derives each expected value from
pyarrow by the spec: 630 values equal, every out-of-CLR-range value refused with CorruptParquetException ("outside the
range representable by a date and time / a date / a time of day": 27 refusals, never a wrapped value), the rest binding
diagnostics or NotSupported (decimal precision > 29; TimeSpan/Half/Int128 are not supported CLR types). The reader
target (all read paths vs Arrow, with the new `PLANK_FUZZ_TRACE_REJECT=1` and `PLANK_MATRIX_REFUSALS=<file>` logs) also
agrees on all 112 accepted files. One finding (nanosecond rounding above). Notes: a valid file holding one timestamp,
date or time outside the CLR range is refused as CorruptParquetException even though the file is not corrupt (Column<long>
reads it; NotSupported would describe it better); DuckDB V2 DELTA_BINARY_PACKED pages of full-range INT32 values (deltas
past int32) are refused by Plank ("minimum delta exceeds the supported maximum") and by Arrow ("InitBlock EOF") alike;
Guid on an INT32/INT64 column is refused with the misleading "contains variable-length bytes and must be read as
'System.Byte'".
polars writer (native and use_pyarrow; Datetime us/ms-UTC/ns at their ranges, Date at int32 max, Time, Duration,
Decimal(38,0/20)/(10,2), Int8..UInt64 limits, nested lists/structs; 32 files, also `reader-foreign-seeds/limits-pl-*`):
141 values equal pyarrow, DATE int32-max refused as Corrupt, no disagreement (pyarrow cannot open the two nested polars
files: polars put an Int128 in the Arrow schema).
Writer side (`fuzz/tools/logical-limits-writer`): DateTime/DateTimeOffset Min/Max, pre-1970 sub-unit ticks, the
nanosecond range edges, TIME Min/Max, DATE Min/Max, DECIMAL(9..29) at +-(10^p-1) and +-decimal.MaxValue, UUID through
SerializedColumn<T?>: every in-range value round-trips (floored to ms/us, as pyarrow reads it back: same raw values),
out-of-range nanosecond values are refused with a bare `OverflowException` ("Arithmetic operation resulted in an overflow",
no column named: a note), DECIMAL(38) is refused for System.Decimal by design (row 13).
Background campaign (2026-12-12 afternoon, ovh jobs <= 4 CPUs, scratch removed at exit; scripts
`agents/delta/campaign/camp*.sh`, rotating seeds, normal and checked builds): MET1 1,038,000 inputs / 19.2M path checks
(only the counted known extent-trust classes); structured mutator over the foreign + logical-limits seeds 520,000
mutants and over writer-matrix seeds 8,900 mutants (only the open canary class and the known incomplete-#293 zero-length
run; no PLANK-OOB on the checked build); RGL1 11,000 inputs (1,427 fault runs, 3 known encoder leaks, nothing else);
CON1 42 inputs (486 concurrent writes / 279 reads byte-identical or exact). Later rotations are added below as they finish.
Rotation 2: MET1 checked 200,000 inputs (30.5M checked accesses, 0 violations); structured mutator, checked build, over
the foreign + limits seeds 132,447 mutants (445M checked accesses): only the canary (one PLANK-OOB at the INT64 11-bit
literal core, the known canary site) and #293; writer-matrix 90,913 mutants (normal): canary only. RGL1/CON1 shards were
OOM-killed (native pool memory in 3-5 GiB pods, harness sizing, no result) and are rerun in smaller chunks.
Rotation 3: MET1 1,200,000 inputs (22.2M path checks; checked build 304M accesses, 0 violations), RGL1 32,000 inputs
(3,849 fault runs, 2,139 fired, 0 writes after a fault, 1,015 retries refused, 8 known encoder leaks; checked build 286M
accesses, 0 violations), CON1 35 inputs in 5-input chunks (429 concurrent writes / 249 reads exact; inputs 35-39 of the
seed set exceed 5 GiB: the poisoning pool quarantines every returned buffer until the run ends, a harness sizing limit),
structured mutator 717,519 mutants (foreign seeds normal + checked, writer-matrix): only the canary and #293.
Plank master moved to 166c90e (#322: release workflow only, no library change): no rerun needed.
Rotation 3 (rest) + 4: RGL1 checked 8,000 inputs (1,006 fault runs; 1.2G checked accesses, 0 violations), MET1
1,200,000 inputs (22.2M path checks; checked 304M accesses, 0 violations), structured mutator 605,107 mutants (foreign
normal + checked, writer-matrix checked): only the canary and #293. The checked runs report the canary as PLANK-OOB in
four dictionary-literal kernels, all 1-2 bytes past the payload under a hybrid-overflow mutant: INT64 11-bit core
(ColumnChunkReader.cs:4113/4115), INT32 11-bit core (:4021) and INT64 wide scalar (:4213), besides the documented INT32
small-width core: the canary fix has to bound the literal group count before dispatch, not patch one kernel.
Rotation 4 (rest) + 5: MET1 1,200,000 inputs (22.3M path checks; checked 304M accesses, 0 violations), RGL1 30,000
inputs (3,795 fault runs, 2,074 fired, 0 writes after a fault, 974 retries refused, 2 known encoder leaks), structured
mutator 714,626 mutants (checked 1.77G accesses): only the canary (PLANK-OOB at the sibling kernels above) and #293.
Campaign total so far: MET1 4.84M inputs, RGL1 ~111k inputs (~13.7k fault runs), structured mutator ~2.65M mutants,
CON1 ~120 inputs: no new library finding.
Rotation 6 on Plank master 8bdd619: MET1 1,000,000 inputs (18.5M path checks, only the counted classes), RGL1 30,000
inputs (3,730 fault runs, 2,077 fired, 0 writes after a fault, 9 known encoder leaks), structured mutator 583,054
mutants (foreign + writer-matrix): only the canary. The #293 class (`values-havoc` twin disagreement "RLE run length must
be positive", ~50 per foreign shard on b822735) is gone: #308 fixes it.
Rotation 7 on 8bdd619 (normal + checked): MET1 1,200,000 inputs (22.2M path checks; checked 304M accesses, 0
violations), RGL1 checked 8,000 inputs (1,016 fault runs, 2 known encoder leaks; 1.29G accesses, 0 violations),
structured mutator 675,263 mutants (2.86G checked accesses): only the canary, reported as PLANK-OOB at the INT32
small-width core (ColumnChunkReader.cs:3954 on 8bdd619) and the INT64 wide scalar kernel (:4199). #293 class stays gone.
Rotation 8 on 8bdd619: MET1 1,000,000 inputs (18.5M path checks), RGL1 30,000 inputs (3,783 fault runs, 7 known encoder
leaks), structured mutator ~253,000 mutants (writer-matrix + partial foreign rounds; checked 1.3G accesses): only the
canary (PLANK-OOB at the INT64 wide scalar kernel). The foreign-seed structured shards were OOM-killed at 3 GiB in round
2; replayed locally the same round peaks at 1.56 GB RSS and completes (pod memory also counts the unpacked runtime and
scratch): harness sizing, structured shards now get 4 GiB.
Rotation 9 on 8bdd619: MET1 1,200,000 inputs (22.3M path checks; checked 304M accesses, 0 violations), RGL1 checked
8,000 inputs (1,022 fault runs, 3 known encoder leaks; 1.18G accesses, 0 violations), structured mutator 670,460 mutants
(foreign normal + checked at 4 GiB, writer-matrix checked; 3.07G checked accesses): only the canary (PLANK-OOB at the
INT32 11-bit core :4021 and INT64 wide scalar :4198). #293 class stays gone.
Rotation 10 on 8bdd619: MET1 1,200,000 inputs (22.3M path checks; checked 305M accesses, 0 violations), RGL1 30,000
inputs (3,762 fault runs, 2,081 fired, 0 writes after a fault, 5 known encoder leaks), structured mutator 712,973 mutants
(checked 1.72G accesses): only the canary (PLANK-OOB at the INT64 11-bit core :4117 and INT32 small-width core :3954).
Rotation 11 on 8bdd619: MET1 1,200,000 inputs (22.2M path checks; checked 304M accesses, 0 violations), RGL1 checked
8,000 inputs (964 fault runs; 1.27G accesses, 0 violations), structured mutator 674,885 mutants (checked 3.77G accesses):
only the canary (PLANK-OOB at the INT32 small-width core :3943/:3954, INT32 11-bit core :4021, INT64 11-bit core :4117,
INT64 wide scalar :4198/:4213).
Campaign total on b822735 + 8bdd619: MET1 11.64M inputs, RGL1 ~247k inputs (~31k fault runs), structured mutator
~6.2M mutants, CON1 ~120 inputs: no new library finding beyond rows 15-18.
Retry on the faulted pipeline writer (flat and nested; 236 retries in 958 more fault runs): more rows + Complete always
throw, and Reset to a fresh stream is always refused (never a silently completed file).
RRS1 round 2: random schemas regenerated with seeds 5-8 (1,740 generated, 1,158 accepted, rejections only PLANKGEN003/004
diagnostics, 0 generator crashes or uncompilable output); new route 3 writes Append (#303) batches mixed with GetRow
into a scratch stream (rows reversed), Resets the completed writer to the real stream and writes them again (#306
recycled slots), and requires the file to be byte-identical to one-by-one GetRow on a fresh writer when every column
is assigned (#303's contract). 43,000 RRS1 inputs (10,682 through route 3, 2,864 byte-identity comparisons) + 1,500
RRD1 dataset inputs, all through Arrow and the generated reader: 0 faults.

## THE canary (revealed 2026-11-28; external report by CurtHagenlocher) — re-found by the fuzzer

- **Dictionary literal-run group count overflows in `ColumnChunkReader.DecodeDictionaryIndexesIntoBuffer<T>`** (the
  generic overload behind the typed, nullable, converted and nested decoders of every non-binary dictionary column):
  `literalCount = (header >> 1) * 8U` and `literalByteCount = ((literalCount * bitWidth) + 7) >> 3` wrap in unchecked
  `uint` for huge bit-packed group counts, so the literal slice is nearly empty and `DecodeDictionaryLiteralIndexes<T>`
  reads past it — an out-of-bounds read that either throws `IndexOutOfRange`/`ArgumentOutOfRange` or silently decodes
  indices from bytes outside the run. The `int` overload (binary dictionaries) guards `literalGroupCount > uint.MaxValue / 8`
  and computes in `ulong`. Repro: [`repros/dictionary-literal-group-overflow/`](repros/dictionary-literal-group-overflow/).
  **Found by fuzzing, without special-casing:** after the structured mutator gained arithmetic-overflow boundary values for
  every count/length field (`StructuredPageMutator.Overflow.cs`), an ordinary run over the committed pyarrow + gap seeds
  reported it at the **156th** structured mutant (5 reports in the first 2,580 mutants, all this bug; again at #2,974 on a
  Brotli-recompressed page) — the exception variant (scalar span bounds trip). With the twin-path oracle (every Plank decode
  path of the same column, incl. `NestedColumn` on flat columns, must agree) and full (2^width-entry) dictionaries, the
  **silent** variant is reported at mutant **#22** of the same run: on the unmodified pyarrow seed `pa-u8_opt-v1.0-dp2.0-d1-r00.bin`
  `Column<T?>` rejects "RLE literal run group count 536870918 is too large" while `NestedColumn` (generic overload) wraps
  536870918·8 to 48 and returns data without error. The checked agent's bounds-checked build confirms the over-read
  (`PLANK-OOB` read of 8 bytes at offset 0 of a 5-byte span on AVX2, silent there; scalar/SSE throw; on the fuzzer's own
  repro: `PLANK-OOB read of 2 byte(s) at offset 8 of a 8-byte span` at ColumnChunkReader.cs:3911,
  `DecodeDictionaryLiteralInt32IndexesSmall`, before the exception), see
  `Plank.Fuzzing.Checked/Probe/README.md`; page guards cannot see it (in-buffer sub-slice over-read,
  [`notes/guard-vs-canary-in-buffer-overread.md`](notes/guard-vs-canary-in-buffer-overread.md)).
  Harness gap that hid it from the reader target: a flat dictionary column was read only through the validating batched
  path and the first `CorruptParquetException` ended the input; the target now runs the twin-path check (every column ×
  every path, isolated) for every input. Why it was missed before: no mutator wrote a group count whose products with ×8 / ×bit width
  wrap 32 bits while keeping the page envelope valid, and byte-level mutation cannot plant such a varint inside a
  compressed, CRC'd page.

## Library defects found by the overflow-boundary mutations (oracle agent, 2026-11-28)

- **The whole-page (nested) decoder accepts dictionary pages the flat decoder rejects** (twin-path oracle). On the same
  flat dictionary column, `NestedColumn<T>` returns values where `Column<T?>` throws `CorruptParquetException`: (a) a
  REQUIRED column's v2 page declaring level bytes is decoded with the values shifted past them; (b) zero-length RLE runs
  in the index stream are accepted (the generic `DecodeDictionaryIndexesIntoBuffer<T>` lacks the `runLength == 0` check of
  the `int` overload). Silent acceptance of corrupt data on one path; same generic-overload drift as the canary.
  Repro: [`repros/nested-path-accepts-what-flat-rejects/`](repros/nested-path-accepts-what-flat-rejects/).

- **v2 page level byte lengths overflow `int` → `OverflowException`.** A DataPageV2 header with
  `repetition_levels_byte_length` (or definition) = 2147483647 makes `checked((int)(rep + def))` throw `OverflowException`
  in `ParquetPageCursor.ReadPage` / the fixed-width batch start, before the "level bytes exceed the page payload" check
  reports `CorruptParquetException`. Checked arithmetic (no memory unsafety); malformed input escapes with the wrong
  exception type. Repro: [`repros/v2-level-length-overflow/`](repros/v2-level-length-overflow/) (4 seeds hit it in the
  first ~30k mutants).

## Library defects

All found by the reader/writer fuzz targets or their oracles, all fixed.

| Defect | Fixed in | Repro |
|---|---|---|
| Malformed DELTA_BINARY_PACKED batches escape as `ArgumentOutOfRangeException` from the INT32 and INT64 readers instead of `CorruptParquetException` | [#216](https://github.com/Kuinox/Plank/pull/216) | Saved queue inputs, not committed |
| DECIMAL columns with Bloom filters enabled throw `NotSupportedException` when written | [#215](https://github.com/Kuinox/Plank/pull/215) | [`writer-gap-findings/decimal-bloom/`](writer-gap-findings/decimal-bloom/) |
| A `DefaultParquetBufferPool` whose constructor throws crashes the process later, from its finalizer | [#214](https://github.com/Kuinox/Plank/pull/214) | [`repros/buffer-pool-partial-ctor/`](repros/buffer-pool-partial-ctor/) |
| Optional FIXED_LEN_BYTE_ARRAY values written from `ReadOnlyMemory<byte>?` get length prefixes: Plank can't read the file back, PyArrow reads shifted values | [#217](https://github.com/Kuinox/Plank/pull/217) | [`repros/optional-fixed-memory-plain/`](repros/optional-fixed-memory-plain/) |
| Appending to the latest row group fails for a valid DECIMAL column | [#218](https://github.com/Kuinox/Plank/pull/218) | Not committed |
| Snappy blocks whose literal overruns the declared length are accepted (bug in Snappier 1.3.1) | [#220](https://github.com/Kuinox/Plank/pull/220) | `SnappyCorruptionTests` in Plank |
| Row-group row writer (`CreateRowWriter(RowGroupWriter)`) writes past its column buffers when `GetRow()` is called more than `RowApiInitialRowCapacity` times (heap corruption, then `No more row slots are available.`). Missed for weeks because the `RWG1` direct route always set the capacity to the row count; found once they were drawn independently (2026-11-27) | [#276](https://github.com/Kuinox/Plank/pull/276) | [`corpus/rowapi-direct-rowgroup.bin`](corpus/rowapi-direct-rowgroup.bin) |

An earlier campaign (Nov 2–5) found a series of page-header and metadata
validation gaps: wrong Thrift wire types, missing required fields, quadratic
header probing. Their fixes landed as #169 and #171, and in reworked form as
#177, #179, #181, #182 and #184.

## Open

- **Not a library bug: "append drops FLOAT/DOUBLE sort metadata" (triaged 2026-11-27).** The two
  writer-gap seeds were a harness error: cases 3/4 of the append-sorting route derived `incoming` from
  `retained[^1]` in the same loop that filled `retained`, so the appended values were out of order and dropping
  the metadata was correct. Harness fixed; repro and explanation in
  [`repros/append-floating-sort-metadata/`](repros/append-floating-sort-metadata/). Plank #219 is unrelated.
- **Reader disagreements are untriaged.** The `20261111ae` replay logged
  2,439–3,041 inputs per CPU tier where Plank and an independent reader
  (Arrow, Parquet.Net) disagree. Most are expected to be malformed-file
  acceptance differences, but the Snappy defect came from this pile and it has
  not been worked through. The saved inputs (`fuzz/disagreements/`) are not
  committed.
- **Dead-code candidate: `ColumnChunkReader.TryDecodeBinaryDataPage`.** Every
  supported flat binary page is handled by batch decoding before this method is
  reached. It is still on master; the removal plan and the compatibility check
  it needs first are in the notes ("Dead-code removal audit").
- **Reader AFL stability is about 60%.** Partly explained by the shared adaptive
  buffer pool and a pending Parquet.Net oracle task; the rest is unknown.
- **Writer coverage replays sometimes report extra faults** (runs `ab`, `ac`,
  `ad`). A plain replay of the retained `ad` inputs only shows the known, now
  fixed, sorting defect; the `ab` inputs were not kept. Not classified as a
  library defect.

## Open library defects found by the wide row-API routes (rowapi agent, 2026-11-27)

- **`TargetDataPageSizeBytes = int.MaxValue` overflows the buffer pool.** `ParquetWriterOptions.Validate` accepts it
  (the limit is `<= int.MaxValue`), but the first byte-array page then throws `OverflowException` from
  `DefaultParquetBufferPool.Rent` (`BufferWriter.EnsureCurrentSegment` → `Rent`). Repro:
  [`repros/rowapi-page-size-int-max/`](repros/rowapi-page-size-int-max/) (an `RWW1` row-API input). The wide routes cap the
  drawn page size at 2^29 so this does not mask other faults.
- **Dataset append with `AppendToLatestRowGroup = true` fails for a column with a value converter.** Re-opening an existing
  partition file reaches `LatestRowGroupValues.ReadFixed<int>` which throws `InvalidOperationException: Column 'Tag' uses a
  converter for 'RowFuzzId' and cannot be read as 'Int32'` (`ParquetWriter.OpenAppendFile`). Repro:
  [`repros/dataset-append-latest-converter/`](repros/dataset-append-latest-converter/) (an `RDN1` input; replay it with
  `PLANK_FUZZ_APPEND_LATEST_CONVERTER=1`, the option is off for the converter-bearing wide schemas by default).
- **A column a row never assigns keeps the previous row group's value (row API slot reuse).** `RowApiColumnWriteState<T>.ResetForReuse`
  clears only reference-typed buffers, so after a row group is written the reused slot still holds the earlier rows' scalar
  values (and records' scalar leaves). A later row that skips such a column is written with that stale value; reference columns
  (null) and nested collections (`RowApiNestedLeafBuffer`: an unassigned row is written as a null collection) behave correctly.
  Nothing documents "assign every column of every row". Repro: [`repros/rowapi-unset-column-stale-value/`](repros/rowapi-unset-column-stale-value/)
  (`RUS1`, fails: `unset Id read 7, expected 0`). The wide routes leave columns unassigned only where the behaviour is defined
  (reference columns, nullable collections) and skip the comparison for unassigned scalar columns.
- **Source generator emits uncompilable code for a column name containing `"`.** `Escape()` in `ParquetRowGenerator` and
  `NestedParquetRowEmitter` uses `SymbolDisplay.FormatLiteral(value, quote: false)`, which does not escape the double quote.
  `[ParquetColumn("a\"b")]` yields `Leaf("a"b", ...)`. (A compile-time defect; no fuzz seed.)
- **Negative `Execution.WorkerCount` gives `OverflowException` from the row writer** (found by the
  `0xDD EXEC` route, `PlankExecutionFuzzTarget`). With `RowApiMaxParallelism` unset,
  `ParquetWriterOptions.RowApiMaxParallelism` evaluates `checked((uint)Execution.WorkerCount)`; the generated
  `CreateRowWriter(stream, options)` reads it before `Validate()` runs, so `WorkerCount = -1` (or `int.MinValue`)
  surfaces as `OverflowException` instead of the documented `ArgumentOutOfRangeException(WorkerCount)`.
  Low severity (invalid input is rejected either way). The harness accepts both types.

## Open library defects found by the full-value oracle (oracle agent, 2026-11-27)

Both are symmetric in Plank's writer and reader (Plank and Arrow read the written metadata back
unchanged), so no round trip could see them; `FullValueOracle.VerifyWritten` recomputes the
metadata from Arrow-decoded values.

- **`distinct_count = 0` for columns without a defined sort order.** INT96, INTERVAL, GEOMETRY and
  GEOGRAPHY chunks get `statistics { null_count, distinct_count: 0 }` whatever their values (no min/max,
  which is right). Repro: [`repros/statistics-distinct-count-zero-unordered/`](repros/statistics-distinct-count-zero-unordered/)
  (13 writer seeds hit it, e.g. `corpus/encoding-plain-int96.bin`).
- **`uint`/`ulong` written to an unannotated (signed) INT32/INT64 column get statistics in unsigned order.**
  `CreateSerializedColumn<uint>` on `Leaf(..., Int32)` with no logical type is accepted and writes
  `min_value = 0, max_value = -1` for values `{0, 1, 65536, 1000000, 0xFFFFFFFF}`: min > max in the column's
  signed order, so `col < 0` pruning skips a chunk containing -1. Repro:
  [`repros/statistics-uint-in-signed-int32-order/`](repros/statistics-uint-in-signed-int32-order/)
  (`writer-gap-seeds/delta-binary-packed-int32/public-generic-dispatch.bin`).

- **Narrow unsigned reads wrap silently (read-API matrix).** `RowGroup.Column<byte|ushort|uint>` (and `<T?>`,
  `NestedColumn<T>`, row-reader descriptors) on *any* INT32 column — unannotated, DATE, TIME, INT(16, signed),
  INT(32, unsigned) — and `<ulong>` on INT64 return the value truncated to the CLR width (unchecked cast): DATE
  2019-04-15 (day 18000) reads as `byte` 80, -300 as 212. `sbyte`/`short` are refused (`NotSupportedException`), so
  this is not a deliberate "raw bits" contract. Repro: [`repros/narrow-unsigned-reads-wrap/`](repros/narrow-unsigned-reads-wrap/)
  (explicit test `Repro_NarrowUnsignedReadsWrapSilently`). The matrix excludes exactly this wrap shape unless
  `PLANK_FUZZ_STRICT_NARROWING=1`.
- **Minor spec deviation: precision/scale without any annotation read as DECIMAL.** A FIXED_LEN_BYTE_ARRAY schema
  element with `precision = 9, scale = 0` but neither `converted_type` nor `logicalType` is exposed by Plank as
  `LogicalType.Decimal(9, 0)`; the specification (and Arrow) leave it unannotated. Seeds:
  `reader-footer-seeds/footer-legacy-both-dropped-r00.bin`, `-r04.bin`. The reader oracle excludes exactly this shape.

Replays on ovh (2026-11-27, Plank 3a6a28a, `agents/oracle/chunked.sh`, chunks of 400 so a segfault loses one chunk):
writer target over every writer seed dir (1,004 inputs) + 18.8k random mutants: 14.8k Plank-written files checked
(828k chunk statistics, 453k pages of column/offset index, 33.5k Bloom values, 2k nested logical values) — every
mismatch is one of the two findings above. Reader target over every reader seed dir, the 8.5k-file generated corpus and
47k mutants: 9.5k accepted files fully compared (schema, counts, statistics vs raw footer, KV, sorting, Bloom probes,
13k nested logical values) — no mismatch left after the triage below. Segfaults seen only on `0xFF RWG1/RWN1` row-group
row-writer inputs and their mutants (the known #276 overrun; they crash with the oracle disabled too).
Harness hang noticed (surface-owned, not fixed here): the 6-byte writer input `C5 50 48 59 31 33` (`PHY1` + one
control byte) spins forever in `PhysicalReaderSurfaceCases.Execute` (stack: `Cur.Int` / `SortedSet.AddIfNotPresent`, no
library frame; same with both oracles off): with a one-byte control stream every draw is the same value, so a
draw-until-new loop never ends. 3 of 300 writer-mutant chunks hit the 30-minute timeout on such inputs.
Structure-aware page mutator results (2026-11-28, Plank 3a6a28a): 1,188 smoke seeds + the ~13.6k-seed generated corpus and
reader seed dirs, 4.17M single-corruption mutants (default pool and `PLANK_FUZZ_POOL=2` poisoned exact-fit; 751k accepted by
both readers and compared through every read API): **no finding** — every impossible mutant (dictionary index ≥ size, level above max, runs/values cut short,
DELTA width > 64, bad first prefix, BSS/FLBA/PLAIN sizes) was rejected with `CorruptParquetException`; every mutant both readers
accepted decoded identically to Arrow through every read API. Plank is stricter than Arrow (rejects where Arrow decodes) on
a chunk's first repetition level ≠ 0, leftover value bytes, v2 num_nulls mismatches and RLE level runs longer than num_values.
Baseline exclusions: `pa-nested-struct-*`, parquet-testing `nulls.snappy`/`nullable.impala` (optional struct leaves: the
physical capture is `NotSupported`) and three `bad_data` files.
Read-API matrix scale results (2026-11-28, Plank 3a6a28a): 106k writer mutants → 81.7k Plank-written files, 11.4M
column reads + 446k row-reader passes, 344M values; ≥90k cross-writer mutants → ≈75k Arrow-written files through every
read API; 202k reader mutants + 8k seeds. No value mismatch on any read API beyond the findings above; writer mutants
also re-hit the append-sorting −0/+0 harness bug already fixed in 6dbfcbd (the binary predated it).
Harness bug noticed (writer-owned, not fixed here): `DecimalBinaryStatisticsCoverageCase` picks the `_` value set for
any control byte ≥ 2 but expects the `order == 2` statistics only for exactly 2, so mutated `DBS1` inputs fault with
"Decimal binary statistics changed." although Plank's statistics are right (the oracle checks them).

Reader-side disagreements with Arrow classified as not Plank defects (replay of all reader seed dirs + 17k mutants):
Plank ignores deprecated-only `min`/`max` statistics (parquet-testing `int32_decimal`, `nested_lists`, impala files...)
where Arrow reads them for signed-order columns — a missed pruning opportunity, never a wrong value; where a footer has
both `min`/`min_value` and they differ, Plank uses `min_value` (spec) and Arrow the deprecated one, so the oracle checks
Plank's statistics against an independent raw Thrift parse of the footer (`RawFooter.cs`); a footer `num_rows` that
disagrees with the row groups' sum (parquet-testing `repeated_no_annotation` has 0) is an acceptance difference:
that file (parquet-rs 0.3.0) writes `FileMetaData.num_rows = 0` but `RowGroup.num_rows = 6`, and its data holds 6
records (pyarrow decodes 6; Plank's 6 rows match Arrow value for value), so nothing is lost or invented — the footer
field is the writer's bug. The deprecated-only statistics files (parquet-mr 1.8.x `int32_decimal`, `int64_decimal`,
`fixed_length_decimal(_legacy)`, `datapage_v2`, `nested_lists`, `nested_maps`, `nonnullable.impala`) carry only
fields 1/2 and no `column_orders`; those fields were computed with signed byte order for every type (PARQUET-686), so
they are wrong for strings and unreliable for FLBA decimals. Ignoring them is the safe choice; for signed ints it only
loses pruning. Reader-target replays built before 21e876a still report these 10 as "Plank lost a min/max" and
"file row count differs"; from 21e876a on, reader-pqt-seeds replays with 0 mismatches.

Not defects (checked by the same oracle): Plank's Bloom writer hashes -0.0 and NaN payloads by their
plain bytes as the spec says, and its typed `MightContain(±0.0)` also answers true for the other zero
(an allowed false positive; `Plank.Lab.Tests/FullValueOracleTests`). `ParquetWriterOptions.SortingColumns`
is the caller's declaration and is not validated by Plank, so the generic route declaring an order over
unsorted rows is not a defect; the oracle checks declared orders only on the append-sorting route.
## Open library defects found by the API-surface routes (surface agent, 2026-11-27)

- **`ParquetColumnChunkInfo.Equals` throws `NotSupportedException` on the first call per process.** The public record struct's generated
  equality reaches `ParquetColumnChunkEncodings` (inline-array storage, no custom equality); later calls succeed. Repro:
  [`repros/chunk-info-equality/`](repros/chunk-info-equality/). Found by route `PHY1` (marker 0xC5, `PhysicalReaderSurfaceCases`),
  which otherwise passes (page cursor, chunk layout, per-page CRC, Bloom no-false-negative, ordinal probes, stale handles).
- **`default(...)` of public handle structs throws `NullReferenceException`.** `default(NestedRowGroupColumn<T>).GetEnumerator()` and
  `default(<its Enumerator>).MoveNext()` (found by route `SRF1`, `SurfaceReflectionCases`, counted not faulted; set
  `PLANK_FUZZ_STRICT_DEFAULT_STRUCTS=1`). Low severity: a defined `InvalidOperationException` would be expected for an unusable default.
- Routes `PRN1` (page pruner vs unfiltered read), `WRG1` (RowGroupWriter protocol misuse is refused atomically), `SRF1`
  (value-type laws over every public type, default structs, ColumnBuffer/RowGroups index edges, MemoryReadSource/StreamReadSource/FileReadSource
  offset+length boundaries) found no further defect in ~1200 random inputs each.

## Open library defect found by hand-rewritten footers (reader agent, 2026-11-27)

- **Decimal inferred from `precision`/`scale` without a DECIMAL annotation.** A schema element with `precision`/`scale` but no `logicalType` and no `converted_type`
  is read as `LogicalType.Decimal(p, s)`; Arrow and ParquetSharp report no logical type. Repro: `fuzz/repros/decimal-precision-without-annotation/` (seed made by `fuzz/footer-seeds.py`,
  flagged by the full-value oracle's metadata comparison). Low severity (leniency, no memory unsafety).
- Also surfaced by the full-value oracle on an existing seed: `fuzz/reader-corpus/file-schema-nested-maps-dictionary-snappy.bin` — "statistics: Plank lost a min/max Arrow reads" for the nested map key column
  (`a.key_value.value.key_value.key`, Int32); owner: oracle agent.
## Open library defect found by the writer statistics oracle (writer agent, 2026-11-27)

- **`ulong` written to an unannotated (signed) INT64 column gets statistics in unsigned order** (64-bit sibling of the
  `uint` / INT32 finding above): min/max follow the CLR type, so min > max in the column's order for values above
  `long.MaxValue`. All encodings, required and optional. The 32-bit `uint` form (oracle agent's finding) also reproduces through `WTM1` (PLAIN, PLAIN_DICTIONARY, ...). Repro: [`repros/statistics-ulong-in-signed-int64-order/`](repros/statistics-ulong-in-signed-int64-order/).
  The same defect shows through value converters whose PHYSICAL CLR type is `uint`/`ulong` on an unannotated column (`WTM1` converter-unsigned-physical, all encodings). The earlier oracle keyed min/max by CLR type, which is why it could not see either bug; it now keys by the column's
  physical + logical type.

## Writer-route observations (writer agent, 2026-11-27) - limitations, not defects

Found while adding `WTM1` / `WNS1` / `WGS1`. Each is asserted by the route that found it, so a change in behaviour
(either way) shows up as a fault.

| Observation | Where |
|---|---|
| The writer always writes `boundary_order = UNORDERED` in the column index, even for monotonic page bounds. Valid, but readers cannot use the ordering. The oracle (`WriterStatisticsOracle`) fails if the field is missing, and fails if the writer ever claims ASCENDING/DESCENDING for bounds that are not ordered. | `Writing/Thrift/ParquetMetadataThriftWriter.cs:113` |
| A CLR `decimal` column inside a repeated structure (list, map) cannot be written: `Array type 'System.Decimal[]' is incompatible with column ...` (`InvalidOperationException`). The same decimal is fine in a flat column or in a non-repeated group. | `Writing/Encoding/RepeatedPageValues.cs:44`; asserted in `WriterGroupCases` |
| `NestedColumn<decimal>` cannot be read (`NotSupportedException: ... cannot be decoded into pooled values of type 'System.Decimal'`) even for non-repeated nested columns; decimals are compared through their physical form (`int`/`long`/bytes). | `Reading/Logical/Internal/NestedColumnBufferEnumerable.cs` |
| Optional BYTE_STREAM_SPLIT binary and FLBA DELTA_BYTE_ARRAY are rejected with explicit `NotSupportedException`s. | asserted in `WriterTypeMatrixCases.Binary` |
| `AppendToLatestRowGroup` on a column with a value converter fails with `InvalidOperationException: Column ... uses a converter for ... and cannot be read as ...` (the retained values are read back as the CLR type). New row groups and merges work. | asserted in `WriterTypeMatrixCases.AppendMergeVariant` |
| The internal LZ4 compressor throws `InvalidOperationException("LZ4 compression failed.")` for an EMPTY buffer (`LZ4Codec.Encode` returns 0), while snappy, gzip, zstd and brotli emit a valid empty stream. Not reachable through a real write (a zero-row column with `Lz4` writes and reads back correctly), so an observation. | `Writing/Compression/Lz4Compression.cs`; asserted in `WriterCodecCases.Direct` |
| `InitialColumnBufferBytes > int.MaxValue` is accepted by `ParquetWriterOptions.Validate`; it is only rejected when a column buffer is first rented. | `BufferWriterCapacityCases` |
- **`DatasetWriterOptions.PendingRowCapacity = int.MaxValue` is accepted by `Validate` and then fails with `OutOfMemoryException`**
  ("Array dimensions exceeded supported range") on the first queued row, instead of a defined refusal at construction (same class as
  the `TargetDataPageSizeBytes = int.MaxValue` finding above). Found by route `OPT1` mode 4 (`OptionsSweepCases`); counted as
  `knownPendingCapacityOom`, not faulted. Values above int.MaxValue are correctly rejected with `ArgumentOutOfRangeException`.
- Route `OPT1` (0xC2) otherwise found no defect in 2,600 inputs: every `ParquetWriterOptions` property with edge values (invalid ones are
  rejected with `ArgumentException` at `CreateWriter`, valid ones round-trip), `ParquetReaderOptions` / `ParquetFileReaderOptions` /
  `RowReaderOptions` (null pool, `WorkerCount <= 0`, `MaxReadAheadRowGroups` -1/2/int.Max rejected at creation), `Serialize` over exact /
  empty / offset-sliced / Memory-sliced inputs, merger counters and closed-state refusals, appender with `AppendToLatestRowGroup`.
  Behaviour note, not a defect: importing a file into a merger skips zero-row groups, and the merger's `RowGroupCount` agrees with the file.
- Route `NST1` (0xC1, `NestedSurfaceCases`) found no defect in 1,500 inputs: `ParquetGeospatialStatistics.Read` on hand-encoded Thrift
  compact structs (valid encodings decode exactly; wrong wire types, missing X/Y bounds and a mistyped type list are
  `CorruptParquetException`; ~13k truncations and bit flips never throw anything else), `ReadGeospatialStatistics` ordinal probes,
  `Serialize` offset/count slices of nested list columns against the Dremel levels, and `RowReaderOptions` on the nested row reader.

## Open library defect found by the resource-budget seeds (reader agent, 2026-11-27)

- **`PageMetadataReader.ScanPageLocations` throws `OverflowException` for a page header with `compressed_page_size = int.MaxValue`** (via `ParquetColumnChunkMetadata.OpenPages()`),
  where `CorruptParquetException` is required. Repro: `fuzz/repros/page-metadata-scan-overflow/`. The other ~1,900 declared-huge-size/count/list-length/binary-length/page-header seeds
  (`fuzz/reader-resource-seeds/`, made by `fuzz/resource-seeds.py`) were all rejected cleanly within the allocation/time budget (`ResourceBudget`), and every prefix of 86 valid files through
  four source flavours (`fuzz/reader-truncation-seeds/`, route `TRNC`) was rejected with `CorruptParquetException`.
- Route `LIF1` (0xC0, `LifetimeSurfaceCases`) found no library defect in 5,500 inputs: `ColumnBuffer.Retain` / `NestedColumnBuffer.RetainLevels`
  (also on borrowed and variable-length buffers) stay intact across enumerator advance, early enumerator Dispose, reader `Reset`, reader
  `Dispose` and pool churn, over a pool that poisons returned payloads with 0xDD, with every allocation returned exactly once and
  `DangerousGetAddress` stable; 2–4 threads sharing one pool and one schema (plain writer/reader, row API, dataset writer; the dataset writer is not
  documented thread-safe, so each thread owns its writer) read back exactly their own rows; `TargetFileSizeBytes` rollover (1 B … 512 MB)
  and 2–5-source mergers with per-file options preserve all rows in order; Geometry/Geography CRS, Geography algorithm and Variant version
  survive the logical and physical metadata; custom `IPageStrategy` implementations (page size 0/1/huge/varying, row counts 0/1/huge/varying,
  dictionary decisions changing per call) either fail with a defined `InvalidOperationException` ("Page strategy returned N rows for a page with M rows remaining")
  or write exact data, never hang (30 s watchdog).

## Open library defect found by triaging the NestedRowMaterializer faults (reader agent, 2026-11-28)

- **Nested (repeated) columns accept impossible level pairs.** A position with repetition level >= 1 (a continuation of a list) whose definition level is below that list's element level (e.g. `rep=1, def=0` in a required list of required elements)
  is accepted by the columnar nested reader and the row API and handed out as a row such as `rep=[0,1] def=[1,0] values=[2]`; Arrow rejects the file ("Length spanned by list offsets (4) larger than values array"). Only "first repetition level
  must be 0", "levels <= maxima" and the dense count are validated. 61 distinct mutants of the nested seeds hit this (all faulted in `NestedRowMaterializer`, which is right for required elements).
  Repro: `fuzz/repros/nested-levels-row-count-mismatch/levels-continuation-with-empty-def.bin` (+ README). Also noted there: the columnar reader returns more rows than the row group declares (373 vs 200), the row API truncates.

- **Boolean RLE (batched decoder) ignores the 4-byte section length** (low severity, reader agent 2026-11-28): the columnar reader decodes bytes beyond the declared RLE section, the row API's whole-page decoder rejects the same page, ParquetSharp rejects it.
  Repro: `fuzz/repros/boolean-rle-declared-length/`. The `NestedRowMaterializer` level model needed no change: master already derives collection levels from the schema tree (`SchemaCollectionLevels`); 450 valid nested seeds (optional elements included) give no fault while the 61 impossible-level mutants still do.

## Memory-safety sweep with the guard-page allocator (guard agent, 2026-11-28)

`PLANK_FUZZ_GUARD=end|start` (see [`Plank.Fuzzing.Guard/README.md`](../Plank.Fuzzing.Guard/README.md)) puts every
pool buffer (exact length), every `DefaultParquetBufferPool` allocation (library shim, `Shared` included), the reader
input bytes (zero-copy borrow path included) and the generic writer route's value arrays against a PROT_NONE page, and
makes released buffers PROT_NONE: an out-of-bounds read or write, or a use after release, is a fatal
AccessViolation. `fuzz/tools/guard-selftest.sh` proves each layer fires.

**No Plank out-of-bounds access found so far.** Replayed without a guard fault:

- every committed seed directory through reader (8,602), writer (1,409) and merger (1,230), both guard modes, tiers
  default (AVX2), AVX2 off (SSE) and `PLANK_FUZZ_ISA_MASK=all`, and the scalar tier in start mode (runs v3/v5);
- ~30,000 reader decoder mutants per guard mode in the default tier and ~8,000 per mode in each other tier;
  ~3,000 writer/merger program mutants per mode in the ISA-flip tier and ~10,000 end-mode in the default tier (v6,
  guarded value arrays).

- the AFL campaign's queues in end mode: reader 8,770, writer 11,221, merger 11,221 inputs (run q7).

**Positive control (#276).** The row-API slot buffers are managed arrays written by generated setters with
`Unsafe.Add` (no bounds check), so the page guards alone did not see #276: its seeds failed identically with guard on
and off. Built with `-p:PlankGuardArrays=true` (row-API allocations rewritten to guarded fake arrays in a build copy),
`rowapi-direct-rowgroup.bin` and `rowapi-wide{,-nullable}-direct-groups-1.bin` die with an AccessViolation at the
first out-of-bounds store in the generated setter (end mode) or a `GUARD-VIOLATION overrun write` on release (start
mode). With the #276 fix applied to the build copy only, the 17 #276-route seeds pass in every mode. The runs above
predate the array guard, so the v8 campaign (`job-24574813-guard-v8-*`, results in `agents/guard/runs/{v8,q8}`)
repeats everything with it, the local #276 fix and the #276 routes included.

Found on the way, none of them a Plank bug:

- **.NET JIT over-read** (scalar tier only): with `DOTNET_EnableHWIntrinsic=0` a by-value copy of a struct whose
  size is 4 mod 8 reads 4 bytes past it; 646 reader seeds died in `ParquetFileMetadata.SchemaNodeNameUtf8` copying the
  last 92-byte `ParquetSchemaNodeInfo` of an exactly sized buffer. Reproduced without Plank:
  [`repros/dotnet-jit-struct-overread/`](repros/dotnet-jit-struct-overread/). The scalar tier now runs with
  `PLANK_FUZZ_GUARD_SLACK=8`.
- `RWG1/RWN1/RWW1/RWD1` row-group row-writer routes die (also without guard): known #276, skipped by the runner.
- Guard capacity limits (vm.max_map_count; memory): fixed in the allocator, see its README.
- `agents/build2.lock` was held for hours by idle Roslyn compiler servers that inherited the lock fd from a finished
  build (on ovh and on nas). The Lab's `Directory.Build.targets` now sets `UseSharedCompilation=false`; use `flock -o`.

## Logical-span sweep with the checked-access build (checked agent, 2026-11-28)

`-p:PlankCheckedAccess=true` (see [`Plank.Fuzzing.Checked/README.md`](../Plank.Fuzzing.Checked/README.md)) rewrites a
build copy of the library so that every unchecked access (2,250 sites: `Unsafe.*`, `MemoryMarshal.*`, vector
loads/stores, gathers, pointer derefs, `fixed`, plus InternalGen's generated delta decoder) is checked against the
*logical* span its ref came from: an over-read past a page payload, a slice or a dictionary that stays inside a
larger valid buffer throws `PlankOobReadException` / prints `PLANK-OOB` (guard pages cannot see those). Inventory:
[`notes/unchecked-access-sites.md`](notes/unchecked-access-sites.md).

**The canary (dictionary literal-run group-count overflow, see the oracle agent's entry and
[`repros/dictionary-literal-group-overflow/`](repros/dictionary-literal-group-overflow/)) is reported as
`PLANK-OOB` on the AVX2 tiers**, through the real read path (`NestedColumn<long>`, and the reader target since its
twin paths, fc58c23): `ColumnChunkReader.cs:4073` (INT64 11-bit core) on a width-11 file, `ColumnChunkReader.cs:3911`
(INT32 small-width core) on the oracle's width-2 repro, where the plain build only shows a later
`ArgumentOutOfRangeException`. On the SSE and scalar tiers the portable decoders index/slice the span, so the runtime
throws instead (no unchecked read). Guard pages miss it (the read stays inside the page buffer). Per-tier tables:
[`Plank.Fuzzing.Checked/Probe/README.md`](../Plank.Fuzzing.Checked/Probe/README.md).

**No other logical-span violation.** Sweep `runs/c1` (tiers default/AVX2, SSE, scalar; committed seeds, 6,000 reader
and 3,000 writer mutants, 5 structured page mutants per seed, AFL queues): reader, merger and structured inputs clean
on every tier (~230k inputs). The writer-queue hits (`RleBitPackingHybridEncoding.cs:466/467/504`,
`DeltaBinaryPackedEncoding.cs:111`, all with a `ParquetBuffer.cs:29` span) were a **checker** false positive, found
with the campaign agent: a loop forming one kept derived ref per iteration evicted the buffer's registration from the
region ring, and the lookup then matched a stale region of an earlier, smaller pooled buffer at the same address.
Fixed in 1820d1e (own ring for derived refs; regions retired when `ParquetBuffer` returns its allocation): the
campaign's failing 3,903-input single-process sequence went from 15 violations to 0 and every one of the 95 distinct
hit inputs replays clean on its tier. AVX-512 is untested (no AVX-512 machine up). Running: `runs/c2` (fc58c23,
twin-path reader target) and AFL workers `cw-chk`/`cr-chk`/`cr-chk2` on the fixed checked targets.

## Fuzz-harness defects (fixed)

- Read-API matrix (2026-12-12, delta): for columns not accepted as the probed CLR type the row-reader pass used
  non-nullable physical descriptors (`RowApiColumnDescriptor<int>` etc.) even on optional columns; Plank refuses a
  non-nullable read of a column with nulls (NotSupported), and the matrix treats every refusal as allowed, so the whole
  row-reader pass of every file with such a column was silently skipped. Fixed (nullable descriptors for optional
  columns): on the 135 logical-limits files row-reader passes 274 -> 306 and that refusal class 32 -> 0; refusals are
  now loggable per API with `PLANK_MATRIX_REFUSALS=<file>`.

- `WCD1` mode 6 (external LZ4 payloads, `WriterCodecLz4Cases.Lz4ExternalPayload`): "pristine" was decided by the payload CRC only, but the
  input also carries the declared original length and the expected SHA-256. AFL mutated those header fields (195 inputs in 5 minutes:
  181 "decoded to bytes with a different SHA-256", 14 "was refused: Lz4Legacy decompression produced 5000 bytes but 60552 were expected")
  and the correct decoder was blamed. Every one of the 195 is an unchanged seed payload with a corrupted header (checked against the
  seeds). The CRC now covers length + SHA-256 + payload; `fuzz/tools/gen-lz4-external-seeds.py` and the 50 seeds were updated.
  Not a library defect.
- `DecimalBinaryStatisticsCoverageCase` (`DBS1`): any control byte >= 2 drew the third value set but the expectation was only
  applied for exactly 2, so mutated inputs (AFL found control `04`) faulted with "Decimal binary statistics changed." on a
  correct library. The control byte is now normalised once. Seed: `corpus/writer-decimal-binary-statistics-control-4.bin`.
- Append-sorting route (`0xF8`, kinds 3/4, double/float): the "ambiguous" `-0/+0` case built ascending retained rows
  even when the declared sort was descending, so the file violated its own `sorting_columns`
  ("rows violate the declared sorting_columns ... -2 then -1", found by AFL as 23 distinct inputs once the oracle began
  checking declared orders). Descending now mirrors the data and puts the order inversion at `-0 -> +0`.
  Seeds: `corpus/writer-append-sorting-zero-ambiguous-desc-{double,float}.bin`. Not a library defect.
- AFL-only: a long-lived persistent worker under a container memory cap runs out of heap on drawn multi-GB buffer
  options (`OutOfMemoryException` in `BufferWriter..ctor`); passes in a fresh process. Counted as `writer-oom-memory-cap`
  by `PLANK_FUZZ_KNOWN_FINDINGS`, not a library defect.
- A one-byte `FA` writer input indexed `data[1]`
  (`crashes/writer-aa7225e7d5b0a255.bin`).
- The `0x26`/`0x2E` logical-type probe collided with unrelated reader inputs,
  producing 843 false faults per tier. It is now gated by a marker and schema.

## Coverage

Run `20261112ai`, all four ISA tiers, reader and writer: **11,075 of 13,680
library branch outcomes (81.0%)**. The 2,605 unhit outcomes are listed in
[`unhit-20261112ai.tsv`](unhit-20261112ai.tsv) (regenerate with
`python3 fuzz/unhit-branch-inventory.py 20261112ai`); 1,275 of them are not yet
reviewed. Coverage over time: [`coverage-branch-history.html`](coverage-branch-history.html).

## About the notes

[`notes/coverage-audit-2026-11.md`](notes/coverage-audit-2026-11.md) is the
unedited log of the Nov 11–13 coverage work. Read it with three caveats:

- It was measured against Plank `a9c93f4` (Nov 8) and has not been rerun on
  current master. Some of it is already stale: `ReadNarrowInt32` now has
  callers, and `PlainEncoding.WriteOptionalFixedLengthPayloads` no longer
  exists.
- Line and IL-offset tuples such as `(1044, 52, path 0, ordinal 2)` refer to
  that revision.
- 64 of the 129 `fuzz/` paths it cites (queues, `.coverage-work/`,
  `disagreements/`) stayed in the original fuzz worktree and are not in this
  repository.

## Open library defects found by the scale driver (scale agent, 2026-11-28)

`Plank.Fuzzing.Scale` (job-driven, not AFL; see [`notes/size-thresholds.md`](notes/size-thresholds.md)) writes files that
cross the size thresholds the AFL routes never reach (≥ 2048/16384 rows for dictionary fallback, MB pages, 1000-group
files, 300–3000 columns, multi-MB values, 2/4 GB files) and checks them value for value with every Plank read API, multi-threaded,

- **SILENT DATA CORRUPTION: the row reader's read-ahead decodes INT96 timestamps as INT64 (`WorkerCount > 1`, `MaxReadAheadRowGroups = 1`, ≥ 2 row groups).**
  With `PhysicalTypes = AllowCompatible` an INT96 column binds to a TIMESTAMP `DateTime` row property (#275). The first row group
  is converted correctly; the row group prefetched by the reader's workers is decoded without the INT96 conversion — its 12-byte
  values are read as 8-byte TIMESTAMP(MICROS) values — so it either throws `CorruptParquetException: Timestamp value … is outside
  the range` or returns wrong timestamps with no error (1970-01-01T00:00:00 read as 00:00:02.4405880 and as 2302-03-04).
  Exact with one worker or no read-ahead; the defaults (`WorkerCount = ProcessorCount`, `MaxReadAheadRowGroups = 1`) trigger it.
  Repro: [`repros/int96-readahead-wrong-timestamps/`](repros/int96-readahead-wrong-timestamps/) (file + `Plank.Fuzzing.Scale repro int96-readahead <dir>`).
  Found by the `evolve` mode (schema evolution through the multi-worker row reader); no AFL route reads INT96 through the row
  reader with workers and more than one row group. Cause: `RowReaderCore.StartReadAhead` copies `Projected`/`Materialized`/`Ordinal`
  into the read-ahead states but not `ReadDefinition`, which binding sets only for the INT96 conversion.
and with ParquetSharp.

- **Binary min/max statistics are never truncated, so one large value makes the file unreadable for Arrow.** A page holding a
  9 MB string gets an 18.9 MB data page header (full min and max), and the footer another 18.9 MB (a 66 MB file for 9 MB of
  data). Arrow C++ refuses page headers above 16 MB ("Deserializing page header failed"), so it cannot read the file Plank
  wrote; Plank itself reads it back exactly. Repro: [`repros/page-header-untruncated-statistics/`](repros/page-header-untruncated-statistics/)
  (`Plank.Fuzzing.Scale repro page-header-untruncated-statistics <dir>`). Interoperability / size defect, not data corruption.
- **A writer keeps every `SerializedColumn` it created, so columns created per row group grow memory without bound.**
  `ParquetWriter.CreateSerializedColumn` (also behind `RowGroupWriter.CreateSerializedColumn`) adds each column to `_serializedColumns`
  for the writer's lifetime: ~2.2 KB per column per row group with default options, ~1.25 MB with `InitialPageCapacity = 4096`
  (7.8 GB for a 2,047-row, 1,000-group, 6-column file). Repro: [`repros/serialized-column-per-row-group-retained/`](repros/serialized-column-per-row-group-retained/)
  (`Plank.Fuzzing.Scale repro serialized-column-per-row-group-retained <dir>`). Resource defect, no data impact.

- **TIME(NANOS) values -1 … -99 are read as `TimeOnly` 00:00:00 instead of refused.** The range check runs after truncating to
  100 ns ticks; -100 and below and every negative TIME(MICROS) value are refused with `CorruptParquetException`. Wrong value for
  invalid input, low severity. Repro: [`repros/time-nanos-negative-accepted/`](repros/time-nanos-negative-accepted/)
  (`Plank.Fuzzing.Scale repro time-nanos-negative <dir>`). Found by the `types` mode (every logical type at scale).

- **Plank writes column chunks above 2 GB that its own reader refuses.** One row group whose BYTE_ARRAY chunk is 2.4 GB
  (2148 × 1 MB values, columnar writer, `big` mode variant 2) is written without complaint; reading it fails with
  `NotSupportedException: Column chunks larger than Int32.MaxValue are not supported` (`ParquetPageCursor..ctor`), while Arrow
  reads every chunk. The writer should refuse (or cap) such chunks, or the reader support them. Reproduce with
  `Plank.Fuzzing.Scale run big 1 3` (writes 2.4 GB to `$SCALE_TMP`). Files above 4 GB with smaller chunks (5.8 GB, 12.3 GB)
  read back exactly with Plank and Arrow. The 12.3 GB file was meant to be 2.3 GB: with untruncated binary statistics (finding above)
  every 1 MB value is also stored twice in its page header and twice in the column index.

- **A required `Guid` row property throws when its column is missing under `MissingColumns = MaterializeDefault`.** The
  generated getter calls `new Guid(value.Value, bigEndian: true)` on the empty materialized value (`ArgumentException: Byte array
  for Guid must be exactly 16 bytes long`); every other missing property, including `Guid?`, materializes its default. Repro:
  [`repros/guid-missing-default/`](repros/guid-missing-default/) (`Plank.Fuzzing.Scale repro guid-missing-default <dir>`).
  Found by the `evolve` mode (schema evolution at scale through the row reader).

Logical-type limitations seen by the `types` mode (refusals, not wrong values): `RowGroup.Column<Guid>` is refused on purpose
(UUID is read as bytes by the logical API; the row API maps Guid); `System.Decimal` input is refused for precision > 29 even
when every value fits; BYTE_ARRAY decimals in DELTA_LENGTH_BYTE_ARRAY / DELTA_BYTE_ARRAY pages cannot be read as `decimal`
("cannot be decoded into pooled values of type System.Decimal") while PLAIN / dictionary pages of the same column can.

Triaged as not Plank defects (scale driver, 2026-11-28): Arrow C++ writes `±FLT_MAX`/`±DBL_MAX` as the float/double bound when the
extreme value is an infinity (a valid, inexact bound that Plank reports exactly as stored; the `arrow` mode checks bounds, not
equality); `BufferChunkSizeBytes` of 1–4095 bytes with large initial buffer sizes makes segment tables of
`initial / chunk` entries per buffer (GBs per writer; a drawn-options artefact, the driver keeps the product small).

- **RRE1 (random-schema evolution): renamed nested-object property reads back different (unclassified, AFL round 2).**
  18 AFL inputs (Rnd404/580/690/957/981 shapes, "drop Pn; rename P0", MaterializeDefault + AllowRequiredToOptional) fail with
  `evolved read lost 'P0' (<nested class>) at row 0`. Library bug or oracle gap not decided yet. Repros:
  [`repros/row-evolution-renamed-nested-lost/`](repros/row-evolution-renamed-nested-lost/).
