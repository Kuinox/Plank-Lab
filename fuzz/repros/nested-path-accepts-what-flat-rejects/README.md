# The whole-page (nested) decoder accepts dictionary pages the flat decoder rejects

Found 2026-11-28 by the twin-path oracle (`StructuredPageMutator.Twins.cs`) on structured mutants
(`v2-level-lengths`) of ordinary seeds, Plank master 3a6a28a. Same column chunk, two Plank read paths, two verdicts:
`RowGroup.Column<T?>` (flat batched decoders) rejects with `CorruptParquetException`, `RowGroup.NestedColumn<T>` on the
same flat column (whole-page decoders, `TryDecodeNestedPageIntoNative<T>` → `DecodeDictionaryIndexesIntoBuffer<T>`)
returns values without error. 16 of the first ~39k mutants; not the canary, but the same drift between the generic
whole-page path and the validated paths.

- `required-level-bytes.parquet` (seed `gen-gap-i32-dict-1025.bin`, v2 page 1: repetition levels byte length 0 → 3)
  — a REQUIRED, non-repeated INT32 column whose v2 page declares 3 bytes of levels. Flat path: "Required flat columns
  cannot contain nulls or level streams." Whole-page path: skips the 3 bytes as levels and decodes the dictionary
  indices from a shifted offset, silently.
- `zero-length-rle-run.parquet` (seed `pa-ts_ms_opt-v2.6-dp2.0-d1-r04.bin`, v2 page 1: definition levels byte length
  39 → 41) — the shifted boundary leaves zero-length RLE runs in the index stream. Flat path: "RLE run length must be
  positive." The generic `DecodeDictionaryIndexesIntoBuffer<T>` has no `runLength == 0` check (the `int` overload has
  one) and accepts.

```
Plank.Fuzzing.Replay reader fuzz/repros/nested-path-accepts-what-flat-rejects/required-level-bytes.reader-input.bin
Plank.Fuzzing.Replay reader fuzz/repros/nested-path-accepts-what-flat-rejects/zero-length-rle-run.reader-input.bin
# MISMATCH ... Decoded value mismatch (twin read paths) — ... NestedColumn-as-flat[default] accepts but Column<T?>[default] rejects (...)
```

## Round 2 (2026-12-12, Plank master b822735): `zero-length-rle-run` still disagrees — #293 is incomplete

#293 added `runLength == 0` to the RLE branch of the generic `DecodeDictionaryIndexesIntoBuffer<T>` and the
required-flat level check (`required-level-bytes` now agrees on both paths). `zero-length-rle-run` still reports the
twin-path MISMATCH on b822735 (agent sweep). Decoding the mutant's page 1 by hand (`pq.py`-style walk of the v2 page):
after the 41 level bytes the index stream is `00 01 02 03 04 ...` — bit width **0**, then header `0x01`, a
**bit-packed run of zero groups**. The flat batched decoder rejects any zero count (`RLE run length must be positive.`,
`ColumnChunkReader.EncodedBatching.cs` `count == 0`); the generic whole-page decoder's literal branch computes
`literalCount = (header >> 1) * 8U` with no `literalGroupCount == 0` check (and no `> uint.MaxValue / 8` bound: the
canary, still on master), so the empty literal run is consumed silently and decoding goes on. Every other literal
branch in `ColumnChunkReader` (`int` overload, level decoders, Boolean RLE) rejects a zero group count.
