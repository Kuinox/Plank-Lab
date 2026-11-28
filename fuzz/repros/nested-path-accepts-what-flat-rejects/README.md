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
