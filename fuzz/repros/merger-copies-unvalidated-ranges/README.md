# ParquetFileMerger / appender copy chunk and bloom-filter ranges they do not validate

Found 2026-12-12 by MHI1 (merger/appender on hostile inputs, agent sweep) on Plank master b822735, with files from MET1's
metadata-trust builder (valid pages, one lying metadata field).

The merger (copy and in-place) and the appender copy each column chunk by the range its footer declares
(`file_offset`/`dictionary_page_offset`/`data_page_offset` + `total_compressed_size`) and each bloom filter by
`bloom_filter_offset`/`bloom_filter_length`, without walking the copied pages or parsing the copied bloom header. Plank's own
reader rejects these inputs; the merge succeeds and writes a new, otherwise well-formed file that is just as broken:

```
dotnet build -c Release fuzz/repros/merger-copies-unvalidated-ranges && (cd fuzz/repros/merger-copies-unvalidated-ranges && cp *.parquet bin/Release/net10.0/ && bin/Release/net10.0/MergerCopiesUnvalidatedRanges)
== bloom-into-data.parquet          (bloom_filter_offset points into the data pages)
  input values:  ok (2 values)
  input bloom:   CorruptParquetException: Invalid compact protocol type 'I32', expected 'Struct'.
  merger:        accepted, 473 bytes written
  output values: ok (2 values)
  output bloom:  CorruptParquetException: ...      <- data-page bytes published as the output's bloom filter
== total-size.parquet               (total_compressed_size one byte short)
  input values:  CorruptParquetException: Page compressed size (152) exceeds remaining column chunk buffer (151).
  merger:        accepted, 1931 bytes written
  output values: CorruptParquetException: Page compressed size (152) exceeds remaining column chunk buffer (151).
```

Per MET1 lie (MHI1 run over 500 MET1 files, copy merge / in-place merge / append in both AppendToLatestRowGroup modes): the
operations complete on unreadable inputs for `total-size` (51 of 65 operations), `data-offset` (23), `dict-offset` (12),
`file-offset` (6), `oi-duplicate`, `oi-size`, `ci-min-max`, `file-num-rows` (3 each), and every `bloom-into-data` input
yields an output with an unreadable bloom filter (copy merge, in-place merge and append alike). Footer-level lies the reader
rejects at open (`num-values`, row-group `num_rows`) are rejected by the merger too. No wrong values were produced from a
readable input (output == input rows in every accepted operation on a readable file), and Arrow reads every accepted output
like Plank. Severity low-medium: garbage in, garbage out, but the merger launders a corrupt input into a fresh file, and a
bloom region taken from data pages could also parse as a valid filter with false negatives.

Expected: validate what is copied (walk the page headers of each chunk against its declared size and value count; parse
the bloom header and check its length), or reject inputs whose metadata the reader would reject.
MHI1 counts these as `copiedUnreadable` (PLANK_MHI1_STRICT=1 reports them) and reports the bloom case as a fault.
