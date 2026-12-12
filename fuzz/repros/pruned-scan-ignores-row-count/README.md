# Page-location scan ignores the row group's num_rows: pruned reads return extra or missing rows

Without an offset index, the page pruner works from `PageMetadataReader.ScanPageLocations`. The scan neither checks the
pages' row total against the row group's `num_rows` nor stops at it, so when `total_compressed_size` lies:

| File (`dotnet run -c Release -- <file> <rg> <col> <mask>`) | Unpruned `Column<long?>` | Pruned (page-ordinal mask) |
|---|---|---|
| `chunk-size-too-large.parquet 0 0 899` (size covers the next chunk) | CorruptParquetException: data pages have 105 values, chunk declares 66 | **80 values for a 66-row row group**: the scan lists pages with first_row 66 and 105 (another chunk's pages) and the reader returns them |
| `chunk-size-too-small.parquet 2 0 e18` (size halved) | CorruptParquetException: 22 values, chunk declares 44 | the scan reports 2 pages (22 of 44 rows) without error; pruned reads silently miss the rest |

The unpruned cursor checks the decoded value count against the chunk's declared count, but skips it when a pruner is set
(`ParquetPageCursor`: `if (_pruner is null && ...) ValidateDataValueCount`), and the scan has no equivalent check, so
`OpenPages()` and pruned reads accept what the unpruned read rejects. Fix direction: in the scan (or DeriveRowCounts),
require the data pages' row total to equal the row group's num_rows (the offset-index path validates locations already).
Found by the MET1 metadata-trust route (mutation `total-size`).
