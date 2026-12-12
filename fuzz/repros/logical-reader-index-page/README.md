# Logical column reader refuses INDEX_PAGE pages that every other path skips

`index-page-between-data-pages.parquet` (165 bytes, valid): REQUIRED INT64 `a`, chunk = data page [1, 2, 3],
INDEX_PAGE (16 bytes), data page [4, 5]; no page index.

| Path | Result |
|---|---|
| `ParquetColumnChunkMetadata.OpenPages()` (page scan) | 2 data pages |
| `Column<long>` with a page pruner (reads pages through the scan's locations) | [1, 2, 3, 4, 5] |
| `ParquetPageCursor` | 3 pages |
| **`Column<long>` without pruner** (`ColumnBufferEnumerable`, same in `NestedColumnBufferEnumerable`) | **`NotSupportedException`: Page type 'IndexPage' with encoding 'Plain' for column 'a' cannot be decoded into pooled values of type 'System.Int64'.** |
| pyarrow 26 | 5 rows, [1, 2, 3, 4, 5] |

The format defines INDEX_PAGE (unused by writers) and readers skip pages they do not decode; Plank's own scan and
offset-index gap validation (`ValidateLocationGap`) already accept non-data pages, so the decision differs between
two Plank paths over the same file. `dotnet run -c Release [-- out.parquet]` rebuilds the file and prints the table.
Found by the HCK1 route (tolerated there by default as a known finding; `PLANK_HCK1_STRICT_INDEX_PAGES=1` reports it).
