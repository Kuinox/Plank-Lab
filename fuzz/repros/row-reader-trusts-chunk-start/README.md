# Row reader returns another chunk's values where the column readers reject the chunk

`dictionary-offset-into-previous-chunk.parquet` (2175 bytes, MET1 route): 3 row groups, REQUIRED INT64 `a`,
OPTIONAL INT64 `b`. The only defect is in row group 2, column `b`: its `dictionary_page_offset` (281) points at the
first *data* page of row group 1's column `b` (the chunk has no dictionary; `data_page_offset` is 925 and
`total_compressed_size` 296, so the declared chunk [281, 577) does not even contain its own data_page_offset).

`dotnet run -c Release -- dictionary-offset-into-previous-chunk.parquet` (b822735):

```
Column<long?> rg2 b: CorruptParquetException: Page compressed size (46) exceeds remaining column chunk buffer (9).
NestedColumn<long> rg2 b: CorruptParquetException: Page compressed size (46) exceeds remaining column chunk buffer (9).
row reader: 58 rows, b tail -24132355067278,39753735033,219450,,415653905115     <- rg2's b values are rg1's
```

Both column readers start the chunk at min(dictionary_page_offset, data_page_offset) and reject it when a page overruns
the declared length; the generated row reader starts at the same wrong place but stops after the row group's 25 rows,
before the overrunning page, and returns row group 1's values as row group 2's, silently (same with 1 worker and no
read-ahead). Arrow (pyarrow 26) also follows the offset and returns the wrong values, so the file is "accepted" by Arrow
too; but Plank rejects the chunk on one path and returns wrong rows on another. Cheap checks that catch it: a declared
dictionary_page_offset must hold a DICTIONARY_PAGE, and data_page_offset must lie inside the declared chunk.
Found by the MET1 metadata-trust route (`Plank.Fuzzing/MetadataTrustCases.cs`, mutation `dict-offset`).
