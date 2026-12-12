# Page-location scan still 32-bit after #292 (chunks > 4 GiB, pages > Int32.MaxValue bytes)

Plank #292 made `ParquetPageCursor` and the chunk bookkeeping 64-bit, but `PageMetadataReader.ScanPageLocations`
(the scan behind `ParquetColumnChunkMetadata.OpenPages()` and behind the page pruner when a chunk has **no offset
index**) still mixes the new `long chunkLength` with 32-bit arithmetic:

```csharp
if (header.CompressedPageSize > (uint)(chunkLength - offset - header.HeaderLength))   // truncates above 4 GiB
    throw new CorruptParquetException("Page size exceeds the remaining column chunk.");
var pageSize = header.HeaderLength + (int)header.CompressedPageSize;                  // wraps above Int32.MaxValue
...
entry.CompressedSize = checked((uint)pageSize);                                        // OverflowException
offset += pageSize;                                                                    // non-data page: goes backwards
```

`dotnet run -c Release` (or `-- /tmp/out` to also write the files as sparse files) builds three **valid** files through a
virtual `IParquetReadSource` (no large allocation; the sparse files take a few MiB) and calls `OpenPages()`:

| Case | File | Plank b822735 | ParquetPageCursor | pyarrow 26 |
|---|---|---|---|---|
| A | data page, 4096 × 1 MiB INDEX_PAGE, data page (chunk 2^32 + 74 bytes) | `CorruptParquetException: Page size exceeds the remaining column chunk.` | 4098 pages | 5 rows |
| B | data page, one PLAIN data page of 268435455 values (header + payload = 2^31 + 22 bytes) | `OverflowException` | (page too large to buffer, see FINDINGS) | 268435456 rows |
| C | data page, INDEX_PAGE with compressed_page_size = Int32.MaxValue, data page | `EndOfStreamException: read [18446744071562068013, +1)` (offset went negative) | (same) | 2 rows |

Case A fails for every chunk longer than 4 GiB whose remaining length modulo 2^32 falls below a page's size at some
page (HCK1 route: 32 of 80 random seeds); B and C need a single page whose header + payload exceeds Int32.MaxValue,
which the format allows (only `compressed_page_size` is an i32) and which became reachable once chunks above 2 GiB were
accepted. In C a crafted layout can also land the backwards jump on an earlier page boundary and rescan forever.
Root cause: #296 wrote these lines when the chunk length was an `int`; #292 widened it to `long` afterwards.
Fix direction: compute `remaining` and `pageSize` in `long` as `ParquetPageCursor.ReadPage` does.

Found by the HCK1 route (`Plank.Fuzzing/HugeChunkCases.cs`, marker 0xCB), seeds `fuzz/corpus/hck1-*`.
