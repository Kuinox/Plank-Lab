# NestedColumn<decimal> refuses FIXED_LEN_BYTE_ARRAY decimals

Plank master b822735. `RowGroup.NestedColumn<decimal>` throws `NotSupportedException` ("Page type 'DataPage' with
encoding '...' for nested column '...' cannot be decoded into pooled values of type 'System.Decimal'") for every DECIMAL
stored as FIXED_LEN_BYTE_ARRAY (or BYTE_ARRAY): the layout Plank's own schema docs list for `decimal`
(`docs/articles/schema.md`: `decimal` -> `FixedLenByteArray` with `Decimal`) and the default of pyarrow and DuckDB. The
flat `Column<decimal?>` reads the same column type, and `NestedColumn<decimal>` reads INT32/INT64-stored decimals.

Cause: `ColumnChunkReader.TryDecodeNestedPageIntoNative<T>` returns false when `T` is not `BinaryValueDescriptor` but the
physical type is binary, and the nested path has no decimal-from-bytes conversion (the flat path has one).

`dotnet run -c Release` (two embedded pyarrow 26 files with the same list<decimal(9,2)> and flat decimal(9,2) values):

```
FLBA  flat   Column<decimal?>      : 1.25, null, -3.50, 9999999.99
FLBA  nested NestedColumn<decimal> : NotSupported: Page type 'DataPage' with encoding 'RleDictionary' for nested column 'l.list.element' cannot be decoded into pooled values of type 'System.Decimal'.
INT32 flat   Column<decimal?>      : 1.25, null, -3.50, 9999999.99
INT32 nested NestedColumn<decimal> : 1.25, -3.50, 9999999.99
BUG: NestedColumn<decimal> refuses FIXED_LEN_BYTE_ARRAY decimals the flat API reads
```

Expected: decode FLBA/BYTE_ARRAY decimals on the nested path as the flat path does (or document the limitation).
Low-medium (API gap: decimals inside lists/maps/structs from pyarrow, DuckDB and Plank-style FLBA can only be read as
raw bytes). Found through the new read-API refusal log (`PLANK_MATRIX_REFUSALS`) over the foreign-writer seeds (delta).
