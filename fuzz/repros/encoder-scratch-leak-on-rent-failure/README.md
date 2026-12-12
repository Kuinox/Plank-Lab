# DELTA_BYTE_ARRAY and ALP encoders leak a scratch buffer when a buffer-pool rent fails

Plank master b822735. When `IParquetBufferPool.Rent` throws during a column write (an exhausted or failing custom
pool, an OutOfMemoryException from the default one), two encoders leak the scratch buffer they rented just before:

- `DeltaByteArrayEncoding` rents the prefix-length and the suffix-length scratch buffers back to back **before** the
  `try`/`finally` that returns them (`WritePayloads`, and the same two lines at the two other call sites, lines 39/40
  and 168/169): if the second rent throws, the first buffer is never returned.
- `AlpEncoding.WriteDoublePage` / `WriteFloatPage` rent the vector offsets (pages with more than 256 vectors, i.e.
  more than 262,144 values), then the encoded-values buffer and a page buffer writer, all before their `try`: a failure
  of the later rents leaves the offsets buffer rented.

Every other encoder probed (PLAIN, DELTA_LENGTH_BYTE_ARRAY, ALP pages with stack offsets) returns every buffer, and the
writer itself faults cleanly (no hang, no double return, nothing written after the failure). `Encoding.cs` 608/1155
(the same pairs) already rent inside the `try`.

`dotnet run -c Release` fails rent #1, #2, ... of each write once and counts buffers still rented after the writer is
disposed, printing the rent site of each leaked one:

```
DELTA_BYTE_ARRAY required: rent #4 failed -> 1 buffer(s) never returned, rented by DeltaByteArrayEncoding.WritePayloads
DELTA_BYTE_ARRAY optional: rent #4 failed -> 1 buffer(s) never returned, rented by DeltaByteArrayEncoding.WritePayloads
DELTA_LENGTH_BYTE_ARRAY  : no leak
PLAIN byte array         : no leak
ALP double (8192 values) : no leak
ALP double (400k values, one page): rent #2 failed -> 1 buffer(s) never returned, rented by AlpEncoding.WriteDoublePage
BUG: 3 failing rents leaked pooled buffers
```

Expected: rent inside the `try` (or initialise the buffers to `default` and rent inside), as `Encoding.cs` does.
Low severity: only after a pool failure, one buffer per failed write (unmanaged memory for a native pool).

Found by the RGL1 "faults" kind (`Plank.Fuzzing/FaultInjectionCases.cs`, delta): a dataset writer of the wide row
schema (its Text column is DELTA_BYTE_ARRAY) with the pool failing at its 155th rent left 1 buffer outstanding in the
poisoning pool (1 of 520 fired faults in 8,000 RGL1 inputs); the ALP site was found by the sibling audit of the same
pattern.
