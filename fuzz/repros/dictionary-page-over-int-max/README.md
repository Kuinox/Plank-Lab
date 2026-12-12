# Dictionary encoding has no byte budget: a dictionary over Int32.MaxValue bytes throws OverflowException

The default page strategy keeps a dictionary while fewer than ~75-85% of the sampled values are distinct; it has no
limit on the dictionary's size in bytes (Arrow falls back to PLAIN at a 1 MiB dictionary page). A dictionary-friendly
column whose distinct values add up to more than Int32.MaxValue bytes therefore cannot be written:

| `dotnet run -c Release -- <dir> <distinct> <bytes> <rows>` (needs ~6 GB RAM) | Result (b822735) |
|---|---|
| `<dir> 380000 5000 1520000` (dictionary 1.90 GB) | one 1,901,520,000-byte DICTIONARY_PAGE; Plank and pyarrow 26 read all rows back exactly |
| `<dir> 450000 5000 1800000` (dictionary 2.25 GB, each value 4x, 25% distinct) | **`System.OverflowException`** from `PlainEncoding.WriteRequiredByteArrayPayloads` (PlainEncoding.cs:777) while building the dictionary page; the file is left at 4 bytes |

The same rows are writable as PLAIN pages (Plank writes chunks above 2 GiB since #292), so this is valid input the
writer refuses with an undocumented arithmetic exception. Fix direction: a dictionary byte budget in the strategy
(fall back to PLAIN like other writers), or at least a NotSupportedException naming the limit.
Found by the round-2 scale probes (dictionary fallback at the limit).
