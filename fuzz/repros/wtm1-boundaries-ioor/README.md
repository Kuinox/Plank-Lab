# WTM1 `Boundaries` IndexOutOfRangeException (harness, not the library; OPEN)

AFL (kuinox-desktop, `kd-w-normal`) found `writer-f0296e3066237ee2.bin` (7 bytes: `0xC8 "WTM1" 0x0D 0x00`).
`Plank.Fuzzing.Replay writer <file>` (heap limit 1 GiB, ~10 s) throws `IndexOutOfRangeException` with the top frame
`WriterTypeMatrixCases.Boundaries` <- `RoundTrip` <- `Temporal.Go`, still after the `count <= 0` guard (a7432c2) was added,
so an empty value array is not the (only) cause. The thrown type is not explained by the visible code
(`SortedSet`, `Cur.Int` modulo); suspect a `Temporal` draw producing an array whose length is huge or `groups` int overflow, or an
inlined frame. Next step: log `values.Length`/`p.Groups` in `RoundTrip` for this input. It is a harness fault in the writer type-matrix
route: no library frame is on the stack.
