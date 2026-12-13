# Row reader schema evolution loses a renamed nested-object property (RRE1, found by AFL, unclassified)

Found 2026-12-13 by the afl2 campaign (`w-normal`, normal build, Plank master b822735): 18 distinct writer inputs, all route
`0xFF RRE1` (random-schema evolution through the twin, `RunRandomEvolution`), reproduced by the replay driver
(`Plank.Fuzzing.Replay writer <file>`, heap limit not needed) as

```
RowApiRoundTripException: Rnd690 evolved read lost 'P0' (Rnd690_R1) at row 0 (mask 6); expected Rnd690_R1 ...
| Rnd690v -> Rnd690 (drop P1; rename P0) mask 6 evo miss=MaterializeDefault rep=AllowRequiredToOptional
| route=Rolling count=298 cap=299 par=4/1 variant=1 ...
```

Same signature on Rnd981 (`add X..; rename`), Rnd957, Rnd580, Rnd404: a file written by the old row type is read through the
evolved row type whose property `P0` (a nested object, `Rnd690_R1`) was **renamed**; the reader returns a value for that
property that differs from the written one (`CompareEvolved` fails at row 0).

Status: NOT classified. It is either a library bug (rename of a nested group under `ParquetSchemaEvolutionOptions` not
mapped, value defaulted instead) or an oracle gap in `RunRandomEvolution` for renamed *group* properties (only scalar
renames are documented in `row-evolution-rules-vs-docs`). The shipped RRE1 seeds do not use this combination, which is why
the seed replays are clean. Next step: print the actual vs expected value in `CompareEvolved` for this case and check
against the evolution docs / rules in `repros/row-evolution-rules-vs-docs`.

## Classification (afl2, by reading code and docs; not yet confirmed by printing the actual value)

`RunRandomEvolution` matches columns by name only. The twin renames `P0` to `renamed0`, so on the reading side the column
`P0` is *missing* from the file and `MaterializeDefault` applies. `MissingColumnEvolutionBehavior.MaterializeDefault` is
documented as "materialize absent projected columns as the CLR default value for the generated row property type"; for a
nested class property that is `null`, but the generated `DefaultOf` returns `new Rnd690_R1()`. So this is most likely an
**oracle gap in the harness** (expected value for a missing group), not a library bug. AFL now treats the exact signature as
known (`rre1-missing-group-default`) so it keeps exploring. To close it: print the actual value (null expected) in
`CompareEvolved`, and make `DefaultOf` return null for group columns (`fuzz/tools/gen_random_schemas.py`).

## Update (afl2, later 2026-12-13)

On Plank-Lab master (library pin unchanged: Plank b822735; harness build of 2026-12-13 ~06:00 UTC) all five repro inputs and two newer AFL
variants replay **clean** with the normal replay driver, so the fault does not reproduce any more: the library is the same, so the harness oracle changed meanwhile (consistent with the oracle-gap classification). It reproduced on Plank b822735 with
the harness of 2026-12-12 (replay driver built from `agents/afl2/bin-old`, now deleted). Keep the inputs as regression seeds.
