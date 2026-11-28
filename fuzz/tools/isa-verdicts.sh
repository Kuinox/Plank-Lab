#!/bin/bash
# Same deterministic structured mutants under ISA tiers; per-mutant verdict digests must be identical.
W=/session/24574813-2a30-4744-ab55-c22a19c29613/workspace
O=$W/agents/oracle; F=$O/Plank-Lab/fuzz; B=$O/bin-s7/Plank.Fuzzing.Replay
export DOTNET_ROOT=$W/.tools/dotnet PATH=$W/.tools/dotnet:$PATH DOTNET_ROLL_FORWARD=Major HOME=/tmp/h DOTNET_GCHeapHardLimit=0x80000000
# Identical mutants in every tier: the re-compressor (Snappier) emits ISA-dependent bytes.
export PLANK_FUZZ_RECOMPRESS=0
mkdir -p /tmp/h /tmp/isa
for tier in default noavx512 noavx2 scalar; do
  case $tier in
    default) envs="";; noavx512) envs="DOTNET_EnableAVX512F=0";; noavx2) envs="DOTNET_EnableAVX2=0";; scalar) envs="DOTNET_EnableHWIntrinsic=0";;
  esac
  rm -f /tmp/isa/$tier.tsv
  env $envs PLANK_FUZZ_VERDICTS=/tmp/isa/$tier.tsv timeout 7200 $B structured 15 4242 /tmp/isa/dump-$tier $F/reader-pyarrow-seeds $F/reader-gap-generated $F/reader-pqt-seeds > /tmp/isa/$tier.log 2>&1
done
out=$O/runs/isa-diff.log; : > $out
for tier in noavx512 noavx2 scalar; do
  echo "== default vs $tier: $(wc -l < /tmp/isa/default.tsv) / $(wc -l < /tmp/isa/$tier.tsv) mutants" >> $out
  join -t $'\t' <(sort /tmp/isa/default.tsv) <(sort /tmp/isa/$tier.tsv) | awk -F'\t' '$2 != $4 || $3 != $5' | head -50 >> $out
done
for tier in default noavx512 noavx2 scalar; do echo "== $tier findings"; grep -a "^SFINDING" /tmp/isa/$tier.log | cut -f4,5 | sort | uniq -c; done >> $out
echo ALLDONE >> $out
