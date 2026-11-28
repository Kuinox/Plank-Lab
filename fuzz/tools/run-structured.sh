#!/bin/bash
# usage: run-structured2.sh <tag> <shard> <shards> <per-seed> <rng-seed> [pool]
# Like run-structured.sh, plus: PLANK_FUZZ_TRACE_MUTANT=1, and when a chunk process dies (runtime OOM, stack
# overflow, native crash) the last mutant it was judging is kept as sdump/<tag>/death-<n>.parquet with its MUTANT line.
W=/session/24574813-2a30-4744-ab55-c22a19c29613/workspace
O=$W/agents/oracle; P=$O/Plank-Lab; F=$P/fuzz
export DOTNET_ROOT=$W/.tools/dotnet PATH=$W/.tools/dotnet:$PATH DOTNET_ROLL_FORWARD=Major DOTNET_NOLOGO=1 HOME=/tmp/h
export DOTNET_GCHeapHardLimit=${HEAP:-0x90000000} PLANK_FUZZ_TRACE_MUTANT=1
mkdir -p /tmp/h
tag=$1; shard=$2; shards=$3; per=$4; rng=$5
[ -n "$6" ] && export PLANK_FUZZ_POOL=$6
B=${STRUCT_BIN:-$O/bin-s7}/Plank.Fuzzing.Replay
mkdir -p /tmp/gen && $P/Plank.Fuzzing.Reader.Target/bin/Release/net10.0/Plank.Fuzzing.Reader.Target --generate-corpus /tmp/gen > /dev/null 2>&1
{ find /tmp/gen -type f; find $F/reader-pyarrow-seeds $F/reader-pqt-seeds $F/reader-gap-generated $F/nested-gap-seeds $F/reader-corpus $F/reader-logical-focus-seeds $F/reader-focused-seeds -type f; } | sort > /tmp/all.list
awk -v s=$shard -v n=$shards 'NR % n == s' /tmp/all.list > /tmp/shard.list
log=$O/runs/st-$tag.log; dump=$O/sdump/$tag
: > $log; mkdir -p $dump
split -l 100 -d -a 4 /tmp/shard.list /tmp/sc.
deaths=0
for c in /tmp/sc.*; do
  timeout 3600 $B structured $per $rng /tmp/cdump $(cat $c) > /tmp/c.out 2> /tmp/c.err
  rc=$?
  grep -aE "^(SFINDING|SBASELINE|structured)" /tmp/c.out | cut -c1-900 >> $log
  if [ $rc -ne 0 ]; then
    deaths=$((deaths+1))
    last=$(grep -a "^MUTANT" /tmp/c.err | tail -1 | cut -c1-700)
    echo "CHUNKEXIT $rc $(basename $c) $(grep -av '^MUTANT\|^   at ' /tmp/c.err | tail -2 | tr '\n' ' ' | cut -c1-200) LAST $last" >> $log
    [ -f /tmp/cdump/current.parquet ] && cp /tmp/cdump/current.parquet $dump/death-$deaths.parquet
  fi
  cp /tmp/cdump/*-*.parquet $dump/ 2>/dev/null; rm -f /tmp/cdump/*.parquet
  rng=$((rng + 1))
done
echo ALLDONE >> $log
