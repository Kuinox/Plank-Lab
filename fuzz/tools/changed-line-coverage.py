#!/usr/bin/env python3
"""Coverage of the lines a library range changed, from one or more cobertura reports (union of hits).
Usage: changed-line-coverage.py <changed-lines.json> <report.xml>... [--per-file] [--uncovered]
changed-lines.json: {"Plank/Path/File.cs": [new line numbers...]} (see git diff -U0 base..head)."""
import json, sys, collections
import xml.etree.ElementTree as ET
args = [a for a in sys.argv[1:] if not a.startswith('--')]
changed = json.load(open(args[0]))
hits = collections.defaultdict(dict)  # file suffix -> line -> hits
for report in args[1:]:
    for cls in ET.parse(report).getroot().iter('class'):
        name = cls.get('filename').replace('\\', '/')
        lines = hits[name]
        for line in cls.iter('line'):
            n = int(line.get('number')); h = int(line.get('hits'))
            lines[n] = max(lines.get(n, 0), h)
def lookup(path):
    for name, lines in hits.items():
        if name.endswith(path) or name.endswith(path.split('/', 1)[1]):
            yield lines
total = covered = 0
uncovered = collections.defaultdict(list)
for path, numbers in sorted(changed.items()):
    merged = {}
    for lines in lookup(path):
        for n, h in lines.items():
            merged[n] = max(merged.get(n, 0), h)
    t = c = 0
    for n in numbers:
        if n in merged:
            t += 1
            if merged[n] > 0: c += 1
            else: uncovered[path].append(n)
    total += t; covered += c
    if '--per-file' in sys.argv and t:
        print(f'{c:4}/{t:<4} {100*c/t:5.1f}%  {path}')
print(f'changed coverable lines covered: {covered}/{total} = {100*covered/max(total,1):.1f}%')
if '--uncovered' in sys.argv:
    for path, ns in uncovered.items():
        print(path, ns)
