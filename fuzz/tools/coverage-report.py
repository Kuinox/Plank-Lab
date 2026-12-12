#!/usr/bin/env python3
"""Union of coverlet cobertura reports (writer/reader/merger x ISA tiers) -> coverage summary + zero-coverage inventory.

Usage: coverage-report.py <dir-with-*.cobertura.xml> <out.md> [min-method-lines]

Lines: covered when any report hit them. Branches: per line, the largest covered-condition count any report saw
(coverlet reports per-line condition coverage; the union of the exact outcomes is not recoverable, so this is a lower
bound). Methods: a method with no covered line in any report and at least min-method-lines lines is listed.
"""
import collections, glob, os, re, sys
import xml.etree.ElementTree as ET

src, out = sys.argv[1], sys.argv[2]
min_lines = int(sys.argv[3]) if len(sys.argv) > 3 else 5
reports = sorted(glob.glob(os.path.join(src, '*.cobertura.xml')))
lines = {}      # (file, line) -> hit
branches = {}   # (file, line) -> (covered, total)
methods = collections.defaultdict(lambda: {'lines': set(), 'hit': False, 'file': '', 'cls': ''})
per_target = collections.defaultdict(lambda: [0, 0])
cond = re.compile(r'\((\d+)/(\d+)\)')


def norm(path):
    i = path.find('library/Plank/')
    return path[i + len('library/Plank/'):] if i >= 0 else path


for rep in reports:
    target = os.path.basename(rep).split('.')[0]
    root = ET.parse(rep).getroot()
    for cls in root.iter('class'):
        f = norm(cls.get('filename'))
        if 'Plank.Fuzzing' in f:
            continue  # Plank-Lab shims compiled into Plank.dll (guard allocator), not library code
        for m in cls.iter('method'):
            key = (f, cls.get('name'), m.get('name'), m.get('signature'))
            for ln in m.iter('line'):
                n = int(ln.get('number'))
                methods[key]['lines'].add(n)
                methods[key]['file'] = f
                methods[key]['cls'] = cls.get('name')
                if int(ln.get('hits')) > 0:
                    methods[key]['hit'] = True
        for ln in cls.find('lines').iter('line') if cls.find('lines') is not None else []:
            k = (f, int(ln.get('number')))
            hit = int(ln.get('hits')) > 0
            lines[k] = lines.get(k, False) or hit
            if ln.get('branch') == 'True':
                mm = cond.search(ln.get('condition-coverage', ''))
                if mm:
                    c, t = int(mm.group(1)), int(mm.group(2))
                    pc, pt = branches.get(k, (0, t))
                    branches[k] = (max(pc, c), max(pt, t))

def asm(f):
    return 'Plank.K4os.LZ4' if 'K4os' in f else 'Plank'

tot = collections.defaultdict(lambda: [0, 0, 0, 0])
by_file = collections.defaultdict(lambda: [0, 0, 0, 0])
for (f, n), hit in lines.items():
    t = tot[asm(f)]; t[0] += hit; t[1] += 1
    b = by_file[f]; b[0] += hit; b[1] += 1
for (f, n), (c, t) in branches.items():
    tt = tot[asm(f)]; tt[2] += c; tt[3] += t
    b = by_file[f]; b[2] += c; b[3] += t

with open(out, 'w') as o:
    o.write('# Plank fuzz coverage (union of all replay targets and ISA tiers)\n\n')
    o.write(f'Reports: {", ".join(os.path.basename(r) for r in reports)}\n\n')
    for a, (lh, lt, bh, bt) in sorted(tot.items()):
        o.write(f'- **{a}**: lines {lh}/{lt} ({100*lh/max(lt,1):.1f}%), branches {bh}/{bt} ({100*bh/max(bt,1):.1f}%)\n')
    o.write('\n## Files, lowest branch coverage first (Plank only, < 90%)\n\n| file | lines | line % | branches | branch % |\n|---|---|---|---|---|\n')
    rows = [(f, v) for f, v in by_file.items() if asm(f) == 'Plank' and v[3] > 0 and v[2] / v[3] < 0.9]
    for f, (lh, lt, bh, bt) in sorted(rows, key=lambda kv: kv[1][2] / kv[1][3]):
        o.write(f'| {f} | {lt} | {100*lh/lt:.1f}% | {bt} | {100*bh/bt:.1f}% |\n')
    o.write(f'\n## Methods never executed (Plank, >= {min_lines} lines), largest first\n\n| lines | file | method |\n|---|---|---|\n')
    dead = [(len(v['lines']), v['file'], v['cls'], k[2]) for k, v in methods.items()
            if not v['hit'] and len(v['lines']) >= min_lines and asm(v['file']) == 'Plank']
    for n, f, c, m in sorted(dead, reverse=True):
        o.write(f'| {n} | {f} | {c.split(".")[-1]}.{m} |\n')
print(open(out).read()[:3000])
