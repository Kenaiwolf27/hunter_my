#!/usr/bin/env python3
# dump_all_coats.py — vytiahne live coat tabulky zo vsetkych entit
# a doplni nove textury do coats_dump.txt ako COAT_NAMES skeleton
import sys, os, re as _re
sys.path.insert(0, r'C:\Users\Kenai\Desktop\hunter')
from radar import Mem, scan_entities_chain, SPECIES, live_coat_table

m = Mem()
pm = scan_entities_chain(m)

found = {}   # tex_name -> set of species
for e, (pe, grp) in pm.items():
    sid = m.u32(e + 0x1B4)
    tab = live_coat_table(m, pe)
    if not tab:
        continue
    for tex in tab:
        found.setdefault(tex, set()).add(SPECIES.get(sid, f'sid{sid}'))

existing = {}
if os.path.exists('coats_dump.txt'):
    for line in open('coats_dump.txt', encoding='utf-8'):
        mm = _re.match(r"\s*'([^']+)':\s*'([^']*)'", line)
        if mm:
            existing[mm.group(1)] = mm.group(2)

new = [k for k in found if k not in existing]
for k in new:
    existing[k] = ''

with open('coats_dump.txt', 'w', encoding='utf-8') as f:
    f.write('COAT_NAMES = {\n')
    for k in sorted(existing):
        f.write(f"    '{k}': '{existing[k]}',\n")
    f.write('}\n')
print(f'{len(found)} textur v hre, {len(new)} novych, {len(existing)} celkom -> coats_dump.txt')