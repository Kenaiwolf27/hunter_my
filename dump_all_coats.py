#!/usr/bin/env python3
# dump_all_coats.py — vytiahne live coat tabulky zo vsetkych entit
# a doplni nove textury do coats_dump.txt ako COAT_NAMES skeleton
import sys, os, re as _re
sys.path.insert(0, r'C:\Users\Kenai\Desktop\hunter')
from radar import Mem, scan_entities_chain, SPECIES, live_coat_table, COAT_NAMES

m = Mem()
pm = scan_entities_chain(m)

found = {}   # tex_name -> set of species
for e, (pe, grp) in pm.items():
    sid = m.u32(e + 0x1B4)
    tab = live_coat_table(m, pe)
    if not tab:
        continue
    for tex, _w in tab:
        found.setdefault(tex, set()).add(SPECIES.get(sid, f'sid{sid}'))

# zdroj "uz pomenovane" je priamo COAT_NAMES z radar.py — ziadne rucne
# zlucovanie dvoch suborov, skript vzdy pracuje s aktualnym stavom
existing = dict(COAT_NAMES)

new = sorted(k for k in found if k not in existing)
for k in new:
    existing[k] = ''

# coats_dump.txt teraz obsahuje CELY aktualny COAT_NAMES (zo zdroja) + nove
# kluce na konci — skopirujes CELY obsah priamo cez povodny slovnik v radar.py,
# ziadne porovnavanie/zlucovanie dvoch zoznamov rucne
with open('coats_dump.txt', 'w', encoding='utf-8') as f:
    f.write('COAT_NAMES = {\n')  
    for k in sorted(existing):  
        sp = ', '.join(sorted(found.get(k, ())))  
        f.write(f"    '{k}': '{existing[k]}'," + (f"   # {sp}\n" if sp else "\n"))
    if new:  
        f.write('\n    # --- nove z tejto session ---\n')  
        for k in new:  
            sp = ', '.join(sorted(found.get(k, ())))  
            f.write(f"    '{k}': ''," + (f"   # {sp}\n" if sp else "\n"))
    f.write('}\n')
print(f'{len(found)} textur v hre, {len(new)} novych, {len(existing)} celkom -> coats_dump.txt')