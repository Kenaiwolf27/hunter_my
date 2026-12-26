#!/usr/bin/env python3  
# dump_all_coats.py — vytiahne live coat tabulky zo vsetkych entit  
# a vlozi nove textury priamo do spravnej sekcie (podla druhu) v coats_dump.txt,  
# existujuci COAT_NAMES blok sa prekopiruje VERBATIM (vratane komentarov,  
# medzier, poradia riadkov) — ziadna rekonstrukcia zo slovnika  
import sys, os, re as _re  
sys.path.insert(0, r'C:\Users\Kenai\Desktop\hunter')  
from radar import Mem, scan_entities_chain, SPECIES, live_coat_table  
  
_SRC = 'radar.py'   # subor, z ktoreho sa cita povodny COAT_NAMES blok ako text  
                    # (uisti sa, ze je to ten isty subor, z ktoreho sa importuje vyssie)  
  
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
  
# --- naparsuj povodny COAT_NAMES blok zo zdrojoveho suboru ako cisty text ---  
src_text = open(_SRC, encoding='utf-8').read()  
m_block = _re.search(r'COAT_NAMES\s*=\s*\{\n(.*?)\n\}', src_text, _re.S)  
body = m_block.group(1).splitlines() if m_block else []  
  
existing_keys = set()  
sections = []          # [(header_line_or_None, [body_lines_verbatim])]  
cur = (None, [])  
for line in body:  
    hm = _re.match(r'\s*#\s*===\s*(.+?)\s*===\s*$', line)  
    if hm:  
        sections.append(cur)  
        cur = (line, [])  
        continue  
    cur[1].append(line)  
    km = _re.search(r"'([^']+)':", line)  
    if km:  
        existing_keys.add(km.group(1))  
sections.append(cur)  
if sections and sections[0] == (None, []):  
    sections.pop(0)  
  
new = sorted(k for k in found if k not in existing_keys)  
  
def section_for(species_names):  
    """Najdi index existujucej sekcie podla mena druhu v hlavicke."""  
    for i, (hdr, _lines) in enumerate(sections):  
        if not hdr:  
            continue  
        hm = _re.match(r'\s*#\s*===\s*(.+?)\s*\(', hdr)  
        hdr_name = hm.group(1).strip() if hm else hdr  
        for sp in species_names:  
            if sp and sp.lower() in hdr_name.lower():  
                return i  
    return None  
  
n_placed = 0  
for k in new:  
    sp_set = found.get(k, set())  
    idx = section_for(sp_set)  
    comment = ', '.join(sorted(sp_set))  
    line = f"    '{k}': '',   # NOVE: {comment}" if comment else f"    '{k}': '',   # NOVE"  
    if idx is not None:  
        sections[idx][1].append(line)  
        n_placed += 1  
    else:  
        sections.append((f"    # === {comment or 'neznamy druh'} ===", [line]))  
  
with open('coats_dump.txt', 'w', encoding='utf-8') as f:  
    f.write('COAT_NAMES = {\n')  
    for hdr, lines in sections:  
        if hdr:  
            f.write(hdr + '\n')  
        for l in lines:  
            f.write(l + '\n')  
    f.write('}\n')  
  
print(f'{len(found)} textur v hre, {len(new)} novych ({n_placed} do existujucich sekcii, '  
      f'{len(new) - n_placed} do novych sekcii) -> coats_dump.txt')