# theHunter — zistenia z reverzingu (build SHA256 26fa3b67...)  
  
## PRACOVNÝ POSTUP  
- Pred každou novou hypotézou skontroluj MŔTVE CESTY — ak tam kandidát je, preskoč ho.  
- Po každom overení (kladnom aj zápornom) doplniť riadok do príslušnej sekcie.  
- Žiadny "0 zásahov" výsledok nezahadzovať — vždy zapísať, čo sa hľadalo a prečo to zlyhalo.  
- Ghidra adresy = file offset + 0x400000 (image base). Runtime = base + RVA.  
  
## OVERENÉ FAKTY (fungujú v pamäti, testované RPM)  
  
### Súradnicový systém (radar entity = pool+0x11B0)  
- +0x0238 = X, +0x023C = Y (nadm. výška), +0x0240 = Z. Funguje spoľahlivo.  
- +0x0100 float = váha (kg). Overená.  
- +0x0D28 int = stav (idle/spooked/...). Mapa stavov v sekcii MAPA STAVOV.  
- +0x0D20 = handler pointer — KANDIDÁT na ghost diskriminátor (neoverené, pozri DUCHOVIA).  
  
### Pool entita (CAnimal, vt 0xA68D4C, veľkosť 0x1EB8)  
- +0x0000 = CAnimal::vftable (0xA68D4C RVA) — PRIMÁRNY vtable zvieraťa  
- +0x11A8 = sekundárny vtable 0xA68E04, +0x11B0 = sekundárny vtable 0xA68E14  
  (IComponentOwner) — radar entity = pool+0x11B0, preto heap scan na 0xA68E14  
  nachádza zvieratá  
- +0x11FC = sub-objekt; spawn sem píše raw súradnice (+8=x, +0xC=z)  
- +0x1218 = flags (bit 8 testovaný v FUN_006695e0)  
- +0x1224 = group objekt (obsahuje species názov ako *_dif.dds textúru)  
- +0x1230 = spawn flag (1 = aktivovaný v simulácii — NIE render flag!)  
- +0x1288 = state objekt pointer, +0x128C = self-pointer (ctor: param_1[0x4a3]=this)  
- +0x12A8 = váha-kandidát (u niektorých druhov nespoľahlivý — radar +0x100 je lepší)  
- +0x1338 = species descriptor pointer (kandidát)  
- +0x13D4 = entity ID (sekvenčné per sub-manažér)  
- +0x13E8/+0x13F0 = world X/Z (spawn: x*DAT_00e2e77c - DAT_00e96b18)  
- +0x1474 = world Z (spawn: (z - param)*scale - offset)  
- Sentinel pozície: -16384.0 = "bez pozície" (nespawnuté/psy/kačky)  
  
### ZVIERACÍ POINTER CHAIN — OVERENÝ, statická kotva
DAT_0138e640 (RVA 0xF8E640) = world objekt
world+0x24 = mgrA (zvierací manažér)
mgrA+0x30/+0x34 = vector sub-manažérov (11 ks, per-species/per-region skupiny)
sub+0x2C/+0x30 = vector A = CAnimal pool (template+živé, vt 0xA68D4C)
sub+0x3C/+0x40 = vector B = iná trieda (vt 0xA68EA4), nie zvieratá
radar entita = pool_entita + 0x11B0

- Dôkaz: FUN_0055a560 → FUN_0069e320(DAT_0138e640) → FUN_006751e0(*(p+0x24))  
  → FUN_00674ee0 iteruje +0x30/+0x34 → FUN_0066f690 iteruje sub[0xB]..[0xC]  
  (+0x2C/+0x30) a číta entity+0x13D4.  
- Spawn: FUN_0066a130 alokuje 0x1EB8 CAnimal do vectora A, FUN_00669e80  
  volá ctor FUN_006508d0 a píše pozíciu do +0x13E8/+0x13F0/+0x1474.  
- Ctor FUN_006508d0: *this=0xE68D4C, +0x11A8=0xE68E04, +0x11B0=0xE68E14,  
  +0x128C=this. Calleri: FUN_00669e80, FUN_0066a130, FUN_0066c9b0.  
- radar3a.py: `scan_entities_chain` enumeruje pool cez tento chain — 565 entít,  
  žiadny heap scan. Re-chain každých 60 cyklov pre nové spawny.  
  
### Species názov  
- group objekt (entity+0x1224) obsahuje ASCII textúru `*_dif.dds` /  
  `*_tsetN_dif.dds` — názov = species ("moose_male", "red_fox",  
  "grizzly_bear", "Sitka_Blacktailed_Deer_female", "german_pointer_male"...)  
- species_from_grp() v radar3a.py — regex na _dif.dds, fallback _DDS_RE2  
- POZOR: u časti entít spname nesúhlasí so sid (sid kolízie medzi grp druhmi)  
  → max váhy kľúčovať cez spname, pri nesúlade spname=None → fallback sid  
  
### Hráč  
- Pozícia cez statický pointer chain (PLAYER_POS_PTR_RVA) + cache + auto fallback  
- HIDE sid: 22/32/48 = psy (german_pointer, Dog_Labrador, shepherd)  
  
## DUCHOVIA — VŠETKY POKUSY O DISKRIMINÁTOR ZLYHALI  
- PROBLÉM: radar obsahuje entity, ktoré v mape nie sú (duchovia) — zobrazujú  
  sa ako normálne zvieratá so zmysluplnou pozíciou/stavom.  
- ŽIADNY doteraz testovaný parameter ducha spoľahlivo neodlíšil — vždy sa  
  našlo živé zviera s rovnakou hodnotou. Nikto zatiaľ nenašiel fungujúci  
  diskriminátor.  
- +0x1230 (spawn flag): NIE je diskriminátor — duchovia ho majú tiež =1.  
  Znamená "aktivovaný v simulácii", nie "renderovaný".  
- +0x0D20 handler: stará hypotéza (ghost 0xF58D4C vs aktívny 0xF5905C) —  
  neoverená, probe režim v radar3a.py čaká na test.  
- stav==0: pravdepodobne dormant, nie duch — nefiltrovať.  
- AKTUÁLNY STAV: duchovia sa NEDÁ odfiltrovať. Radar ich ukazuje ako  
  normálne zvieratá. Jediná istota: entity s fl1230=0 sú nespawnuté sloty  
  (away), ale fl1230=1 negarantuje, že zviera reálne existuje.  
  
## MAPA STAVOV (entity+0x0D28, z 51 call sites)  
- Dispatchery: FUN_00653ff0 (stavy 0x2-0x19), FUN_006844d0 (0x4-0x12)  
- Známe: 0xB=harvest (00654f64, 0065bd05), 0x10 cieľový stav  
- idle/spooked/burrow/standing/kennel — mapa v radar3a.py ST_NAME  
  
## MŔTVE CESTY (nepokračovať)  
- mgrA+0x24C vector (6996 objektov vt 0xA68E90) — malé uniformné objekty,  
  nie entity (ID=šum, pos=0)  
- mgrA+0x0A4/+0x0C4 — len ďalšie template pooly (vt 0xA68D4C, 6-7 ks)  
- world+0x28/+0x2C/+0x30/+0x34/+0x38 — manažéry iných systémov  
  (FUN_007c7240, FUN_0068ceb0, FUN_006695e0, FUN_006631e0, FUN_00682270),  
  nie zvierací entity list  
- Vector B (sub+0x3C/+0x40) — vt 0xA68EA4, iná trieda  
- DAT_0138e608 — NIE je mŕtva cesta (oprava): je to globálny world objekt  
  používaný všade; starý záznam o jump table bola chyba  
- sid (entity+0x??) ako species — nespoľahlivé, kolízie; použi grp textúru  
  
## OTVORENÉ  
- Ghost diskriminátor — neexistuje známy; kandidáti: +0x0D20 handler,  
  +0x1218 flags, porovnanie pozície pool vs radar entity  
- Score/trophy offset — hľadať v entity+0x1400..+0x1F00  
- Rozpor: SetState píše int na *(entity+0x1288)+8, ale tam je kontajner  
- Zaradiť globály DAT_0138e660 / DAT_014b301c / DAT_014b311c  
- Migrujúce zvieratá (hysy/kačky/reindeer): away detekcia cez fl1230+pos_ok  
  funguje, ale sémantika fl1230 je "simulovaný", nie "renderovaný" —  
  možno treba jemnejší flag  
