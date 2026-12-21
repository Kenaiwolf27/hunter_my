# theHunter — zistenia z reverzingu (build SHA256 26fa3b67...)  
  
## PRACOVNÝ POSTUP  
- Pred každou novou hypotézou skontroluj MŔTVE CESTY — ak tam kandidát je, preskoč ho.  
- Po každom overení (kladnom aj zápornom) doplniť riadok do príslušnej sekcie.  
- Žiadny "0 zásahov" výsledok nezahadzovať — vždy zapísať, čo sa hľadalo a prečo to zlyhalo.  
- Ghidra adresy = file offset + 0x400000 (image base). Runtime = base + RVA.  
  
## OVERENÉ FAKTY (fungujú v pamäti, testované RPM)  
  
### Súradnicový systém (radar entity = pool+0x11B0)  
- +0x0238 = X, +0x023C = Y (nadm. výška), +0x0240 = Z. Funguje spoľahlivo.  
  Potvrdené dumpom: ptarmigan (7475.3, -3411.1, 370.6) = radar (7475, 371, -3411).  
- +0x0100 float = váha (kg). Overená — čítať odtiaľto, nie z pool+0x12A8.  
- +0x0250/+0x0254/+0x0258 = velocity (float) — živé zviera v pohybe má nenulové,  
  mŕtve nuly (diff alive/dead ptarmigan).  
- +0x0D28 int = AI stav — PLATÍ LEN ak +0x0D20 != 0 (AI objekt existuje).  
  Overené: alert ptarmigan mal +0x0D20=0x012D905C, +0x0D28=9, +0x0D2C=8.  
- +0x0D20 = AI state handler pointer (0x012D905C) — 0 = AI neinicializovaná.  
- +0x0D2C = sekundárny stav/podstav (alert mal 8 pri +0x0D28=9) — význam otvorený.  
- +0x01B4 = sid (species id zo servera) — POZOR: nesúhlasí vždy s grp textúrou  
  (kolízie: grp sp=feral_hog má sid=33=ptarmigan). sid je autoritatívny druh,  
  grp textúra dáva pohlavie a kožuch.  
- score range (smin/smax) = odhad trofejného skóre — doplní sa až po SPOTNUTÍ  
  zvieraťa hráčom. "-" = nespotnuté. Nie každé zviera v hre má skóre.  
  
### st=0 = "calm" — VYRIEŠENÉ (ptarmigan experiment 2026-12-21)  
- st=0 entita VIZUÁLNE OVERENÁ ako živé, viditeľné zviera na 58m — bežala,  
  dýchala, neodlíšiteľná od ostatných v skupine.  
- st=0 znamená: AI objekt neinicializovaný (+0x0D20=0, +0x0D28=0) — zviera je  
  v defaultnom pokojnom stave, AI sa vytvára lazy (pravdepodobne pri prvom  
  alerťe/interakcii). NIE duch, NIE chyba čítania.  
- Alert ptarmigan z tej istej grp mal +0x0D20=0x012D905C + +0x0D28=9 — AI  
  objekt existuje len keď AI beží.  
- Korelácia: pokles st=0/? entít z ~5% na ~1% po prechode zo scanu na chain —  
  scan nachádzal aj recyklované pool sloty, chain iteruje len živé záznamy.  
  
### Death diff (ptarmigan alive → dead, overené dumpmi)  
- +0x01D4: 0 → 34 (dead1) / 28 (dead2) — counter, NIE fixný kód  
- +0x01D8: 15 → 47 (dead1) / 31 (dead2) — animácia/timer, NIE fixný kód  
- +0x01E0: 0 → pointer (dead1 0x28C21EB0, dead2 0x28C12FD0) — corpse/ragdoll  
  objekt, ALE falošné pozitívy na živých medveďoch → NESPOĽAHLIVÝ marker  
- +0x01F0: 0 → 40/34 — death related, variabilné  
- +0x01F4: 15 → 47 u oboch — vyzerá ako fixná hodnota, ALE falošné pozitívy  
  na živých ptarmiganoch → NESPOĽAHLIVÝ marker (pravdepodobne bežná animácia)  
- +0x0250 velocity: nenulové → nuly  
- Mŕtvy ptarmigan S AI objektom mal +0x0D28=7 (dead stav), NIE 11 —  
  harvest filter st==11 je pravdepodobne ZLÝ, dead kód je per-species alebo 7.  
- Score 52.3 / CSS 19.9 / harvest value 55.3 sa do entity NEZAPÍSALI —  
  počítajú sa inde (server/trophy objekt). Bod 5 ostáva otvorený.  
  
### Pool entita (CAnimal, vt 0xA68D4C, veľkosť 0x1EB8)  
- +0x0000 = CAnimal::vftable (0xA68D4C RVA) — PRIMÁRNY vtable zvieraťa  
- +0x11A8 = sekundárny vtable 0xA68E04, +0x11B0 = sekundárny vtable 0xA68E14  
  (IComponentOwner) — radar entity = pool+0x11B0, preto heap scan na 0xA68E14  
  nachádza zvieratá  
- +0x11FC = sub-objekt; spawn sem píše raw súradnice (+8=x, +0xC=z)  
- +0x1218 = flags (bit 8 testovaný v FUN_006695e0)  
- +0x1224 = group objekt (obsahuje species názov ako *_dif.dds textúru)  
- +0x1230 = u32 flag — VYVRÁTENÉ ako spawn flag! Hodnotu 0 mal dormant  
  reindeer, ktorý bol V HRE VIDITEĽNÝ na 64m so skóre. Význam neznámy  
  (kandidáti: simulácia aktívna / potrebuje update / group-level stav).  
  NEPOUŽÍVAŤ ako spawn/render indikátor.  
- +0x1288 = state objekt pointer, +0x128C = self-pointer (ctor: param_1[0x4a3]=this)  
- +0x12A8 = váha-kandidát (u niektorých druhov nespoľahlivý — radar +0x100 je lepší)  
- +0x1338 = species descriptor pointer (kandidát na per-entity texture_id/coat)  
- +0x13D4 = entity ID (sekvenčné per sub-manažér)  
- +0x13E8/+0x13F0 = world X/Z (spawn: x*DAT_00e2e77c - DAT_00e96b18)  
- +0x1474 = world Z (spawn: (z - param)*scale - offset)  
- Sentinel pozície: -16384.0 = "bez pozície" (nespawnuté/psy/kačky)  
  
### ZVIERACÍ POINTER CHAIN — OVERENÝ, statická kotva  
DAT_0138e640 (RVA 0xF8E640) = world objekt  
world+0x24 = mgrA (zvierací manažér) — JEDINÝ manažér so zvieratami  
  (census world+0x10..+0x60: len +0x24 má mgr->subs->ents štruktúru)  
mgrA+0x30/+0x34 = vector sub-manažérov (11 ks, per-species/per-region skupiny)  
sub+0x2C/+0x30 = vector A = CAnimal pool (template+živé, vt 0xA68D4C) — 565 entít  
sub+0x3C/+0x40 = vector B = iná trieda (vt 0xA68EA4), NIE zvieratá — šum  
  (grp pointery ukazujú na neplatné adresy, 150 grp s n=1, sp=?)  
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
- 565 entít / 21 grp skupín = KOMPLET mgrA. Chýbajúce druhy (mallard, goose,  
  rabbit) na mape nie sú — nie je to strata dát.  
  
### Species názov — FINÁLNE RIEŠENIE (radar3a.py disp_name)  
- Druh = SPECIES[sid] (facts.json tabuľka, autoritatívne, vždy prítomné)  
- Pohlavie = suffix z grp textúry (_male→M, _female→F, fem_→F; chýba→?)  
- Kožuch = tsetN>1 → "tN"; xmas/solstice→"Xmas"; albino/piebald/leucistic/  
  melanistic/rare→tag; tset0/tset1 = štandard (ignorovať)  
- '!' = grp textúra nesúhlasí so sid (manuálna kontrola)  
- grp objekt (entity+0x1224) obsahuje ASCII textúru `*_dif.dds` /  
  `*_tsetN_dif.dds` — species_from_grp() regex  
- Neštandardné grp názvy: "fem_001_crea_muledeer", "9", "reindeer_01"  
  (reindeer_01 = Xmas Reindeer sid=62 — whitelist, nie mismatch)  
- texnames scan: 1020 unikátnych *_dif.dds stringov v pamäti — väčšina je  
  prostredie/zbrane/GUI; zvieracie ~100 vrátane tset variantov a event  
  kožuchov (xmas_coat_*, *_rare_tsetN_fur, ghost/piebald/albino assety)  
  
### Server-side spawn sémantika (z repo server/)  
- Server posiela v connect reply `populations` → `groups`: pos_x/z, radius,  
  males, females, min/max_weight, texture_id, active, wounded, interest_x/z.  
- Server dáva klientovi LIMITY (min/max weight, texture_id rozsah) — klient  
  generuje konkrétne hodnoty náhodne v rozsahu. Parožie/kožuch/váha existujú  
  v entite od momentu vygenerovania (inak by sa nedal renderovať).  
- `active` = klient skupinu aktivoval; dormant skupiny čakajú na `update 5`  
  wake (heartbeat). Dummy record 0/0 drží reálne skupiny na indexe >=1.  
- Spawn event = "kedy aktivovať", nie "kde" — pozícia je v group record.  
- Render ~320m je čisto klientská vec — server o ňom nevie; entita je  
  active aj na 5 km.  
- facts.json: 59 druhov (animal_types), ~90 coats (textures, texture_id 0-94),  
  animal_state_* = charging/eating/enter_burrow/exit_burrow/flee_to_burrow/  
  flying/flying_not_spooked/hiding/idle/lying_down/running/sleeping/swimming/  
  trotting/walking — referencia pre MAPA STAVOV.  
  
### Hráč  
- Pozícia cez statický pointer chain (PLAYER_POS_PTR_RVA) + cache + auto fallback  
- HIDE sid: 22/32/48 = psy (german_pointer, Dog_Labrador, shepherd)  
  
## DUCHOVIA — VŠETKY POKUSY O DISKRIMINÁTOR ZLYHALI  
- PROBLÉM: radar obsahuje entity, ktoré v mape nie sú (duchovia) — zobrazujú  
  sa ako normálne zvieratá so zmysluplnou pozíciou/stavom.  
- ŽIADNY doteraz testovaný parameter ducha spoľahlivo neodlíšil — vždy sa  
  našlo živé zviera s rovnakou hodnotou. Nikto zatiaľ nenašiel fungujúci  
  diskriminátor.  
- +0x1230: VYVRÁTENÉ — nie je spawn flag vôbec (viditeľný reindeer ho mal =0).  
- +0x0D20 handler: stará hypotéza (ghost 0xF58D4C vs aktívny 0xF5905C) —  
  VYVRÁTENÁ pre chain entity. Teória "template entít zoskupených na pozícii  
  hráča" pochádzala z heap-scan éry; v chain výpise sú st=0/? entity  
  PREMIEŠANÉ s normálnymi na reálnych pozíciách v mape.  
- stav==0: NIE duch — VIZUÁLNE OVERENÉ živé zviera (ptarmigan 58m, bežal,  
  dýchal). st=0 = AI neinicializovaná = calm. Nefiltrovať.  
- AKTUÁLNY STAV: duchovia sa NEDÁ odfiltrovať. Jediný overený diskriminátor  
  "uvidím zviera" je pos_ok (súradnice v mape). fl1230 k duchom nepomáha.  
  
## MAPA STAVOV (entity+0x0D28, z 51 call sites)  
- Dispatchery: FUN_00653ff0 (stavy 0x2-0x19), FUN_006844d0 (0x4-0x12)  
- Známe: 0xB=harvest (00654f64, 0065bd05), 0x10 cieľový stav  
- OVERENÉ dumpmi (ptarmigan): 9=alert (+0x0D2C=8 podstav), 7=dead,  
  0=calm (AI neinicializovaná, +0x0D20=0)  
- +0x0D28 platí LEN ak +0x0D20 != 0; inak je stav "calm" (AI ešte nebežala)  
- NESÚLAD s pozorovaním (bod 6, OTVORENÉ):  
  * "burrow" na reindeeroch — podľa facts.json je burrow pre králiky/lišky;  
    u hús = mimo mapy/pod zemou (overené), u reindeer pravdepodobne to isté  
    (migrujúce stádo mimo mapy), u králikov normálny stav — PER-SPECIES význam  
  * st=20 na ptarmiganoch — mimo ST_NAME, neznáme  
  * "standing!" — stav s '!' z disp_name logiky, skontrolovať  
  * Väčšina st=0/?/20/burrow je na ĎALEKÝCH entitách (>2km) — AI sa  
    inicializuje lazy, ďaleké entity nemajú AI objekt → st=0 je normálne  
- Dead detekcia: st==11 je ZLÉ (dead ptarmigan mal 7); +0x01E0 a +0x01F4  
  markery VYVRÁTENÉ (falošné pozitívy). Spoľahlivý dead marker neexistuje —  
  kandidát: +0x0D28==7 ak +0x0D20!=0, per-species overiť.  
  
## MŔTVE CESTY (nepokračovať)  
- mgrA+0x24C vector (6996 objektov vt 0xA68E90) — malé uniformné objekty,  
  nie entity (ID=šum, pos=0)  
- mgrA+0x0A4/+0x0C4 — len ďalšie template pooly (vt 0xA68D4C, 6-7 ks)  
- world+0x28/+0x2C/+0x30/+0x34/+0x38 — manažéry iných systémov  
  (FUN_007c7240, FUN_0068ceb0, FUN_006695e0, FUN_006631e0, FUN_00682270),  
  nie zvierací entity list — census overil, žiadny nemá ents štruktúru  
- Vector B (sub+0x3C/+0x40) — vt 0xA68EA4, iná trieda, grp pointery šum  
- DAT_0138e608 — NIE je mŕtva cesta (oprava): je to globálny world objekt  
  používaný všade; starý záznam o jump table bola chyba  
- sid ako species pre zobrazenie — kolízie; použi SPECIES[sid] + grp textúru  
  len pre pohlavie/kožuch  
- fl1230 ako spawn flag — VYVRÁTENÉ (dormant reindeer viditeľný na 64m)  
- pool+0x12A8 ako váha — nespoľahlivé u časti druhov; radar +0x100 je správny  
- Heap scan pre entity — nahradený chainom (565 entít deterministicky)  
- "Template entity" teória (+0x1288=0, +0x0D28=0xFFFFFFFF, +0x0D20 handler  
  ako ghost diskriminátor) — VYVRÁTENÁ pre chain entity; st=0/? sú živé  
  zvieratá na reálnych pozíciách, nie spawn queue na hráčovi  
- away/dormant/nosim filtrácia — zrušená; spawned=0 entity sú živé a patria  
  do tabuľky; jediný filter je HIDE (psy/kennel) a harvest (st==11)  
- +0x01E0 ako corpse/dead marker — VYVRÁTENÉ: nenulový aj na živých  
  medveďoch (dead2 falošné pozitívy); je to ragdoll/physics slot, nie dead flag  
- +0x01F4==47 ako dead marker — VYVRÁTENÉ: 47 majú aj živé ptarmigany  
  (bežná animácia/stav, náhodou sedelo na 2 mŕtve vzorky)  
  
## OTVORENÉ  
- Ghost diskriminátor — neexistuje známy; kandidáti: +0x1218 flags,  
  porovnanie pozície pool vs radar entity. +0x0D20 handler vyvrátený.  
- Per-entity texture_id/coat offset — kandidáti +0x1228/+0x122C/+0x1338;  
  overiť diffom dvoch entít rovnakej grp (rozsah 0-94 = texture_id).  
  NEVYRIEŠENÉ — bod 5.  
- Per-entity antler/feature parameter — server posiela len limity, klient  
  generuje; musí byť v entite (inak sa nedá renderovať). Kandidáti:  
  +0x1228/+0x122C (packed feature), +0x1338 descriptor, floaty za +0x13F8.  
  Test: diff blízky (renderovaný) vs ďaleký (nerenderovaný) samec rovnakej  
  grp — ak je pole plné u oboch, je od spawnu; ak len u blízkeho, plní sa  
  pri renderi. NEVYRIEŠENÉ — bod 5.  
- Per-entity gender offset — grp textúra bez _male/_female (reindeer_01,  
  red_fox, feral_hog) nedáva pohlavie; diff M/F entít rovnakej grp  
- Dead marker — +0x01E0 a +0x01F4 vyvrátené; kandidát +0x0D28==7 (len s AI),  
  per-species overiť na inom druhu (medveď/reindeer harvest + dump)  
- Score/harvest value v entite — po harveste sa NEZAPÍSALI (52.3/19.9/55.3  
  nikde v diffu); počítajú sa mimo entity alebo až pri trophy confirm  
- Rozpor: SetState píše int na *(entity+0x1288)+8, ale tam je kontajner  
- Zaradiť globály DAT_0138e660 / DAT_014b301c / DAT_014b311c  
- Význam fl1230 — nie spawn; zistiť čo skutočne je (diff fl0 vs fl1 entít)  
- Migrujúce zvieratá: pos_ok detekcia funguje (offmap = pozícia mimo mapy);  
  burrow u hús/reindeer = pravdepodobne migrácia pod zemou/mimo mapu  
- TOP označenie — má znamenať "top 3 potenciál trofejný kus", nie len  
  max váhu; u druhov kde rozhoduje skóre/parožie je váha len korelácia.  
  Čaká na per-entity antler/feature offset (bod 5).
