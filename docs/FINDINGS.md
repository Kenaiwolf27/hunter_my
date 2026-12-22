# theHunter — zistenia z reverzingu (build SHA256 26fa3b67...)  
  
## PRACOVNÝ POSTUP  
- Pred každou novou hypotézou skontroluj MŔTVE CESTY — ak tam kandidát je, preskoč ho.  
- Po každom overení (kladnom aj zápornom) doplniť riadok do príslušnej sekcie.  
- Žiadny "0 zásahov" výsledok nezahadzovať — vždy zapísať, čo sa hľadalo a prečo to zlyhalo.  
- Ghidra adresy = file offset + 0x400000 (image base). Runtime = base + RVA.  
- GHIDRA-FIRST: žiadne typovanie offsetov z dumpov bez decompilácie — dumpy  
  slúžia len na overenie hotovej hypotézy, nie na jej tvorbu.  
  
## OVERENÉ FAKTY (fungujú v pamäti, testované RPM)  
  
### Súradnicový systém (radar entity = pool+0x11B0)  
- +0x0238 = X, +0x023C = Y (nadm. výška), +0x0240 = Z. Funguje spoľahlivo.  
- +0x0100 float = váha (kg). Overená — čítať odtiaľto, nie z pool+0x12A8.  
- +0x0D28 int = zrkadlo stavu — na radar entite drží posledný známy stav  
  (probe: duch=0x10 spooked, moose=0x2 idle — sedelo s realitou).  
  POZOR: full-binary operand scan v Ghidre nenašiel ANI JEDNU inštrukciu  
  čítajúcu/píšucu +0x0D28 — žiadny priamy zápis v kóde, mirror sa plní  
  nepriamo. Nespoľahlivé ako primárny zdroj.  
- +0x01B4 = sid (species id zo servera) — POZOR: nesúhlasí vždy s grp textúrou  
  (kolízie: grp sp=feral_hog má sid=33=ptarmigan). sid je autoritatívny druh,  
  grp textúra dáva pohlavie a kožuch.  
- score range (smin/smax) = odhad trofejného skóre — doplní sa až po SPOTNUTÍ  
  zvieraťa hráčom. "-" = nespotnuté. Nie každé zviera v hre má skóre.  
- +0x0250 float = velocity — overené: živé ptarmigany 0.5-0.7, mŕtvy 0.0.  
  NIE je to dead marker (živé zviera stojace má tiež 0).  
  
### Pool entita (CAnimal, vt 0xA68D4C, veľkosť 0x1EB8)  
- +0x0000 = CAnimal::vftable (0xA68D4C RVA) — PRIMÁRNY vtable zvieraťa  
- +0x11A8 = sekundárny vtable 0xA68E04, +0x11B0 = sekundárny vtable 0xA68E14  
  (IComponentOwner) — radar entity = pool+0x11B0, preto heap scan na 0xA68E14  
  nachádza zvieratá  
- pe = e - 0x11B0 OVERENÉ probom: pe má vt 0x1738D4C (runtime), platné  
  pointery, pos=0,0,0 (pozícia žije len na radar entite)  
- +0x11FC = sub-objekt; spawn sem píše raw súradnice (+8=x, +0xC=z)  
- +0x1218 = flags (bit 8 testovaný v FUN_006695e0; bit 0x100 = redukovaná  
  simulácia — pozri MAPA STAVOV). Scan 565 entít: takmer všetky flags=0x0000,  
  živá blízka entita mala 0x140 (0x100|0x40). SPOCHYBNENÁ hypotéza:  
  0x140 = plne simulovaná/renderovaná entita v blízkosti hráča.  
  POZOR: psy, brown bears a jeden blok moose majú na +0x1218 garbage  
  (floaty/pointery) — iný layout pool entity pre tieto triedy.  
- +0x1220 = group objekt pointer — OVERENÉ: FUN_0066b520 píše  
  *(entita+0x1220)=group a *(*(entita+0x1288)+0xA4)=group; probe potvrdil  
  rovnaký pointer na oboch miestach (0x2C940DF0)  
- +0x1224 = group objekt (obsahuje species názov ako *_dif.dds textúru)  
- +0x1230 = u32 — VYVRÁTENÉ ako spawn flag aj ako ghost diskriminátor.  
  Scan: v rámci každého druhu dva súvislé bloky (najprv všetky fl=0, potom  
  všetky fl=1) — vyzerá to na dve populácie/podskupiny, nie na stavový flag.  
  Význam neznámy. NEPOUŽÍVAŤ ako spawn/render/ghost indikátor.  
- +0x1288 = CAnimalAI objekt pointer (nie "state objekt" — priamo AI trieda,  
  vtable 0xE6905C, veľkosť 0xC0). Stav živého zvieraťa = *(AI+8).  
  Alokuje sa v ctor FUN_006508d0 (MOV [EBP+0x1288],EAX @ 00650e20)  
  a FUN_00651180 (@ 00651226).  
- +0x128C = self-pointer (ctor: param_1[0x4a3]=this)  
- +0x12A8 = váha-kandidát (u niektorých druhov nespoľahlivý — radar +0x100 je lepší)  
- +0x1338 = species descriptor pointer (kandidát na per-entity texture_id/coat)  
- +0x13D4 = entity ID (sekvenčné per sub-manažér)  
- +0x13E8/+0x13F0 = world X/Z (spawn: x*DAT_00e2e77c - DAT_00e96b18)  
- +0x1474 = world Z (spawn: (z - param)*scale - offset)  
- Sentinel pozície: -16384.0 = "bez pozície" (nespawnuté/psy/kačky)  
  
### Radar entita (pool+0x11B0, vt 0xA68E14) — internals z dumpu  
- +0x0000 = vtable 0xA68E14 (runtime 0x1738E14 pri base 0xCD0000)  
- +0x0D28 = zrkadlo stavu (viď vyššie — žiadny priamy zápis v kóde)  
- +0x0E10..+0x1010 = INLINE komponent bloky s ASCII menami:  
  CWolfGroupInteractionComponent (+0x0E10), CAnimalInteractionComponent  
  (+0x0E90), CAnimalGroupEatComponent (+0x0F10), CAnimalGroupHowlComponent  
  (+0x0F90), CAnimalLookAtComponent (+0x1010)  
- +0x1040 = vtable 0xA68820 (ďalší embedded objekt)  
- +0x1090 = embedded objekt s POOL vtable 0xA68D4C — kandidát na aktór/  
  pool sub-objekt vnútri radar entity (NEOVERENÉ)  
- +0x1288 = pointer na komponent kontajner; *(e+0x1288)+8 = späť-pointer  
  na e+0x80 — NIE stav (probe: obe entity mali *(1288)+8 = e+0x80).  
  Rozpor z Ghidry VYRIEŠENÝ: SetState pracuje na POOL entite, nie radar  
  entite — preto *(pe+0x1288)+8 = stav, ale *(e+0x1288)+8 = pointer.  
  Kontajner = pole záznamov stride ~0x110, každý s ASCII menom komponentu  
  na +0 (CAnimalLookAtComponent, CAnimalGroupChaseComponent,  
  CWolfGroupInteraction...). Žiadna vtable v prvých 0x1000 bajtoch —  
  CAnimalAI v zozname NIE JE (hľadané 5C 90 E6, E6/E7/E8 00 — 0 hitov).  
- ~+0x11F4..+0x1FF8 = pole sub-objektov, stride ~0x114, pattern  
  "00 08 00 00 | ptr | 01 00 00 00"  
  
### CAnimalAI objekt (entity+0x1288, vtable 0xE6905C, veľkosť 0xC0)  
- +0x08 = STAV — OVERENÉ Z KÓDU AJ V PAMÄTI: SetState FUN_0065a170 píše  
  `*(int*)(*(int*)(ent+0x1288)+8) = param_2`. Probe na pool entitách:  
  duch=16 (spooked), živý moose=2 (idle) — sedí s radarom.  
  Autoritatívny zdroj stavu.  
- +0x0C = podstav/dôvod (state machine zapisuje 0/2/3/6/0xb vedľa hlavného stavu)  
- +0x94 = pending request ID (setter FUN_00694050: ak ==param, nastaví -1;  
  NIE je to aktuálny stav — vyvrátené)  
- +0x98 = flag/timer (nastavuje sa pri stave 0xE)  
- +0xA4 = group back-pointer (FUN_0066b520)  
- +0xB4 = nuluje sa pri stave 0xF  
- Konštruktor FUN_0065d670: *this=0xE6905C, +0x0C=2, +0x94=-1.  
- Species vetva: ak ent+0x121C == 0x25 → CWolfAI (FUN_00661fe0) namiesto CAnimalAI.  
  
### AI TICK PIPELINE — z Ghidry (decompilácie)  
- FUN_0069e320 (world tick) → FUN_006751e0(*(world+0x24)=mgrA, dt)  
  → FUN_00674d80 iteruje mgrA+0x30/+0x34 (vector GRÚP, nie entít!)  
  → FUN_0066cea0 tickuje JEDNU entitu z každej grupy (round-robin,  
  group+0x98 = index, group+0x2C/+0x30 = entity** pole) — time-sliced AI.  
- FUN_0066cea0 GATE: entita dostane AI tick len ak  
  `*(ent+0x13D0) == *(*(DAT_0138dffc+0x20)+0x1A0)` (aktívny kontext).  
  Inak sa len nastaví suspend bit v brain objekte (brain+0x14+0x80 |= 1).  
- FUN_00654db0 (per-entity update): vetví sa podľa ent+0x1218&0x100:  
  * 0x100 SET → plná cesta FUN_00654a10 → FUN_00653ff0 (state machine)  
  * 0x100 CLEAR → ľahká cesta FUN_0065ee60 (lightweight AI)  
- FUN_0065ee60 = light-AI dispatcher (this=CAnimalAI, this+0xA8=entita):  
  vetví podľa config objektu (ent+0x121C→+4): *cfg==0x13 → FUN_0065f280,  
  cfg+8==4 → FUN_0065f0c0, inak FUN_0065eef0. VŠETKY vetvy čítajú/píšu AI+8  
  — light AI udržiava stav na tom istom offsete.  
- Stav 0 je HANDLEDOVANÝ stav: FUN_0065f0c0 case 0 → AI+0x98=timer, AI+8=0xE  
  (okamžitý prechod). Pretrvávajúce AI+8=0 = entita netickuje vôbec.  
- FUN_00653ff0 (state machine) NIKDY nenastavuje stav 0 — len AI+0xC=0  
  pri prázdnom behavior zozname. Stavy 2-0x19 mapujú na behavior objekty.  
- FUN_006844d0 = brain DETACH: čistí ent+0x126C a flag 0x100  
  (*(ent+0x1218) &= ~0x100) — opak "pripojenia brainu".  
- FUN_00652430 = stav→kód mapper: ent+0x1218&0x100 CLEAR → číta AI+8;  
  SET → volá vtable metódy brain objektu (ent+0x126C→+0xC→-0xB4),  
  výsledok kódy 1-0x10. DVA ZDROJE STAVU podľa flagu — overené z kódu.  
- FUN_006563b0/FUN_00656410/FUN_00656470 = dead checky:  
  `*(char*)(ent+0x1E9C) != 0` → dead; inak AI+8==7||0xB → dead;  
  pri brainu vtable call. +0x1E9C = dead/removed byte (z kódu).  
- FUN_0066d150 = context-assign: píše ent+0x13D0 (kontext/instance ID)  
  pri spawne, posiela network event 0x30097.  
- FUN_0069bf00 = herd flee: iteruje entity, AI+8==0x10 → scatter.  
- DAT_00e2c0b4 = 0 — prah pre ent+0x528 v tick gate je nulový (nepoužiteľné).  
  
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
  
### Pes (companion) — INÝ AI SYSTÉM  
- Pes v chaine existuje (grp sid=22/32/48, n=8, spawned=0), ale:  
  +0x0D20 handler = 0x012D8D4C (INÝ než zvieratá 0x012D905C — druhá vtable  
  dvojica z ctor vetvy FUN_00651180)  
  +0x0D28 = 0xFFFFFFFF, +0x1288 = float (nie pointer) → žiadny CAnimalAI  
- Záver: pes má companion AI (iná trieda), stav sa z CAnimalAI offsets  
  nedá prečítať. Radar filtruje psy podľa sid (22/32/48) — nie podľa stavu.  
- spawned=0 pri n=8 u psích grp — spawned counter u companion typov  
  nesleduje to, čo u zvierat.  
- Scan potvrdil: psy (a brown bears, jeden blok moose) majú na pe+0x1218  
  garbage — iný pool layout, ghost heuristiky cez flags ich vylúčiť.  
  
## DUCHOVIA — VŠETKY POKUSY O DISKRIMINÁTOR ZLYHALI  
- PROBLÉM: radar obsahuje entity, ktoré v mape nie sú (duchovia) — zobrazujú  
  sa ako normálne zvieratá so zmysluplnou pozíciou/stavom.  
- ŽIADNY doteraz testovaný parameter ducha spoľahlivo neodlíšil — vždy sa  
  našlo živé zviera s rovnakou hodnotou. Nikto zatiaľ nenašiel fungujúci  
  diskriminátor.  
- POTVRDENÉ (probe 2C920190 vs 2C083A00): duch je PLNE SIMULOVANÁ entita —  
  platný CAnimalAI, reálny stav (16=spooked), mení stavy, chodí, 10m od  
  hráča, vyzerá normálne, ale v mape NIE JE. Nie je to template.  
- Vyvrátené ghost diskriminátory (všetky testované v pamäti):  
  * +0x124 bit0 (activate flag z FUN_00456d30) — 0 u živej aj st=0 entity;  
    flag patrí inému typu objektu (scene object), nie CAnimal  
  * +0x13D0 (kontext ID z FUN_0066d150) — 0 u DUCHA aj u ŽIVÉHO moosea;  
    kontext gate z FUN_0066cea0 nerozlišuje ducha  
  * +0x1E9C (dead byte z FUN_006563b0) — 0 u všetkých testovaných  
    (živá, 2× st=0); na duchovi netestované, ale st=0 entity ho nemajú  
  * +0x1230 — stovky normálnych entít ho majú =1  
  * +0x0D20 handler — žiadna inštrukcia v kóde ho nečíta  
- SPOCHYBNENÁ hypotéza (neoverená, 1 vzorka): ghost = entita v render  
  distance (<~300m) s flags_1218==0. Živé zviera v render distance má  
  0x140. Overuje sa pasívne — radar označí "GHOST?" a čaká sa na stretnutie.  
- stav==0: NIE duch — živé zviera so zle prečítaným stavom. Nefiltrovať.  
- AKTUÁLNY STAV: duchovia sa NEDÁ odfiltrovať. Jediný overený diskriminátor  
  "uvidím zviera" je pos_ok (súradnice v mape).  
- ĎALŠÍ SMER (nezahájený): aktívny zoznam entít z AI tick pipeline —  
  mgrA+0x30 → group+0x2C entity** pole je zoznam, nad ktorým AI beží.  
  Ak duch v ňom nie je, diskriminátor = "je v active liste" (membership,  
  nie bit v entite). Reťazec z globálu: DAT_0138e640→+0x24→+0x30→grp+0x2C.  
  
## MAPA STAVOV — PRIMÁRNY ZDROJ: CAnimalAI+8 (nie ent+0xD28!)  
- SetState FUN_0065a170: `*(int*)(*(int*)(ent+0x1288)+8) = param_2` —  
  OVERENÉ Z KÓDU, ~40 call sites (hlavne FUN_00653ff0 state machine).  
  Decompile potvrdil: ent = POOL entita (pe = radar-0x11B0).  
- ent+0xD28 = STALE MIRROR — žiadna funkcia v kóde nepíše priamo na +0xD28  
  (0 hitov v operand scan-e celého binárku); drží posledný známy stav,  
  nie live hodnotu. Nespoľahlivé.  
- ent+0x1218 bit 0x100 = brain pripojený (NIE "redukovaná simulácia" —  
  oprava: FUN_006844d0 ho čistí pri brain detach). 0x100 SET → stav z brain  
  vtable metód (FUN_00652430); CLEAR → stav z AI+8.  
- Vedľajšie efekty stavov (z SetState): 0xE→AI+0x98 timer, 0xB→maže ent+0x1330  
  (dead/harvest cleanup), 0xF→nuluje AI+0xB4.  
- FUN_006844d0 = hlavný state dispatcher (stavy 0x4,0x7,0x9,0xD,0xE,0x12,0x1A);  
  FUN_00653ff0 = state machine prechádzajúca takmer všetkými stavmi (0x2-0x19).  
- Overené hodnoty z kódu (AI+8): 0=žiadne správanie (handled, prechádza  
  na 0xE), 2=idle, 7=dead, 9=alert, 0xB=harvest/dead, 0xE, 0xF,  
  0x10-0x19 = behavior stavy.  
- Známe z +0xD28 mirror (stále platné ako orientačná mapa):  
  idle/spooked/burrow/standing/kennel — mapa v radar3a.py ST_NAME  
- NESÚLAD s pozorovaním (bod 6, ČIASTOČNE VYRIEŠENÝ):  
  * st=0 = AI+8==0 = "žiadne správanie" — živé zviera, vizuálne overené  
    (ptarmigan 0x23EA4A70 na 66m bežal a dýchal). NIE duch, NIE chyba.  
    POZOR: probe vzdialenej entity (2km) ukázal AI+8=0 pri platnom AI  
    objekte — u nesimulovaných entít môže byť 0 aj default/zvyšok.  
    NOVÉ: stav 0 je handled stav (case 0 → 0xE) — pretrvávajúce 0 znamená  
    "entita netickuje" (mimo AI loopu alebo suspendnutá).  
  * st=? (0xFFFFFFFF) = entita bez inicializovanej AI (psy na sentineli,  
    bear/moose >1km — pravdepodobne lazy AI init)  
  * "burrow" na reindeeroch — per-species význam (migrujúce stádo mimo mapy)  
  * st=20 na ptarmiganoch — mimo ST_NAME, neznáme  
  * "standing!" — stav s '!' z disp_name logiky, skontrolovať  
  * Väčšina st=0/? je na ĎALEKÝCH entitách — konzistentné s lazy AI  
- Rozdiel 3a vs 3b (522 entít, 4 rozdiely): AI+8 a +0xD28 sa rozchádzajú  
  len na sim/kennel entitách — potvrdzuje, že +0xD28 je stale cache.  
- OTVORENÁ OTÁZKA: ulovené zviera vykazovalo stav 0 — ale čítané starou  
  metódou (+0xD28). Po harvesti sa AI objekt môže uvoľniť (+0x1288=0  
  v dumpu mŕtvej entity). Preveriť novým čítaním pred výstrelom.  
  
## MŔTVE CESTY (nepokračovať)  
- mgrA+0x24C vector (6996 objekty vt 0xA68E90) — malé uniformné objekty,  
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
- fl1230 ako spawn flag — VYVRÁTENÉ (dormant reindeer viditeľný na 64m);  
  ako ghost diskriminátor tiež (stovky normálnych entít ho majú =1)  
- pool+0x12A8 ako váha — nespoľahlivé u časti druhov; radar +0x100 je správny  
- Heap scan pre entity — nahradený chainom (565 entít deterministicky)  
- "Template entity" teória (+0x1288=0, +0x0D28=0xFFFFFFFF, +0x0D20 handler  
  ako ghost diskriminátor) — VYVRÁTENÁ pre chain entity; st=0/? sú živé  
  zvieratá na reálnych pozíciách, nie spawn queue na hráčovi.  
  Doplnok: duch má PLATNÝ AI objekt a reálny stav — je simulovaný.  
- away/dormant/nosim filtrácia — zrušená; spawned=0 entity sú živé a patria  
  do tabuľky; jediný filter je HIDE (psy/kennel) a harvest (st==11)  
- +0x01E0 ako corpse pointer — VYVRÁTENÉ (živé ptarmigany ho mali nenulové)  
- +0x01F4==47 ako dead marker — VYVRÁTENÉ (živé ptarmigany ho mali =47)  
- AI+0x94 ako stav — VYVRÁTENÉ (je to pending request ID, nie aktuálny stav)  
- AI+0xC ako primárny stav — VYVRÁTENÉ (je to podstav/dôvod; čítanie odtiaľ  
  zabilo všetky stavy na 0)  
- ent+0xD28 ako primárny stav — VYVRÁTENÉ (stale mirror, žiadny priamy zápis  
  v kóde; AI+8 je autoritatívny)  
- radar entita e+0x1288→+8 ako stav — VYVRÁTENÉ (je to späť-pointer e+0x80  
  v komponent kontajneri; stav je na POOL entite pe+0x1288→+8)  
- e-0x11B0 ako univerzálny pe — SPOCHYBNENÉ: probe ho potvrdil na 2  
  entitách (vt 0x1738D4C, platné polia), ale časť entít (psy, bears,  
  jeden blok moose) má iný layout — nemusí platiť univerzálne  
- +0x124 bit0 ako ghost/active diskriminátor — VYVRÁTENÉ (0 u živej aj  
  st=0 entity; FUN_00456d30 operuje nad scene objektom, nie CAnimal)  
- +0x13D0 ako ghost diskriminátor — VYVRÁTENÉ (0 u ducha aj živého moosea;  
  kontext gate z FUN_0066cea0 nerozlišuje ducha)  
- +0x1E9C ako ghost diskriminátor — VYVRÁTENÉ pre st=0 (0 u všetkých  
  testovaných); dead byte z kódu platí, ale duch ho nemá nastavený  
- +0x528/DAT_00e2c0b4 ako LOD gate — VYVRÁTENÉ (prah = 0, gate triviálny)  
- FUN_007e81f0 ako lazy-init zdroj +0x1288 — VYVRÁTENÉ (operuje nad  
  terrain/vegetation objektom, nie CAnimal; +0x1288 tam je iný offset)  
- +0x1330/+0x126C ako actor link — VYVRÁTENÉ (+0x1330 = event handle  
  čistený pri stave 0xB; +0x126C = brain objekt, nie actor)  
- Hľadanie CAnimalAI v komponent kontajneri (e+0x1288) — VYVRÁTENÉ  
  (žiadna vtable v 0x1000 bajtoch; kontajner drží len group komponenty)  
  
## OTVORENÉ  
- Ghost diskriminátor — všetky bitové kandidáty vyvrátené. Zostáva:  
  * flags_1218==0 pri dist<300m (SPOCHYBNENÉ, 1 vzorka; psy/bears vylúčiť)  
  * membership v aktívnom zozname (mgrA+0x30→grp+0x2C) — duch tam možno  
    nie je; reťazec z globálu je známy, netestované  
  * kto nastavuje flags 0x140 (FUN_004b0f40 píše 0x40/0x400) — z call site  
    zistiť, či je to spawn-na-vzdialenosť  
- Embedded pool objekt na radar entite +0x1090 (vt 0xA68D4C) — overiť,  
  či je to aktór (probe e+0x1090 na živej entite pred výstrelom)  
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
- Stav — VYRIEŠENÉ čiastočne: primárny zdroj AI+8 (pe+0x1288→+8).  
  st=0 = žiadne správanie (overené vizuálne). st=? = bez AI objektu.  
  OTVORENÉ: kto píše do ent+0xD28 (nepriamy zápis, mirror zdroj neznámy);  
  či ? entity majú AI inde (lazy init); univerzálny dead marker  
  (AI+8=7 funguje, ale ent+0xD28=11 je harvest — dva rôzne "dead" stavy);  
  či AI+8=0 u vzdialených entít znamená "nesimulovaná" alebo len default.  
- Brain stav pre 0x100 entity — FUN_00652430 volá vtable metódy brain  
  objektu (ent+0x126C→+0xC→-0xB4); či existuje aj číselný stav v brain  
  objekte (jeden dword namiesto skladania z boolov) — nezistené.  
- Názvy stavov — facts.json animal_state_* je referencia; v Ghidre hľadať  
  funkciu mapujúcu stav→string (debug/UI), prípadne doplniť z MOV EDX,imm  
  pred CALL FUN_0065a170 (51 call sites)  
- Zaradiť globály DAT_0138e660 / DAT_014b301c / DAT_014b311c  
- Význam fl1230 — nie spawn, nie ghost; dva súvislé bloky per druh  
  (dve populácie/podskupiny?) — zistiť čo skutočne je  
- Migrujúce zvieratá: pos_ok detekcia funguje (offmap = pozícia mimo mapy);  
  burrow u hús/reindeer = pravdepodobne migrácia pod zemou/mimo mapu  
- TOP označenie — má znamenať "top 3 potenciál trofejný kus", nie len  
  max váhu; u druhov kde rozhoduje skóre/parožie je váha len korelácia.  
  Čaká na per-entity antler/feature offset (bod 5).
