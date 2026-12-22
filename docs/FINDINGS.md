# theHunter — zistenia z reverzingu (build SHA256 26fa3b67...)  
  
## PRACOVNÝ POSTUP  
- Pred každou novou hypotézou skontroluj MŔTVE CESTY — ak tam kandidát je, preskoč ho.  
- Po každom overení (kladnom aj zápornom) doplniť riadok do príslušnej sekcie.  
- Žiadny "0 zásahov" výsledok nezahadzovať — vždy zapísať, čo sa hľadalo a prečo to zlyhalo.  
- Ghidra adresy = file offset + 0x400000 (image base). Runtime = base + RVA.  
- GHIDRA-FIRST: žiadne typovanie offsetov z dumpov — najprv overiť v kóde,  
  potom meniť radar. Empirické "kandidáti" vedú k falošným markerom.  
  
## OVERENÉ FAKTY (fungujú v pamäti, testované RPM)  
  
### Súradnicový systém (radar entity = pool+0x11B0)  
- +0x0238 = X, +0x023C = Y (nadm. výška), +0x0240 = Z. Funguje spoľahlivo.  
- +0x0100 float = váha (kg). Overená — čítať odtiaľto, nie z pool+0x12A8.  
- +0x0D28 int = stav — POZOR: je to len MIRROR/cache, nie primárny zdroj.  
  Primárny stav je v CAnimalAI objekte (pozri AI STAVOVÝ SYSTÉM).  
- +0x01B4 = sid (species id zo servera) — POZOR: nesúhlasí vždy s grp textúrou  
  (kolízie: grp sp=feral_hog má sid=33=ptarmigan). sid je autoritatívny druh,  
  grp textúra dáva pohlavie a kožuch.  
- score range (smin/smax) = odhad trofejného skóre — doplní sa až po SPOTNUTÍ  
  zvieraťa hráčom. "-" = nespotnuté. Nie každé zviera v hre má skóre.  
- +0x0250/+0x0254/+0x0258 = velocity (float) — nuluje sa pri smrti.  
  
### AI STAVOVÝ SYSTÉM — OVERENÉ Z GHIDRY (nie typovanie)  
- entity+0x1288 = pointer na AI objekt (CAnimalAI alebo subclass, ~0xC0 bajtov).  
  Vytvára sa v konštruktore FUN_006508d0 → FUN_0065d670 (CAnimalAI ctor).  
- **AI+8 = SKUTOČNÝ STAV** — overené decompiláciou: FUN_0065a170 (SetState)  
  píše `*(ai+8) = param_2`; desiatky funkcií čítajú `*(ent+0x1288)+8` a  
  porovnávajú so stavovými konštantami (0,2,3,6,7,8,9,0xB,0xD,0xE,0xF,0x10,  
  0x11,0x12,0x14-0x1D). Toto je autoritatívny zdroj stavu.  
- AI+0xC = podstav/dôvod (SetState vetvy zapisujú 0,2,3,6,0xB).  
- AI+0x94 = pending request ID (setter FUN_00694050 čistí na 0xFFFFFFFF),  
  AI+0x98 = flag — NIE aktuálny stav.  
- AI+0xB4 = čistí sa pri stave 0xF.  
- entity+0x1330 = pointer čistený pri stave 0xB (harvest).  
- **entity+0xD28 = mirror/cache** — ŽIADNA funkcia v exe nepristupuje k  
  +0x1288 aj +0xD28 súčasne a žiadny priamy zápis do +0xD28 neexistuje  
  (0 hitov). Hodnota sa tam dostáva nepriamo (memcpy/serializácia) a je  
  STALE — preto +0xD28 ukazoval "kennel" (18) tam, kde AI+8 = 0.  
- Species-specific AI: ctor vetva `*(ent+0x487)+4 == 0x25` → CWolfAI  
  (FUN_00661fe0). Iné druhy môžu mať iné AI subclassy.  
- entity+0x1218 bit 0x100 = redukovaná simulácia (testované v FUN_006695e0);  
  entity s týmto flagom + AI+8=0 = živé, len bez plnej AI (label "sim").  
- Pes (sid 22/32/48): handler +0x0D20 = 0xE68D4C (INÁ trieda než CAnimalAI  
  0xE6905C), +0xD28=0xFFFFFFFF, +0x1288 nie je pointer → companion AI systém,  
  stav sa z týchto offsetov nedá čítať. Filtrovať podľa sid.  
  
### Pool entita (CAnimal, vt 0xA68D4C, veľkosť 0x1EB8)  
- +0x0000 = CAnimal::vftable (0xA68D4C RVA) — PRIMÁRNY vtable zvieraťa  
- +0x11A8 = sekundárny vtable 0xA68E04, +0x11B0 = sekundárny vtable 0xA68E14  
  (IComponentOwner) — radar entity = pool+0x11B0, preto heap scan na 0xA68E14  
  nachádza zvieratá  
- +0x11FC = sub-objekt; spawn sem píše raw súradnice (+8=x, +0xC=z)  
- +0x1218 = flags (bit 8 testovaný v FUN_006695e0; bit 0x100 = redukovaná sim)  
- +0x1224 = group objekt (obsahuje species názov ako *_dif.dds textúru)  
- +0x1230 = u32 flag — VYVRÁTENÉ ako spawn flag! Hodnotu 0 mal dormant  
  reindeer, ktorý bol V HRE VIDITEĽNÝ na 64m so skóre. Význam neznámy  
  (kandidáti: simulácia aktívna / potrebuje update / group-level stav).  
  NEPOUŽÍVAŤ ako spawn/render indikátor.  
- +0x1288 = AI objekt pointer (CAnimalAI/subclass), +0x128C = self-pointer  
- +0x12A8 = váha-kandidát (u niektorých druhov nespoľahlivý — radar +0x100 je lepší)  
- +0x1338 = species descriptor pointer (kandidát na per-entity texture_id/coat)  
- +0x13D4 = entity ID (sekvenčné per sub-manažér)  
- +0x13E8/+0x13F0 = world X/Z (spawn: x*DAT_00e2e77c - DAT_00e96b18)  
- +0x1474 = world Z (spawn: (z - param)*scale - offset)  
- Sentinel pozície: -16384.0 = "bez pozície" (nespawnuté/psy/kačky)  
  
### Death diff (ptarmigan experiment — alive vs dead dump tej istej entity)  
- +0x01D4: 0→34, +0x01D8: 15→47, +0x01E0: 0→pointer, +0x01F0: 0→40,  
  +0x01F4: 15→47, +0x0250 velocity → 0. Hodnoty sa LÍŠIA medzi vzorkami  
  (dead2: 28/31/34/47) — nie sú fixné kódy, pravdepodobne animácia/timer.  
- Mŕtvy ptarmigan S AI objektom mal AI+8=7 (dead stav), nie 11.  
- Score/harvest value sa do entity NEZAPISUJÚ (žiadny float 52.3/55.3 v diffu).  
  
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
- Korelácia: prechod scan→chain znížil st=0/? entity z ~5% na ~1% — scan  
  nachádzal aj mŕtve/recyklované sloty mimo aktívny zoznam.  
  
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
- HIDE sid: 22/32/48 = psy (german_pointer, Dog_Labrador, shepherd) —  
  companion AI, stav nečitateľný, filtrovať podľa sid  
  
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
  PREMIEŠANÉ s normálnymi na reálnych pozíciách v mape (roe deer st=0 vedľa  
  idle roe deer v tej istej grp). Nie sú to duchovia — sú to pravdepodobne  
  živé zvieratá, ktorých stav sa číta zle alebo z iného miesta.  
- stav==0: NIE duch — VIZUÁLNE OVERENÉ: ptarmigan st=0 na 58m bežal, dýchal,  
  neodlíšiteľný od ostatných; po ulovení sa zmenil diff (pozri Death diff).  
  st=0 = AI+8 hlási 0 = žiadne aktívne správanie, ALEBO entita bez AI objektu.  
- AKTUÁLNY STAV: duchovia sa NEDÁ odfiltrovať. Jediný overený diskriminátor  
  "uvidím zviera" je pos_ok (súradnice v mape). fl1230 k duchom nepomáha.  
  
## MAPA STAVOV (primárne AI+8; +0xD28 je stale mirror)  
- SetState = FUN_0065a170: `*(ai+8) = param_2`; volaná z FUN_00653ff0  
  (hlavný state machine, ~40 call sites), FUN_006844d0, FUN_005c6dd0,  
  FUN_0069bf00 a ďalších.  
- Overené hodnoty AI+8 z kódu: 0 (počiatočný/žiadne správanie), 2, 3, 6, 7  
  (dead — overené na mŕtvom ptarmiganovi), 8, 9 (alert), 0xB (harvest —  
  čistí ent+0x1330), 0xD, 0xE (setuje ai+0x98), 0xF (čistí ai+0xB4), 0x10,  
  0x11, 0x12, 0x14-0x1D.  
- idle/spooked/burrow/standing/kennel — mapa v radar3a.py ST_NAME  
- NESÚLAD s pozorovaním (bod 6, ČIASTOČNE VYRIEŠENÝ):  
  * st=0 = AI+8=0 — legitímna hodnota "žiadne správanie" (vizuálne overené  
    živé zviera), ALEBO entita bez AI objektu. NIE duch.  
  * st=? (0xFFFFFFFF) = AI objekt neexistuje alebo AI+8=0xFFFFFFFF —  
    u psov na sentineli = kennel slot; u bear/moose na 1km+ = AI sa  
    pravdepodobne vytvorí až pri aktivácii (lazy init).  
  * "sim" = ent+0x1218&0x100 + AI+8=0 — redukovaná simulácia (ďaleké entity).  
  * "burrow" na reindeeroch — per-species význam (migrácia mimo mapy?).  
  * st=20 na ptarmiganoch — mimo ST_NAME, neznáme.  
  * +0xD28 mirror drží STALE hodnoty (kennel=18 tam kde AI+8=0) — nepoužívať  
    ako primárny zdroj.  
  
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
- +0x01E0 ako corpse pointer — VYVRÁTENÉ: falošné pozitívy na živých  
  medveďoch/ptarmiganoch (nenulový aj u živých)  
- +0x01F4==47 ako dead marker — VYVRÁTENÉ: falošné pozitívy na živých  
  ptarmiganoch (47 je bežná hodnota, nie death flag)  
- AI+0x94 ako stav — VYVRÁTENÉ: je to pending request ID (setter čistí na  
  0xFFFFFFFF), nie aktuálny stav; +0x94 sa používa v 2570 funkciách ako  
  generický offset  
- AI+0xC ako primárny stav — VYVRÁTENÉ: je to podstav/dôvod; čítanie  
  odtiaľ znivočilo všetky stavy na 0  
  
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
- Kto píše do ent+0xD28 — žiadny priamy zápis v kóde; mirror sa plní  
  nepriamo (memcpy/serializácia z AI objektu?). Nájsť by vysvetlilo,  
  prečo je stale. OTVORENÉ.  
- Lazy AI init — kedy sa CAnimalAI vytvára pre entity s AI+8=0/0xFFFFFFFF?  
  Hypotéza: pri aktivácii (vzdialenosť/alert/render). Overiť v Ghidre  
  volajúcich ctor FUN_0065d670 mimo spawnu.  
- Dead marker — stav 7 v AI+8 je dead (overené), ale entity bez AI objektu  
  ho nemajú; univerzálny corpse flag zatiaľ neexistuje (+0x01E0/+0x01F4  
  vyvrátené). Per-species overiť.  
- Zaradiť globály DAT_0138e660 / DAT_014b301c / DAT_014b311c  
- Význam fl1230 — nie spawn; zistiť čo skutočne je (diff fl0 vs fl1 entít)  
- Migrujúce zvieratá: pos_ok detekcia funguje (offmap = pozícia mimo mapy);  
  burrow u hús/reindeer = pravdepodobne migrácia pod zemou/mimo mapu  
- TOP označenie — má znamenať "top 3 potenciál trofejný kus", nie len  
  max váhu; u druhov kde rozhoduje skóre/parožie je váha len korelácia.  
  Čaká na per-entity antler/feature offset (bod 5).
