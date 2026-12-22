# theHunter — zistenia z reverzingu (build SHA256 26fa3b67...)    
  
## PRACOVNÝ POSTUP    
- Pred každou novou hypotézou skontroluj MŔTVE CESTY — ak tam kandidát je, preskoč ho.    
- Po každom overení (kladnom aj zápornom) doplniť riadok do príslušnej sekcie.    
- Žiadny "0 zásahov" výsledok nie je dôkaz, kým nástroj nie je verifikovaný    
  na pozitívnej kontrole (findptr sa verifikuje cez `findptr 0x00F58E14` → ~568 zásahov).    
- Ghidra nálezy zapisuj s adresou funkcie — trvalá referencia.    
  Pamäťové adresy sa menia s reštartom hry (session timeout ~max čas mapy).    
- radar_aps.py je jediný nástroj; radar.py adresy = radar_aps.py adresy (rovnaký kód).    
- POZOR na adresy: v pamäti procesu sú RUNTIME adresy = Ghidra + 0x8D0000    
  (image base 0x400000 vs runtime base 0xCD0000). Ghidra adresy len do    
  Ghidra skriptov, do Python čítania vždy runtime hodnoty.    
- Dedukcia z pozorovania (entita A má X, entita B nemá) NIE JE dôkaz —    
  overovať vždy proti kódu v Ghidre alebo na viacerých vzorkách.    
  
## OVERENÉ — entity layout    
- Vtable zvierat: `0x00F58E14` (reálny z dumpov; konštanta VTABLE_ANIMAL v kóde    
  je 0xA68E14 — zosúladiť, scan zatiaľ funguje)    
- `+0x0100` = váha (float)    
- `+0x0238` = pozícia X, `+0x023C` = Y (nadm. výška), `+0x0240` = Z    
- `+0x0D28` = stav (u32): 2=idle, 18=kennel — funguje len štandardný layout    
- `+0x1050`+ = komponent bloky ("CAnimal..." stringy), hlavička `38 00 00 10`    
- `+0x1288` = pointer na komponent kontajner (inline bloky: CAnimalGroupChase,    
  CWolfGroupInteraction, CAnimalInteraction, CAnimalGroupEat, CAnimalGroupHowl,    
  CAnimalLookAt — 6 blokov, stride ~0x80)    
- `+0x128C` = pointer na CAnimalLookAtComponent    
- **Entita je ≥0x1F00 bajtov** — za 0x1400 sú ďalšie dáta (score, parožie, atď.)    
- Entity sú samostatné heap alokácie, NIE súvislé pole    
- `+0x04` = function pointer do .text (0x062A4xxx), NIE back-pointer do tabuľky    
- `+0x0C` = pointer do .text (0x04E77xxx handler), konzistentný identifikátor    
- `+0xE74` oblasť = štruktúra s internými pointermi (0x2B2365xx) + self-pointer    
  na entity base — kandidát na intrusive list node (overuje sa)    
  
## OVERENÉ — pool vs radar entita (dva pohľady na to isté zviera)    
- `pe = e - 0x11B0` — pool entita (populačný záznam) vs radar/scene entita.    
  Platí pre štandardné zvieratá; NEPLATÍ univerzálne (moose/bear/dog blok    
  má iný layout) — vždy validovať `mem.u32(pe) == 0x1738D4C` (runtime vtable).    
- `pe` drží: `+0x121C` facts/population objekt, `+0x1288` state objekt,    
  `+0x1218` flags bitmasku. `e` drží: pozíciu `+0x238`, mirror stavu `+0x0D28`.    
- `+0x121C` objekt = population/facts záznam: `+0x70` = std::string    
  `population_key` ("facts-NNN"), `+0x90` = emote flag (int, ==1 test).    
  NIE stav — harvest ho serializuje ako `population_key` pole.    
  
## OVERENÉ — stav    
- `*(*(pe+0x1288)+8)` = AI stav na POOL entite — sem píše SetState    
  (FUN_0065a170). Overené naživo: duch=16 (spooked), moose=2 (idle).    
- `e+0x0D28` = mirror toho istého stavu na radar entite (zhoda 16/2).    
- `st==7` = mŕtve zviera — stále sa renderuje (overené z hrania).    
- `st==11` = harvestnuté — entita mizne zo sveta (overené z hrania).    
- `st==0` u vzdialených entít = nesimulovaná (pravdivá hodnota, nie chyba    
  čítania) — hra stav neudržiava bez simulácie.    
- PROTIPRÍKLAD: ptarmigan ulovitý za "Flying" mal st=0 celý čas —    
  `*(*(pe+0x1288)+8)` nie je spoľahlivé pre všetky entity. Možné    
  vysvetlenie: redukovaná simulácia (flags&0x100) → stav v    
  `*(*(pe+0x126c)+0xc)` namiesto `+0x1288` (vetva z FUN_007c7240).    
  
## OVERENÉ — harvest cesta (animal_state v logu)    
- `FUN_009d1dc0` = harvest event serializer. Mapa polí (z decompile):    
  param_1..3 = player_x/y/z, param_18 (byte) = `animal_state`,    
  param_20 (ptr) = `population_key`, param_21/22 = `animal_effects` vector.    
- `animal_state` = `*(actor + 0x474)` — trasované: FUN_0061eaa0 →    
  `piVar4[0x11d]` → param_2 FUN_00652690 → param_15 FUN_00595700 →    
  param_18 FUN_009d1dc0.    
- `actor` = výsledok vcall `+0x14` na komponente `piVar6` (z `pfStack_8c40[1]`,    
  hit-štruktúra strely) — z pool/radar entity NEDOSIAHNUTEĽNÝ cez    
  +0x11FC/+0x121C/+0x1288/+0x1330 (všetky overené, žiadny nesie +0x474 stav).    
- vcall+0x14 na pool entite = setter (FUN_00be7ec0), na state objekte =    
  destruktor (FUN_00691090) — ani jeden nevracia actor.    
  
## OVERENÉ — flags_1218 a duchovia    
- `+0x1218` = dynamická bitmaska simulácie. Zápisy (operand scan):    
  `|=0x40` (FUN_004b0f40, FUN_00659fb0...), `|=0x80` (FUN_00546d80,    
  FUN_00657a70, FUN_0065d110), `|=0x100/0x300` (FUN_00683730 aktivácia),    
  `&=~0x100` (FUN_006844d0), `|=0x400` (FUN_004b0f40).    
- Render loop FUN_007c7240: `flags & 0x100` == 0 → plná simulácia    
  (stav z `*(*(e+0x1288)+8)`); != 0 → redukovaná (stav z `*(*(e+0x126c)+0xc)`).    
- **GHOST diskriminátor OVERENÝ**: `flags_1218==0 && st∉{0,7,11} && dist<300m`    
  — duch (neviditeľný reindeer, st=16) mal flags=0, označený správne;    
  žiadny nesúlad pri kontrole v hre.    
- LIMIT: funguje len v render distance — mimo nej majú flags=0 všetky    
  entity legitímne (nespawnuté). Teoretické maximum: duch = spawnutá    
  neviditeľná entita, mimo render zóny neexistuje ako kategória.    
- POZOR: `pe` musí byť validované (vtable 0x1738D4C) — moose/bear/dog blok    
  má iný layout, `e-0x11B0` tam ukazuje mimo → falošné flags=0.    
  
## OVERENÉ — z Ghidry (trvalé)    
- `FUN_0065a170` = SetState(entity, stav): `*(entity+0x1288)` = state objekt, `+8` = stav    
  - stavy z kódu: 0xB=harvest (čistí +0x1330 trophy), 0xE, 0xF    
  - volanie s EDX=0xB na adrese 0x65bd05; 51 call sites celkom    
- `FUN_0065b8f0` = reset/despawn entity (3 volajúci: 0x4185b5, 0x66f723, 0x66f99c)    
  - __fastcall, EDI=ECX=entity base, polia do +0x1EAC    
- `FUN_0066f690` = serializácia; iteruje `param_1[0xB]..[0xC]` = vector entít,    
  číta `entity+0x13D4` (ID), `entity+0x128C`; volaná z FUN_00674ee0    
- `FUN_00674ee0` = __fastcall; iteruje `param_1+0x30..+0x34` (zoznam manažérov);    
  volaná z FUN_006751e0 (thiscall, this=manažér) a FUN_0069e8c0    
- `FUN_0069e320` volá FUN_006751e0 s ECX=`*(param_1+0x24)`    
- `DAT_0138e608` = statický objekt (nie pointer!); `+0x58/+0x5C` = iterátory    
  kontajnera — deque/list, elementy sú veľké objekty (matica+pozícia),    
  pravdepodobne hráči/kamery, NIE zvieratá    
- `DAT_0138e604` = pointer na objekt vtable `0x00F77644` (resource/texture mgr    
  — "dds"/"DXT1" stringy), NIE entity mgr    
- `FUN_004ba630` číta `DAT_0138e608+0x58/+0x5C` ako iterátory; `*iter` = objekt,    
  `obj+0x15F4` → ďalší objekt `+0x444` (reťaz k hráčovi)    
- `FUN_007c7240` = scene/render update: iteruje entity cez    
  `*(int*)(*(int*)(iVar9+0x24)+0xa4) + i*4`; vetví sa podľa `flags&0x100`;    
  stav 7 a 0xB (11) preskakuje pri plnení render zoznamu `local_44`    
  (cez `*(ent+0x121c)+4 → +0x55c`).    
  
## MŔTVE CESTY — neoverovať znova    
- `+0x0068` = counter/timer, nie stav    
- `+0x00B0` = nekonzistentné    
- `+0x1288 → +0x08` na RADAR entite e = pointer (komponent kontajner);    
  na POOL entite pe = stav — čítať vždy cez pe, nie e    
- `comp_at − 0x44`, `comp_at − 0x328` = pointer/šum    
- `+0x0CDC` = konštanta 3 vo všetkých stavoch    
- `0x00DDBC04` (z DAT_0138dffc) = kód/thunky, nie objekt    
- `0x00497E04` (z DAT_0138e608+0) = code pointer, RPM zlyhá    
- `0x062A4xxx` (entity+0x04) = function pointery v .text, nie tabuľka záznamov    
- Kennel entity na (0,1) = len vynulovaná pozícia, nie despawn    
- `0x277EF798` (deque elem) = matica+pozícia hráča, nie zvierací list    
- `0x26260404` (deque elem ptr) = u16 dáta, nie entita    
- findptr na entity+0x04,+0x08,+0x10,+0x20 → 0 zásahov (po verifikácii nástroja)    
- findptr na entity base → 1 zásah = self-pointer vnútri entity (+0xE74),    
  NIE externý entity list    
- RegionSize cap 0x4000000 v findptr/findme/find_ptrs preskakoval heap —    
  opravené na 0x80000000 (historická chyba, spôsobila falošné 0 zásahy)    
- entity+0xE74..+0x1100 = interný linked-list (nody so self-ptr,    
  ukazujú len vnútri vlastnej entity) — nie globálny entity list    
- DAT_0138ea44 → pole transform záznamov (stride 0x160); +0x124 pointery vedú    
  do 0x0138EAxx statík, nie na entity    
- DAT_0138ea44 → 0x2F8D4648 = pole transform záznamov (stride 0x160,    
  spawn pointy/waypointy), NIE entity manager. FUN_0069bf00 cez    
  FUN_0069be90 iteruje tieto záznamy — spawn tick, nie zvierací list.    
- DAT_0138e608 = jump table (code pointery 0x005E3D04+N*0x100), nie singleton;    
  "deque na +0x58" a reťaz k hráčovi cez +0x1ac0 = chybná interpretácia decompile    
- DAT_0138ea44 = 0 po reštarte; keď nenulový, ukazuje na pole transform    
  záznamov (stride 0x160), nie entity vector — FUN_0069bf00 iteruje spawn    
  záznamy, nie zvieratá    
- "?" entity = neinicializované/template entity: +0x1288=0 (žiadny state    
  objekt), +0x0D28=0xFFFFFFFF, +0x0D20=iný handler (0x00F58D4C vs 0x00F5905C    
  u aktívnych). Typicky zoskupené na pozícii hráča — spawn queue/pool.    
  Nie je to chyba čítania — stav neexistuje.    
- `e+0x474`, `*(e+0x11FC)+474`, `*(e+0x121C)+474`, `*(e+0x1288)+474` =    
  žiadny nie je actor stav (0 alebo float šum) — actor z entity cez tieto    
  offsety nedosiahnuteľný    
- `flags_1218` ako ghost diskriminátor BEZ validácie pe — falošné pozitívy    
  na moose/bear/dog bloku (e-0x11B0 tam neukazuje na pool entitu)    
  
## OTVORENÉ    
- Intrusive list: overiť či 0x2B236520/0x2B2365F4 (entity+0xE90/+0xF64) sú    
  next/prev nody iných entít → ak áno, entity list = reťaz cez embedded nody    
- Entity list zvierat: ak intrusive list nepotvrdí → handle/ID → len Ghidra    
- Pôvod piVar6/pfStack_8c40 v FUN_0061eaa0 — ak komponent pochádza z entity    
  (nie z raycast hit-štruktúry), actor+0x474 by bol dosiahnuteľný; posledný    
  nepreskúmaný krok harvest vetvy    
- Stav 0 u simulovaných entít (ptarmigan protipríklad) — overiť vetvu    
  `*(*(pe+0x126c)+0xc)` pre entity s flags&0x100    
- Render zoznam (FUN_007c7240 local_44) — entita v poole + blízko +    
  simulovaná, ale nie v render zozname = alternatívny ghost test;    
  zoznam je lokálna premenná, poloha v pamäti neznáma    
- Ghost detekcia mimo render distance — teoreticky nemožná cez entity    
  dáta; jediná hypotetická cesta: sieťová vrstva (spawn/despawn správy)    
- Bonus z listingu: entity+0x1230 (CMP pred SetState), entity+0x1478/+0x147c/    
  +0x1484 (spawn dáta), entity+0x11fc (sub-objekt), entity+0x121c (param pre    
  FUN_0066b520), stav 0x10 = 16 je cieľový stav tejto funkcie    
- Stav posunutých entít (comp@ != 0x1050) — zatiaľ "?"    
- Score/trophy offset — hľadať v entity+0x1400..+0x1F00    
- Mapa stavov — doplniť z MOV EDX,imm pred CALL FUN_0065a170 (51 call sites)    
- VTABLE_ANIMAL konštanta (0xA68E14) vs reálny vtable 0x00F58E14 — zosúladiť    
- Rozpor: SetState píše int na *(entity+0x1288)+8, ale tam je kontajner    
  s pointerom — možno iná trieda entity, alebo kontajner je zároveň    
  state objekt s inou štruktúrou
