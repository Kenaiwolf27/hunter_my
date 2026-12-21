# theHunter — zistenia z reverzingu (build SHA256 26fa3b67...)  
  
## PRACOVNÝ POSTUP  
- Pred každou novou hypotézou skontroluj MŔTVE CESTY — ak tam kandidát je, preskoč ho.  
- Po každom overení (kladnom aj zápornom) doplniť riadok do príslušnej sekcie.  
- Žiadny "0 zásahov" výsledok nie je dôkaz, kým nástroj nie je verifikovaný  
  na pozitívnej kontrole (findptr sa verifikuje cez `findptr 0x00F58E14` → ~568 zásahov).  
- Ghidra nálezy zapisuj s adresou funkcie — trvalá referencia.  
  Pamäťové adresy sa menia s reštartom hry (session timeout ~max čas mapy).  
- radar_aps.py je jediný nástroj; radar.py adresy = radar_aps.py adresy (rovnaký kód).  
  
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
- `+0x13D4` = entity ID (u32) — čítané serializáciou FUN_0066f690;  
  ďalšie čítania: FUN_004b0f40, FUN_005cc990, FUN_00622e50, FUN_00663740,  
  FUN_00677060, FUN_006a11a0, FUN_006a28f0, FUN_0074f3c0, FUN_007a3250  
- **Entita je ≥0x1F00 bajtov** — za 0x1400 sú ďalšie dáta (score, parožie, atď.)  
- Entity sú samostatné heap alokácie, NIE súvislé pole  
- `+0x04` = function pointer do .text (0x062A4xxx), NIE back-pointer do tabuľky  
- `+0x0C` = pointer do .text (0x04E77xxx handler), konzistentný identifikátor  
- `+0xE74` oblasť = štruktúra s internými pointermi (0x2B2365xx) + self-pointer  
  na entity base — kandidát na intrusive list node (overuje sa)  
  
## OVERENÉ — z Ghidry (trvalé)  
- `FUN_0065a170` = SetState(entity, stav): `*(entity+0x1288)` = state objekt, `+8` = stav  
  - stavy z kódu: 0xB=harvest (čistí +0x1330 trophy), 0xE, 0xF  
  - volanie s EDX=0xB na adresách 0x654f64 a 0x65bd05; 51 call sites celkom  
- `FUN_0065b8f0` = reset/despawn entity (3 volajúci: 0x4185b5, 0x66f723, 0x66f99c)  
  - __fastcall, EDI=ECX=entity base, polia do +0x1EAC  
- `FUN_0066f690` = serializácia; iteruje `param_1[0xB]..[0xC]` = `+0x2C/+0x30`  
  = vector entít (begin/end pointery, stride 4), číta `entity+0x13D4` (ID),  
  `entity+0x128C`; volaná LEN z FUN_00674ee0 (call site 0x674fe6)  
- `FUN_00674ee0` = __fastcall; iteruje `param_1+0x30..+0x34` (zoznam  
  sub-manažérov); volaná z FUN_006751e0 (0x675213) a FUN_0069e8c0 (0x69e8d5)  
- `FUN_006751e0` = thiscall, this=manažér; volaná z FUN_0069e320 (0x69e446)  
- `FUN_0069e320` volá FUN_006751e0 s ECX=`*(param_1+0x24)`; `param_1` odvodené  
  z `DAT_0138e608` (MOV EAX,[0x0138e608] na 0x69e33e); volaná z FUN_0055a560 (0x55b215)  
- **`DAT_0138e608` = globálny world/game objekt** — číta sa ~80× cez  
  `MOV EAX,[0x0138e608]`; predchádzajúca interpretácia "jump table" bola CHYBNÁ  
  - `+0x58/+0x5C` = begin/end iterátory kontajnera — deque/list veľkých objektov  
    (matica+pozícia), pravdepodobne hráči/kamery, NIE zvieratá  
  - `+0x24` = pointer na zvierací manažér (cez FUN_0069e320 → FUN_006751e0)  
- `DAT_0138e604` = pointer na objekt vtable `0x00F77644` (resource/texture mgr  
  — "dds"/"DXT1" stringy), NIE entity mgr  
- `FUN_004ba630` číta `DAT_0138e608+0x58/+0x5C` ako iterátory; `*iter` = objekt,  
  `obj+0x15F4` → ďalší objekt `+0x444` (reťaz k hráčovi)  
- Ďalšie globály z pattern scanu: `DAT_0138e660` (FUN_00544e60),  
  `DAT_0138f820` (FUN_00658d50, FUN_00707820), `DAT_014b301c` (FUN_00468dd0),  
  `DAT_014b311c` (FUN_00461fd0) — zatiaľ nezaradené  
  
## ZVIERACÍ POINTER CHAIN — kandidát (overuje sa)  
Z reťaze FUN_0055a560 → FUN_0069e320 → FUN_006751e0 → FUN_00674ee0 → FUN_0066f690:  
  
    world   = RPM(0x0138e608)         // alebo statický objekt — overiť v decompile FUN_0069e320  
    mgrA    = RPM(world + 0x24)       // this pre FUN_006751e0  
    listBeg = RPM(mgrA + 0x30)        // zoznam sub-manažérov (FUN_00674ee0)  
    listEnd = RPM(mgrA + 0x34)  
    pre každý sub-mgr M v [listBeg, listEnd) krok 4:  
        entBeg = RPM(M + 0x2C)        // param_1[0xB]  
        entEnd = RPM(M + 0x30)        // param_1[0xC]  
        count  = (entEnd - entBeg) / 4  
        entity[i] = RPM(entBeg + i*4)  
  
- Overiť v Ghide: decompile FUN_0069e320 (presný prvý článok z DAT_0138e608),  
  FUN_00674ee0 (+0x30/+0x34 begin/end, elementy = pointery na sub-mgr),  
  FUN_0066f690 (+0x2C/+0x30 vector, elementy čítajú +0x13D4)  
- Alternatívna cesta do FUN_00674ee0: FUN_0069e8c0 (call site 0x69e8d5) — cross-check  
  
## MAPA STAVOV (z MOV EDX,imm pred CALL FUN_0065a170)  
- `FUN_00653ff0` = hlavný state dispatcher — stavy: 0x2,0x3,0x4,0x5,0x8,0x9,0xA,  
  0xC,0x14,0x15,0x16,0x17,0x18,0x19 (call sites 0x6540a4–0x654681)  
- `FUN_006844d0` = druhý dispatcher — stavy: 0x4,0x7,0x9,0xD,0xE,0x12,  
  + dynamický stav z [EBP+0xC] (call sites 0x684670–0x684aa3)  
- `FUN_00654db0`: 0xB (harvest, 0x654f64), 0x7 (0x654f7e)  
- `FUN_0065b8f0` (despawn): 0xB (0x65bd05)  
- `FUN_0066b9d0`: 0x6 (0x66c120)  
- `FUN_006681f0`: 0x14 (0x668257)  
- `FUN_0069f5e0`, `FUN_00692e40`, `FUN_005c6840`, `FUN_005c6dd0`: 0x2  
- `FUN_006798b0`: stav = `*(ECX+0x1288)` — reentrancia/restore  
- `FUN_0069bf00`, `FUN_0066d0e0`: dynamický stav zo stacku  
- Stav 0x10 = cieľový stav (z bonus listingu)  
  
## MŔTVE CESTY — neoverovať znova  
- `+0x0068` = counter/timer, nie stav  
- `+0x00B0` = nekonzistentné  
- `+0x1288 → +0x08` = v našich entitách pointer (komponent kontajner), nie stav  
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
  do 0x0138EAxx statík, nie na entity; = 0 po reštarte; FUN_0069bf00 cez  
  FUN_0069be90 iteruje tieto záznamy — spawn tick, nie zvierací list  
- "?" entity = neinicializované/template entity: +0x1288=0 (žiadny state  
  objekt), +0x0D28=0xFFFFFFFF, +0x0D20=iný handler (0x00F58D4C vs 0x00F5905C  
  u aktívnych). Typicky zoskupené na pozícii hráča — spawn queue/pool.  
  Nie je to chyba čítania — stav neexistuje.  
  
## OTVORENÉ  
- Intrusive list: overiť či 0x2B236520/0x2B2365F4 (entity+0xE90/+0xF64) sú  
  next/prev nody iných entít → ak áno, entity list = reťaz cez embedded nody  
- Zvierací chain (sekcia vyššie): overiť decompile FUN_0069e320 / FUN_00674ee0  
  / FUN_0066f690 a potom otestovať cez RPM  
- Bonus z listingu: entity+0x1230 (CMP pred SetState), entity+0x1478/+0x147c/  
  +0x1484 (spawn dáta), entity+0x11fc (sub-objekt), entity+0x121c (param pre  
  FUN_0066b520)  
- Stav posunutých entít (comp@ != 0x1050) — zatiaľ "?"  
- Score/trophy offset — hľadať v entity+0x1400..+0x1F00  
- VTABLE_ANIMAL konštanta (0xA68E14) vs reálny vtable 0x00F58E14 — zosúladiť  
- Rozpor: SetState píše int na *(entity+0x1288)+8, ale tam je kontajner  
  s pointerom — možno iná trieda entity, alebo kontajner je zároveň  
  state objekt s inou štruktúrou  
- Zaradiť globály DAT_0138e660 / DAT_0138f820 / DAT_014b301c / DAT_014b311c
