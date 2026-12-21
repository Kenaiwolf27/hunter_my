# theHunter — zistenia z reverzingu (build SHA256 26fa3b67...)  
  
## PRACOVNÝ POSTUP  
- Pred každou novou hypotézou skontroluj MŔTVE CESTY — ak tam kandidát je, preskoč ho.  
- Po každom overení (kladnom aj zápornom) doplniť riadok do príslušnej sekcie.  
- Žiadny "0 zásahov" výsledok nie je dôkaz, kým nástroj nie je verifikovaný  
  na pozitívnej kontrole (findptr sa verifikuje cez `findptr 0x00F58E14` → ~568 zásahov).  
- Ghidra nálezy zapisuj s adresou funkcie — trvalá referencia.  
  Pamäťové adresy sa menia s reštartom hry (session timeout ~max čas mapy).  
- radar_aps.py je jediný nástroj; radar.py adresy = radar_aps.py adresy (rovnaký kód).  
- Ghidra adresa = image base 0x400000 + RVA; runtime adresa = module base + RVA  
  (ASLR — base sa mení, napr. 0x870000). Vtable CAnimal: Ghidra 0x00E68E14 = RVA 0xA68E14.  
  
## OVERENÉ — entity layout  
- Vtable zvierat: `CAnimal::vftable` = Ghidra `0x00E68E14` (RVA `0xA68E14`);  
  runtime `base+0xA68E14`. Konštruktor `FUN_006508d0`, deštruktor `FUN_00651180`  
  (jediné 2 XREFy na vtable)  
- Vtable sa píše na `+0x0`, `+0x11A8`, `+0x11B0` (multi-base objekt)  
- `+0x0100` = váha (float)  
- `+0x0238` = pozícia X, `+0x023C` = Y (nadm. výška), `+0x0240` = Z  
- `+0x0D28` = stav (u32): 2=idle, 18=kennel — funguje len štandardný layout  
- `+0x1050`+ = komponent bloky ("CAnimal..." stringy), hlavička `38 00 00 10`  
- `+0x11E8` = float timer (dekrementuje FUN_006695e0 na entitách B-vectora)  
- `+0x1218` = flag word (bit 8 testuje FUN_00682270)  
- `+0x121C` = owner back-pointer (param_1[0x487]=this v konštruktore)  
- `+0x126C` = sub-objekt (FUN_00682270 číta +0xC)  
- `+0x1288` = pointer na komponent kontajner (inline bloky: CAnimalGroupChase,  
  CWolfGroupInteraction, CAnimalInteraction, CAnimalGroupEat, CAnimalGroupHowl,  
  CAnimalLookAt — 6 blokov, stride ~0x80)  
- `+0x128C` = self-pointer (param_1[0x4a3]=param_1 v konštruktore);  
  čítané serializáciou FUN_0066f690  
- `+0x13D4` = entity ID (u32) — čítané serializáciou FUN_0066f690;  
  ďalšie čítania: FUN_004b0f40, FUN_005cc990, FUN_00622e50, FUN_00663740,  
  FUN_00677060, FUN_006a11a0, FUN_006a28f0, FUN_0074f3c0, FUN_007a3250  
- `+0x11B4/+0x11B5` = flag byty na entitách druhého vectora sub-mgr (+0x3C/+0x40)  
- **Entita je ≥0x1F00 bajtov** — za 0x1400 sú ďalšie dáta (score, parožie, atď.)  
- Entity sú samostatné heap alokácie, NIE súvislé pole  
- `+0x04` = function pointer do .text (0x062A4xxx), NIE back-pointer do tabuľky  
- `+0x0C` = pointer do .text (0x04E77xxx handler), konzistentný identifikátor  
- `+0xE74` oblasť = štruktúra s internými pointermi (0x2B2365xx) + self-pointer  
  na entity base — kandidát na intrusive list node (overuje sa)  
  
## OVERENÉ — z Ghidry (trvalé)  
- `FUN_006508d0` = CAnimal konštruktor (this=factory/mgr, param_1=nová entita);  
  píše CAnimal::vftable na +0x0/+0x11A8/+0x11B0; `param_1[0x487]=this` (+0x121C  
  owner), `param_1[0x4a3]=param_1` (+0x128C self); obsahuje aj vtable 0x00E68D4C  
  (pool/template trieda — zdieľa konštruktor alebo inline sub-objekt)  
- `FUN_00651180` = CAnimal deštruktor  
- `FUN_00667690`/`FUN_00667870` = konštruktory triedy s vtable 0x00E68EA4  
  (B-vector entity — spawn pointy/markery)  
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
- `FUN_0069e320` = per-frame update; volaná z FUN_0055a560 s  
  `param_1 = DAT_0138e640` (world objekt); volá:  
  - FUN_007c7240(`*(world+0x28)`) — číta `*(world+0x24)+0xA4/+0xA8` vector!  
  - FUN_0068ceb0(`*(world+0x2C)`) — číta `*(world+0x24)+0x50`  
  - FUN_006751e0(`*(world+0x24)`) — zvierací/template manažér  
  - FUN_00682270(`*(world+0x38)`) — iteruje `*mgr+0xC4/+0xC8`, entity +0x1218/+0x126C  
  - FUN_006695e0(`*(world+0x30)`) — iteruje mgr+0x30/+0x34 → sub+0x3C/+0x40,  
    entity s +0x11E8 timerom  
  - FUN_006631e0(`*(world+0x34)`)  
- **`DAT_0138e640` = pointer na world/session objekt** (nie statický objekt —  
  číta sa cez RPM)  
- **`DAT_0138e608` = globálny game objekt** — číta sa ~80×; `+0x58/+0x5C` =  
  iterátory kontajnera (hráči/kamery), `+0x24` NIE je zvierací mgr (to je  
  world+0x24 z DAT_0138e640); predchádzajúca interpretácia "jump table" chybná  
- `DAT_0138e604` = pointer na objekt vtable `0x00F77644` (resource/texture mgr)  
- Ďalšie globály: `DAT_0138e660` (FUN_00544e60; čítané vo FUN_0068ceb0),  
  `DAT_0138f820` (fallback prázdny vector), `DAT_014b301c`, `DAT_014b311c`  
  
## ŠTRUKTÚRA MANAŽÉRA (world+0x24, overené cez RPM census)  
- `mgrA = *(world+0x24)` = 0x218ED420 (runtime), 11 sub-manažérov  
- `mgrA+0x30/+0x34` = vector sub-manažérov (begin/end)  
- `sub+0x2C/+0x30` = vector A entít — vt=0xA68D4C, sekvenčné ID per sub,  
  prázdne pozície → **template/spawn POOL, nie živé zvieratá** (565 entít)  
- `sub+0x3C/+0x40` = vector B entít — vt=0xA68EA4, id=0/16 → spawn  
  pointy/markery (111 entít)  
- **`mgrA+0xA4/+0xA8` = tretí vector** (číta FUN_007c7240) — NEPRESKÚMANÝ,  
  hlavný kandidát na živé zvieratá  
- `mgrA+0x50` = čítané FUN_0068ceb0 (float/counter)  
- `mgrA+0x12C` (300) = byte flag; FUN_00674ee0 beží len ak !=0 && DAT_0103d1a7!=0  
  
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
- DAT_0138e608+0x58/+0x5C ako zvierací list — kontajner hráčskej kamery,  
  NIE zvieratá  
- **world+0x24 → mgrA+0x30/+0x34 → sub+0x2C/+0x30 (vector A) = template pool  
  (vt 0xA68D4C), NIE živé zvieratá** — 0/676 má animal vtable  
- **sub+0x3C/+0x40 (vector B) = spawn markery (vt 0xA68EA4), NIE zvieratá**  
- Ostatné world offsety +0x10..+0x60 okrem +0x24: žiadny nemá štruktúru  
  mgr→subs→ents (census)  
  
## OTVORENÉ  
- **`mgrA+0xA4/+0xA8` vector** (z FUN_007c7240) — preskúmať cez RPM; ak obsahuje  
  entity s vt=0xA68E14 → živý zvierací list nájdený  
- `entity+0x121C` = owner back-pointer — overiť či ukazuje na mgrA alebo sub-mgr;  
  ak áno, z entity sa dá dostať späť do štruktúry (cross-check chainu)  
- Decompile FUN_007c7240 celý (357+ riadkov) — čo robí s prvkami +0xA4 vectora  
- Kde sa pool entita (vt 0xA68D4C) stáva živou (vt 0xA68E14) — spawn funkcia;  
  hľadať zápis vtable mimo konštruktor (vtable swap) alebo osobitný zoznam  
- Druhý vector sub-mgr (+0x3C/+0x40): vt 0xA68EA4 = spawn markery — zaradené  
- Ostatné managery world+0x28..+0x38 — FUN_00682270 iteruje *mgr+0xC4/+0xC8  
  (entity +0x1218/+0x126C) — možno AI agenti; FUN_006695e0 entity +0x11E8  
- Intrusive list: overiť či 0x2B236520/0x2B2365F4 (entity+0xE90/+0xF64) sú  
  next/prev nody iných entít  
- Bonus z listingu: entity+0x1230 (CMP pred SetState), entity+0x1478/+0x147c/  
  +0x1484 (spawn dáta), entity+0x11fc (sub-objekt)  
- Stav posunutých entít (comp@ != 0x1050) — zatiaľ "?"  
- Score/trophy offset — hľadať v entity+0x1400..+0x1F00  
- VTABLE_ANIMAL konštanta v radar_aps.py (0xA68E14) je SPRÁVNA (potvrdené  
  CAnimal::vftable); stará poznámka o 0x00F58E14 bola z iného base  
- Rozpor: SetState píše int na *(entity+0x1288)+8, ale tam je kontajner  
  s pointerom — možno iná trieda entity, alebo kontajner je zároveň  
  state objekt s inou štruktúrou  
- Zaradiť globály DAT_0138e660 / DAT_014b301c / DAT_014b311c
