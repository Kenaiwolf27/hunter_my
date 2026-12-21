# theHunter — zistenia z reverzingu (build SHA256 26fa3b67...)  
  
## PRACOVNÝ POSTUP  
- Pred každou novou hypotézou skontroluj MŔTVE CESTY — ak tam kandidát je, preskoč ho.  
- Po každom overení (kladnom aj zápornom) doplniť riadok do príslušnej sekcie.  
- Žiadny "0 zásahov" výsledok nie je dôkaz, kým nástroj nie je verifikovaný  
  na pozitívnej kontrole (findptr sa verifikuje cez `findptr 0x00F58E14` → ~568 zásahov).  
- Ghidra nálezy zapisuj s adresou funkcie — trvalá referencia.  
  Pamäťové adresy sa menia s reštartom hry (session timeout ~max čas mapy).  
- radar_aps.py je jediný nástroj; radar.py adresy = radar_aps.py adresy (rovnaký kód).  
  
## OVERENÉ — entity layout (radar entity, vt 0xA68E14 na +0)  
- `+0x0100` = váha (float)  
- `+0x0238` = pozícia X, `+0x023C` = Y (nadm. výška), `+0x0240` = Z  
- `+0x0D28` = stav (u32): 2=idle, 18=kennel — funguje len štandardný layout  
- `+0x1050`+ = komponent bloky ("CAnimal..." stringy), hlavička `38 00 00 10`  
- `+0x1288` = pointer na komponent kontajner (inline bloky: CAnimalGroupChase,  
  CWolfGroupInteraction, CAnimalInteraction, CAnimalGroupEat, CAnimalGroupHowl,  
  CAnimalLookAt — 6 blokov, stride ~0x80)  
- `+0x128C` = pointer na CAnimalLookAtComponent  
- `+0x13D4` = entity ID (u32)  
- Entita je ≥0x1F00 bajtov — za 0x1400 sú ďalšie dáta (score, parožie, atď.)  
- Entity sú samostatné heap alokácie, NIE súvislé pole  
- `+0x04` = function pointer do .text (0x062A4xxx), NIE back-pointer do tabuľky  
- `+0x0C` = pointer do .text (0x04E77xxx handler), konzistentný identifikátor  
- `+0xE74` oblasť = štruktúra s internými pointermi (0x2B2365xx) + self-pointer  
  na entity base — kandidát na intrusive list node (overuje sa)  
  
## OVERENÉ — CAnimal pool entity (vt 0xA68D4C na +0) — ZOZNAM ZVIERAT  
- **Primárny CAnimal vtable = RVA 0xA68D4C** (Ghidra 0xE68D4C) — zápis  
  `MOV [EBP],0xe68d4c` v ctore 00650929. POZOR: 0xA68E14 je SEKUNDÁRNY  
  vtable na +0x11B0 (IComponentOwner), +0x11A8 = 0xE68E04 (CRtti).  
- Veľkosť alokácie: 0x1EB8 bajtov (FUN_00669e80, FUN_0066c9b0)  
- `+0x11FC` = pointer na sub-objekt s raw pozíciou: +8 = x, +0xC = z (float)  
- `+0x13E8` = world X (float), `+0x13F0` = world Z (float) — zapísané pri spawnu  
  (prevod: x*DAT_00e2e77c - DAT_00e96b18; z: (DAT_00e2c068 - z)*DAT_00e2e77c - DAT_00e96b18)  
- `+0x146C` = world X kópia, `+0x1474` = world Z kópia  
- `+0x1218` = flag word (bit 0x100 vetvuje spawn cestu)  
- `+0x121C` = owner back-pointer (this = sub-manažér/factory)  
- `+0x1224` = group/species id (kopírované z sub-mgr+0x27020)  
- `+0x1228`, `+0x122C` = alokované buffre (FUN_00a9c2e0(0xfffe))  
- **`+0x1230` = spawned flag: 0 = template slot, 1 = živé zviera**  
- `+0x128C` = self-pointer (param_1[0x4a3] = param_1)  
- `+0x13D4` = index v pooli (sekvenčné 0..N per sub-manažér)  
  
## ZVIERACÍ POINTER CHAIN — OVERENÝ (statický vstup, žiadny heap scan)
world = RPM(base + RVA 0xF8E640) # DAT_0138e640, pointer na world objekt
mgrA = RPM(world + 0x24) # zvierací manažér (this pre FUN_006751e0)
subBeg = RPM(mgrA + 0x30) # vector sub-manažérov (11 ks)
subEnd = RPM(mgrA + 0x34)
pre každý sub = RPM(subBeg + i4):
entBeg = RPM(sub + 0x2C) # vector A = CAnimal POOL (živé aj template)
entEnd = RPM(sub + 0x30)
entity[j] = RPM(entBeg + j4) # vt 0xA68D4C, size 0x1EB8
ŽIVÉ = entity+0x1230 == 1 # spawned flag
pozícia: x = f32(entity+0x13E8), z = f32(entity+0x13F0)
druh/group: u32(entity+0x1224)
sub+0x3C/+0x40 = vector B = spawn markery (vt 0xA68EA4), NIE zvieratá

- Reťaz volaní: FUN_0055a560 → FUN_0069e320(DAT_0138e640) → FUN_006751e0(world+0x24)  
  → FUN_00674ee0 (iteruje mgrA+0x30/+0x34) → FUN_0066f690 (iteruje sub+0x2C/+0x30)  
- Spawn: FUN_006894a0 → FUN_00669e80 (live spawn: ctor + push do sub+0x2C,  
  +0x1230=1, +0x13D4=index, zápis pozície); FUN_00673a70 → FUN_0066a130 (init poolu)  
- CAnimal ctor = FUN_006508d0, dtor = FUN_00651180  
- Namerané: 676 entít (565 pool A + 111 marker B), 340 spawned (fl1230=1)  
  
## OVERENÉ — z Ghidry (trvalé)  
- `FUN_0065a170` = SetState(entity, stav): `**(entity+0x1288)+8 = stav`  
- `FUN_0065b8f0` = despawn/reset entity (volaná z FUN_0066f690 na pool entitách)  
- `FUN_0066a8a0` = spawn init entity  
- `FUN_0069e320` = per-frame update sveta (volá všetkých manažérov world+0x24..+0x38)  
- `FUN_007c7240` (world+0x28 mgr) číta mgrA+0xA4/+0xA8 vector (malý, vt 0xA68D4C)  
- `FUN_00682270` (world+0x38 mgr) iteruje *mgr+0xC4/+0xC8 (entity +0x1218/+0x126C)  
- `FUN_006695e0` (world+0x30 mgr) iteruje sub+0x3C/+0x40 (entity +0x11E8 timer)  
- MAPA STAVOV (SetState call sites): dispatchery FUN_00653ff0 (stavy 0x2–0x19),  
  FUN_006844d0 (0x4–0x12); 0xB=harvest na 00654f64/0065bd05; 0x10 cieľový stav  
- Globály: DAT_0138e608 = world/camera objekt (+0x58/+0x5C iterátory, NIE zvieratá);  
  DAT_0138e640 = session world (pointer); DAT_0138dffc, DAT_0138e5fc, DAT_0138e5dc  
  
## MŔTVE CESTY (overené, nevracať sa)  
- DAT_00e7f150 = XOR maska, nie pointer  
- DAT_0138e608 ako zvierací list — kontajner kamery/objektov  
- DAT_0138e608+0x58/+0x5C — iterátory kamery, nie zvieratá  
- DAT_0138e660 / DAT_0138f820 — statické objekty, nie pointery na zvieratá  
- DAT_014b301c / DAT_014b311c — konštanty (MOV EAX,imm), nie pointery  
- 0x277EF798 (deque elem) = matica+pozícia hráča, nie zvierací list  
- 0x26260404 (deque elem ptr) = u16 dáta, nie entita  
- findptr na entity+0x04,+0x08,+0x10,+0x20 → 0 zásahov (po verifikácii nástroja)  
- findptr na entity base → 1 zásah = self-pointer vnútri entity (+0xE74)  
- RegionSize cap 0x4000000 v findptr/findme/find_ptrs preskakoval heap —  
  opravené na 0x80000000 (historická chyba, spôsobila falošné 0 zásahy)  
- entity+0xE74..+0x1100 = interný linked-list (nody so self-ptr,  
  ukazujú len vnútri vlastnej entity) — nie globálny entity list  
- DAT_0138ea44 → pole transform záznamov (stride 0x160) — spawn tick, nie list  
- "?" entity = neinicializované/template entity: +0x1288=0, +0x0D28=0xFFFFFFFF,  
  +0x0D20=iný handler — spawn queue/pool, nie chyba čítania  
- mgrA+0x24C = 6996 malých objektov (vt 0xA68E90, ~0xA4 B) — nie entity  
- mgrA+0x020/+0x2BC = stringy; +0x194/+0x238/+0x23C/+0x250/+0x350/+0x394 =  
  hash-mapy (sentinel 0x220844AA); +0x030/+0x040 = id tabuľky  
- world+0x10..+0x60 okrem +0x24: žiadny nemá štruktúru mgr→subs→ents (census)  
- Pozícia pool entity na +0x238 — NIE je tam (garbage); je na +0x13E8/+0x13F0  
  a v sub-objekte +0x11FC  
  
## OTVORENÉ  
- **Napárovanie pool↔radar entity**: pool CAnimal (vt 0xA68D4C, pos +0x13E8)  
  vs radar entity (vt 0xA68E14 na +0, pos +0x238) — zistiť vzťah (rovnaká  
  pozícia? link pointerom?). Ak sa napárujú, +0x1230 flag zbaví radar duchov:  
  radar entita bez živého pool partnera = ghost.  
- Overiť či spawned pool entity majú na +0x13E8 zmysluplné world súradnice  
  (test: dump jednej SPAWNED entity, porovnať s radar pozíciami)  
- entity+0x121C owner back-pointer — ukazuje na sub-mgr; cross-check chainu  
- Vzťah vt 0xA68E14 entít k poolu — možno render/physics proxy vytvorený  
  pri spawnu (FUN_0066a8a0 / FUN_006581e0 volané v FUN_00669e80)  
- Stav posunutých entít (comp@ != 0x1050) — zatiaľ "?"  
- Score/trophy offset — hľadať v entity+0x1400..+0x1EB8  
- Rozpor: SetState píše int na *(entity+0x1288)+8, ale tam je kontajner  
  s pointerom — možno iná trieda entity, alebo kontajner je zároveň  
  state objekt s inou štruktúrou  
