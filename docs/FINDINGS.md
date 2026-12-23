# theHunter — zistenia z reverzingu (build SHA256 26fa3b67...)    
  
## PRACOVNÝ POSTUP    
- Pred každou novou hypotézou skontroluj MŔTVE CESTY — ak tam kandidát je, preskoč ho.    
- Po každom overení (kladnom aj zápornom) doplniť riadok do príslušnej sekcie.    
- Žiadny "0 zásahov" výsledok nie je dôkaz, kým nástroj nie je verifikovaný    
  na pozitívnej kontrole (findptr sa verifikuje cez `findptr 0x00F58E14` → ~568 zásahov).    
- Ghidra nálezy zapisuj s adresou funkcie — trvalá referencia.    
  Pamäťové adresy sa menia s reštartom hry (session timeout ~max čas mapy).    
- radar_aps.py je jediný nástroj; radar.py adresy = radar_aps.py adresy (rovnaký kód).    
- Žiadne hľadanie v pamäti ako dôkaz — 1.7GB dát, nájdeš čokoľvek.    
  Autoritatívnosť sa dokazuje staticky v Ghidre (write path + read-hotspot),    
  pamäť slúži len na finálnu verifikáciu jedného čítania.  
  
## OVERENÉ — entity layout    
- Vtable zvierat: `0x00F58E14` (reálny z dumpov; konštanta VTABLE_ANIMAL v kóde    
  je 0xA68E14 — zosúladiť, scan zatiaľ funguje)    
- `+0x0100` = váha (float)    
- `+0x0238` = pozícia X, `+0x023C` = Y (nadm. výška), `+0x0240` = Z    
- `+0x0D28` = MIRROR stavu (u32): sedí so skutočným stavom, ale `.text` scan    
  ukázal 0 reads/0 writes — kód hry sa naň nedotýka. Použiteľné len ako    
  rýchla kontrola, NIE ako zdroj.    
- `+0x0CE0` = mŕtvy offset (0 reads/0 writes v `.text`) — odstránený z radaru    
- `+0x1050`+ = komponent bloky ("CAnimal..." stringy), hlavička `38 00 00 10`    
- `+0x1288` = na RADAR entite pointer na komponent kontajner (inline bloky:    
  CAnimalGroupChase, CWolfGroupInteraction, CAnimalInteraction,    
  CAnimalGroupEat, CAnimalGroupHowl, CAnimalLookAt — 6 blokov, stride ~0x80).    
  POZOR: na POOL entite (CAnimal) je `+0x1288` state objekt — rovnaký offset,    
  iný objekt, iný význam.    
- `+0x128C` = pointer na CAnimalLookAtComponent    
- **Entita je ≥0x1F00 bajtov** — za 0x1400 sú ďalšie dáta (score, parožie, atď.)    
- Entity sú samostatné heap alokácie, NIE súvislé pole    
- `+0x04` = function pointer do .text (0x062A4xxx), NIE back-pointer do tabuľky    
- `+0x0C` = pointer do .text (0x04E77xxx handler), konzistentný identifikátor    
- `+0xE74` oblasť = štruktúra s internými pointermi (0x2B2365xx) + self-pointer    
  na entity base — kandidát na intrusive list node (overuje sa)    
- Radar sub-entita `e` vs pool entita `pe` (CAnimal): `pe = e - 0x11B0`    
  (overené probe: e=0x2F3C1520, pe=0x2F3C0370, rozdiel presne 0x11B0).    
  Pool entita má INÝ vtable než VTABLE_POOL guard v radare — neguardovať    
  vtable pri čítaní stavu.  
  
## OVERENÉ — autoritatívny stav (dokázané staticky + runtime)    
- **stav = `*(*(pe + 0x1288) + 8)`** kde `pe = e - 0x11B0` (pool entita/CAnimal)    
- `FUN_0065a170` = SetState(this=CAnimal, stav) — JEDINÝ write path stavu,    
  51 call sites. Listing:    
  `MOV ECX,[EAX+0x1288]; CMP EDX,[ECX+8]; JZ exit; MOV [ECX+8],EDX`    
  - idempotentný: rovnaký stav sa preskočí    
  - stav 0xE → zapisuje timestamp (DAT_00e96b74) na stateobj+0x98    
  - stav 0xB (harvest) → čistí this+0x1330 (trophy pointer)    
  - stav 0xF → nuluje stateobj+0xB4 (despawn timer)    
- Field-access analýza (statická, cez `.text`): 294 loadov `[reg+0x1288]`,    
  histogram offsetov v state objekte → `+8` má **85 reads v 63 funkciách**    
  (číta ho celá simulácia/AI). `+0xC`: 7 reads/8 funkcií = pravdepodobne    
  predchádzajúci stav. `+0x98`/`+0xB4`: len writes z SetState = timery.    
- Mapa stavov z 51 call sites (MOV EDX,imm pred CALL):    
  0x02=idle (18x), 0x03, 0x04, 0x05, 0x06, 0x07=dead (2x), 0x08, 0x09,    
  0x0A, 0x0B=harvest (2x), 0x0C, 0x0D, 0x0E, 0x12=kennel, 0x14-0x19;    
  4 call sites s nekonštantným arg (stav=?).    
- Runtime overenie (probe 0x2F3C1520): `*(pe+0x1288)+8 = 7` (dead),    
  `e+0x0D28 = 7` sedí ako mirror. Radar po oprave ukazuje dead!/idle/    
  alert!/fleeing/desp16 konzistentne so správaním.    
- Restart-safe: `+0x1288`, `+8`, `0x11B0` sú konštanty z `.text`; jediná    
  premenná je heap adresa `e` zo statického chainu.  
  
## OVERENÉ — z Ghidry (trvalé)    
- `FUN_0065a170` = SetState — viď sekcia autoritatívny stav vyššie    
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
- `FUN_0061eaa0` = AI funkcia čítajúca `e+0x474` (15 reads) — `+0x474` je    
  najčítanejší offset entity v `.text` (453 reads celkom), ale na radar    
  entite probe ukázal neplatný pointer — `+0x474` patrí inému layoutu/objektu  
  
## MŔTVE CESTY — neoverovať znova    
- `+0x0068` = counter/timer, nie stav    
- `+0x00B0` = nekonzistentné    
- `+0x1288 → +0x08` NA RADAR ENTITE = pointer (komponent kontajner), nie stav.    
  VYRIEŠENÉ: SetState `this` je pool entita (CAnimal = e−0x11B0), tam    
  `+0x1288` je state objekt a `+8` je stav. Rovnaký offset, iný objekt.    
- `e+0x474` actor chain = na radar entite neplatný pointer (probe:    
  0x9FE3D7D3) — `+0x474` patrí inému objektu/layoutu    
- `e+0x0D28`, `e+0x0CE0` = mŕtve polia (0 reads/0 writes v `.text`);    
  `+0x0D28` je len mirror stavu    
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
- DAT_0138ea44 → pole transform záznamov (stride 0x160); +0x124 pointery vedú do 0x0138EAxx statík, nie na entity    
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
  
## OTVORENÉ    
- Intrusive list: overiť či 0x2B236520/0x2B2365F4 (entity+0xE90/+0xF64) sú    
  next/prev nody iných entít → ak áno, entity list = reťaz cez embedded nody    
- Entity list zvierat: ak intrusive list nepotvrdí → handle/ID → len Ghidra    
- Bonus z listingu: entity+0x1230 (CMP pred SetState), entity+0x1478/+0x147c/    
  +0x1484 (spawn dáta), entity+0x11fc (sub-objekt), entity+0x121c (param pre    
  FUN_0066b520), stav 0x10 = 16 je cieľový stav tejto funkcie    
- Stav posunutých entít (comp@ != 0x1050): ak `e−0x11B0` nie je CAnimal,    
  `*(pe+0x1288)` neprejde guardom → `-`. Treba v Ghidre nájsť konštruktor    
  danej triedy a ekvivalent `+0x1288`.    
- Score/trophy offset — hľadať v entity+0x1400..+0x1F00    
- ~~Mapa stavov~~ — HOTOVÉ, viď sekcia autoritatívny stav    
- VTABLE_ANIMAL konštanta (0xA68E14) vs reálny vtable 0x00F58E14 — zosúladiť    
- ~~Rozpor SetState vs kontajner~~ — VYRIEŠENÉ: `+0x1288` na radar entite je    
  kontajner, na pool entite (CAnimal) state objekt; SetState dostáva pool    
- Stav 20 u ptarmiganov = mimo ST_NAME mapy (call sites max 0x19) — buď iný    
  stavový rozsah pre vtáky, alebo iný význam; doplniť podľa pozorovania    
- Pool entita vtable: probe hlási "vtable nesedí" — zistiť skutočný vtable    
  CAnimal a opraviť VTABLE_POOL guard v radare (stav ho už nepotrebuje,    
  ale spawned/flags logika áno)
