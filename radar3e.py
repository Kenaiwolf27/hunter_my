#!/usr/bin/env python3
# radar.py — read-only radar pre theHunter (lokálny server experiment)
# Číta pamäť klienta cez ReadProcessMemory. Nič nezapisuje.
# Adresy platia len pre exe SHA256 26fa3b67... (Steam build od novembra 2026).

import ctypes, struct, math, time, sys, hashlib, os, glob, json, bisect
from ctypes import wintypes

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
psapi = ctypes.WinDLL('psapi', use_last_error=True)

KNOWN_SHA256 = "26fa3b677cd40f2ed5ad1957dd88993d30be232fd9eb8ed57252f796796f2d3a"

def check_exe(path):
    try:
        h = hashlib.sha256(open(path, 'rb').read()).hexdigest()
    except OSError as e:
        print(f"nemôžem otvoriť {path}: {e}"); return
    if h != KNOWN_SHA256:
        print(f"WARNING: exe hash {h[:16]}... != known build — offsets may be invalid")
    else:
        print("exe hash OK — known build")

# ---------- pamäť ----------

class Mem:
    def __init__(self, exe_name="theHunter.exe"):
        self.pid = self._find_pid(exe_name)
        self.h = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, self.pid)
        if not self.h:
            raise SystemExit(f"OpenProcess failed (run as admin?) err={ctypes.get_last_error()}")
        self.base = self._module_base(exe_name)
        print(f"pid={self.pid} base=0x{self.base:X}")

    def _find_pid(self, name):
        """PID procesu `name` s najväčším working setom — theHunter.exe beží
        vo viacerých inštanciách (launcher ~50MB, hra ~1.7GB)."""
        TH32CS_SNAPPROCESS = 0x2
        class PROCESSENTRY32(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                        ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                        ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                        ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                        ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_char * 260)]
        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
        snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        e = PROCESSENTRY32(); e.dwSize = ctypes.sizeof(e)
        best_pid, best_mem = None, 0
        ok = kernel32.Process32First(snap, ctypes.byref(e))
        while ok:
            if e.szExeFile.decode(errors='ignore').lower() == name.lower():
                h = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION, False, e.th32ProcessID)
                if h:
                    pmc = PROCESS_MEMORY_COUNTERS(); pmc.cb = ctypes.sizeof(pmc)
                    if psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                        if pmc.WorkingSetSize > best_mem:
                            best_mem, best_pid = pmc.WorkingSetSize, e.th32ProcessID
                    kernel32.CloseHandle(h)
            ok = kernel32.Process32Next(snap, ctypes.byref(e))
        kernel32.CloseHandle(snap)
        if best_pid is None:
            raise SystemExit(f"process {name} not found — is the game running?")
        return best_pid

    def _module_base(self, name):
        arr = (wintypes.HMODULE * 1024)()
        needed = wintypes.DWORD()
        if not psapi.EnumProcessModules(self.h, arr, ctypes.sizeof(arr), ctypes.byref(needed)) or not arr[0]:
            raise SystemExit("EnumProcessModules failed — try running as admin")
        return arr[0]

    def read(self, addr, size):
        buf = ctypes.create_string_buffer(size)
        n = ctypes.c_size_t()
        if not kernel32.ReadProcessMemory(self.h, ctypes.c_void_p(addr), buf, size, ctypes.byref(n)):
            return None
        if n.value < size:
            out = bytearray(buf.raw[:n.value])
            pos = n.value
            while pos < size:
                b2 = ctypes.create_string_buffer(size - pos)
                n2 = ctypes.c_size_t()
                if not kernel32.ReadProcessMemory(self.h, ctypes.c_void_p(addr + pos), b2, size - pos, ctypes.byref(n2)) or n2.value == 0:
                    break
                out += b2.raw[:n2.value]
                pos += n2.value
            return bytes(out)
        return buf.raw

    def u32(self, addr):
        b = self.read(addr, 4); return struct.unpack('<I', b)[0] if b and len(b) == 4 else None
    def f32(self, addr):
        b = self.read(addr, 4); return struct.unpack('<f', b)[0] if b and len(b) == 4 else None

# ---------- offsety ----------

# radar entita (sub-objekt, vt 0xA68E14)
OFF_A_POS      = 0x0238   # float x,y,z
OFF_A_WEIGHT   = 0x00F8   # skutočná váha
OFF_A_SMAX     = 0x013C   # max score
OFF_A_SMIN     = 0x0140   # min score
OFF_A_SPOTTED  = 0x0130   # u8 spotted flag (0->1 pri spotnuti cez dalekohlad)
OFF_A_SPECIES  = 0x01B4   # u32 species ID
OFF_A_STATE    = 0x0CE0   # state flags
OFF_A_ST       = 0x0D28   # stav (u32)


# pool entita (CAnimal, vt 0x1738D4C runtime) = radar_entita - 0x11B0
# POZOR: v pamäti procesu sú RUNTIME adresy = Ghidra + 0x8D0000
# (image base 0x400000 vs runtime base 0xCD0000)
VTABLE_ANIMAL  = 0x1768E14   # runtime; probe overené
VTABLE_POOL    = 0x1768d4c   # runtime (base+0xA68D4C) — fallback, primárne sa
                             # odvodzuje z pe_map v pool_vtable()
_POOL_VT = None

def pool_vtable(mem, pe_map):
    """Pool vtable odvodena z prvej entity v pe_map — prezije rebuild exe,
    kde sa vtable adresy posunu. Fallback na VTABLE_POOL konstantu."""
    global _POOL_VT
    if _POOL_VT is None:
        pe = next(iter(pe_map.values()))[0]
        _POOL_VT = mem.u32(pe) or VTABLE_POOL
    return _POOL_VT
OFF_POOL_SUB   = 0x11B0
OFF_P_SPAWNED  = 0x1230   # u32 flag — NIE JE spawn (dormant reindeer bol živý na 64m); význam neznámy
OFF_P_GRP      = 0x1224   # pointer na group objekt (species názov vo *_dif.dds)

# statický chain (Ghidra: FUN_0055a560->FUN_0069e320->FUN_006751e0->FUN_00674ee0->FUN_0066f690)
WORLD_RVA      = 0xF8E640   # DAT_0138e640 -> world objekt
OFF_WORLD_MGR  = 0x24       # world+0x24 = zvierací manažér
OFF_MGR_LIST   = 0x30       # mgrA+0x30/+0x34 = vector sub-manažérov
OFF_SUB_ENTS   = 0x2C       # sub+0x2C/+0x30 = vector pool entít

SPECIES = {
    0: "Whitetail deer", 1: "Mule deer", 2: "Turkey", 3: "Roosevelt elk",
    4: "Coyote", 5: "Feral hog", 6: "Blacktail deer", 7: "Pheasant",
    8: "Moose", 9: "Black bear", 10: "Wild boar", 11: "Roe deer",
    12: "Red deer", 13: "Brown bear", 14: "Red fox", 15: "Mallard",
    16: "Canada goose", 17: "Cottontail rabbit", 18: "Reindeer",
    19: "Alpine ibex", 20: "European rabbit", 21: "Red kangaroo",
    22: "Labrador Retriever", 32: "Bluetick Coonhound", 48: "German Pointer",
    23: "Arctic fox", 24: "Bison", 25: "Snowshoe hare", 26: "Sitka deer",
    27: "Northern pintail", 28: "American black duck", 29: "Gadwall",
    30: "Polar bear", 31: "Werewolf", 33: "Willow ptarmigan",
    34: "Rock ptarmigan", 35: "White-tailed ptarmigan", 36: "Grey wolf",
    37: "Grizzly bear", 38: "Rocky Mountain elk", 39: "Bighorn sheep",
    40: "Feral goat", 41: "Dall sheep", 42: "Water buffalo", 43: "Bobcat",
    44: "Rusa deer", 45: "Sambar deer", 46: "Banteng", 47: "Magpie goose",
    49: "Eurasian lynx", 50: "Werewolf", 51: "Snow goose", 52: "Puma",
    53: "Roe-bit", 54: "Axis deer", 55: "Fallow deer",
    56: "Tyrannosaurus rex", 57: "Wood grouse", 58: "Wendigo",
    62: "Xmas Reindeer",
    100: "Whitetail deer NT", 101: "Mule deer NT", 106: "Blacktail deer NT",
}

TOP_WEIGHT = {
    0: 100.0, 1: 140.0, 2: 10.0, 3: 500.0, 4: 26.256013, 5: 205.0,
    6: 95.0, 7: 3.0, 8: 620.0, 9: 290.0, 10: 240.0, 11: 35.0,
    12: 240.0, 13: 490.0, 14: 14.08, 15: 1.565852, 16: 8.95,
    17: 1.926660, 18: 185.0, 19: 120.0, 20: 2.324218, 21: 87.152,
    23: 7.138002, 24: 910.0, 25: 1.977956, 26: 90.0, 27: 1.3155,
    28: 1.471124, 29: 1.327330, 30: 600.0, 33: 0.8082,
    34: 0.622318, 35: 0.462042, 36: 90.0, 37: 360.0, 38: 340.0,
    39: 120.0, 40: 70.0, 41: 110.0, 42: 1200.0, 43: 30.0,
    44: 160.0, 45: 550.0, 46: 900.0, 47: 3.952070, 49: 45.0,
    51: 4.428746, 52: 105.0, 54: 110.0, 55: 95,
    62: 185.0,
    100: 100.0, 101: 140.0, 106: 95.0,
}

ST_NAME = {
    0: "0", 1: "still", 2: "idle", 3: "standing!",
    4: "walking", 5: "runing", 6: "fleeing", 7: "dead!",
    8: "sleep!", 9: "alert!", 10: "trotting", 11: "harvested",
    12: "flying!", 13: "desp13", 14: "14",
    15: "burrow!", 16: "desp16", 17: "17", 18: "kennel!",
    20: "fly20",
}

HIDE = {
    "16:13",                     # Canada goose : despawn13
    "18:16",                     # Reindeer : despawn16
    "62:16",                     # Xmas Reindeer : despawn16
}

# ---------- farby riadkov podľa skupiny druhu ----------
# ANSI 256-color na čiernom pozadí:
#   M = jasný, sýty odtieň (plná saturácia, čitateľný na čiernom)
#   F = ten istý tón stmavený (~50 % čiernej), nekričí ale drží skupinu
# vynechané prechodové farby (teal/olivová) — skupina je zrejmá na prvý pohľad
SID_COLOR = {
    # jelene a parožnaté — čisté zelené (M jasné, F tmavé)
    0:  (46,  28),    # Whitetail deer
    1:  (40,  22),    # Mule deer
    3:  (34,  22),    # Roosevelt elk
    6:  (40,  28),    # Blacktail deer
    8:  (34,  22),    # Moose
    11: (46,  34),    # Roe deer
    12: (82,  34),    # Red deer
    18: (118, 64),    # Reindeer
    19: (76,  28),    # Alpine ibex
    26: (112, 64),    # Sitka deer
    38: (46,  28),    # Rocky Mountain elk
    39: (70,  22),    # Bighorn sheep
    40: (70,  22),    # Feral goat
    41: (70,  22),    # Dall sheep
    44: (118, 70),    # Rusa deer
    45: (118, 70),    # Sambar deer
    46: (118, 70),    # Banteng
    54: (154, 76),    # Axis deer
    55: (154, 76),    # Fallow deer
    62: (120, 77),    # Xmas Reindeer
    100:(46,  28), 101:(40, 22), 106:(40, 28),   # NT varianty
    # medvede a veľké šelmy — oranžovo-hnedé
    9:  (172, 94),    # Black bear
    13: (208, 130),   # Brown bear
    30: (214, 136),   # Polar bear
    37: (208, 94),    # Grizzly bear
    36: (166, 52),    # Grey wolf
    43: (209, 130),   # Bobcat
    49: (215, 136),   # Eurasian lynx
    52: (203, 94),    # Puma
    31: (216, 166),   # Werewolf
    50: (216, 166),   # Werewolf
    58: (210, 130),   # Wendigo
    56: (210, 130),   # T-rex
    # malá zver — žlté (bez olivových prechodov)
    4:  (226, 178),   # Coyote
    5:  (220, 136),   # Feral hog
    10: (220, 136),   # Wild boar
    14: (214, 172),   # Red fox
    17: (227, 184),   # Cottontail rabbit
    20: (227, 184),   # European rabbit
    21: (221, 178),   # Red kangaroo
    23: (229, 186),   # Arctic fox
    24: (215, 142),   # Bison
    25: (228, 185),   # Snowshoe hare
    42: (215, 142),   # Water buffalo
    # vtáctvo — čisté modré (žiadny teal/cyan)
    2:  (27,  18),    # Turkey
    7:  (33,  19),    # Pheasant
    15: (39,  20),    # Mallard
    16: (45,  21),    # Canada goose
    27: (63,  25),    # Northern pintail
    28: (69,  26),    # American black duck
    29: (75,  26),    # Gadwall
    33: (111, 54),    # Willow ptarmigan
    34: (105, 55),    # Rock ptarmigan
    35: (117, 60),    # White-tailed ptarmigan
    47: (81,  61),    # Magpie goose
    51: (153, 90),    # Snow goose
    57: (74,  24),    # Wood grouse
    # psy — tlmená šedá, nepriťahuje pozornosť (~50 % viditeľnosť)
    22: (245, 237),   # Labrador Retriever
    32: (246, 238),   # Bluetick Coonhound
    48: (247, 239),   # German Pointer
}

def row_color(sid, spname, gender=None):
    """ANSI farba riadku: skupina druhu, F = svetlejší odtieň.
    gender z pe+0x1230 (0=male, 1=female); fallback na textúru."""
    if not ANSI_OK:
        return ""
    pair = SID_COLOR.get(sid)
    if pair is None:
        return "\x1b[97m"   # neznámy druh — bright whit
    if gender is not None:
        female = bool(gender)
    else:
        s = (spname or "").lower()
        female = ('_female' in s or s.startswith('fem_') or s.endswith('_doe'))
    return f"\x1b[38;5;{pair[1] if female else pair[0]}m"

C_RESET = "\x1b[0m"
C_BOLD  = "\x1b[97m"   # bright white — conhost nerenderuje \x1b[1m ako bold

def _bold(s):
    return f"{C_BOLD}{s}{C_RESET}" if ANSI_OK else s

class COORD(ctypes.Structure):
    _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

class SMALL_RECT(ctypes.Structure):
    _fields_ = [("Left", ctypes.c_short), ("Top", ctypes.c_short),
                ("Right", ctypes.c_short), ("Bottom", ctypes.c_short)]

def set_console_size(cols=140, lines=60):
    """Nastaví veľkosť okna konzoly — najprv buffer, potom okno."""
    if not ANSI_OK:
        return
    h = kernel32.GetStdHandle(-11)
    kernel32.SetConsoleScreenBufferSize(h, COORD(cols, lines))
    r = SMALL_RECT(0, 0, cols - 1, lines - 1)
    kernel32.SetConsoleWindowInfo(h, True, ctypes.byref(r))

# ---------- species z group objektu ----------

import re as _re
_DDS_RE2 = _re.compile(rb'([a-zA-Z0-9]+(?:_[a-zA-Z0-9]+)*?)(?:_tset\d*|_DIF|_dif)(?:\.dds)?\x00')

# ---------- coat prediction: vahove tabulky z .arc + LCG pick ----------
# Replikacia FUN_00840870: rand=(seed*0x343FD+0x269EC3)>>16&0x7FFF;
# r=rand%sum(vah); kumulativny pick. seed = pe+0x1228.
# Tabulky: {replaced_texture: {new_texture: vaha}} — z weights3.py logiky.

ARC_DIR = r'C:\Program Files (x86)\Steam\steamapps\common\theHunter\game\archives'
WEIGHTS_CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'weights.json')
CHUNK = 64 * 1024 * 1024
_PAT  = b'\x39\x59\x20\x84\x01'   # jenkins("weight") + type u32
_MARK = b'\xe0\x6e\xd8\xfe\x03'   # marker + type string
_RTEX = b'\x10\x98\x1a\x17\x03'   # jenkins("replaced_texture") + type string
_IDX  = b'\x1d\x2e\xc2\xd0\x01'   # index pole zaznamu (record+0x20) + type u32

def _scan_arc_weights():
    out = {}
    for path in sorted(glob.glob(os.path.join(ARC_DIR, '*.arc'))):
        hits = []   # (offset, weight, new_name)
        olds = []   # (offset, old_name)
        idxs = []   # (offset, index) — record+0x20, index-pick rezim
        off = 0
        with open(path, 'rb') as f:
            prev = b''
            while True:
                buf = f.read(CHUNK)
                if not buf:
                    break
                data = prev + buf
                start = 0
                while True:
                    p = data.find(_PAT, start)
                    if p < 0:
                        break
                    w = struct.unpack_from('<I', data, p + 5)[0]
                    q = data.find(_MARK, p + 9, p + 96)
                    if q >= 0:
                        ln = struct.unpack_from('<H', data, q + 5)[0]
                        name = data[q + 7:q + 7 + ln]
                        if name and all(32 <= c < 127 for c in name):
                            hits.append((off - len(prev) + p, w, name.decode()))
                    start = p + 1
                start = 0
                while True:
                    p = data.find(_RTEX, start)
                    if p < 0:
                        break
                    ln = struct.unpack_from('<H', data, p + 5)[0]
                    name = data[p + 7:p + 7 + ln]
                    if name and all(32 <= c < 127 for c in name):
                        olds.append((off - len(prev) + p, name.decode()))
                    start = p + 1
                start = 0
                while True:
                    p = data.find(_IDX, start)
                    if p < 0:
                        break
                    idxs.append((off - len(prev) + p, struct.unpack_from('<I', data, p + 5)[0]))
                    start = p + 1
                prev = buf[-256:]
                off += len(buf)
        # kazdy weight par patri k najblizsiemu predchadzajucemu replaced_texture
        hits.sort()
        olds.sort()
        idxs.sort()
        groups = {}
        for o, w, name in hits:
            i = bisect.bisect_right(olds, (o, '\xff')) - 1
            if i < 0:
                continue
            g = groups.setdefault(olds[i][1], {'w': {}, 'i': {}})
            g['w'][name] = w
            # index zaznamu = najblizsi _IDX pred weightom (v ramci zaznamu)
            j = bisect.bisect_right(idxs, (o, 0xFFFFFFFF)) - 1
            if j >= 0 and o - idxs[j][0] < 96:
                g['i'][str(idxs[j][1])] = name
        out[os.path.basename(path)] = groups
    return out

def load_coat_tables():
    """Cache: resken len ak sa .arc zmenili, inak nacita weights.json."""
    arcs = sorted(glob.glob(os.path.join(ARC_DIR, '*.arc')))
    stamp = {os.path.basename(a): os.path.getmtime(a) for a in arcs}
    if os.path.exists(WEIGHTS_CACHE):
        try:
            cached = json.load(open(WEIGHTS_CACHE))
            if cached.get('stamp') == stamp:
                return cached['tables']
        except Exception:
            pass
    tables = _scan_arc_weights()
    try:
        json.dump({'stamp': stamp, 'tables': tables}, open(WEIGHTS_CACHE, 'w'))
    except OSError:
        pass
    return tables

# sid -> replaced_texture kluc (sid podla SPECIES dictu, kluce overene v weights.json)
COAT_BASE = {
    0:  'deer_dif.dds',                        # Whitetail deer (odhad — overit)
    1:  '001_CREA_Muledeer_dif.dds',           # Mule deer
    2:  '001_crea_turkey_male_dif.dds',        # Turkey
    3:  'roosevelt_elk_dif.dds',               # Roosevelt elk
    4:  'CoyoteMale_DIF.dds',                  # Coyote
    5:  'feral_hog_dif.dds',                   # Feral hog
    6:  '001_CREA_Blacktail_dif.dds',          # Blacktail deer
    7:  'pheasant_male_DIF.dds',               # Pheasant
    8:  'moose_male_dif.dds',                  # Moose (male aj female — jedna skupina)
    9:  'black_bear_01_DIF.dds',               # Black bear
    10: 'wild_boar_dif.dds',                   # Wild boar
    11: 'roe_deer_male_DIF.dds',               # Roe deer
    12: 'red_deer_DIF.dds',                    # Red deer
    14: 'red_fox_DIF.dds',                     # Red fox
    15: 'mallard_male_dif.dds',                # Mallard
    16: 'canada_goose_tset0_dif.dds',          # Canada goose
    17: 'rabbit_dif.dds',                      # Cottontail rabbit
    18: 'reindeer_01_DIF.dds',                 # Reindeer
    19: 'alpine_ibex_01_dif.dds',              # Alpine ibex
    20: 'rabbit_european_dif.dds',             # European rabbit
    21: 'red_kangaroo_DIF.dds',                # Red kangaroo
    22: 'Dog_Labrador_Retriever_01_DIF.dds',   # Labrador Retriever
    23: 'Arctic_fox_DIF.dds',                  # Arctic fox
    24: 'bison_dif.dds',                       # Bison
    25: 'snowshoehare_DIF.dds',                # Snowshoe hare (POZOR: case-mismatch
                                             # bug v hre — pick je uniformny, nie
                                             # vahovy; predikcia tu nemusi sediet)
    26: 'Sitka_Blacktailed_Deer_DIF.dds',      # Sitka deer
    27: 'Northern_Pintail_male_tset0_DIF.dds', # Northern pintail
    28: 'American_Black_Duck_male_dif.dds',    # American black duck
    29: 'gadwall_male_tset0_dif.dds',          # Gadwall
    30: 'Polar_Bear_01_DIF.dds',               # Polar bear
    31: 'werewolf_tset0_dif.dds',              # Werewolf
    32: 'dog_coonhound_bluetick_male_dif.dds', # Bluetick Coonhound
    33: 'ptarmiganwillow_male_DIF.dds',        # Willow ptarmigan
    34: 'ptarmiganrock_male_DIF.dds',          # Rock ptarmigan
    35: 'ptarmiganwhitetailed_male_DIF.dds',   # White-tailed ptarmigan
    36: 'Wolf_gray_01_DIF.dds',                # Grey wolf
    37: 'grizzly_bear_dif.dds',                # Grizzly bear
    38: 'rocky_mountains_elk_DIF.dds',         # Rocky Mountain elk
    39: 'BHS_DIF.dds',                         # Bighorn sheep
    40: 'goat_male_DIF.dds',                   # Feral goat
    41: 'dall_sheep_male_dif.dds',             # Dall sheep
    42: 'water_buffalo_male_tset0_dif.dds',    # Water buffalo
    43: 'bobcat_dif.dds',                      # Bobcat
    44: 'rusa_deer_tset0_DIF.dds',             # Rusa deer
    45: 'sambar_deer_tset0_DIF.dds',           # Sambar deer
    46: 'banteng_male_dif.dds',                # Banteng
    47: 'magpie_goose_tset0_DIF.dds',          # Magpie goose
    48: 'german_pointer_male_tset0_dif.dds',   # German Pointer
    49: 'lynx_eurasian_male_tset0_dif.dds',    # Eurasian lynx
    50: 'werewolf_tset0_dif.dds',              # Werewolf (variant sid)
    51: 'snow_goose_tset0_DIF.dds',            # Snow goose
    52: 'puma_tset0_dif.dds',                  # Puma
    54: 'axis_deer_female_tset0_dif.dds',      # Axis deer (len female kluc znamy)
    55: 'fallow_deer_female_tset0_dif.dds',    # Fallow deer (len female kluc znamy)
    57: 'capercaillie_male_body_dif.dds',      # Wood grouse (= capercaillie)
    58: 'werewolf_halloween_2024_dif.dds',     # Wendigo (halloween model)
    62: 'reindeer_01_DIF.dds',                 # Xmas Reindeer -> base 18
    100: 'deer_dif.dds',                       # Whitetail deer NT (odhad)
    101: '001_CREA_Muledeer_dif.dds',          # Mule deer NT
    106: '001_CREA_Blacktail_dif.dds',         # Blacktail deer NT
}

# species s gender-zavislou base texturou: sid -> {0: male_key, 1: female_key}
COAT_BASE_GENDER = {
    0:  {1: 'Female_Deer_DIF.dds'},                          # Whitetail (male kluc neznamy)
    1:  {1: '001_crea_muledeer_dif.dds'},                    # Mule deer
    2:  {1: '002_CREA_Turkey_female_dif.dds'},               # Turkey
    6:  {1: '001_CREA_Blacktail_doe_dif.dds'},               # Blacktail deer
    7:  {1: 'pheasant_female_DIF.dds'},                      # Pheasant
    10: {1: 'wild_boar_female_dif.dds'},                     # Wild boar
    11: {1: 'roe_deer_female_DIF.dds'},                      # Roe deer
    15: {1: 'mallard_female_dif.dds'},                       # Mallard
    21: {1: 'red_kangaroo_female_DIF.dds'},                  # Red kangaroo
    26: {1: 'Sitka_Blacktailed_Deer_female_DIF.dds'},        # Sitka deer
    27: {1: 'Northern_Pintail_Female_tset0_DIF.dds'},        # Northern pintail
    28: {1: 'American_Black_Duck_female_dif.dds'},           # American black duck
    32: {1: 'dog_coonhound_bluetick_female_dif.dds'},        # Bluetick Coonhound
    33: {1: 'ptarmiganwillow_female_DIF.dds'},               # Willow ptarmigan
    34: {1: 'ptarmiganrock_female_DIF.dds'},                 # Rock ptarmigan
    35: {1: 'ptarmiganwhitetailed_female_DIF.dds'},          # White-tailed ptarmigan
    39: {1: 'BHS_Female_DIF.dds'},                           # Bighorn sheep
    40: {1: 'goat_female_DIF.dds'},                          # Feral goat
    42: {1: 'water_buffalo_female_tset0_dif.dds'},           # Water buffalo
    48: {1: 'german_pointer_female_tset0_dif.dds'},          # German Pointer
    55: {0: 'fallow_deer_male_tset0_dif.dds'},               # Fallow deer male
    57: {1: 'capercaillie_female_body_dif.dds'},             # Wood grouse
    100: {1: 'Female_Deer_DIF.dds'},                         # Whitetail NT
}

def predict_coat(mem, pe, sid, tables, gender=None):
    """Vrati (coat_name, rare, src_arc) predikciu zo seedu pe+0x1228,
    alebo (None, False, None). src_arc = archiv, z ktoreho tabulka pochadza.
    Archivove poradie: najvyssi index vyhrava (FUN_00aab830).
    gender (0=male,1=female) vybera base texturu pre species v COAT_BASE_GENDER."""
    if not pe or not tables:
        return None, False, None
    seed = mem.u32(pe + 0x1228)
    if seed is None:
        return None, False, None
    key = None
    if sid in COAT_BASE_GENDER and gender is not None:
        key = COAT_BASE_GENDER[sid].get(gender)
    if not key:
        key = COAT_BASE.get(sid)
    if not key:
        return None, False, None
    grp, src = None, None
    # FUN_00aab830: lookup iteruje archivy od posledne mountnuteho ->
    # vyhrava najvyssi index (pc11 > pc10 > ... > pc0)
    for arc in sorted(tables, key=lambda a: int(''.join(c for c in a if c.isdigit()) or 0), reverse=True):
        t = tables.get(arc, {}).get(key)
        if t:
            grp, src = t, arc
            break
    if not grp:
        return None, False, None
    tab, imap = grp['w'], grp['i']
    # FUN_00840730: seed < 0 -> indexovy rezim (forced/event kozuch):
    # vyberie sa zaznam s record+0x20 == abs(signed_seed)-1
    if seed & 0x80000000:
        want = (0x100000000 - seed) - 1
        pick = imap.get(str(want))
        if pick is None:
            return None, False, src
        return pick, True, src   # forced pick = vzdy oznacit
    total = sum(tab.values())
    if total <= 0:
        return None, False, None
    rand = ((seed * 0x343FD + 0x269EC3) >> 16) & 0x7FFF
    r = rand % total
    acc = 0
    pick, pick_w = None, 0
    for name, w in tab.items():
        acc += w
        if r < acc:
            pick, pick_w = name, w
            break
    if pick is None:
        return None, False, None
    return pick, (pick_w / total <= 0.01), src

def read_std_string(mem, addr):
    """MSVC std::string: cap<16 -> inline buf, inak ptr. Vráti str alebo None."""
    if not addr or not (0x10000 < addr < 0x7FFF0000):
        return None
    cap = mem.u32(addr + 0x14)
    if cap is None:
        return None
    if cap < 16:
        data = mem.read(addr, 16)
    else:
        p = mem.u32(addr)
        if not p or not (0x10000 < p < 0x7FFF0000):
            return None
        data = mem.read(p, 64)
    if not data:
        return None
    s = data.split(b'\x00')[0]
    try:
        return s.decode('ascii')
    except UnicodeDecodeError:
        return None

def coat_info(mem, pe):
    """Z pool entity (pe) vráti (gender, coat_name):
    gender = pe+0x1230 (0=male, 1=female — overené na .cdoll menách);
    coat   = variants[pe+0x1358] zo species+0x290 (male) / +0x2A0 (female),
             záznamy 0x20 (std::string). species = *(*(pe+0x121C)+4).
    Vráti (None, None) ak chain nesedí."""
    if not pe:
        return None, None
    facts = mem.u32(pe + 0x121C)
    if not facts or not (0x10000 < facts < 0x7FFF0000):
        return None, None
    species = mem.u32(facts + 4)
    if not species or not (0x10000 < species < 0x7FFF0000):
        return None, None
    gender = mem.u32(pe + 0x1230)
    voff = 0x2A0 if gender else 0x290
    vb, ve = mem.u32(species + voff), mem.u32(species + voff + 4)
    coat = None
    if vb and ve and vb < ve and (ve - vb) % 0x20 == 0 and (ve - vb) <= 0x20 * 40:
        idx = mem.u32(pe + 0x1358)
        if idx is not None and 0 <= idx < (ve - vb) // 0x20:
            coat = read_std_string(mem, vb + idx * 0x20)
    return gender, coat

# Wiki rare fur mena (z facts.json textures + MissionConditions.CoatNames).
# ! sa zobrazi len ked label patri do tohto zoznamu — nie podla vahy.
RARE_COATS = {
    'albino', 'melanistic', 'piebald', 'leucistic', 'bald leucistic',
    'brown leucistic', 'amber leucistic', 'light grey leucistic',
    'blonde', 'chocolate', 'cinnamon', 'glacier', 'gold', 'silver tipped',
    'grey', 'cross', 'ghost', 'brown hybrid', 'black hybrid', 'blue',
    'mallard hybrid', 'dark banteng', 'spirit', 'great one',
    # event / mission
    'midnight', 'nordic', 'frost', 'royal', 'hearth', 'evergreen',
    'solstice', 'clarice', 'rime', 'snowy spruce', 'yule cat',
    'wendigo', 'mummy hybrid', 'cyborg', 'pumpkin', 'reptile',
    'ghostaroo', 'pale', 'camo', 'gangsta', 'russet', 'candy', 'monster',
    'skinless', 'hiiden hirvi', 'blocky normal', 'blocky no cream',
    'blocky all cream', 'blocky badly stirred', 'gyuki', 'eikthyrnir',
    'anukite', 'nanuq', 'mahaha', 'tulikettu', 'jiibayaabooz',
    'black shuck', 'dryad', 'orange shuck',
}

# surové meno variantu -> ľudský názov z wiki (xmas event + rare)
COAT_NAMES = {
    # === Whitetail deer (sid 0) ===
    'female_deer_dif': 'female_deer_dif',   # Whitetail deer female_deer_dif
    'female_deer_dif_tset2': 't2',   # Whitetail deer t2
    'female_deer_dif_tset3': 't3',   # Whitetail deer t3
    'female_deer_dif_tset5': 't5',   # Whitetail deer t5
    'female_deer_dif_tset6': 't6',   # Whitetail deer t6
    'deer_dif': 'deer_dif',   # Whitetail deer deer_dif
    'deer_dif_tset2': 't2',   # Whitetail deer t2
    'deer_dif_tset3': 't3',   # Whitetail deer t3
    'deer_dif_tset4': 't4',   # Whitetail deer t4
    'deer_dif_tset5': 't5',   # Whitetail deer t5
    'deer_dif_tset6': 't6',   # Whitetail deer t6
    'deer_female_tset57': 't57',   # Whitetail deer t57
    'deer_tset57': 't57',   # Whitetail deer t57
    # === Mule deer (sid 1) ===
    '001_crea_muledeer_dif': '001_crea_muledeer_dif',   # Mule deer 001_crea_muledeer_dif
    '001_crea_muledeer_tset2': 't2',   # Mule deer t2
    '001_crea_muledeer_tset34': 't34',   # Mule deer t34
    '001_crea_muledeer_tset3': 't3',   # Mule deer t3
    '001_crea_muledeer_tset5': 't5',   # Mule deer t5
    '001_crea_muledeer_tset6': 't6',   # Mule deer t6
    'mule_deer_male_tset77': 't77',   # Mule deer t77
    # === Turkey (sid 2) ===
    '001_crea_turkey_female_tset50': 't50',   # Turkey t50
    '001_crea_turkey_female_tset51': 't51',   # Turkey t51
    '001_crea_turkey_female_tset52': 't52',   # Turkey t52
    '001_crea_turkey_female_tset53': 't53',   # Turkey t53
    '001_crea_turkey_male_tset50': 't50',   # Turkey t50
    '001_crea_turkey_male_tset51': 't51',   # Turkey t51
    '001_crea_turkey_male_tset52': 't52',   # Turkey t52
    '001_crea_turkey_male_tset53': 't53',   # Turkey t53
    'turkey_dif': 'turkey_dif',   # Turkey turkey_dif
    'turkey_tset12': 't12',   # Turkey t12
    'turkey_tset16': 't16',   # Turkey t16
    'turkey_tset3': 't3',   # Turkey t3
    'turkey_tset4': 't4',   # Turkey t4
    'turkey_female_tset59': 't59',   # Turkey t59
    'turkey_tset59': 't59',   # Turkey t59
    # === Roosevelt elk (sid 3) ===
    'roosevelt_elk': 'roosevelt_elk',   # Roosevelt elk roosevelt_elk
    'roosevelt_elk_tset2': 't2',   # Roosevelt elk t2
    'roosevelt_elk_tset3': 't3',   # Roosevelt elk t3
    'roosevelt_elk_tset5': 't5',   # Roosevelt elk t5
    'roosevelt_elk_tset56': 't56',   # Roosevelt elk t56
    'roosevelt_elk_tset6': 't6',   # Roosevelt elk t6
    # === Coyote (sid 4) ===
    'coyotemale_dif': 'coyotemale_dif',   # Coyote coyotemale_dif
    'coyotemale_tset14': 't14',   # Coyote t14
    'coyotemale_tset2': 't2',   # Coyote t2
    'coyotemale_tset3': 't3',   # Coyote t3
    'coyotemale_tset42': 't42',   # Coyote t42
    'coyotemale_tset4': 't4',   # Coyote t4
    'coyotemale_tset5': 't5',   # Coyote t5
    'coyote_tset74': 't74',   # Coyote t74
    'coyote_tset76': 't76',   # Coyote t76
    # === Feral hog (sid 5) ===
    'feral_hog_dif': 'feral_hog_dif',   # Feral hog feral_hog_dif
    'feral_hog_female_tset5': 't5',   # Feral hog t5
    'feral_hog_tset11': 't11',   # Feral hog t11
    'feral_hog_tset2': 't2',   # Feral hog t2
    'feral_hog_tset35': 't35',   # Feral hog t35
    'feral_hog_tset36': 't36',   # Feral hog t36
    'feral_hog_tset37': 't37',   # Feral hog t37
    'feral_hog_tset38': 't38',   # Feral hog t38
    'feral_hog_tset39': 't39',   # Feral hog t39
    'feral_hog_tset3': 't3',   # Feral hog t3
    'feral_hog_tset40': 't40',   # Feral hog t40
    'feral_hog_tset41': 't41',   # Feral hog t41
    'feral_hog_tset45': 't45',   # Feral hog t45
    'feral_hog_tset4': 't4',   # Feral hog t4
    'feral_hog_tset79': 't79',   # Feral hog t79
    'feral_hog_tset80': 't80',   # Feral hog t80
    'feral_hog_tset81': 't81',   # Feral hog t81
    'feral_hog_tset82': 't82',   # Feral hog t82
    # === Blacktail deer (sid 6) ===
    '001_crea_blacktail_tset2': 't2',   # Blacktail deer t2
    '001_crea_blacktail_tset3': 't3',   # Blacktail deer t3
    '001_crea_blacktail_tset4': 't4',   # Blacktail deer t4
    '001_crea_blacktail_tset5': 't5',   # Blacktail deer t5
    '001_crea_blacktail_tset6': 't6',   # Blacktail deer t6
    '001_crea_blacktail_dif': '001_crea_blacktail_dif',   # Blacktail deer 001_crea_blacktail_dif
    'blacktail_deer_male_tset75': 't75',   # Blacktail deer t75
    'blocktail_deer_dif': 'blocktail_deer_dif',   # Blacktail deer blocktail_deer_dif
    'blocktail_deer_tset62': 't62',   # Blacktail deer t62
    'blocktail_deer_tset63': 't63',   # Blacktail deer t63
    'blocktail_deer_tset64': 't64',   # Blacktail deer t64
    'blocktail_deer_tset65': 't65',   # Blacktail deer t65
    # === Pheasant (sid 7) ===
    'pheasant_female_dif': 'pheasant_female_dif',   # Pheasant pheasant_female_dif
    'pheasant_female_tset16': 't16',   # Pheasant t16
    'pheasant_female_tset3': 't3',   # Pheasant t3
    'pheasant_female_tset4': 't4',   # Pheasant t4
    'pheasant_female_tset78': 't78',   # Pheasant t78
    'pheasant_male_dif': 'pheasant_male_dif',   # Pheasant pheasant_male_dif
    'pheasant_male_tset16': 't16',   # Pheasant t16
    'pheasant_male_tset3': 't3',   # Pheasant t3
    'pheasant_male_tset4': 't4',   # Pheasant t4
    'pheasant_male_tset78': 't78',   # Pheasant t78
    # === Moose (sid 8) ===
    'moose_female_dif': 'moose_female_dif',   # Moose moose_female_dif
    'moose_female_tset2': 't2',   # Moose t2
    'moose_female_tset33': 't33',   # Moose t33
    'moose_female_tset3': 'Light',   # Moose Light (F)
    'moose_female_tset5': 't5',   # Moose t5
    'moose_female_tset6': 't6',   # Moose t6
    'moose_halloween_2024_body_dif': 'moose_halloween_2024_body_dif',   # Moose moose_halloween_2024_body_dif
    'moose_male_dif': 'moose_male_dif',   # Moose moose_male_dif
    'moose_male_tset2': 't2',   # Moose t2
    'moose_male_tset33': 't33',   # Moose t33
    'moose_male_tset3': 't3',   # Moose t3
    'moose_male_tset5': 't5',   # Moose t5
    'moose_male_tset6': 't6',   # Moose t6
    # === Black bear (sid 9) ===
    'black_bear_01_dif': 'black_bear_01_dif',   # Black bear black_bear_01_dif
    'black_bear_male_dif': 'black_bear_male_dif',   # Black bear black_bear_male_dif
    'black_bear_male_patch_dif': 'black_bear_male_patch_dif',   # Black bear black_bear_male_patch_dif
    'black_bear_male_tset10': 't10',   # Black bear t10
    'black_bear_male_tset7': 't7',   # Black bear t7
    'black_bear_male_tset8': 't8',   # Black bear t8
    'black_bear_male_tset8': 't8',   # Black bear t8
    'black_bear_male_tset9': 't9',   # Black bear t9
    'black_bear_tset55': 't55',   # Black bear t55
    # === Wild boar (sid 10) ===
    'super_wild_boar_dif': 'super_wild_boar_dif',   # Wild boar super_wild_boar_dif
    'wild_boar_dif': 'wild_boar_dif',   # Wild boar wild_boar_dif
    'wild_boar_female_dif': 'wild_boar_female_dif',   # Wild boar wild_boar_female_dif
    'wild_boar_female_tset2': 't2',   # Wild boar t2
    'wild_boar_female_tset3': 't3',   # Wild boar t3
    'wild_boar_female_tset4': 't4',   # Wild boar t4
    'wild_boar_female_tset5': 't5',   # Wild boar t5
    'wild_boar_tset2': 't2',   # Wild boar t2
    'wild_boar_tset3': 't3',   # Wild boar t3
    'wild_boar_tset4': 't4',   # Wild boar t4
    'wild_boar_tset5': 't5',   # Wild boar t5
    # === Roe deer (sid 11) ===
    'roe_deer_female_dif': 'roe_deer_female_dif',   # Roe deer roe_deer_female_dif
    'roe_deer_female_tset3': 't3',   # Roe deer t3
    'roe_deer_female_tset5': 't5',   # Roe deer t5
    'roe_deer_female_tset6': 't6',   # Roe deer t6
    'roe_deer_male_dif': 'roe_deer_male_dif',   # Roe deer roe_deer_male_dif
    'roe_deer_male_tset3': 't3',   # Roe deer t3
    'roe_deer_male_tset5': 't5',   # Roe deer t5
    'roe_deer_male_tset6': 't6',   # Roe deer t6
    # === Red deer (sid 12) ===
    'red_deer_dif': 'red_deer_dif',   # Red deer red_deer_dif
    'red_deer_tset3': 't3',   # Red deer t3
    'red_deer_tset5': 't5',   # Red deer t5
    'red_deer_tset6': 't6',   # Red deer t6
    # === Red fox (sid 14) ===
    'red_fox_dif': 'red_fox_dif',   # Red fox red_fox_dif
    'red_fox_tset12': 'Hearth',   # Red fox Hearth
    'red_fox_tset13': 't13',   # Red fox t13
    'red_fox_tset3': 't3',   # Red fox t3
    'red_fox_tset47': 't47',   # Red fox t47
    'red_fox_tset5': 't5',   # Red fox t5
    # === Mallard (sid 15) ===
    'mallard_female_tset0': 't0',   # Mallard t0
    'mallard_female_tset16': 't16',   # Mallard t16
    'mallard_female_tset17': 't17',   # Mallard t17
    'mallard_female_tset3': 't3',   # Mallard t3
    'mallard_male_tset0': 't0',   # Mallard t0
    'mallard_male_tset15': 't15',   # Mallard t15
    'mallard_male_tset17': 't17',   # Mallard t17
    'mallard_male_tset3': 't3',   # Mallard t3
    # === Canada goose (sid 16) ===
    'canada_goose_tset0': 't0',   # Canada goose t0
    'canada_goose_tset12': 't12',   # Canada goose t12
    'canada_goose_tset15': 't15',   # Canada goose t15
    'canada_goose_tset19': 't19',   # Canada goose t19
    'canada_goose_tset4': 't4',   # Canada goose t4
    # === Cottontail rabbit (sid 17) ===
    'cottontail_rabbit_tset54': 't54',   # Cottontail rabbit t54
    'rabbit_dif': 'rabbit_dif',   # Cottontail rabbit rabbit_dif
    'rabbit_tset14': 't14',   # Cottontail rabbit t14
    'rabbit_tset16': 't16',   # Cottontail rabbit t16
    'rabbit_tset2': 't2',   # Cottontail rabbit t2
    'rabbit_tset4': 't4',   # Cottontail rabbit t4
    # === Reindeer (sid 18) ===
    'reindeer_01_dif': 'reindeer_01_dif',   # Reindeer reindeer_01_dif
    'reindeer_tset14': 't14',   # Reindeer t14
    'reindeer_tset17': 't17',   # Reindeer t17
    'reindeer_tset3': 't3',   # Reindeer t3
    'reindeer_tset6': 't6',   # Reindeer t6
    # === Alpine ibex (sid 19) ===
    'alpine_ibex_01_dif': 'alpine_ibex_01_dif',   # Alpine ibex alpine_ibex_01_dif
    'alpine_ibex_tset2': 't2',   # Alpine ibex t2
    'alpine_ibex_tset32': 't32',   # Alpine ibex t32
    'alpine_ibex_tset3': 't3',   # Alpine ibex t3
    # === European rabbit (sid 20) ===
    'rabbit_european_dif': 'rabbit_european_dif',   # European rabbit rabbit_european_dif
    'rabbit_european_tset16': 't16',   # European rabbit t16
    'rabbit_european_tset2': 't2',   # European rabbit t2
    'rabbit_european_tset44': 't44',   # European rabbit t44
    'rabbit_european_tset4': 't4',   # European rabbit t4
    'rrabbit_european_tset2': 't2',   # European rabbit t2
    # === Red kangaroo (sid 21) ===
    'red_kangaroo_dif': 'red_kangaroo_dif',   # Red kangaroo red_kangaroo_dif
    'red_kangaroo_female_dif': 'red_kangaroo_female_dif',   # Red kangaroo red_kangaroo_female_dif
    'red_kangaroo_tset14': 't14',   # Red kangaroo t14
    'red_kangaroo_tset3': 't3',   # Red kangaroo t3
    'red_kangaroo_tset48': 't48',   # Red kangaroo t48
    # === Labrador Retriever (sid 22) ===
    'dog_labrador_retriever_01_dif': '',   # Labrador Retriever
    # === Arctic fox (sid 23) ===
    'arctic_fox_dif': 'arctic_fox_dif',   # Arctic fox arctic_fox_dif
    'arctic_fox_tset23': 't23',   # Arctic fox t23
    'arctic_fox_tset23': 't23',   # Arctic fox t23
    'arctic_fox_tset72': 't72',   # Arctic fox t72
    # === Bison (sid 24) ===
    # === Snowshoe hare (sid 25) ===
    'snowshoe_hare_hallowen_2024_dif': 'snowshoe_hare_hallowen_2024_dif',   # Snowshoe hare snowshoe_hare_hallowen_2024_dif
    'snowshoehare_dif': 'snowshoehare_dif',   # Snowshoe hare snowshoehare_dif
    'snowshoehare_albino_dif': 'snowshoehare_albino_dif',   # Snowshoe hare snowshoehare_albino_dif
    # === Sitka deer (sid 26) ===
    'sitka_blacktailed_deer_dif': 'sitka_blacktailed_deer_dif',   # Sitka deer sitka_blacktailed_deer_dif
    'sitka_blacktailed_deer_female_dif': 'sitka_blacktailed_deer_female_dif',   # Sitka deer sitka_blacktailed_deer_female_dif
    'sitka_blacktailed_deer_female_tset2': 't2',   # Sitka deer t2
    'sitka_blacktailed_deer_female_tset3': 't3',   # Sitka deer t3
    'sitka_blacktailed_deer_female_tset4': 't4',   # Sitka deer t4
    'sitka_blacktailed_deer_tset2': 't2',   # Sitka deer t2
    'sitka_blacktailed_deer_tset3': 't3',   # Sitka deer t3
    'sitka_blacktailed_deer_tset4': 't4',   # Sitka deer t4
    'sitka_deer_female_halloween_2024': 'sitka_deer_female_halloween_2024',   # Sitka deer sitka_deer_female_halloween_2024
    'sitka_deer_halloween_2024_dif': 'sitka_deer_halloween_2024_dif',   # Sitka deer sitka_deer_halloween_2024_dif
    # === Northern pintail (sid 27) ===
    'pintail_female_tset0': 't0',   # Northern pintail t0
    'pintail_female_tset16': 't16',   # Northern pintail t16
    'pintail_male_tset0': 't0',   # Northern pintail t0
    'pintail_male_tset15': 't15',   # Northern pintail t15
    'pintail_male_tset16': 't16',   # Northern pintail t16
    # === American black duck (sid 28) ===
    'american_black_duck_female_tset0': 't0',   # American black duck t0
    'american_black_duck_female_tset15': 't15',   # American black duck t15
    'american_black_duck_female_tset3': 't3',   # American black duck t3
    'american_black_duck_male_tset0': 't0',   # American black duck t0
    'american_black_duck_male_tset15': 't15',   # American black duck t15
    'american_black_duck_male_tset3': 't3',   # American black duck t3
    # === Gadwall (sid 29) ===
    # === Polar bear (sid 30) ===
    'polar_bear_01_dif': 'polar_bear_01_dif',   # Polar bear polar_bear_01_dif
    'polar_bear_halloween_2024': 'polar_bear_halloween_2024',   # Polar bear polar_bear_halloween_2024
    # === Werewolf (sid 31) ===
    'werewolf_tset0': 't0',   # Werewolf t0
    'werewolf_tset2': 't2',   # Werewolf t2
    'werewolf_tset31': 't31',   # Werewolf t31
    'werewolf_tset60': 't60',   # Werewolf t60
    'werewolf_tset66': 't66',   # Werewolf t66
    # === Bluetick Coonhound (sid 32) ===
    'dog_coonhound_bluetick_female_dif': ' ',   # Bluetick Coonhound
    'dog_coonhound_bluetick_male_dif': ' ',   # Bluetick Coonhound
    # === Willow ptarmigan (sid 33) ===
    'ptarmiganwillow_female_dif': 'ptarmiganwillow_female_dif',   # Willow ptarmigan ptarmiganwillow_female_dif
    'ptarmiganwillow_female_tset1': 't1',   # Willow ptarmigan t1
    'ptarmiganwillow_female_tset2': 't2',   # Willow ptarmigan t2
    'ptarmiganwillow_male_dif': 'ptarmiganwillow_male_dif',   # Willow ptarmigan ptarmiganwillow_male_dif
    'ptarmiganwillow_male_tset1': 't1',   # Willow ptarmigan t1
    'ptarmiganwillow_male_tset2': 't2',   # Willow ptarmigan t2
    # === Rock ptarmigan (sid 34) ===
    'ptarmiganrock_female_dif': 'ptarmiganrock_female_dif',   # Rock ptarmigan ptarmiganrock_female_dif
    'ptarmiganrock_male_dif': 'ptarmiganrock_male_dif',   # Rock ptarmigan ptarmiganrock_male_dif
    # === White-tailed ptarmigan (sid 35) ===
    'ptarmiganwhitetailed_female_dif': 'ptarmiganwhitetailed_female_dif',   # White-tailed ptarmigan ptarmiganwhitetailed_female_dif
    'ptarmiganwhitetailed_female_tset1': 't1',   # White-tailed ptarmigan t1
    'ptarmiganwhitetailed_female_tset2': 't2',   # White-tailed ptarmigan t2
    'ptarmiganwhitetailed_male_dif': 'ptarmiganwhitetailed_male_dif',   # White-tailed ptarmigan ptarmiganwhitetailed_male_dif
    'ptarmiganwhitetailed_male_tset1': 't1',   # White-tailed ptarmigan t1
    'ptarmiganwhitetailed_male_tset2': 't2',   # White-tailed ptarmigan t2
    # === Grey wolf (sid 36) ===
    'wolf_gray_01_dif': 'wolf_gray_01_dif',   # Grey wolf wolf_gray_01_dif
    'wolf_gray_tset16': 't16',   # Grey wolf t16
    'wolf_gray_tset1': 't1',   # Grey wolf t1
    'wolf_gray_tset2': 't2',   # Grey wolf t2
    'wolf_gray_tset3': 't3',   # Grey wolf t3
    'wolf_gray_tset42': 't42',   # Grey wolf t42
    'wolf_gray_tset4': 't4',   # Grey wolf t4
    # === Grizzly bear (sid 37) ===
    'brown_bear_dif': 'brown_bear_dif',   # Grizzly bear brown_bear_dif
    'brown_bear_tset10': 't10',   # Grizzly bear t10
    'brown_bear_tset11': 't11',   # Grizzly bear t11
    'brown_bear_tset14': 't14',   # Grizzly bear t14
    'brown_bear_tset2': 't2',   # Grizzly bear t2
    'brown_bear_tset3': 't3',   # Grizzly bear t3
    'grizzly_bear_dif': 'grizzly_bear_dif',   # Grizzly bear grizzly_bear_dif
    'grizzly_bear_tset2': 't2',   # Grizzly bear t2
    'grizzly_bear_tset3': 't3',   # Grizzly bear t3
    'grizzly_bear_tset7': 't7',   # Grizzly bear t7
    # === Rocky Mountain elk (sid 38) ===
    'rocky_mountains_elk_dif': 'rocky_mountains_elk_dif',   # Rocky Mountain elk rocky_mountains_elk_dif
    'rocky_mountains_elk_tset14': 't14',   # Rocky Mountain elk t14
    'rocky_mountains_elk_tset16': 't16',   # Rocky Mountain elk t16
    'rocky_mountains_elk_tset2': 't2',   # Rocky Mountain elk t2
    'rocky_mountains_elk_tset4': 't4',   # Rocky Mountain elk t4
    'rocky_mountains_elk_tset5': 't5',   # Rocky Mountain elk t5
    'rocky_mountains_elk_tset6': 't6',   # Rocky Mountain elk t6
    # === Bighorn sheep (sid 39) ===
    'bhs_dif': 'bhs_dif',   # Bighorn sheep bhs_dif
    'bhs_female_dif': 'bhs_female_dif',   # Bighorn sheep bhs_female_dif
    'bhs_tset2': 't2',   # Bighorn sheep t2
    'bhs_tset32': 't32',   # Bighorn sheep t32
    'bhs_tset33': 't33',   # Bighorn sheep t33
    # === Feral goat (sid 40) ===
    'goat_female_dif': 'goat_female_dif',   # Feral goat goat_female_dif
    'goat_female_long_dif': 'goat_female_long_dif',   # Feral goat goat_female_long_dif
    'goat_female_long_tset12': 't12',   # Feral goat t12
    'goat_female_long_tset1': 't1',   # Feral goat t1
    'goat_female_long_tset2': 't2',   # Feral goat t2
    'goat_female_long_tset46': 't46',   # Feral goat t46
    'goat_female_long_tset4': 't4',   # Feral goat t4
    'goat_female_long_tset5': 't5',   # Feral goat t5
    'goat_female_long_tset5': 't5',   # Feral goat t5
    'goat_female_tset12': 't12',   # Feral goat t12
    'goat_female_tset1': 't1',   # Feral goat t1
    'goat_female_tset2': 't2',   # Feral goat t2
    'goat_female_tset4': 't4',   # Feral goat t4
    'goat_female_tset5': 't5',   # Feral goat t5
    'goat_female_tset5': 't5',   # Feral goat t5
    'goat_male_dif': 'goat_male_dif',   # Feral goat goat_male_dif
    'goat_male_long_dif': 'goat_male_long_dif',   # Feral goat goat_male_long_dif
    'goat_male_long_tset12': 't12',   # Feral goat t12
    'goat_male_long_tset1': 't1',   # Feral goat t1
    'goat_male_long_tset2': 't2',   # Feral goat t2
    'goat_male_long_tset46': 't46',   # Feral goat t46
    'goat_male_long_tset4': 't4',   # Feral goat t4
    'goat_male_long_tset5': 't5',   # Feral goat t5
    'goat_male_long_tset5': 't5',   # Feral goat t5
    'goat_male_tset12': 't12',   # Feral goat t12
    'goat_male_tset1': 't1',   # Feral goat t1
    'goat_male_tset2': 't2',   # Feral goat t2
    'goat_male_tset4': 't4',   # Feral goat t4
    'goat_male_tset5': 't5',   # Feral goat t5
    'goat_male_tset5': 't5',   # Feral goat t5
    # === Dall sheep (sid 41) ===
    # === Water buffalo (sid 42) ===
    'water_buffalo_female_tset0': 't0',   # Water buffalo t0
    'water_buffalo_female_tset12': 't12',   # Water buffalo t12
    'water_buffalo_female_tset1': 't1',   # Water buffalo t1
    'water_buffalo_female_tset2': 't2',   # Water buffalo t2
    'water_buffalo_female_tset3': 't3',   # Water buffalo t3
    'water_buffalo_male_tset0': 't0',   # Water buffalo t0
    'water_buffalo_male_tset12': 't12',   # Water buffalo t12
    'water_buffalo_male_tset1': 't1',   # Water buffalo t1
    'water_buffalo_male_tset2': 't2',   # Water buffalo t2
    'water_buffalo_male_tset3': 't3',   # Water buffalo t3
    'water_buffalo_tset5': 't5',   # Water buffalo t5
    # === Bobcat (sid 43) ===
    # === Rusa deer (sid 44) ===
    'rusa_deer_tset0': 't0',   # Rusa deer t0
    'rusa_deer_tset1': 't1',   # Rusa deer t1
    'rusa_deer_tset2': 't2',   # Rusa deer t2
    'rusa_deer_tset3': 't3',   # Rusa deer t3
    'rusa_deer_tset4': 't4',   # Rusa deer t4
    'rusa_deer_tset5': 't5',   # Rusa deer t5
    # === Sambar deer (sid 45) ===
    'sambar_deer_tset0': 't0',   # Sambar deer t0
    'sambar_deer_tset1': 't1',   # Sambar deer t1
    'sambar_deer_tset2': 't2',   # Sambar deer t2
    'sambar_deer_tset3': 't3',   # Sambar deer t3
    'sambar_deer_tset4': 't4',   # Sambar deer t4
    'sambar_deer_tset5': 't5',   # Sambar deer t5
    # === Banteng (sid 46) ===
    # === Magpie goose (sid 47) ===
    'magpie_goose_tset0': 't0',   # Magpie goose t0
    'magpie_goose_tset1': 't1',   # Magpie goose t1
    'magpie_goose_tset2': 't2',   # Magpie goose t2
    'magpie_goose_tset4': 't4',   # Magpie goose t4
    # === German Pointer (sid 48) ===
    'dog_german_pointer_female_tset0': ' ',   # German Pointer
    'dog_german_pointer_tset0': ' ',   # German Pointer
    # === Eurasian lynx (sid 49) ===
    'eurasian_lynx_tset14': 't14',   # Eurasian lynx t14
    'lynx_eurasian_female_tset0': 't0',   # Eurasian lynx t0
    'lynx_eurasian_female_tset1': 't1',   # Eurasian lynx t1
    'lynx_eurasian_male_tset0': 't0',   # Eurasian lynx t0
    'lynx_eurasian_male_tset1': 't1',   # Eurasian lynx t1
    'lynx_eurasian_tset2': 't2',   # Eurasian lynx t2
    'lynx_eurasian_uncommon_tset3': 'grey',   # Eurasian lynx grey
    'lynx_eurasian_uncommon_tset4': 't4',   # Eurasian lynx t4
    # === Werewolf (sid 50) ===
    'werewolf_tset0': 't0',   # Werewolf t0
    'werewolf_tset2': 't2',   # Werewolf t2
    'werewolf_tset31': 't31',   # Werewolf t31
    'werewolf_tset60': 't60',   # Werewolf t60
    'werewolf_tset66': 't66',   # Werewolf t66
    # === Snow goose (sid 51) ===
    'snow_goose_halloween_2024_dif': 'snow_goose_halloween_2024_dif',   # Snow goose snow_goose_halloween_2024_dif
    'snow_goose_tset0': 't0',   # Snow goose t0
    'snow_goose_tset23': 't23',   # Snow goose t23
    'snow_goose_tset2': 't2',   # Snow goose t2
    'snow_goose_tset4': 't4',   # Snow goose t4
    # === Puma (sid 52) ===
    'puma_tset0': 't0',   # Puma t0
    'puma_tset12': 't12',   # Puma t12
    'puma_tset27': 't27',   # Puma t27
    'puma_tset2': 't2',   # Puma t2
    'puma_tset4': 't4',   # Puma t4
    # === Axis deer (sid 54) ===
    'axis_deer_female_tset0': 't0',   # Axis deer t0
    'axis_deer_female_tset29': 't29',   # Axis deer t29
    'axis_deer_female_tset2': 't2',   # Axis deer t2
    'axis_deer_female_tset4': 't4',   # Axis deer t4
    'axis_deer_female_tset5': 't5',   # Axis deer t5
    # === Fallow deer (sid 55) ===
    'fallow_deer_female_tset0': 't0',   # Fallow deer t0
    'fallow_deer_female_tset16': 't16',   # Fallow deer t16
    'fallow_deer_female_tset30': 't30',   # Fallow deer t30
    'fallow_deer_female_tset4': 't4',   # Fallow deer t4
    'fallow_deer_female_tset5': 't5',   # Fallow deer t5
    # === Wood grouse (sid 57) ===
    'capercaillie_female_body_dif': 'capercaillie_female_body_dif',   # Wood grouse capercaillie_female_body_dif
    'capercaillie_female_tset2': 't2',   # Wood grouse t2
    'capercaillie_female_tset49': 't49',   # Wood grouse t49
    'capercaillie_male_body_dif': 'capercaillie_male_body_dif',   # Wood grouse capercaillie_male_body_dif
    'capercaillie_male_tset2': 't2',   # Wood grouse t2
    'capercaillie_male_tset49': 't49',   # Wood grouse t49
    # === Wendigo (sid 58) ===
    'wendigo_ghost_dif': 'wendigo_ghost_dif',   # Wendigo wendigo_ghost_dif
    # === Xmas Reindeer (sid 62) ===
    'reindeer_01_dif': 'reindeer_01_dif',   # Xmas Reindeer reindeer_01_dif
    'reindeer_tset14': 't14',   # Xmas Reindeer t14
    'reindeer_tset17': 't17',   # Xmas Reindeer t17
    'reindeer_tset3': 't3',   # Xmas Reindeer t3
    'reindeer_tset6': 't6',   # Xmas Reindeer t6
    # === Whitetail deer NT (sid 100) ===
    'female_deer_dif': 'female_deer_dif',   # Whitetail deer NT female_deer_dif
    'female_deer_dif_tset2': 't2',   # Whitetail deer NT t2
    'female_deer_dif_tset3': 't3',   # Whitetail deer NT t3
    'female_deer_dif_tset5': 't5',   # Whitetail deer NT t5
    'female_deer_dif_tset6': 't6',   # Whitetail deer NT t6
    'deer_dif': 'deer_dif',   # Whitetail deer NT deer_dif
    'deer_dif_tset2': 't2',   # Whitetail deer NT t2
    'deer_dif_tset3': 't3',   # Whitetail deer NT t3
    'deer_dif_tset4': 't4',   # Whitetail deer NT t4
    'deer_dif_tset5': 't5',   # Whitetail deer NT t5
    'deer_dif_tset6': 't6',   # Whitetail deer NT t6
    'deer_female_tset57': 't57',   # Whitetail deer NT t57
    'deer_tset57': 't57',   # Whitetail deer NT t57
    # === Mule deer NT (sid 101) ===
    'mule_deer_male_tset77': 't77',   # Mule deer NT t77
    # === Blacktail deer NT (sid 106) ===
    '001_crea_blacktail_tset2': 't2',   # Blacktail deer NT t2
    '001_crea_blacktail_tset3': 't3',   # Blacktail deer NT t3
    '001_crea_blacktail_tset4': 't4',   # Blacktail deer NT t4
    '001_crea_blacktail_tset5': 't5',   # Blacktail deer NT t5
    '001_crea_blacktail_tset6': 't6',   # Blacktail deer NT t6
    '001_crea_blacktail_dif': '001_crea_blacktail_dif',   # Blacktail deer NT 001_crea_blacktail_dif
    'blacktail_deer_male_tset75': 't75',   # Blacktail deer NT t75
    'blocktail_deer_dif': 'blocktail_deer_dif',   # Blacktail deer NT blocktail_deer_dif
    'blocktail_deer_tset62': 't62',   # Blacktail deer NT t62
    'blocktail_deer_tset63': 't63',   # Blacktail deer NT t63
    'blocktail_deer_tset64': 't64',   # Blacktail deer NT t64
    'blocktail_deer_tset65': 't65',   # Blacktail deer NT t65
}

def coat_label(coat):
    """Surové meno variantu -> (label, rare_flag).
    rare=True -> vypíše sa '!Label'; common tsetN -> ('tN', False).
    coat môže byť tuple (meno, src_arc) z predict_coat — rozbalí sa."""
    if isinstance(coat, tuple):
        coat = coat[0]
    if not coat:
        return None, False
    c = coat.lower().replace('_dif.dds', '').replace('.dds', '')
    lbl = COAT_NAMES.get(c)
    if lbl:
        if _re.fullmatch(r't\d+', lbl):
            return lbl, False                    # neidentifikovany tset
        return lbl, lbl.lower() in RARE_COATS    # ! len pre wiki rare meno
    m = _re.search(r'tset(\d+)', c)
    if m:
        return f"t{m.group(1)}", False
    # ziadny tset — ukaz skratene meno textury (grouse, bear, ...)
    return c[:20], False

def disp_name(sid, sp, gender=None, coat=None):
    """SPECIES[sid] + F/M z pe+0x1230 + meno variantu kožucha.
    gender/coat z coat_info(); ak chýbajú, fallback na textúru (sp)."""
    base = SPECIES.get(sid, f"#{sid}")
    s = (sp or "").lower()
    if gender is not None:
        g = ' F' if gender else ' M'
    elif 'female' in s or s.startswith('fem_') or s.endswith('_doe') or '_f_' in s:
        g = ' F'
    elif '_male' in s or s.endswith('_male') or '_m_' in s:
        g = ' M'
    else:
        g = ' ?'
    if coat:
        lbl, rare = coat_label(coat)
        if rare:
            return f"{base}{g} !{lbl}"
        if lbl:
            return f"{base}{g} {lbl}"
    return f"{base}{g}"
_DDS_FULL = _re.compile(rb'([a-zA-Z0-9]+(?:_[a-zA-Z0-9]+)*?)(?:_DIF|_dif)\.dds\x00')

def species_from_grp(mem, grp):
    """Vráti názov textúry z grp objektu VRÁTANE _tsetN suffixu
    (variant kožucha), napr. 'moose_male', 'german_pointer_male_tset3'."""
    if not grp or not (0x10000 < grp < 0x7FFF0000):
        return None
    data = mem.read(grp, 0x400)
    if not data:
        return None
    m = _DDS_FULL.search(data) or _DDS_RE2.search(data)
    if m:
        try:
            return m.group(1).decode('ascii')
        except UnicodeDecodeError:
            return None
    return None
# ---------- statický chain na zvieratá ----------

def scan_entities_chain(mem):
    """DAT_0138e640 -> world+0x24 -> mgrA+0x30/+0x34 -> sub+0x2C/+0x30
    -> pool entity. Vráti {radar_entity: (pool, grp)}."""
    world = mem.u32(mem.base + WORLD_RVA)
    if not world:
        return None
    mgr = mem.u32(world + OFF_WORLD_MGR)
    if not mgr:
        return None
    lbeg, lend = mem.u32(mgr + OFF_MGR_LIST), mem.u32(mgr + OFF_MGR_LIST + 4)
    if not lbeg or not lend or lend < lbeg or (lend - lbeg) > 0x1000:
        return None
    out = {}
    for a in range(lbeg, lend, 4):
        sub = mem.u32(a)
        if not sub or not (0x10000 < sub < 0x7FFF0000):
            continue
        ebeg, eend = mem.u32(sub + OFF_SUB_ENTS), mem.u32(sub + OFF_SUB_ENTS + 4)
        if not ebeg or not eend or eend < ebeg or (eend - ebeg) > 0x40000:
            continue
        for ea in range(ebeg, eend, 4):
            pe = mem.u32(ea)
            if pe and 0x10000 < pe < 0x7FFF0000:
                out[pe + OFF_POOL_SUB] = (pe, mem.u32(pe + OFF_P_GRP))
    return out or None

# ---------- pozícia hráča ----------

PLAYER_POS_CACHE = "player_pos.txt"
PLAYER_POS_PTR_RVA = 0x8AA77C   # u32 pointer v exe -> struct; pozícia na +0x40
PLAYER_POS_PTR_OFF = 0x40

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD), ("RegionSize", ctypes.c_size_t),
                ("State", wintypes.DWORD), ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD)]

MEM_COMMIT = 0x1000
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READWRITE = 0x20

def _pos_ok(mem, addr):
    x, y, z = (mem.f32(addr), mem.f32(addr + 4), mem.f32(addr + 8))
    if x is None or y is None or z is None:
        return None
    if not (x == x and y == y and z == z
            and abs(x) < 17000 and abs(z) < 17000
            and -1000 < y
            and not (abs(x) < 0.01 and abs(z) < 0.01)):
        return None
    return x, y, z

def _findme_hits(mem, x, z):
    hits = set()
    mbi = MEMORY_BASIC_INFORMATION()
    addr = 0x10000
    while addr < 0x7FFF0000:
        if kernel32.VirtualQueryEx(mem.h, ctypes.c_void_p(addr),
                                   ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            addr += 0x10000
            continue
        base = mbi.BaseAddress or 0
        if (mbi.State == MEM_COMMIT
                and mbi.Protect in (PAGE_READWRITE, PAGE_EXECUTE_READWRITE, 0x08, 0x40)
                and 0x1000 <= mbi.RegionSize <= 0x4000000):
            data = mem.read(base, mbi.RegionSize)
            if data:
                for off in range(0, len(data) - 12 + 4, 4):
                    fx, fy, fz = struct.unpack('<fff', data[off:off+12])
                    if (fx == fx and fy == fy and fz == fz
                            and abs(fx - x) < 2.0 and abs(fz - z) < 2.0
                            and -500.0 < fy < 2000.0):
                        hits.add(base + off)
        addr = base + mbi.RegionSize if base + mbi.RegionSize > addr else addr + 0x10000
    return hits

def find_player_auto(mem):
    if not sys.stdin.isatty():
        # stdout/stdin je presmerovaný — interaktívne hľadanie nemá zmysel,
        # input() by čakal naveky a prompt by nikto nevidel
        print("player position unknown and stdin is not a console — "
              "run once WITHOUT redirect to cache player_pos.txt", flush=True)
        return None
    print("\n--- auto player position search ---")
    print("check your X/Y on the in-game map and enter them (e.g. 10296 151):")
    try:
        x1, z1 = map(float, input("  X Y: ").split()[:2])
    except (ValueError, EOFError):
        print("bad input"); return None
    print("searching...")
    s1 = _findme_hits(mem, x1, z1)
    print(f"  {len(s1)} candidates")
    print("now MOVE at least ~30m in game and enter the new X/Y:")
    try:
        x2, z2 = map(float, input("  X Y: ").split()[:2])
    except (ValueError, EOFError):
        print("bad input"); return None
    print("searching...")
    s2 = _findme_hits(mem, x2, z2)
    inter = sorted(s1 & s2)
    print(f"  intersection: {len(inter)} addresses")
    for a in inter:
        pos = _pos_ok(mem, a)
        if pos:
            print(f"  -> using 0x{a:08X} pos={pos}")
            try:
                with open(PLAYER_POS_CACHE, "w") as f:
                    f.write(f"{a:X} {mem.pid}\n")
            except OSError:
                pass
            return a, pos[0], pos[1], pos[2]
    print("  no valid candidate — try again")
    return None

def find_player(mem):
    """Statický pointer -> cache -> auto-hľadanie."""
    try:
        base = mem.u32(mem.base + PLAYER_POS_PTR_RVA)
        if base and 0x10000 < base < 0x7FFF0000:
            a = base + PLAYER_POS_PTR_OFF
            pos = _pos_ok(mem, a)
            if pos:
                return a, pos[0], pos[1], pos[2]
    except (OSError, ValueError, IndexError):
        pass
    if os.path.exists(PLAYER_POS_CACHE):
        try:
            parts = open(PLAYER_POS_CACHE).read().split()
            addr = int(parts[0], 16)
            if len(parts) > 1 and int(parts[1]) != mem.pid:
                addr = None
            if addr:
                pos = _pos_ok(mem, addr)
                if pos:
                    return addr, pos[0], pos[1], pos[2]
        except (ValueError, OSError, IndexError):
            pass
    return find_player_auto(mem)

def compass(dx, dz):
    deg = math.degrees(math.atan2(dx, -dz)) % 360
    dirs = ["N", "NE", "E", "SE", "S", "SW", "W", "NW"]
    return dirs[round(deg / 45) % 8], deg

# ---------- radar ----------

def radar(mem, interval=1.0, limit=40):
    pe_map = scan_entities_chain(mem)
    if not pe_map:
       print("chain failed — is the game running? are you on a map?"); return
    ents = list(pe_map)
    pvt = pool_vtable(mem, pe_map)
    if pvt != VTABLE_POOL:
        print(f"pool vtable: {pvt:#x} (konstanta {VTABLE_POOL:#x} — exe rebuild?)")
    set_console_size(140, 60)
    print(f"--- live radar, {len(ents)} entities via chain, refresh {interval}s, Ctrl+C to exit ---")
    sp_cache = {}
    for pe, grp in pe_map.values():
        if grp and grp not in sp_cache:
            sp_cache[grp] = species_from_grp(mem, grp)
    coat_tables = load_coat_tables()
    print(f"coat tables: {sum(len(g) for g in coat_tables.values())} skupin z {len(coat_tables)} archivov")
    pos_hist = {}   # e -> (x, y, z, t_last_move)
    moved16 = set() # entity, ktoré sa niekedy pohli v stave 16
    rare_set = set()  # entity s xmas/vzácnou textúrou — vždy zobrazené
    GHOST_LOG = "ghost_log.txt"
    p = None
    prev_len = 0
    cycle = 0
    try:
        while not p:
            p = find_player(mem)
            if not p:
                print("player not found — retrying in 5s (Ctrl+C to exit)")
                time.sleep(5)
        paddr = p[0]  
        spot_seen = {}   # e -> posledna znama hodnota spotted flagu  
        spot_time = {}   # e -> cas edge 0->1 (spotnutie)  
        while True:
            pos = _pos_ok(mem, paddr)
            if not pos:
                p = find_player(mem)
                if not p:
                    time.sleep(5)
                    continue
                paddr = p[0]
                prev_len = 0
                continue
            px, py, pz = pos
            # re-chain každých ~60 cyklov — nové spawny sa pridajú
            cycle += 1
            if cycle >= 60:
                cycle = 0
                nm = scan_entities_chain(mem)
                if nm:
                    pe_map = nm
                    ents = list(pe_map)
                    for pe, grp in pe_map.values():
                        if grp and grp not in sp_cache:
                            sp_cache[grp] = species_from_grp(mem, grp)
            rows = []
            rows_all = []
            _n_info, _n_pred, _n_none = 0, 0, 0
            for e in ents:
                buf = mem.read(e, 0x0D30)
                if not buf or len(buf) < 0x0D30:
                    continue
                sid   = struct.unpack_from('<I', buf, OFF_A_SPECIES)[0]
                _pm   = pe_map.get(e)
                pe, grp = _pm if isinstance(_pm, tuple) else (_pm, None)
                # pe validácia hneď — e-0x11B0 nemusí byť pool entita pre
                # všetky druhy (moose/bear/dog blok má iný layout)
                if pe is not None and mem.u32(pe) != pvt:
                    pe = None
                spawned = mem.u32(pe + OFF_P_SPAWNED) if pe else None
                spname  = sp_cache.get(grp) if grp else None
                gender, _ci = coat_info(mem, pe)   # len gender; _ci = variant string (ci je variants vektor citatelny)
                if _ci is not None:
                    _n_info += 1   # pocet entit s citatelnym variants vektorom
                _pc, _pr, _src = predict_coat(mem, pe, sid, coat_tables, gender) if pe else (None, False, None)
                coat = (_pc, _src) if _pc else None
                pred_rare = _pr
                if _pc:
                    _n_pred += 1
                else:
                    _n_none += 1
                x, y, z = struct.unpack_from('<fff', buf, OFF_A_POS)
                pos_ok = (x == x and y == y and z == z
                          and 10 < abs(x) < 17000 and 10 < abs(z) < 17000
                          and -1000 < y)
                # rare len z COAT_NAMES/RARE_COATS (wiki meno), nie z vahy —
                # vahovy pred_rare zostava interny (predikcia), na ! sa nepouziva
                _lbl, _lbl_rare = coat_label(coat)
                if _lbl_rare:
                    rare_set.add(e)
                else:
                    rare_set.discard(e)
                if not pos_ok:
                    if pe is not None:
                        # spawned==0 -> nespawnutý slot (nosim);
                        # spawned==1 + zlá pozícia -> migrujúce/mimo svet (offmap)
                        w    = struct.unpack_from('<f', buf, OFF_A_WEIGHT)[0]
                        smin = struct.unpack_from('<f', buf, OFF_A_SMIN)[0]
                        spotted = buf[OFF_A_SPOTTED] != 0
                        smax = struct.unpack_from('<f', buf, OFF_A_SMAX)[0]
                        st   = 'offmap' if spawned else 'nosim'
                        dist = math.dist((px, py, pz), (x, y, z))
                        d, deg = compass(x - px, z - pz)
                        row = (dist, e, sid, w, smin, smax, 0, x, y, z, d, deg, st, spname, None, False, gender, coat, spotted)
                        rows_all.append(row)
                        if f"{sid}:{st}" not in HIDE:
                            rows.append(row)
                    continue
                # autoritatívny stav (Ghidra FUN_0065a170 SetState):
                # this = CAnimal = e - 0x11B0; stateobj = *(CAnimal+0x1288);
                # stav = *(stateobj+8). Validácia: stateobj+0 je vtable ->
                # musí ukazovať do exe modulu (base..base+16MB), inak je
                # e-0x11B0 iný objekt a stav označíme '-' (nie falošné číslo).
                # Rozsah 0..0x19 podľa call sites v Ghidre.
                st = None
                _so = mem.u32(e - 0x11B0 + 0x1288)
                if _so and 0x10000 < _so < 0x7FFF0000:
                    _vt = mem.u32(_so)
                    if _vt and mem.base <= _vt < mem.base + 0x1000000:
                        _st = mem.u32(_so + 8)
                        if _st is not None and 0 <= _st <= 0x19:
                            st = _st
                if st == 11:
                    continue   # harvestnutá
                fl = mem.u32(pe + 0x1218) if pe else None
                # spawned==0 + platná pozícia = živé zviera (overené v hre —
                # dormant reindeer na 64m bol viditeľný). fl1230 NIE JE spawn flag.
                w     = struct.unpack_from('<f', buf, OFF_A_WEIGHT)[0]
                smin  = struct.unpack_from('<f', buf, OFF_A_SMIN)[0]
                smax  = struct.unpack_from('<f', buf, OFF_A_SMAX)[0]
                spotted = buf[OFF_A_SPOTTED] != 0
                state = struct.unpack_from('<I', buf, OFF_A_STATE)[0]
                dist  = math.dist((px, py, pz), (x, y, z))
                d, deg = compass(x - px, z - pz)
                # sledovanie pohybu — entita, ktorá sa nepohla >20s a je spooked = duch?
                _hp = pos_hist.get(e)
                if _hp is None or math.dist(_hp[:3], (x, y, z)) > 1.0:
                    # entita sa pohla — ak mala stav 16, je to protipríklad
                    # hypotézy "duch = stav 16"; zaloguj a označ blikaním
                    if st == 16 and _hp is not None:
                        moved16.add(e)
                        try:
                            with open(GHOST_LOG, "a", encoding="utf-8") as _f:
                                _f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  "
                                         f"{disp_name(sid, spname)} 0x{e:08X} sa pohol v stave 16! "
                                         f"pos=({x:.0f},{y:.0f},{z:.0f}) dist={dist:.0f}m\n")
                        except OSError:
                            pass
                    pos_hist[e] = (x, y, z, time.time())
                still20 = (time.time() - pos_hist[e][3]) > 20.0
                row = (dist, e, sid, w, smin, smax, state, x, y, z, d, deg, st, spname, fl, still20, gender, coat, spotted)
                rows_all.append(row)
                if f"{sid}:{st}" not in HIDE:
                    rows.append(row)
            rows.sort()
            rows_all.sort()

            n_hidden = len(rows_all) - len(rows)
            # rare/xmas entity idú vždy — aj keď sú ďaleko, mimo limitu
            # alebo v HIDE stave (despawn16 xmas reindeer = stále rare kus)
            rare_rows = [r for r in rows_all if r[1] in rare_set]
            shown = rare_rows + [r for r in rows if r[1] not in rare_set][:limit]
            out = [_bold(f"=== player ({px:.0f}, {py:.0f}, {pz:.0f}) | {len(shown)} shown | {n_hidden} hidden | {len(rows_all)} total | {time.strftime('%H:%M:%S')} ==="),
                   f"coat: pred={_n_pred} none={_n_none} (variants={_n_info})",
                   _bold(f"{'species':<50} {'dist':>5}  {'dir':>7} {'state':>10} {'weight':>6} {'score':>13}  position")]
            for dist, e, sid, w, smin, smax, state, x, y, z, d, deg, st, spname, fl, still20, gender, coat, spotted in shown:
                src_tag = ''
                if isinstance(coat, tuple):
                    coat, src_tag = coat[0], f"[{coat[1].replace('.arc','')}]"
                name = disp_name(sid, spname, gender, coat) + (' ' + src_tag if src_tag else '')
                if e in rare_set and '!' not in name:
                    name = name.replace(' t', ' !t', 1) if ' t' in name else name + ' !'
                score = f"{smin:.0f}-{smax:.0f}" if (smin and smax) else ("0" if spotted else "-")
                mark = ""
                if sid >= 100:
                    mark = " <<< NT"
                elif sid in TOP_WEIGHT and (w or 0) >= TOP_WEIGHT[sid]:
                    mark = " <<< TOP"
                # GHOST?: pool flags==0 (nespawnutá) + simulovaný stav + blízko.
                # fl=None (neplatné pe) -> žiadny marker, nie falošný.
                if (mark == "" and fl == 0 and dist < 300
                        and isinstance(st, int) and st not in (0, 7, 11)):
                    mark = " <<< GHOST?"
                # GHOST? (pomocná heuristika): spooked + nehybná >20s — funguje
                # aj tam, kde pe validácia zlyhá (fl=None) a flags sa nedá čítať.
                if mark == "" and st == 16 and still20:
                    mark = " <<< GHOST?"
                # entita, ktorá sa niekedy pohla v stave 16 -> marker bliká
                # (2x za sekundu) — len kým je stále v stave 16; po prechode
                # do iného stavu (15=despawn) sa z moved16 vyhodí
                if e in moved16:
                    if st == 16:
                        mark = " <<< GHOST?" if int(time.time() * 2) % 2 == 0 else ""
                    else:
                        moved16.discard(e)
                st_s = st if isinstance(st, str) else ("-" if st is None else (ST_NAME.get(st) or (str(st) if st <= 1000 else "?")))
                _now = time.time()  
                if spotted and not spot_seen.get(e):  
                    spot_time[e] = _now          # edge 0->1  
                spot_seen[e] = spotted  
                fresh = spotted and (_now - spot_time.get(e, 0)) < 5.0  
                rc = "\x1b[91m" if fresh else row_color(sid, spname, gender)
                out.append(f"{rc}{name[:50]:<50} {dist:4.0f}m {d:>3} {deg:3.0f}° {st_s:>10} {w or 0:6.1f} "
                           f"{score:>13}  ({x:.0f}, {y:.0f}, {z:.0f})  0x{e:08X}{mark}{C_RESET if rc else ''}")
            best = {}
            for dist, e, sid, w, smin, smax, state, x, y, z, d, deg, st, spname, fl, still20, gender, coat, spotted in rows_all:
                if isinstance(sid, int) and sid in (22, 32, 48):
                    continue
                if spname and any(k in spname.lower() for k in ('pointer', 'labrador', 'dog', 'shepherd', 'hound')):
                    continue
                key = sid if isinstance(sid, int) else spname
                if key not in best or (w or 0) > best[key][0]:
                    best[key] = (w or 0, dist, e, sid, smin, smax, x, y, z, d, deg, st, spname, gender, coat)
            out.append(" ")
            out.append(_bold("               //////////////////////////// TOP per species \\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\"))
            for key, (w, dist, e, sid, smin, smax, x, y, z, d, deg, st, spname, gender, coat) in sorted(best.items(), key=lambda kv: -kv[1][0]):
                nm = disp_name(sid, spname, gender, coat)
                score = f"{smin:.0f}-{smax:.0f}" if smin and smax else "-"
                mark = ""
                if isinstance(sid, int) and sid >= 100:
                    mark = " <<< NT"
                elif isinstance(sid, int) and sid in TOP_WEIGHT and w >= TOP_WEIGHT[sid]:
                    mark = " <<< TOP"
                # rozdiel oproti TOP_WEIGHT v %: záporné = chýba na TOP, kladné = nad
                if isinstance(sid, int) and sid in TOP_WEIGHT:
                    w_s = f"{w:6.1f}{(w / TOP_WEIGHT[sid] - 1) * 100:+.1f}%"
                else:
                    w_s = f"{w:6.1f}kg"
                st_s = st if isinstance(st, str) else ("-" if st is None else (ST_NAME.get(st) or (str(st) if st <= 1000 else "?")))
                dist_s = "  off" if dist > 1e8 else f"{dist:4.0f}m"
                rc = row_color(sid, spname, gender)
                out.append(f"{rc}{nm[:36]:<36} {dist_s} {d:>2} {deg:3.0f}° {st_s:>10} {w_s:>13} {score:>11}  ({x:.0f}, {y:.0f}, {z:.0f})  0x{e:X}{mark}{C_RESET if rc else ''}")

            # TOP rare coats — pre kazdy pomenovany rare kozuch najblizsia entita
            best_coat = {}
            for dist, e, sid, w, smin, smax, state, x, y, z, d, deg, st, spname, fl, still20, gender, coat, spotted in rows_all:
                _cl, _cr = coat_label(coat)
                if not _cr:
                    continue
                if _cl not in best_coat or dist < best_coat[_cl][0]:
                    best_coat[_cl] = (dist, e, sid, x, y, z, d, deg, st, spname, gender, coat)
            if best_coat:
                out.append(" ")
                out.append(_bold("               //////////////////////////// TOP rare coats \\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\"))
                for _cl, (dist, e, sid, x, y, z, d, deg, st, spname, gender, coat) in sorted(best_coat.items(), key=lambda kv: kv[1][0]):
                    nm = f"{disp_name(sid, spname, gender, None)} !{_cl}"
                    st_s = st if isinstance(st, str) else ("-" if st is None else (ST_NAME.get(st) or str(st)))
                    dist_s = "  off" if dist > 1e8 else f"{dist:4.0f}m"
                    rc = row_color(sid, spname, gender)
                    out.append(f"{rc}{nm[:36]:<36} {dist_s} {d:>2} {deg:3.0f}° {st_s:>10}  ({x:.0f}, {y:.0f}, {z:.0f})  0x{e:X}{C_RESET if rc else ''}")

            if ANSI_OK:
                nlines = max(len(out), prev_len)
                if prev_len:
                    sys.stdout.write(f"\x1b[{prev_len}A")
                for i in range(nlines):
                    line = out[i] if i < len(out) else ""
                    sys.stdout.write(f"\x1b[2K{line}\n")
            else:
                for line in out:
                    sys.stdout.write(line + "\n")
            sys.stdout.flush()
            prev_len = len(out)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("radar stopped")
    finally:
        if ANSI_OK:
            sys.stdout.write("\x1b[?25h")
            sys.stdout.flush()
        _restore_console()

# ---------- main ----------

ANSI_OK = False
_ORIG_CONSOLE_MODE = None
_STDOUT_HANDLE = None

def _enable_ansi():
    global ANSI_OK, _ORIG_CONSOLE_MODE, _STDOUT_HANDLE
    if not sys.stdout.isatty():
        return
    _STDOUT_HANDLE = kernel32.GetStdHandle(-11)
    mode = wintypes.DWORD()
    if kernel32.GetConsoleMode(_STDOUT_HANDLE, ctypes.byref(mode)):
        _ORIG_CONSOLE_MODE = mode.value
        ANSI_OK = bool(kernel32.SetConsoleMode(_STDOUT_HANDLE, mode.value | 0x0004))

def _restore_console():
    if _ORIG_CONSOLE_MODE is not None and _STDOUT_HANDLE:
        kernel32.SetConsoleMode(_STDOUT_HANDLE, _ORIG_CONSOLE_MODE)

if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)
    _enable_ansi()
    if len(sys.argv) > 1 and sys.argv[1] == '--exe':
        if len(sys.argv) < 3:
            print("usage: radar3a.py --exe <path_to_exe>"); sys.exit(1)
        check_exe(sys.argv[2]); sys.exit(0)
    mem = Mem()
    try:
        iv = float(sys.argv[1]) if len(sys.argv) > 1 else 1.0
        lm = int(sys.argv[2]) if len(sys.argv) > 2 else 40
    except ValueError:
        print("usage: radar3a.py [interval_s] [row_count]"); sys.exit(1)
    radar(mem, max(0.1, iv), max(1, lm))
