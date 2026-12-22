#!/bin/sh
B=/userdata/system/emues3
G=/userdata/roms/emues3/games
R=$(ls -dt "$B"/diagnostics/V370-* | head -1)
D=$B/diagnostics/V380-$(date +%Y%m%d-%H%M%S)
mkdir -p "$D"
python3 - "$G" "$R" <<'PY'
import pathlib,uuid,sys,re
g,r=map(pathlib.Path,sys.argv[1:])
u=uuid.UUID('4603bb03-058d-43d9-b96f-639be908c1ed')
print('=== COM CLASS OWNERS ===')
for p in g.rglob('*'):
 if p.is_file() and p.suffix.lower() in ('.exe','.dll','.tlb','.ocx','.reg'):
  b=p.read_bytes()
  if any(x in b for x in (u.bytes_le,u.bytes,str(u).encode(),str(u).upper().encode(),str(u).encode('utf-16le'))): print(p.relative_to(g))
print('=== REGISTRATION ERRORS ===')
for l in (r/'com.log').open(errors='replace'):
 if re.search(r'err:|regsvr32|DllRegisterServer|iauthdll',l,re.I):print(l.strip()[:350])
print('=== RESOLUTION CONFIG ===')
for p in [g/'teknoparrot.ini',g/'AMCUS/AMConfig.ini']:
 print(p.name)
 for l in p.read_text(errors='replace').splitlines():
  if re.search('resolution|resol|windowed',l,re.I):print(l)
PY
# Preserve original configuration; use a private copy of game tree (reflink when supported).
cp -a --reflink=auto "$G" "$D/game" 2>/dev/null || { echo 'Game copy failed; no original changes'; exit 2; }
python3 - "$D/game/teknoparrot.ini" <<'PY'
import pathlib,sys,re
p=pathlib.Path(sys.argv[1]);b=p.read_bytes()
for k,v in [(b'ResolutionWidth',b'1360'),(b'ResolutionHeight',b'768'),(b'CustomResolution',b'1')]:
 b=re.sub(rb'(?im)^('+k+rb'\s*=\s*)[^\r\n]*',lambda m:m[1]+v,b)
p.write_bytes(b)
PY
echo "Prepared isolated native-resolution game: $D/game"
