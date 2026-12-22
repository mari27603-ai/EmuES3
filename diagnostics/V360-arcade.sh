#!/bin/sh
B=/userdata/system/emues3
G=/userdata/roms/emues3/games
D=$(ls -dt "$B"/diagnostics/V340-* | head -1)
python3 - "$G" "$D" <<'PY'
import pathlib,sys,re,collections
g,d=map(pathlib.Path,sys.argv[1:])
for n in ['teknoparrot.ini','AMCUS/AMConfig.ini','AMCUS/WritableConfig.ini','Data/flash/data_jp/error/error.param','Data/flash/data_jp/error/error_conditions.cond']:
 p=g/n
 if not p.exists():continue
 print('===',n,'===')
 b=p.read_bytes()
 if b'\x00' not in b[:512]:
  for l in b.decode('utf-8','replace').splitlines()[:100]:
   if re.search(r'password|token|secret|serial|key|certificate',l,re.I):continue
   print(l[:250])
 else: print('Binary',len(b))
print('=== ROOT FILES ===')
for p in sorted(g.iterdir()): print(p.name)
print('=== LOADED GAME MODULES ===')
for l in (d/'game.log').open(errors='replace'):
 if 'loaddll' in l and ('games' in l.lower() or re.search('d3dcompiler|d3d10',l,re.I)): print(l.strip()[:300])
print('=== LOCAL LAUNCHERS ===')
for p in pathlib.Path('/userdata/system/emues3').rglob('*'):
 if p.is_file() and p.suffix in ('.sh','.py') and re.search('jvs|amcus|arcade|launch|teknoparrot',p.name,re.I) and 'prefix' not in str(p): print(p)
PY
