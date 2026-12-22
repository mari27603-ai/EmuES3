#!/bin/sh
B=/userdata/system/emues3
D=$(ls -dt "$B"/diagnostics/V340-* | head -1)
G=/userdata/roms/emues3/games
python3 - "$D/game.log" "$G" <<'PY'
import sys,re,collections,pathlib
p=pathlib.Path(sys.argv[1]); lines=p.read_text(errors='replace').splitlines()
print('=== EFFECT VARIABLES / CONTEXT ===')
for i,l in enumerate(lines):
 if 'Invalid name specified' in l: print('\n'.join(lines[max(0,i-3):i+2]))
print('=== REAL ERRORS ===')
for l in lines:
 if re.search(r'err:|page fault|failed to (create|compile|load)|error [EX][0-9]',l,re.I): print(l[:500])
print('=== RENDER / IO COUNTS ===')
for pat in ['Created effect','DrawIndexed','DrawInstanced','Present','ClearRenderTarget','CreateFile','COM[0-9]','JVS','AMCUS']:
 print(pat,sum(bool(re.search(pat,l,re.I)) for l in lines))
print('=== END OF LOG ===')
print('\n'.join(lines[-30:]))
print('=== ARCADE FILES ===')
for f in pathlib.Path(sys.argv[2]).rglob('*'):
 if f.is_file() and (f.suffix.lower() in ['.ini','.cfg','.bat','.xml','.exe'] or re.search('jvs|amcus|io board|error',f.name,re.I)):
  print(str(f.relative_to(sys.argv[2])))
PY
