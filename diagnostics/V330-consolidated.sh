#!/bin/sh
B=/userdata/system/emues3
R=$(ls -dt "$B"/diagnostics/V310-* | head -1)
D=$(ls -dt "$B"/diagnostics/V322-* | head -1)
echo '=== NATIVE DLLS ==='
python3 - "$R/prefix/drive_c/windows/syswow64" <<'PY'
import pathlib,struct,sys
p=pathlib.Path(sys.argv[1])
for n in ['d3dcompiler_43.dll','d3dx10_43.dll','d3dx9_43.dll','d3d10.dll']:
 f=p/n
 if not f.exists(): print(n,'MISSING');continue
 b=f.read_bytes();o=struct.unpack_from('<I',b,60)[0]
 print(n,len(b),hex(struct.unpack_from('<H',b,o+4)[0]))
PY
echo '=== GAME ==='
grep -Ei 'd3dcompiler|d3dx10_43|d3dx9_43|Buffer size|swap chain|err:|page fault|failed|exception' "$D/game.log" | cut -c1-400 | tail -100
echo '=== DXVK ==='
find "$D" -name '*d3d*.log' -o -name '*dxgi*.log' | while read f; do echo "$f"; tail -25 "$f"; done
echo '=== MEMORY ==='
free -m
dmesg | grep -Ei 'out of memory|oom-kill|segfault' | tail -10
echo '=== DISPLAY ==='
command -v xrandr >/dev/null && DISPLAY=:0 xrandr --current
command -v xwininfo >/dev/null && DISPLAY=:0 xwininfo -root -tree | grep -Ei 'kart|MK_AGP|1360'
echo '=== PROCESSES ==='
ps | grep -Ei 'MK_AGP|box64|wineserver' | head -25
