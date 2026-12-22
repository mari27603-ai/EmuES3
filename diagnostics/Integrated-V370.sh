#!/bin/sh
B=/userdata/system/emues3
G=/userdata/roms/emues3/games
W=$B/emubridge/wine-10.0-amd64-wow64/bin
R=$(ls -dt "$B"/diagnostics/V340-* | head -1)
D=$B/diagnostics/V370-$(date +%Y%m%d-%H%M%S)
mkdir -p "$D"
cp -a "$R/prefix" "$D/prefix" || exit 1
L=$B/emuvk/Lavapipe-V218
F=$(find "$B" /usr/lib -name libLLVM.so.19.1 | head -1)
I=$(find "$B/diagnostics" -maxdepth 2 -name lvp.json | sort | tail -1)
[ -n "$F" ] && [ -n "$I" ] || exit 2
export LD_LIBRARY_PATH="$(dirname "$F"):$L:$L/extracted/usr/lib/aarch64-linux-gnu"
export VK_ICD_FILENAMES="$I" VK_DRIVER_FILES="$I"
export WINEPREFIX="$D/prefix" DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=/var/run BOX64_DYNAREC=1 PATH="$W:$PATH"
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d;dxgi,d3d10core,d3d11=n;d3d10,d3d10_1=b;d3dcompiler_43,d3dx10_43,d3dx9_43=n'
export DXVK_LOG_PATH="$D" WINEDEBUG=+loaddll,+ole,+winediag
cd "$G" || exit 3
echo "REPORT $D"
if [ -f AMCUS/iauthdll.dll ]; then
 timeout -k 3 30 box64 "$W/wine" 'C:\windows\syswow64\regsvr32.exe' /s 'Z:\userdata\roms\emues3\games\AMCUS\iauthdll.dll' >"$D/com.log" 2>&1
 echo "COM registration exit=$?"
else echo 'iauthdll.dll missing'; fi
timeout -k 3 20 box64 "$W/wine" reg query 'HKCR\CLSID\{4603bb03-058d-43d9-b96f-639be908c1ed}' /s /reg:32 >"$D/registry.log" 2>&1
cat "$D/registry.log" | tail -15
export WINEDEBUG=+loaddll,+winediag,+d3d10
export DXVK_HUD=fps,drawcalls
timeout -k 5 180 box64 "$W/wine" MK_AGP3_FINAL.exe >"$D/game.log" 2>&1
echo "GAME EXIT=$?"
grep -Ei 'err:|page fault|segmentation fault|Buffer size|Setting display mode' "$D/game.log" | tail -35
echo "Effects created: $(grep -c 'Created effect' "$D/game.log")"
timeout -k 3 12 box64 "$W/wineserver" -k
