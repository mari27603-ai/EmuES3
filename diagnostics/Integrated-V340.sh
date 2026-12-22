#!/bin/sh
B=/userdata/system/emues3
W=$B/emubridge/wine-10.0-amd64-wow64/bin
R=$(ls -dt "$B"/diagnostics/V310-* | head -1)
D=$B/diagnostics/V340-$(date +%Y%m%d-%H%M%S)
mkdir -p "$D"
echo "REPORT $D"
cp -a "$R/prefix" "$D/prefix" || exit 1
L=$B/emuvk/Lavapipe-V218
F=$(find "$B" /usr/lib -name libLLVM.so.19.1 | head -1)
I=$(find "$B/diagnostics" -maxdepth 2 -name lvp.json | sort | tail -1)
[ -n "$F" ] && [ -n "$I" ] || exit 2
export LD_LIBRARY_PATH="$(dirname "$F"):$L:$L/extracted/usr/lib/aarch64-linux-gnu"
export VK_ICD_FILENAMES="$I" VK_DRIVER_FILES="$I"
export WINEPREFIX="$D/prefix" DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=/var/run BOX64_DYNAREC=1 PATH="$W:$PATH"
# Restore Wine builtin PE files overwritten by DXVK, for the high-level D3D10 wrapper only.
for N in d3d10 d3d10_1; do
 P=$(find "$B/emubridge/wine-10.0-amd64-wow64" -path "*/i386-windows/$N.dll" | head -1)
 [ -f "$P" ] || { echo "Missing builtin $N"; exit 3; }
 cp "$P" "$WINEPREFIX/drive_c/windows/syswow64/$N.dll" || exit 4
done
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d;dxgi,d3d10core,d3d11=n;d3d10,d3d10_1=b;d3dcompiler_43,d3dx10_43,d3dx9_43=n'
export DXVK_LOG_PATH="$D" WINEDEBUG=+loaddll,+d3d10,+winediag
cd /userdata/roms/emues3/games || exit 5
timeout -k 5 180 box64 "$W/wine" MK_AGP3_FINAL.exe >"$D/game.log" 2>&1
echo "EXIT=$?"
grep -Ei 'd3d10.dll|d3d10_1.dll|d3d10core.dll|CreateEffect|Buffer size|err:|page fault|not implemented' "$D/game.log" | cut -c1-350 | tail -100
timeout -k 3 12 box64 "$W/wineserver" -k
