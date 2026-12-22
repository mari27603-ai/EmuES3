#!/bin/sh
B=/userdata/system/emues3
G=/userdata/roms/emues3/games
W=$B/emubridge/wine-10.0-amd64-wow64/bin
D=$B/diagnostics/V289-$(date +%Y%m%d-%H%M%S)
mkdir -p "$D"
P=$(find "$B/diagnostics" -maxdepth 2 -type d -name prefix | grep '/V258-265-' | sort | tail -1)
[ -f "$P/drive_c/windows/syswow64/kernel32.dll" ] || exit 2
cp -a "$P" "$D/prefix" || exit 3
export WINEPREFIX="$D/prefix" DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=/var/run BOX64_DYNAREC=1
export PATH="$W:$PATH"
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d;d3d9,d3d10,d3d10core,d3d11,dxgi=b'
export WINEDEBUG=+loaddll,+d3d9,+d3d10,+dxgi
BOX=$(command -v box64) || exit 4
cd "$G" || exit 5
echo "REPORT $D"
timeout -k 5 45 "$BOX" "$W/wine" "$G/MK_AGP3_FINAL.exe" >"$D/game.log" 2>&1
echo "EXIT=$?"
timeout -k 3 12 "$BOX" "$W/wineserver" -k
grep -Ei 'Direct3DCreate|CreateDevice|D3D10Create|SwapChain|feature level|d3dx10_43|d3dx9_43|err:' "$D/game.log" | cut -c1-350 | tail -100
echo "Full log: $D/game.log"
