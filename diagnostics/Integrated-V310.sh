#!/bin/sh
B=/userdata/system/emues3
G=/userdata/roms/emues3/games
W=$B/emubridge/wine-10.0-amd64-wow64/bin
D=$B/diagnostics/V310-$(date +%Y%m%d-%H%M%S)
mkdir -p "$D"
R=$(find "$B/diagnostics" -maxdepth 2 -name readback.log | grep '/V291-' | sort | tail -1)
[ -n "$R" ] && grep -q 'PIXELS 1360x768.*PASS' "$R" || exit 2
R=$(dirname "$R")
F=$(find "$B" /usr/lib -name libLLVM.so.19.1 | head -1)
[ -n "$F" ] || exit 3
L=$B/emuvk/Lavapipe-V218
export LD_LIBRARY_PATH="$(dirname "$F"):$L:$L/extracted/usr/lib/aarch64-linux-gnu:${LD_LIBRARY_PATH:-}"
export VK_ICD_FILENAMES="$R/lvp.json" VK_DRIVER_FILES="$R/lvp.json"
cp -a "$R/prefix" "$D/prefix" || exit 4
export WINEPREFIX="$D/prefix" DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=/var/run BOX64_DYNAREC=1 PATH="$W:$PATH"
BOX=$(command -v box64) || exit 5
echo "REPORT $D"
# Obtain original redistributable DLLs via Winetricks, using the existing Wine loader.
cat >"$D/wine" <<EOF
#!/bin/sh
exec "$BOX" "$W/wine" "\$@"
EOF
cat >"$D/wineserver" <<EOF
#!/bin/sh
exec "$BOX" "$W/wineserver" "\$@"
EOF
chmod +x "$D/wine" "$D/wineserver"
export WINE="$D/wine" WINESERVER="$D/wineserver" WINEDEBUG=-all
WT=$(command -v winetricks)
if [ -z "$WT" ]; then
 WT="$D/winetricks"
 curl -fsSL https://raw.githubusercontent.com/Winetricks/winetricks/20250102/src/winetricks -o "$WT" || exit 6
 chmod +x "$WT"
fi
for dll in d3dcompiler_43 d3dx10_43 d3dx9_43; do
 echo "=== $dll ==="
 timeout -k 5 300 "$WT" -q "$dll" >"$D/$dll-install.log" 2>&1
 tail -15 "$D/$dll-install.log"
done
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d;dxgi,d3d10core,d3d11=n;d3d10,d3d10_1=n,b;d3dcompiler_43,d3dx10_43,d3dx9_43=n,b'
export DXVK_LOG_PATH="$D" WINEDEBUG=+loaddll,+winediag
cd "$G" || exit 7
timeout -k 5 180 "$BOX" "$W/wine" "$G/MK_AGP3_FINAL.exe" >"$D/game.log" 2>&1
echo "EXIT=$?"
grep -Ei 'd3dcompiler|d3dx10_43|swap chain|Buffer size|err:|page fault|native' "$D/game.log" | tail -70
timeout -k 3 12 "$BOX" "$W/wineserver" -k
