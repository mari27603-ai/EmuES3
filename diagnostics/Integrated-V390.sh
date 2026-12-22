#!/bin/sh
B=/userdata/system/emues3
W=$B/emubridge/wine-10.0-amd64-wow64/bin
R=$(ls -dt "$B"/diagnostics/V370-* | head -1)
P=$(ls -dt "$B"/diagnostics/V380-* | head -1)
G=$P/game
D=$B/diagnostics/V390-$(date +%Y%m%d-%H%M%S)
test -f "$G/MK_AGP3_FINAL.exe" || exit 1
mkdir -p "$D"
cp -a "$R/prefix" "$D/prefix" || exit 2
L=$B/emuvk/Lavapipe-V218
F=$(find "$B" /usr/lib -name libLLVM.so.19.1 | head -1)
I=$(find "$B/diagnostics" -maxdepth 2 -name lvp.json | sort | tail -1)
[ -n "$F" ] && [ -n "$I" ] || exit 3
export LD_LIBRARY_PATH="$(dirname "$F"):$L:$L/extracted/usr/lib/aarch64-linux-gnu"
export VK_ICD_FILENAMES="$I" VK_DRIVER_FILES="$I"
export WINEPREFIX="$D/prefix" DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=/var/run BOX64_DYNAREC=1 PATH="$W:$PATH"
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d;dxgi,d3d10core,d3d11=n;d3d10,d3d10_1=b;d3dcompiler_43,d3dx10_43,d3dx9_43=n'
export DXVK_LOG_PATH="$D" WINEDEBUG=+loaddll,+winediag
echo "REPORT $D"
# Isolate network for original service startup; never fall back to external network.
command -v unshare >/dev/null || { echo 'Network isolation unavailable'; exit 4; }
unshare -n sh -s "$G" "$W" "$D" <<'SH'
G=$1 W=$2 D=$3
ip link set lo up || exit 5
cd "$G" || exit 6
timeout -k 3 30 box64 "$W/wine" 'C:\windows\syswow64\regsvr32.exe' /s 'AMCUS\iauthdll.dll' >"$D/com.log" 2>&1
echo "COM=$?"
box64 "$W/wine" AMCUS/AMAuthd.exe >"$D/auth.log" 2>&1 &
sleep 8
timeout -k 5 45 box64 "$W/wine" AMCUS/AMUpdater.exe >"$D/updater.log" 2>&1
U=$?
echo "UPDATER=$U"
if [ "$U" = 0 ]; then
 timeout -k 5 120 box64 "$W/wine" MK_AGP3_FINAL.exe >"$D/game.log" 2>&1
 echo "GAME=$?"
else
 echo 'Original startup did not complete; game not launched'
fi
timeout -k 3 12 box64 "$W/wineserver" -k
SH
echo "BOOT=$?"
for f in "$D"/auth.log "$D"/updater.log "$D"/game.log; do
 [ -f "$f" ] || continue
 echo "=== $f ==="
 grep -Ei 'err:|failed|error|Buffer size|Setting display mode|page fault' "$f" | tail -30
done
