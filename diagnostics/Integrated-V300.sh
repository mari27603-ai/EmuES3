#!/bin/sh
B=/userdata/system/emues3
G=/userdata/roms/emues3/games
W=$B/emubridge/wine-10.0-amd64-wow64/bin
D=$B/diagnostics/Integrated-$(date +%Y%m%d-%H%M%S)
mkdir -p "$D"
echo "REPORT $D"
curl -fsSL https://raw.githubusercontent.com/mari27603-ai/EmuES3/73fcd5819c812ef7c2e28b7be6c167971ccfbd11/diagnostics/V292-llvm.sh -o "$D/reference.sh" || exit 1
sh "$D/reference.sh" >"$D/reference.log" 2>&1
tail -70 "$D/reference.log"
R=$(sed -n 's/^REPORT //p' "$D/reference.log" | grep '/V291-' | tail -1)
F=$(sed -n 's/^LLVM //p' "$D/reference.log" | tail -1)
[ -n "$R" ] && [ -f "$R/readback.log" ] || { echo 'BLOCKER: software Vulkan reference unavailable'; exit 2; }
grep -Ei 'BEGIN|END|PIXELS|PASS|FAIL' "$R/readback.log"
grep -Eiq 'PIXELS.*PASS|PASS.*PIXELS' "$R/readback.log" || { echo 'BLOCKER: readback not confirmed; inspect reference log'; exit 3; }
L=$B/emuvk/Lavapipe-V218
export LD_LIBRARY_PATH="$(dirname "$F"):$L:$L/extracted/usr/lib/aarch64-linux-gnu:${LD_LIBRARY_PATH:-}"
export VK_ICD_FILENAMES="$R/lvp.json" VK_DRIVER_FILES="$R/lvp.json"
export WINEPREFIX="$R/prefix" DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=/var/run BOX64_DYNAREC=1 PATH="$W:$PATH"
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d;dxgi,d3d10core,d3d11=n;d3d10,d3d10_1=n,b'
export DXVK_LOG_PATH="$D" WINEDEBUG=+winediag
BOX=$(command -v box64) || exit 4
cd "$G" || exit 5
echo '=== GAME REFERENCE: software Vulkan, observe screen ==='
timeout -k 5 120 "$BOX" "$W/wine" "$G/MK_AGP3_FINAL.exe" >"$D/game.log" 2>&1
echo "EXIT=$?"
tail -70 "$D/game.log"
timeout -k 3 12 "$BOX" "$W/wineserver" -k
echo 'Visual confirmation required; software rendering is not a hardware performance solution.'
