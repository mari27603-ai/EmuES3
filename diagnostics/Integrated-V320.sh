#!/bin/sh
B=/userdata/system/emues3
G=/userdata/roms/emues3/games
W=$B/emubridge/wine-10.0-amd64-wow64/bin
R=$(ls -dt "$B"/diagnostics/V310-* | head -1)
D=$B/diagnostics/V320-$(date +%Y%m%d-%H%M%S)
mkdir -p "$D/cabs" "$D/dlls"
echo "REPORT $D"
[ -d "$R/prefix" ] || exit 1
CAB=$(command -v cabextract)
[ -n "$CAB" ] || { echo 'BLOCKER: cabextract missing'; exit 2; }
EXE=$(find "$B" /userdata/system/.cache /userdata/system/cache -iname directx_Jun2010_redist.exe 2>/dev/null | head -1)
if [ -z "$EXE" ]; then
 EXE="$D/directx_Jun2010_redist.exe"
 curl -fL --retry 2 --max-time 300 'https://download.microsoft.com/download/8/4/A/84A35BF1-DAFE-4AE8-82AF-AD2AE20B6B14/directx_Jun2010_redist.exe' -o "$EXE" || exit 3
fi
"$CAB" -q -d "$D/cabs" "$EXE" || exit 4
for N in d3dcompiler_43 d3dx10_43 d3dx9_43; do
 C=$(find "$D/cabs" -iname "*${N}*x86.cab" | head -1)
 [ -n "$C" ] || { echo "Missing CAB $N"; exit 5; }
 "$CAB" -q -d "$D/dlls" "$C" || exit 6
 F=$(find "$D/dlls" -iname "$N.dll" | head -1)
 [ -n "$F" ] || exit 7
 cp "$F" "$R/prefix/drive_c/windows/syswow64/$N.dll" || exit 8
 echo "Installed $N"
done
L=$B/emuvk/Lavapipe-V218
F=$(find "$B" /usr/lib -name libLLVM.so.19.1 | head -1)
I=$(find "$B/diagnostics" -maxdepth 2 -name lvp.json | sort | tail -1)
[ -n "$F" ] && [ -n "$I" ] || exit 9
export LD_LIBRARY_PATH="$(dirname "$F"):$L:$L/extracted/usr/lib/aarch64-linux-gnu:${LD_LIBRARY_PATH:-}"
export VK_ICD_FILENAMES="$I" VK_DRIVER_FILES="$I"
export WINEPREFIX="$R/prefix" DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=/var/run BOX64_DYNAREC=1 PATH="$W:$PATH"
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d;dxgi,d3d10core,d3d11=n;d3d10,d3d10_1=n,b;d3dcompiler_43,d3dx10_43,d3dx9_43=n'
export DXVK_LOG_PATH="$D" WINEDEBUG=+loaddll,+winediag
BOX=$(command -v box64) || exit 10
cd "$G" || exit 11
timeout -k 5 180 "$BOX" "$W/wine" "$G/MK_AGP3_FINAL.exe" >"$D/game.log" 2>&1
echo "EXIT=$?"
grep -Ei 'd3dcompiler|d3dx10_43|d3dx9_43|Buffer size|err:|page fault' "$D/game.log" | tail -70
timeout -k 3 12 "$BOX" "$W/wineserver" -k
