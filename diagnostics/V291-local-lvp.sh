#!/bin/sh
B=/userdata/system/emues3
L=$B/emuvk/Lavapipe-V218
W=$B/emubridge/wine-10.0-amd64-wow64/bin
D=$B/diagnostics/V291-$(date +%Y%m%d-%H%M%S)
mkdir -p "$D"
BOX=$(command -v box64) || exit 1
P=$(find "$B/diagnostics" -maxdepth 2 -type d -name prefix-1.10.3 | sort | tail -1)
[ -f "$P/drive_c/windows/syswow64/kernel32.dll" ] || exit 2
echo "REPORT $D"
export LD_LIBRARY_PATH="$L:$L/extracted/usr/lib/aarch64-linux-gnu:${LD_LIBRARY_PATH:-}"
ldd "$L/libvulkan_lvp.so" 2>&1 | tee "$D/deps.log"
python3 - "$L" "$D" <<'PY'
import json,sys,pathlib
l,d=map(pathlib.Path,sys.argv[1:])
j=json.loads((l/'lvp_icd.json').read_text())
j['ICD']['library_path']=str(l/'libvulkan_lvp.so')
(d/'lvp.json').write_text(json.dumps(j))
PY
export VK_ICD_FILENAMES="$D/lvp.json" VK_DRIVER_FILES="$D/lvp.json"
timeout 25 vulkaninfo --summary >"$D/vulkan.log" 2>&1
cat "$D/vulkan.log" | tail -45
grep -qi 'deviceName.*llvmpipe' "$D/vulkan.log" || { echo 'SOFTWARE ICD NOT VALIDATED'; exit 4; }
cp -a "$P" "$D/prefix" || exit 3
export WINEPREFIX="$D/prefix" DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=/var/run BOX64_DYNAREC=1 PATH="$W:$PATH"
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d;dxgi,d3d10core,d3d11=n;d3d10,d3d10_1=n,b'
export DXVK_LOG_PATH="$D" WINEDEBUG=+winediag
timeout -k 5 90 "$BOX" "$W/wine" "$B/diagnostics/V255/V255-readback.exe" >"$D/readback.log" 2>&1
echo "EXIT=$?"
tail -80 "$D/readback.log"
timeout -k 3 12 "$BOX" "$W/wineserver" -k
