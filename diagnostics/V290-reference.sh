#!/bin/sh
B=/userdata/system/emues3
W=$B/emubridge/wine-10.0-amd64-wow64/bin
D=$B/diagnostics/V290-$(date +%Y%m%d-%H%M%S)
mkdir -p "$D"
BOX=$(command -v box64) || exit 1
P=$(find "$B/diagnostics" -maxdepth 2 -type d -name prefix-1.10.3 | sort | tail -1)
[ -f "$P/drive_c/windows/syswow64/kernel32.dll" ] || exit 2
cp -a "$P" "$D/prefix" || exit 3
export WINEPREFIX="$D/prefix" DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=/var/run BOX64_DYNAREC=1 PATH="$W:$PATH"
echo "REPORT $D"
echo '=== Software Vulkan ICD inventory ==='
find /usr/share/vulkan /etc/vulkan /usr/lib /userdata/system/emues3 -iname '*lvp*' -o -iname '*lavapipe*' 2>/dev/null | head -60
ICD=$(find /usr/share/vulkan /etc/vulkan -iname '*lvp*.json' 2>/dev/null | head -1)
if [ -z "$ICD" ]; then echo 'NO SYSTEM LAVAPIPE ICD'; exit 0; fi
export VK_ICD_FILENAMES="$ICD" VK_DRIVER_FILES="$ICD"
timeout 20 vulkaninfo --summary >"$D/vulkan.log" 2>&1
cat "$D/vulkan.log" | tail -30
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d;dxgi,d3d10core,d3d11=n;d3d10,d3d10_1=n,b'
export DXVK_LOG_PATH="$D" WINEDEBUG=+winediag
timeout -k 5 90 "$BOX" "$W/wine" "$B/diagnostics/V255/V255-readback.exe" >"$D/readback.log" 2>&1
echo "EXIT=$?"
tail -80 "$D/readback.log"
timeout -k 3 12 "$BOX" "$W/wineserver" -k
