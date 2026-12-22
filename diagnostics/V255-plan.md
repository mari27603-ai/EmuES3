# V255 — staged Direct3D readback

V251 native GL: E_FAIL. V252 Zink: DXGI_ERROR_UNSUPPORTED. V253 Lavapipe: device creation succeeds at FL10_0; readback not validated. V254 hardware Vulkan: requested feature level unsupported.

Next probe: use existing software profile, with individual flushed markers before and after device creation, texture creation, RTV creation, clear, CopyResource, Flush, Map and Unmap. Start with a 16x16 BGRA8 texture, then 1360x768. Verify pixel values and row pitch. Use matching staging texture with CPU read access and no bind flags. Separate GPU completion from Map with an event query and bounded polling. Do not change HDMI mode for offscreen tests. For game validation retain 1360x768@60. Do not claim success until pixels are verified.
