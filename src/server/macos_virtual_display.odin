#+build darwin
package server

import "base:intrinsics"
import "core:c"
import "core:fmt"
import "core:sync"
import "core:sys/posix"
import "core:time"
import objc "core:sys/darwin/ObjectiveC"

// Optional headless macOS 4K HiDPI virtual display backed by CoreGraphics CGVirtualDisplay.
// Keeps a persistent Retina display online (e.g. 3840x2160 backing / 1920x1080 logical @ 60Hz)
// even on headless Macs or after Apple Screen Sharing disconnects.

@(private, objc_class = "CGVirtualDisplay")
Mac_CGVirtualDisplay :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "CGVirtualDisplayDescriptor")
Mac_CGVirtualDisplayDescriptor :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "CGVirtualDisplaySettings")
Mac_CGVirtualDisplaySettings :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "CGVirtualDisplayMode")
Mac_CGVirtualDisplayMode :: struct { using _: intrinsics.objc_object }

@(private)
CGDisplayConfigRef :: rawptr
@(private)
CGError :: i32
@(private)
kCGConfigureForAppOnly :: u32(0)
@(private)
kCGNullDirectDisplay :: CGDirectDisplayID(0)

@(private)
ORDP_VDISP_VENDOR_ID       :: u32(0x1337)
@(private)
ORDP_VDISP_PRODUCT_ID      :: u32(0x4B01)
@(private)
APPLE_SCREENSHARE_VENDOR   :: u32(0x6161706c) // 'aapl'
@(private)
APPLE_SCREENSHARE_SERIAL   :: u32(0x6d767300) // 'mvs\0'

foreign import CoreGraphics_VDisp "system:CoreGraphics.framework"

@(default_calling_convention = "c")
foreign CoreGraphics_VDisp {
	CGGetOnlineDisplayList :: proc(maxDisplays: u32, onlineDisplays: [^]CGDirectDisplayID, displayCount: ^u32) -> CGError ---
	CGGetActiveDisplayList :: proc(maxDisplays: u32, activeDisplays: [^]CGDirectDisplayID, displayCount: ^u32) -> CGError ---
	CGDisplayVendorNumber :: proc(display: CGDirectDisplayID) -> u32 ---
	CGDisplayModelNumber :: proc(display: CGDirectDisplayID) -> u32 ---
	CGDisplaySerialNumber :: proc(display: CGDirectDisplayID) -> u32 ---
	CGBeginDisplayConfiguration :: proc(config: ^CGDisplayConfigRef) -> CGError ---
	CGConfigureDisplayOrigin :: proc(config: CGDisplayConfigRef, display: CGDirectDisplayID, x, y: i32) -> CGError ---
	CGConfigureDisplayMirrorOfDisplay :: proc(config: CGDisplayConfigRef, display: CGDirectDisplayID, master: CGDirectDisplayID) -> CGError ---
	CGCompleteDisplayConfiguration :: proc(config: CGDisplayConfigRef, option: u32) -> CGError ---
	CGCancelDisplayConfiguration :: proc(config: CGDisplayConfigRef) -> CGError ---
}

@(private)
is_apple_screenshare_display :: proc(did: CGDirectDisplayID) -> bool {
	return CGDisplayVendorNumber(did) == APPLE_SCREENSHARE_VENDOR &&
	       CGDisplaySerialNumber(did) == APPLE_SCREENSHARE_SERIAL
}

// Mirror any other online displays (except Apple Screen Sharing's own virtual screen, which
// blacks out if forced into mirror-slave mode) onto the virtual 4K HiDPI display so macOS
// exposes a single unified desktop at (0,0).
macos_virtual_display_mirror_others :: proc(vdisp_id: CGDirectDisplayID) -> (mirrored: int) {
	if vdisp_id == 0 {
		return 0
	}
	online: [16]CGDirectDisplayID
	count: u32 = 0
	if CGGetOnlineDisplayList(len(online), &online[0], &count) != 0 || count <= 1 {
		return 0
	}

	cfg: CGDisplayConfigRef = nil
	if CGBeginDisplayConfiguration(&cfg) != 0 || cfg == nil {
		return 0
	}
	_ = CGConfigureDisplayOrigin(cfg, vdisp_id, 0, 0)
	for i in 0 ..< int(count) {
		other := online[i]
		if other == 0 || other == vdisp_id || is_apple_screenshare_display(other) {
			continue
		}
		if CGConfigureDisplayMirrorOfDisplay(cfg, other, vdisp_id) == 0 {
			mirrored += 1
		}
	}
	if mirrored == 0 {
		_ = CGCancelDisplayConfiguration(cfg)
		return 0
	}
	if CGCompleteDisplayConfiguration(cfg, kCGConfigureForAppOnly) != 0 {
		_ = CGCancelDisplayConfiguration(cfg)
		return 0
	}
	return mirrored
}

@(private)
macos_virtual_display_unmirror_all :: proc(vdisp_id: CGDirectDisplayID) {
	online: [16]CGDirectDisplayID
	count: u32 = 0
	if CGGetOnlineDisplayList(len(online), &online[0], &count) != 0 || count == 0 {
		return
	}
	cfg: CGDisplayConfigRef = nil
	if CGBeginDisplayConfiguration(&cfg) != 0 || cfg == nil {
		return
	}
	for i in 0 ..< int(count) {
		if online[i] != 0 && online[i] != vdisp_id {
			_ = CGConfigureDisplayMirrorOfDisplay(cfg, online[i], kCGNullDirectDisplay)
		}
	}
	_ = CGCompleteDisplayConfiguration(cfg, kCGConfigureForAppOnly)
}

// Keep the virtual display as the single active display if macOS brings a non-Screen-Sharing fallback display online.
macos_virtual_display_ensure_unified :: proc() {
	vdid := macos_virtual_display_active_id()
	if vdid == 0 {
		return
	}
	active: [16]CGDirectDisplayID
	count: u32 = 0
	if CGGetActiveDisplayList(len(active), &active[0], &count) == 0 && count > 1 {
		_ = macos_virtual_display_mirror_others(vdid)
	}
}

@(private)
g_mac_vdisp_armed:    bool = false
@(private)
g_mac_vdisp_target_w: int = 3840
@(private)
g_mac_vdisp_target_h: int = 2160
@(private)
g_mac_vdisp_inst:     MacOS_Virtual_Display

@(private)
macos_has_active_display_at_least :: proc(min_w, min_h: int) -> (ok: bool, found_w, found_h: int) {
	active: [16]CGDirectDisplayID
	count: u32 = 0
	if CGGetActiveDisplayList(len(active), &active[0], &count) != 0 {
		return false, 0, 0
	}
	for i in 0 ..< int(count) {
		did := active[i]
		if did == 0 {
			continue
		}
		if mode := CGDisplayCopyDisplayMode(did); mode != nil {
			mw := int(CGDisplayModeGetPixelWidth(mode))
			mh := int(CGDisplayModeGetPixelHeight(mode))
			CGDisplayModeRelease(mode)
			if mw >= min_w && mh >= min_h {
				return true, mw, mh
			}
		}
	}
	return false, 0, 0
}

// Arm --virtual-display at ordpd startup: if a 4K/HiDPI display is already active (e.g.
// Apple Screen Sharing or a physical 4K monitor), avoid disrupting it and only activate
// the virtual display on demand if macOS later falls back to a headless/low-res display.
macos_virtual_display_arm :: proc(req_backing_w := 3840, req_backing_h := 2160) {
	bw := clamp(req_backing_w if req_backing_w >= 1280 else 3840, 1280, MACOS_MAX_CAPTURE_W) & ~int(1)
	bh := clamp(req_backing_h if req_backing_h >= 720 else 2160, 720, MACOS_MAX_CAPTURE_H) & ~int(1)
	sync.mutex_lock(&g_mac_vdisp_mu)
	g_mac_vdisp_armed = true
	g_mac_vdisp_target_w = bw
	g_mac_vdisp_target_h = bh
	sync.mutex_unlock(&g_mac_vdisp_mu)

	if has_hi, fw, fh := macos_has_active_display_at_least(bw, bh); has_hi {
		fmt.printf("[ordpd] macOS display already %dx%d; virtual %dx%d HiDPI display armed for headless fallback\n",
			fw, fh, bw, bh)
		return
	}
	_ = macos_virtual_display_ensure_active()
}

// True if --virtual-display is armed, not yet active, and the current display is below target backing size.
macos_virtual_display_needs_activation :: proc(cur_bw, cur_bh: int) -> bool {
	sync.mutex_lock(&g_mac_vdisp_mu)
	defer sync.mutex_unlock(&g_mac_vdisp_mu)
	if !g_mac_vdisp_armed || g_mac_vdisp_inst.active {
		return false
	}
	return cur_bw < g_mac_vdisp_target_w || cur_bh < g_mac_vdisp_target_h
}

// Activate the armed virtual HiDPI display if no active display currently meets the target resolution
// (or unconditionally when force=true after ScreenCaptureKit already observed a low-res fallback display).
macos_virtual_display_ensure_active :: proc(force := false) -> bool {
	sync.mutex_lock(&g_mac_vdisp_mu)
	armed := g_mac_vdisp_armed
	already := g_mac_vdisp_inst.active
	tw := g_mac_vdisp_target_w
	th := g_mac_vdisp_target_h
	sync.mutex_unlock(&g_mac_vdisp_mu)

	if !armed {
		return false
	}
	if already {
		return true
	}
	if !force {
		if has_hi, _, _ := macos_has_active_display_at_least(tw, th); has_hi {
			return false
		}
	}
	return macos_virtual_display_create(&g_mac_vdisp_inst, tw, th)
}

macos_virtual_display_shutdown :: proc() {
	sync.mutex_lock(&g_mac_vdisp_mu)
	g_mac_vdisp_armed = false
	sync.mutex_unlock(&g_mac_vdisp_mu)
	macos_virtual_display_destroy(&g_mac_vdisp_inst)
}

MacOS_Virtual_Display :: struct {
	display:    ^Mac_CGVirtualDisplay,
	queue:      dispatch_queue_t,
	display_id: CGDirectDisplayID,
	backing_w:  int,
	backing_h:  int,
	logical_w:  int,
	logical_h:  int,
	active:     bool,
}

@(private)
g_mac_vdisp_mu: sync.Mutex
@(private)
g_mac_vdisp_id: CGDirectDisplayID = 0

macos_virtual_display_active_id :: proc() -> CGDirectDisplayID {
	sync.mutex_lock(&g_mac_vdisp_mu)
	defer sync.mutex_unlock(&g_mac_vdisp_mu)
	return g_mac_vdisp_id
}

macos_virtual_display_target_backing :: proc() -> (w, h: int, active: bool) {
	sync.mutex_lock(&g_mac_vdisp_mu)
	defer sync.mutex_unlock(&g_mac_vdisp_mu)
	if g_mac_vdisp_id == 0 {
		return 0, 0, false
	}
	return g_mac_vdisp_target_w, g_mac_vdisp_target_h, true
}

// Create a persistent HiDPI virtual display (default 3840x2160 backing / 1920x1080 logical @ 60Hz).
macos_virtual_display_create :: proc(vd: ^MacOS_Virtual_Display, req_backing_w := 3840, req_backing_h := 2160) -> bool {
	if vd == nil {
		return false
	}
	vd^ = {}

	if objc.objc_lookUpClass("CGVirtualDisplay") == nil ||
	   objc.objc_lookUpClass("CGVirtualDisplayDescriptor") == nil ||
	   objc.objc_lookUpClass("CGVirtualDisplaySettings") == nil ||
	   objc.objc_lookUpClass("CGVirtualDisplayMode") == nil {
		fmt.eprintln("[ordpd] CGVirtualDisplay API is unavailable on this macOS version")
		return false
	}

	pool := objc_autoreleasePoolPush()
	defer objc_autoreleasePoolPop(pool)

	bw := clamp(req_backing_w if req_backing_w >= 1280 else 3840, 1280, MACOS_MAX_CAPTURE_W) & ~int(1)
	bh := clamp(req_backing_h if req_backing_h >= 720 else 2160, 720, MACOS_MAX_CAPTURE_H) & ~int(1)
	lw := max((bw / 2) & ~int(1), 640)
	lh := max((bh / 2) & ~int(1), 400)

	q := dispatch_queue_create("org.ordp.virtual_display", nil)

	desc_alloc := intrinsics.objc_send(^Mac_CGVirtualDisplayDescriptor, Mac_CGVirtualDisplayDescriptor, "alloc")
	desc := intrinsics.objc_send(^Mac_CGVirtualDisplayDescriptor, desc_alloc, "init")
	if desc == nil {
		if q != nil {
			dispatch_release(q)
		}
		return false
	}
	defer intrinsics.objc_send(nil, desc, "release")

	intrinsics.objc_send(nil, desc, "setName:", mac_ns_str("ORDP Virtual 4K HiDPI"))
	intrinsics.objc_send(nil, desc, "setMaxPixelsWide:", u32(bw))
	intrinsics.objc_send(nil, desc, "setMaxPixelsHigh:", u32(bh))
	// Physical size ~27" 16:9 display (in mm) so macOS computes natural HiDPI scaling.
	intrinsics.objc_send(nil, desc, "setSizeInMillimeters:", CGSize{width = 600.0, height = 340.0})
	intrinsics.objc_send(nil, desc, "setVendorID:", ORDP_VDISP_VENDOR_ID)
	intrinsics.objc_send(nil, desc, "setProductID:", ORDP_VDISP_PRODUCT_ID)
	intrinsics.objc_send(nil, desc, "setSerialNum:", u32(posix.getpid()))
	// Standard sRGB / Rec.709 primaries and D65 white point.
	intrinsics.objc_send(nil, desc, "setRedPrimary:", CGPoint{x = 0.6400, y = 0.3300})
	intrinsics.objc_send(nil, desc, "setGreenPrimary:", CGPoint{x = 0.3000, y = 0.6000})
	intrinsics.objc_send(nil, desc, "setBluePrimary:", CGPoint{x = 0.1500, y = 0.0600})
	intrinsics.objc_send(nil, desc, "setWhitePoint:", CGPoint{x = 0.3127, y = 0.3290})
	if q != nil {
		intrinsics.objc_send(nil, desc, "setQueue:", q)
	}

	disp_alloc := intrinsics.objc_send(^Mac_CGVirtualDisplay, Mac_CGVirtualDisplay, "alloc")
	disp := intrinsics.objc_send(^Mac_CGVirtualDisplay, disp_alloc, "initWithDescriptor:", desc)
	if disp == nil {
		if q != nil {
			dispatch_release(q)
		}
		fmt.eprintln("[ordpd] failed to create macOS CGVirtualDisplay")
		return false
	}

	// Build HiDPI 2x mode (first = default) plus 1x native mode.
	m0_alloc := intrinsics.objc_send(^Mac_CGVirtualDisplayMode, Mac_CGVirtualDisplayMode, "alloc")
	m0 := intrinsics.objc_send(^Mac_CGVirtualDisplayMode, m0_alloc, "initWithWidth:height:refreshRate:", u32(lw), u32(lh), f64(60.0))
	m1_alloc := intrinsics.objc_send(^Mac_CGVirtualDisplayMode, Mac_CGVirtualDisplayMode, "alloc")
	m1 := intrinsics.objc_send(^Mac_CGVirtualDisplayMode, m1_alloc, "initWithWidth:height:refreshRate:", u32(bw), u32(bh), f64(60.0))
	defer {
		if m0 != nil { intrinsics.objc_send(nil, m0, "release") }
		if m1 != nil { intrinsics.objc_send(nil, m1, "release") }
	}
	if m0 == nil {
		intrinsics.objc_send(nil, disp, "release")
		if q != nil {
			dispatch_release(q)
		}
		return false
	}

	mode_ptrs: [2]^Mac_CGVirtualDisplayMode
	mode_count := 1
	mode_ptrs[0] = m0
	if m1 != nil && (bw != lw || bh != lh) {
		mode_ptrs[1] = m1
		mode_count = 2
	}
	modes_arr := intrinsics.objc_send(^Mac_NSArray, Mac_NSArray, "arrayWithObjects:count:", &mode_ptrs[0], c.ulong(mode_count))

	set_alloc := intrinsics.objc_send(^Mac_CGVirtualDisplaySettings, Mac_CGVirtualDisplaySettings, "alloc")
	settings := intrinsics.objc_send(^Mac_CGVirtualDisplaySettings, set_alloc, "init")
	if settings == nil {
		intrinsics.objc_send(nil, disp, "release")
		if q != nil {
			dispatch_release(q)
		}
		return false
	}
	defer intrinsics.objc_send(nil, settings, "release")

	intrinsics.objc_send(nil, settings, "setHiDPI:", u32(1))
	intrinsics.objc_send(nil, settings, "setModes:", modes_arr)

	applied := intrinsics.objc_send(u8, disp, "applySettings:", settings)
	did := intrinsics.objc_send(CGDirectDisplayID, disp, "displayID")
	if applied == 0 || did == 0 {
		intrinsics.objc_send(nil, disp, "release")
		if q != nil {
			dispatch_release(q)
		}
		fmt.eprintln("[ordpd] CGVirtualDisplay applySettings failed")
		return false
	}

	// Wait briefly for WindowServer to bring the virtual display online and expose its mode.
	actual_bw := bw
	actual_bh := bh
	actual_lw := lw
	actual_lh := lh
	for _ in 0 ..< 25 {
		if mode := CGDisplayCopyDisplayMode(did); mode != nil {
			mw := int(CGDisplayModeGetPixelWidth(mode))
			mh := int(CGDisplayModeGetPixelHeight(mode))
			CGDisplayModeRelease(mode)
			if mw >= 200 && mh >= 200 {
				actual_bw = mw
				actual_bh = mh
				b := CGDisplayBounds(did)
				if b.size.width >= 200 && b.size.height >= 200 {
					actual_lw = int(b.size.width)
					actual_lh = int(b.size.height)
				}
				break
			}
		}
		time.sleep(40 * time.Millisecond)
	}

	// Give WindowServer a moment to finish settling display list before mirroring fallback displays.
	time.sleep(150 * time.Millisecond)
	mirrored := macos_virtual_display_mirror_others(did)
	if mirrored > 0 {
		// Brief settle time so WindowServer updates display bounds/modes after mirroring.
		time.sleep(100 * time.Millisecond)
		if mode := CGDisplayCopyDisplayMode(did); mode != nil {
			mw := int(CGDisplayModeGetPixelWidth(mode))
			mh := int(CGDisplayModeGetPixelHeight(mode))
			CGDisplayModeRelease(mode)
			if mw >= 200 && mh >= 200 {
				actual_bw = mw
				actual_bh = mh
			}
		}
		b := CGDisplayBounds(did)
		if b.size.width >= 200 && b.size.height >= 200 {
			actual_lw = int(b.size.width)
			actual_lh = int(b.size.height)
		}
	}

	vd.display = disp
	vd.queue = q
	vd.display_id = did
	vd.backing_w = actual_bw
	vd.backing_h = actual_bh
	vd.logical_w = actual_lw
	vd.logical_h = actual_lh
	vd.active = true

	sync.mutex_lock(&g_mac_vdisp_mu)
	g_mac_vdisp_id = did
	sync.mutex_unlock(&g_mac_vdisp_mu)

	fmt.printf("[ordpd] macOS virtual HiDPI display active (id=%d, backing %dx%d, logical %dx%d, mirrored=%d)\n",
		did, actual_bw, actual_bh, actual_lw, actual_lh, mirrored)
	return true
}

macos_virtual_display_destroy :: proc(vd: ^MacOS_Virtual_Display) {
	if vd == nil || !vd.active {
		return
	}
	did := vd.display_id
	sync.mutex_lock(&g_mac_vdisp_mu)
	if g_mac_vdisp_id == did {
		g_mac_vdisp_id = 0
	}
	sync.mutex_unlock(&g_mac_vdisp_mu)

	macos_virtual_display_unmirror_all(did)

	if vd.display != nil {
		intrinsics.objc_send(nil, vd.display, "release")
		vd.display = nil
	}
	if vd.queue != nil {
		dispatch_release(vd.queue)
		vd.queue = nil
	}
	vd.active = false
	vd.display_id = 0
}
