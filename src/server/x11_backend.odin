#+build linux, freebsd
package server

import "core:c"
import "core:dynlib"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "../pdu"

// Runtime-loaded X11 client backend for ordpd (Linux & FreeBSD).
// Uses dlopen on libX11, libXext (MIT-SHM), libXdamage, libXtst (XTest), and libXrandr
// so ordpd compiles without requiring X11 development headers.

@(private)
XDisplay :: struct {}
@(private)
XVisual :: struct {}
@(private)
XID :: c.ulong
@(private)
XWindow :: XID
@(private)
XDrawable :: XID
@(private)
XDamage :: XID
@(private)
XKeySym :: c.ulong
@(private)
XTime :: c.ulong
@(private)
RROutput :: XID
@(private)
RRCrtc :: XID
@(private)
RRMode :: XID

@(private)
X_ZPixmap :: c.int(2)
@(private)
X_AllPlanes :: c.ulong(~u64(0))
@(private)
X_CurrentTime :: XTime(0)
@(private)
X_DamageReportNonEmpty :: c.int(3)
@(private)
RR_Rotate_0 :: u16(1)

// Exact LP64 XImage ABI (verified 136 bytes on Linux & FreeBSD).
@(private)
XImage :: struct {
	width:            c.int,
	height:           c.int,
	xoffset:          c.int,
	format:           c.int,
	data:             [^]u8,
	byte_order:       c.int,
	bitmap_unit:      c.int,
	bitmap_bit_order: c.int,
	bitmap_pad:       c.int,
	depth:            c.int,
	bytes_per_line:   c.int,
	bits_per_pixel:   c.int,
	red_mask:         c.ulong,
	green_mask:       c.ulong,
	blue_mask:        c.ulong,
	obdata:           rawptr,
	f:                [6]rawptr,
}

@(private)
XShmSegmentInfo :: struct {
	shmseg:    XID,
	shmid:     c.int,
	shmaddr:   [^]u8,
	read_only: c.int,
}

@(private)
XEvent_Buf :: struct {
	type: c.int,
	pad:  [188]u8, // Total 192 bytes (24 * sizeof(long))
}

@(private)
XError_Event :: struct {
	type:         c.int,
	display:      ^XDisplay,
	resourceid:   XID,
	serial:       c.ulong,
	error_code:   u8,
	request_code: u8,
	minor_code:   u8,
}

@(private)
XRRModeInfo :: struct {
	id:           RRMode,
	width:        c.uint,
	height:       c.uint,
	dot_clock:    c.ulong,
	h_sync_start: c.uint,
	h_sync_end:   c.uint,
	h_total:      c.uint,
	h_skew:       c.uint,
	v_sync_start: c.uint,
	v_sync_end:   c.uint,
	v_total:      c.uint,
	name:         cstring,
	name_length:  c.uint,
	mode_flags:   c.ulong,
}

@(private)
XRRScreenResources :: struct {
	timestamp:        XTime,
	config_timestamp: XTime,
	ncrtc:            c.int,
	crtcs:            [^]RRCrtc,
	noutput:          c.int,
	outputs:          [^]RROutput,
	nmode:            c.int,
	modes:            [^]XRRModeInfo,
}

@(private)
XRROutputInfo :: struct {
	timestamp:      XTime,
	crtc:           RRCrtc,
	name:           cstring,
	name_len:       c.int,
	mm_width:       c.ulong,
	mm_height:      c.ulong,
	connection:     u16, // 0 = Connected, 1 = Disconnected, 2 = Unknown
	subpixel_order: u16,
	ncrtc:          c.int,
	crtcs:          [^]RRCrtc,
	nclone:         c.int,
	clones:         [^]RROutput,
	nmode:          c.int,
	npreferred:     c.int,
	modes:          [^]RRMode,
}

@(private)
XRRCrtcInfo :: struct {
	timestamp: XTime,
	x:         c.int,
	y:         c.int,
	width:     c.uint,
	height:    c.uint,
	mode:      RRMode,
	rotation:  u16,
	noutput:   c.int,
	outputs:   [^]RROutput,
	rotations: u16,
	npossible: c.int,
	possible:  [^]RROutput,
}

@(private)
X11_API :: struct {
	loaded:        bool,
	available:     bool,
	has_shm:       bool,
	has_damage:    bool,
	has_xtest:     bool,
	has_randr:     bool,

	// libX11
	XInitThreads:       proc "c" () -> c.int,
	XSetErrorHandler:   proc "c" (handler: proc "c" (dpy: ^XDisplay, ev: ^XError_Event) -> c.int) -> rawptr,
	XOpenDisplay:       proc "c" (display_name: cstring) -> ^XDisplay,
	XCloseDisplay:      proc "c" (dpy: ^XDisplay) -> c.int,
	XDefaultScreen:     proc "c" (dpy: ^XDisplay) -> c.int,
	XRootWindow:        proc "c" (dpy: ^XDisplay, screen: c.int) -> XWindow,
	XDisplayWidth:      proc "c" (dpy: ^XDisplay, screen: c.int) -> c.int,
	XDisplayHeight:     proc "c" (dpy: ^XDisplay, screen: c.int) -> c.int,
	XDefaultVisual:     proc "c" (dpy: ^XDisplay, screen: c.int) -> ^XVisual,
	XDefaultDepth:      proc "c" (dpy: ^XDisplay, screen: c.int) -> c.int,
	XConnectionNumber:  proc "c" (dpy: ^XDisplay) -> c.int,
	XGetImage:          proc "c" (dpy: ^XDisplay, d: XDrawable, x, y: c.int, w, h: c.uint, plane_mask: c.ulong, format: c.int) -> ^XImage,
	XDestroyImage:      proc "c" (img: ^XImage) -> c.int,
	XSync:              proc "c" (dpy: ^XDisplay, discard: c.int) -> c.int,
	XFlush:             proc "c" (dpy: ^XDisplay) -> c.int,
	XPending:           proc "c" (dpy: ^XDisplay) -> c.int,
	XNextEvent:         proc "c" (dpy: ^XDisplay, ev: ^XEvent_Buf) -> c.int,
	XKeysymToKeycode:   proc "c" (dpy: ^XDisplay, keysym: XKeySym) -> u8,

	// libXext (MIT-SHM)
	XShmQueryExtension: proc "c" (dpy: ^XDisplay) -> c.int,
	XShmCreateImage:    proc "c" (dpy: ^XDisplay, vis: ^XVisual, depth: c.uint, format: c.int, data: rawptr, shminfo: ^XShmSegmentInfo, w, h: c.uint) -> ^XImage,
	XShmAttach:         proc "c" (dpy: ^XDisplay, shminfo: ^XShmSegmentInfo) -> c.int,
	XShmDetach:         proc "c" (dpy: ^XDisplay, shminfo: ^XShmSegmentInfo) -> c.int,
	XShmGetImage:       proc "c" (dpy: ^XDisplay, d: XDrawable, img: ^XImage, x, y: c.int, plane_mask: c.ulong) -> c.int,

	// libXdamage
	XDamageQueryExtension: proc "c" (dpy: ^XDisplay, ev_base, err_base: ^c.int) -> c.int,
	XDamageCreate:         proc "c" (dpy: ^XDisplay, d: XDrawable, level: c.int) -> XDamage,
	XDamageDestroy:        proc "c" (dpy: ^XDisplay, damage: XDamage),
	XDamageSubtract:       proc "c" (dpy: ^XDisplay, damage: XDamage, repair, parts: XID),

	// libXtst (XTest)
	XTestQueryExtension:  proc "c" (dpy: ^XDisplay, ev_base, err_base, major, minor: ^c.int) -> c.int,
	XTestFakeMotionEvent: proc "c" (dpy: ^XDisplay, screen: c.int, x, y: c.int, delay: c.ulong) -> c.int,
	XTestFakeButtonEvent: proc "c" (dpy: ^XDisplay, button: c.uint, is_press: c.int, delay: c.ulong) -> c.int,
	XTestFakeKeyEvent:    proc "c" (dpy: ^XDisplay, keycode: c.uint, is_press: c.int, delay: c.ulong) -> c.int,

	// libXrandr
	XRRQueryExtension:          proc "c" (dpy: ^XDisplay, ev_base, err_base: ^c.int) -> c.int,
	XRRGetScreenResourcesCurrent: proc "c" (dpy: ^XDisplay, win: XWindow) -> ^XRRScreenResources,
	XRRFreeScreenResources:     proc "c" (res: ^XRRScreenResources),
	XRRGetOutputInfo:           proc "c" (dpy: ^XDisplay, res: ^XRRScreenResources, output: RROutput) -> ^XRROutputInfo,
	XRRFreeOutputInfo:          proc "c" (info: ^XRROutputInfo),
	XRRGetCrtcInfo:             proc "c" (dpy: ^XDisplay, res: ^XRRScreenResources, crtc: RRCrtc) -> ^XRRCrtcInfo,
	XRRFreeCrtcInfo:            proc "c" (info: ^XRRCrtcInfo),
	XRRCreateMode:              proc "c" (dpy: ^XDisplay, win: XWindow, mode_info: ^XRRModeInfo) -> RRMode,
	XRRAddOutputMode:           proc "c" (dpy: ^XDisplay, output: RROutput, mode: RRMode),
	XRRSetScreenSize:           proc "c" (dpy: ^XDisplay, win: XWindow, w, h, mm_w, mm_h: c.int),
	XRRSetCrtcConfig:           proc "c" (dpy: ^XDisplay, res: ^XRRScreenResources, crtc: RRCrtc, ts: XTime, x, y: c.int, mode: RRMode, rot: u16, outputs: [^]RROutput, noutputs: c.int) -> c.int,
}

@(private)
g_x11: X11_API
@(private)
g_x11_mu: sync.Mutex
@(private)
g_x11_last_err: u8

@(private)
x11_error_handler :: proc "c" (dpy: ^XDisplay, ev: ^XError_Event) -> c.int {
	if ev != nil {
		g_x11_last_err = ev.error_code
	}
	return 0
}

@(private)
load_first_lib :: proc(names: []string) -> (dynlib.Library, bool) {
	for n in names {
		if lib, ok := dynlib.load_library(n); ok {
			return lib, true
		}
	}
	return nil, false
}

@(private)
x11_load_api :: proc() -> bool {
	sync.mutex_lock(&g_x11_mu)
	defer sync.mutex_unlock(&g_x11_mu)
	if g_x11.loaded {
		return g_x11.available
	}
	g_x11.loaded = true

	x11_lib, ok_x11 := load_first_lib({"libX11.so.6", "libX11.so"})
	if !ok_x11 {
		return false
	}

	load_sym :: proc(lib: dynlib.Library, name: string, dst: ^$T) -> bool {
		ptr, ok := dynlib.symbol_address(lib, name)
		if !ok || ptr == nil {
			return false
		}
		dst^ = cast(T)ptr
		return true
	}

	ok := true
	ok &= load_sym(x11_lib, "XInitThreads", &g_x11.XInitThreads)
	ok &= load_sym(x11_lib, "XSetErrorHandler", &g_x11.XSetErrorHandler)
	ok &= load_sym(x11_lib, "XOpenDisplay", &g_x11.XOpenDisplay)
	ok &= load_sym(x11_lib, "XCloseDisplay", &g_x11.XCloseDisplay)
	ok &= load_sym(x11_lib, "XDefaultScreen", &g_x11.XDefaultScreen)
	ok &= load_sym(x11_lib, "XRootWindow", &g_x11.XRootWindow)
	ok &= load_sym(x11_lib, "XDisplayWidth", &g_x11.XDisplayWidth)
	ok &= load_sym(x11_lib, "XDisplayHeight", &g_x11.XDisplayHeight)
	ok &= load_sym(x11_lib, "XDefaultVisual", &g_x11.XDefaultVisual)
	ok &= load_sym(x11_lib, "XDefaultDepth", &g_x11.XDefaultDepth)
	ok &= load_sym(x11_lib, "XConnectionNumber", &g_x11.XConnectionNumber)
	ok &= load_sym(x11_lib, "XGetImage", &g_x11.XGetImage)
	ok &= load_sym(x11_lib, "XDestroyImage", &g_x11.XDestroyImage)
	ok &= load_sym(x11_lib, "XSync", &g_x11.XSync)
	ok &= load_sym(x11_lib, "XFlush", &g_x11.XFlush)
	ok &= load_sym(x11_lib, "XPending", &g_x11.XPending)
	ok &= load_sym(x11_lib, "XNextEvent", &g_x11.XNextEvent)
	ok &= load_sym(x11_lib, "XKeysymToKeycode", &g_x11.XKeysymToKeycode)
	if !ok {
		return false
	}

	_ = g_x11.XInitThreads()
	_ = g_x11.XSetErrorHandler(x11_error_handler)

	// Optional extensions (MIT-SHM, XDamage, XTest, XRandR)
	if ext_lib, ok_ext := load_first_lib({"libXext.so.6", "libXext.so"}); ok_ext {
		if load_sym(ext_lib, "XShmQueryExtension", &g_x11.XShmQueryExtension) &&
		   load_sym(ext_lib, "XShmCreateImage", &g_x11.XShmCreateImage) &&
		   load_sym(ext_lib, "XShmAttach", &g_x11.XShmAttach) &&
		   load_sym(ext_lib, "XShmDetach", &g_x11.XShmDetach) &&
		   load_sym(ext_lib, "XShmGetImage", &g_x11.XShmGetImage) {
			g_x11.has_shm = true
		}
	}
	if dmg_lib, ok_dmg := load_first_lib({"libXdamage.so.1", "libXdamage.so"}); ok_dmg {
		if load_sym(dmg_lib, "XDamageQueryExtension", &g_x11.XDamageQueryExtension) &&
		   load_sym(dmg_lib, "XDamageCreate", &g_x11.XDamageCreate) &&
		   load_sym(dmg_lib, "XDamageDestroy", &g_x11.XDamageDestroy) &&
		   load_sym(dmg_lib, "XDamageSubtract", &g_x11.XDamageSubtract) {
			g_x11.has_damage = true
		}
	}
	if tst_lib, ok_tst := load_first_lib({"libXtst.so.6", "libXtst.so"}); ok_tst {
		if load_sym(tst_lib, "XTestQueryExtension", &g_x11.XTestQueryExtension) &&
		   load_sym(tst_lib, "XTestFakeMotionEvent", &g_x11.XTestFakeMotionEvent) &&
		   load_sym(tst_lib, "XTestFakeButtonEvent", &g_x11.XTestFakeButtonEvent) &&
		   load_sym(tst_lib, "XTestFakeKeyEvent", &g_x11.XTestFakeKeyEvent) {
			g_x11.has_xtest = true
		}
	}
	if rr_lib, ok_rr := load_first_lib({"libXrandr.so.2", "libXrandr.so"}); ok_rr {
		if load_sym(rr_lib, "XRRQueryExtension", &g_x11.XRRQueryExtension) &&
		   load_sym(rr_lib, "XRRGetScreenResourcesCurrent", &g_x11.XRRGetScreenResourcesCurrent) &&
		   load_sym(rr_lib, "XRRFreeScreenResources", &g_x11.XRRFreeScreenResources) &&
		   load_sym(rr_lib, "XRRGetOutputInfo", &g_x11.XRRGetOutputInfo) &&
		   load_sym(rr_lib, "XRRFreeOutputInfo", &g_x11.XRRFreeOutputInfo) &&
		   load_sym(rr_lib, "XRRGetCrtcInfo", &g_x11.XRRGetCrtcInfo) &&
		   load_sym(rr_lib, "XRRFreeCrtcInfo", &g_x11.XRRFreeCrtcInfo) &&
		   load_sym(rr_lib, "XRRCreateMode", &g_x11.XRRCreateMode) &&
		   load_sym(rr_lib, "XRRAddOutputMode", &g_x11.XRRAddOutputMode) &&
		   load_sym(rr_lib, "XRRSetScreenSize", &g_x11.XRRSetScreenSize) &&
		   load_sym(rr_lib, "XRRSetCrtcConfig", &g_x11.XRRSetCrtcConfig) {
			g_x11.has_randr = true
		}
	}

	g_x11.available = true
	return true
}

X11_Backend :: struct {
	dpy:          ^XDisplay,
	screen:       c.int,
	root:         XWindow,
	conn_fd:      posix.FD,
	width:        int,
	height:       int,
	owner_uid:    posix.uid_t,
	owner_gid:    posix.gid_t,
	use_shm:      bool,
	shm_img:      ^XImage,
	shm_info:     XShmSegmentInfo,
	use_damage:   bool,
	damage:       XDamage,
	damage_ev:    c.int,
	use_xtest:    bool,
	use_randr:    bool,
	verbose:      bool,
}

@(private)
x11_shm_destroy :: proc(b: ^X11_Backend) {
	if b.shm_img != nil {
		if b.dpy != nil && g_x11.has_shm {
			_ = g_x11.XShmDetach(b.dpy, &b.shm_info)
		}
		_ = g_x11.XDestroyImage(b.shm_img)
		b.shm_img = nil
	}
	if b.shm_info.shmaddr != nil && uintptr(b.shm_info.shmaddr) != ~uintptr(0) {
		_ = posix.shmdt(b.shm_info.shmaddr)
		b.shm_info.shmaddr = nil
	}
	b.shm_info = {}
	b.use_shm = false
}

@(private)
x11_shm_setup :: proc(b: ^X11_Backend, w, h: int) -> bool {
	x11_shm_destroy(b)
	if !g_x11.has_shm || g_x11.XShmQueryExtension(b.dpy) == 0 {
		return false
	}
	vis := g_x11.XDefaultVisual(b.dpy, b.screen)
	depth := c.uint(g_x11.XDefaultDepth(b.dpy, b.screen))
	img := g_x11.XShmCreateImage(b.dpy, vis, depth, X_ZPixmap, nil, &b.shm_info, c.uint(w), c.uint(h))
	if img == nil {
		return false
	}
	seg_size := c.size_t(int(img.bytes_per_line) * int(img.height))
	shmid := posix.shmget(posix.IPC_PRIVATE, seg_size, transmute(posix.SHM_Flags)c.int(posix.IPC_CREAT | 0o600))
	if shmid < 0 {
		_ = g_x11.XDestroyImage(img)
		return false
	}
	// When ordpd runs as root for an unprivileged user's X session, hand SHM ownership to that user
	// so their X server can attach cleanly while keeping strict 0600 permissions.
	if posix.getuid() == 0 && b.owner_uid != 0 {
		ds: posix.shmid_ds
		if posix.shmctl(shmid, .STAT, &ds) == .OK {
			ds.shm_perm.uid = b.owner_uid
			ds.shm_perm.gid = b.owner_gid
			_ = posix.shmctl(shmid, .SET, &ds)
		}
	}
	addr := posix.shmat(shmid, nil, {})
	// Mark for automatic kernel reclamation as soon as both client and X server detach.
	_ = posix.shmctl(shmid, .RMID, nil)
	if addr == nil || uintptr(addr) == ~uintptr(0) {
		_ = g_x11.XDestroyImage(img)
		return false
	}

	b.shm_info.shmid = c.int(shmid)
	b.shm_info.shmaddr = cast([^]u8)addr
	b.shm_info.read_only = 0
	img.data = cast([^]u8)addr

	g_x11_last_err = 0
	if g_x11.XShmAttach(b.dpy, &b.shm_info) == 0 {
		_ = posix.shmdt(addr)
		img.data = nil
		_ = g_x11.XDestroyImage(img)
		b.shm_info = {}
		return false
	}
	_ = g_x11.XSync(b.dpy, 0)
	if g_x11_last_err != 0 {
		_ = posix.shmdt(addr)
		img.data = nil
		_ = g_x11.XDestroyImage(img)
		b.shm_info = {}
		return false
	}

	b.shm_img = img
	b.use_shm = true
	return true
}

// Open an X11 display connection using a per-session XAUTHORITY file without leaking env changes across threads.
x11_backend_open :: proc(
	display_str, xauth_path: string,
	verbose := false,
	owner_uid := posix.uid_t(0),
	owner_gid := posix.gid_t(0),
) -> (b: X11_Backend, ok: bool) {
	if !x11_load_api() {
		return b, false
	}

	c_disp := strings.clone_to_cstring(display_str, context.temp_allocator)
	dpy: ^XDisplay
	{
		sync.mutex_lock(&g_x11_mu)
		defer sync.mutex_unlock(&g_x11_mu)

		prev_xauth := posix.getenv("XAUTHORITY")
		prev_copy: string
		had_prev := prev_xauth != nil
		if had_prev {
			prev_copy = strings.clone(string(prev_xauth), context.temp_allocator)
		}
		if len(xauth_path) > 0 {
			c_xa := strings.clone_to_cstring(xauth_path, context.temp_allocator)
			_ = posix.setenv("XAUTHORITY", c_xa, true)
		}
		dpy = g_x11.XOpenDisplay(c_disp)
		if had_prev {
			_ = posix.setenv("XAUTHORITY", strings.clone_to_cstring(prev_copy, context.temp_allocator), true)
		} else if len(xauth_path) > 0 {
			_ = posix.unsetenv("XAUTHORITY")
		}
	}
	if dpy == nil {
		return b, false
	}

	b.dpy = dpy
	b.screen = g_x11.XDefaultScreen(dpy)
	b.root = g_x11.XRootWindow(dpy, b.screen)
	b.conn_fd = posix.FD(g_x11.XConnectionNumber(dpy))
	b.width = int(g_x11.XDisplayWidth(dpy, b.screen))
	b.height = int(g_x11.XDisplayHeight(dpy, b.screen))
	b.owner_uid = owner_uid
	b.owner_gid = owner_gid
	b.verbose = verbose

	_ = x11_shm_setup(&b, b.width, b.height)

	if g_x11.has_damage {
		ev_base, err_base: c.int
		if g_x11.XDamageQueryExtension(dpy, &ev_base, &err_base) != 0 {
			b.damage = g_x11.XDamageCreate(dpy, b.root, X_DamageReportNonEmpty)
			if b.damage != 0 {
				b.use_damage = true
				b.damage_ev = ev_base
			}
		}
	}
	if g_x11.has_xtest {
		e1, e2, maj, min_v: c.int
		if g_x11.XTestQueryExtension(dpy, &e1, &e2, &maj, &min_v) != 0 {
			b.use_xtest = true
		}
	}
	if g_x11.has_randr {
		e1, e2: c.int
		if g_x11.XRRQueryExtension(dpy, &e1, &e2) != 0 {
			b.use_randr = true
		}
	}

	if verbose {
		fmt.printf(
			"[x11] connected to %s (%dx%d, shm=%v, damage=%v, xtest=%v, randr=%v)\n",
			display_str, b.width, b.height, b.use_shm, b.use_damage, b.use_xtest, b.use_randr,
		)
	}
	return b, true
}

x11_backend_close :: proc(b: ^X11_Backend) {
	if b == nil || b.dpy == nil {
		return
	}
	x11_shm_destroy(b)
	if b.use_damage && b.damage != 0 {
		g_x11.XDamageDestroy(b.dpy, b.damage)
		b.damage = 0
		b.use_damage = false
	}
	_ = g_x11.XCloseDisplay(b.dpy)
	b.dpy = nil
	b.conn_fd = -1
}

// Drain pending X11 events and report whether screen damage occurred.
// If XDamage is unavailable, returns true so the caller captures on periodic tick.
x11_poll_damage :: proc(b: ^X11_Backend) -> bool {
	if b == nil || b.dpy == nil {
		return false
	}
	if !b.use_damage {
		return true
	}
	damaged := false
	for g_x11.XPending(b.dpy) > 0 {
		ev: XEvent_Buf
		_ = g_x11.XNextEvent(b.dpy, &ev)
		if ev.type == b.damage_ev {
			damaged = true
		}
	}
	if damaged {
		g_x11.XDamageSubtract(b.dpy, b.damage, 0, 0)
	}
	return damaged
}

@(private)
copy_ximage_to_bgrx :: proc(img: ^XImage, dst: []u8, dst_w, dst_h: int) {
	w := min(int(img.width), dst_w)
	h := min(int(img.height), dst_h)
	if w <= 0 || h <= 0 || img.data == nil {
		return
	}
	bpl := int(img.bytes_per_line)
	bpp := int(img.bits_per_pixel)
	if bpp == 32 && img.blue_mask == 0x0000FF && img.green_mask == 0x00FF00 && img.red_mask == 0xFF0000 {
		// Fast path: native little-endian BGRX32 matches EGFX PIXEL_FORMAT_XRGB_8888 directly.
		row_bytes := w * 4
		for y in 0 ..< h {
			src_row := img.data[y * bpl : y * bpl + row_bytes]
			dst_row := dst[y * dst_w * 4 : y * dst_w * 4 + row_bytes]
			copy(dst_row, src_row)
		}
		return
	}
	// Generic 32bpp / 24bpp channel conversion
	step := bpp / 8
	if step < 3 {
		return
	}
	for y in 0 ..< h {
		for x in 0 ..< w {
			s := y * bpl + x * step
			d := (y * dst_w + x) * 4
			px := u32(img.data[s]) | (u32(img.data[s + 1]) << 8) | (u32(img.data[s + 2]) << 16)
			dst[d + 0] = u8(px & 0xFF)
			dst[d + 1] = u8((px >> 8) & 0xFF)
			dst[d + 2] = u8((px >> 16) & 0xFF)
			dst[d + 3] = 0xFF
		}
	}
}

// Capture the current X11 root framebuffer and return a BGRX32 view slice.
// Uses zero-copy direct SHM memory when the XShm image is tightly packed BGRX32,
// falling back to copying into `fallback_bgrx` otherwise.
x11_capture_view :: proc(b: ^X11_Backend, fallback_bgrx: []u8, dst_w, dst_h: int) -> (view: []u8, ok: bool) {
	if b == nil || b.dpy == nil || dst_w <= 0 || dst_h <= 0 {
		return nil, false
	}
	if b.use_shm && b.shm_img != nil {
		g_x11_last_err = 0
		if g_x11.XShmGetImage(b.dpy, b.root, b.shm_img, 0, 0, X_AllPlanes) != 0 && g_x11_last_err == 0 {
			img := b.shm_img
			if int(img.width) == dst_w && int(img.height) == dst_h &&
			   int(img.bits_per_pixel) == 32 && int(img.bytes_per_line) == dst_w * 4 &&
			   img.blue_mask == 0x0000FF && img.green_mask == 0x00FF00 && img.red_mask == 0xFF0000 &&
			   img.data != nil {
				return img.data[:dst_w * dst_h * 4], true
			}
			if len(fallback_bgrx) >= dst_w * dst_h * 4 {
				copy_ximage_to_bgrx(img, fallback_bgrx, dst_w, dst_h)
				return fallback_bgrx[:dst_w * dst_h * 4], true
			}
		}
	}
	if x11_capture_bgrx(b, fallback_bgrx, dst_w, dst_h) {
		return fallback_bgrx[:dst_w * dst_h * 4], true
	}
	return nil, false
}

// Capture the current X11 root framebuffer into `dst_bgrx` (size = width * height * 4).
x11_capture_bgrx :: proc(b: ^X11_Backend, dst_bgrx: []u8, dst_w, dst_h: int) -> bool {
	if b == nil || b.dpy == nil || len(dst_bgrx) < dst_w * dst_h * 4 {
		return false
	}
	if b.use_shm && b.shm_img != nil {
		g_x11_last_err = 0
		if g_x11.XShmGetImage(b.dpy, b.root, b.shm_img, 0, 0, X_AllPlanes) != 0 && g_x11_last_err == 0 {
			copy_ximage_to_bgrx(b.shm_img, dst_bgrx, dst_w, dst_h)
			return true
		}
	}
	// Fallback: standard XGetImage
	w := min(b.width, dst_w)
	h := min(b.height, dst_h)
	g_x11_last_err = 0
	img := g_x11.XGetImage(b.dpy, b.root, 0, 0, c.uint(w), c.uint(h), X_AllPlanes, X_ZPixmap)
	if img == nil {
		return false
	}
	defer _ = g_x11.XDestroyImage(img)
	copy_ximage_to_bgrx(img, dst_bgrx, dst_w, dst_h)
	return true
}

// Inject an RDP Fast-Path mouse event into X11 via XTest.
x11_inject_mouse :: proc(b: ^X11_Backend, ptr_flags: u16, x, y: u16, is_ex: bool) {
	if b == nil || b.dpy == nil || !b.use_xtest {
		return
	}
	if is_ex {
		_ = g_x11.XTestFakeMotionEvent(b.dpy, b.screen, c.int(x), c.int(y), X_CurrentTime)
		down := c.int(1) if (ptr_flags & pdu.PTRXFLAGS_DOWN) != 0 else c.int(0)
		if (ptr_flags & pdu.PTRXFLAGS_BUTTON1) != 0 {
			_ = g_x11.XTestFakeButtonEvent(b.dpy, 8, down, X_CurrentTime)
		}
		if (ptr_flags & pdu.PTRXFLAGS_BUTTON2) != 0 {
			_ = g_x11.XTestFakeButtonEvent(b.dpy, 9, down, X_CurrentTime)
		}
		_ = g_x11.XFlush(b.dpy)
		return
	}

	if (ptr_flags & pdu.PTRFLAGS_WHEEL) != 0 {
		btn := c.uint(5) if (ptr_flags & pdu.PTRFLAGS_WHEEL_NEGATIVE) != 0 else c.uint(4)
		_ = g_x11.XTestFakeButtonEvent(b.dpy, btn, 1, X_CurrentTime)
		_ = g_x11.XTestFakeButtonEvent(b.dpy, btn, 0, X_CurrentTime)
		_ = g_x11.XFlush(b.dpy)
		return
	}
	if (ptr_flags & pdu.PTRFLAGS_HWHEEL) != 0 {
		btn := c.uint(6) if (ptr_flags & pdu.PTRFLAGS_WHEEL_NEGATIVE) != 0 else c.uint(7)
		_ = g_x11.XTestFakeButtonEvent(b.dpy, btn, 1, X_CurrentTime)
		_ = g_x11.XTestFakeButtonEvent(b.dpy, btn, 0, X_CurrentTime)
		_ = g_x11.XFlush(b.dpy)
		return
	}

	_ = g_x11.XTestFakeMotionEvent(b.dpy, b.screen, c.int(x), c.int(y), X_CurrentTime)
	down := c.int(1) if (ptr_flags & pdu.PTRFLAGS_DOWN) != 0 else c.int(0)
	if (ptr_flags & pdu.PTRFLAGS_BUTTON1) != 0 {
		_ = g_x11.XTestFakeButtonEvent(b.dpy, 1, down, X_CurrentTime)
	}
	if (ptr_flags & pdu.PTRFLAGS_BUTTON2) != 0 {
		_ = g_x11.XTestFakeButtonEvent(b.dpy, 3, down, X_CurrentTime)
	}
	if (ptr_flags & pdu.PTRFLAGS_BUTTON3) != 0 {
		_ = g_x11.XTestFakeButtonEvent(b.dpy, 2, down, X_CurrentTime)
	}
	_ = g_x11.XFlush(b.dpy)
}

// Inject an RDP Fast-Path scancode event into X11 via XTest.
x11_inject_key :: proc(b: ^X11_Backend, scancode: u8, extended, release: bool) {
	if b == nil || b.dpy == nil || !b.use_xtest {
		return
	}
	kc := rdp_scancode_to_x11_keycode(scancode, extended)
	if kc == 0 {
		return
	}
	is_press := c.int(0) if release else c.int(1)
	_ = g_x11.XTestFakeKeyEvent(b.dpy, c.uint(kc), is_press, X_CurrentTime)
	_ = g_x11.XFlush(b.dpy)
}

// Inject an RDP Fast-Path Unicode key event via XKeysymToKeycode fallback.
x11_inject_unicode :: proc(b: ^X11_Backend, codepoint: u16, release: bool) {
	if b == nil || b.dpy == nil || !b.use_xtest || codepoint == 0 {
		return
	}
	ks := XKeySym(codepoint) if codepoint < 0x100 else XKeySym(0x01000000 | u32(codepoint))
	kc := g_x11.XKeysymToKeycode(b.dpy, ks)
	if kc == 0 {
		return
	}
	is_press := c.int(0) if release else c.int(1)
	_ = g_x11.XTestFakeKeyEvent(b.dpy, c.uint(kc), is_press, X_CurrentTime)
	_ = g_x11.XFlush(b.dpy)
}

// Dynamically resize the X11 screen via XRandR (supported under Xorg + xf86-video-dummy).
// Returns true and rebuilds XShm capture buffers on success; returns false cleanly on fixed-size servers like Xvfb.
x11_resize :: proc(b: ^X11_Backend, new_w, new_h: int) -> bool {
	if b == nil || b.dpy == nil || !b.use_randr {
		return false
	}
	w := clamp(new_w, 200, 8192) & ~int(1)
	h := clamp(new_h, 200, 8192)
	if w == b.width && h == b.height {
		return true
	}

	res := g_x11.XRRGetScreenResourcesCurrent(b.dpy, b.root)
	if res == nil || res.noutput <= 0 || res.ncrtc <= 0 {
		if res != nil {
			g_x11.XRRFreeScreenResources(res)
		}
		return false
	}
	defer g_x11.XRRFreeScreenResources(res)

	out_id := res.outputs[0]
	oinfo := g_x11.XRRGetOutputInfo(b.dpy, res, out_id)
	if oinfo == nil {
		return false
	}
	defer g_x11.XRRFreeOutputInfo(oinfo)

	crtc_id := oinfo.crtc if oinfo.crtc != 0 else res.crtcs[0]
	if crtc_id == 0 {
		return false
	}

	// Look for an existing matching mode first
	target_mode: RRMode = 0
	for i in 0 ..< int(res.nmode) {
		m := res.modes[i]
		if int(m.width) == w && int(m.height) == h {
			target_mode = m.id
			break
		}
	}

	// Create a synthetic 60 Hz reduced-blanking mode if none matches
	if target_mode == 0 {
		name_str := fmt.tprintf("%dx%d_60", w, h)
		c_name := strings.clone_to_cstring(name_str, context.temp_allocator)
		htotal := c.uint(w + 160)
		vtotal := c.uint(h + 38)
		mi := XRRModeInfo {
			width        = c.uint(w),
			height       = c.uint(h),
			dot_clock    = c.ulong(u64(htotal) * u64(vtotal) * 60),
			h_sync_start = c.uint(w + 48),
			h_sync_end   = c.uint(w + 80),
			h_total      = htotal,
			v_sync_start = c.uint(h + 3),
			v_sync_end   = c.uint(h + 10),
			v_total      = vtotal,
			name         = c_name,
			name_length  = c.uint(len(name_str)),
		}
		g_x11_last_err = 0
		target_mode = g_x11.XRRCreateMode(b.dpy, b.root, &mi)
		_ = g_x11.XSync(b.dpy, 0)
		if target_mode == 0 || g_x11_last_err != 0 {
			return false
		}
		g_x11.XRRAddOutputMode(b.dpy, out_id, target_mode)
	}

	// Disable CRTC -> resize virtual framebuffer -> re-enable CRTC with target_mode
	g_x11_last_err = 0
	_ = g_x11.XRRSetCrtcConfig(b.dpy, res, crtc_id, X_CurrentTime, 0, 0, 0, RR_Rotate_0, nil, 0)
	mm_w := c.int(max((w * 254) / 960, 1))
	mm_h := c.int(max((h * 254) / 960, 1))
	g_x11.XRRSetScreenSize(b.dpy, b.root, c.int(w), c.int(h), mm_w, mm_h)
	out_arr := [1]RROutput{out_id}
	status := g_x11.XRRSetCrtcConfig(b.dpy, res, crtc_id, X_CurrentTime, 0, 0, target_mode, RR_Rotate_0, raw_data(out_arr[:]), 1)
	_ = g_x11.XSync(b.dpy, 0)
	if status != 0 || g_x11_last_err != 0 {
		return false
	}

	b.width = w
	b.height = h
	_ = x11_shm_setup(b, w, h)
	if b.verbose {
		fmt.printf("[x11] XRandR resized screen to %dx%d\n", w, h)
	}
	return true
}
