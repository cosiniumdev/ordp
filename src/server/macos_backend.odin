#+build darwin
package server

import "base:intrinsics"
import "core:c"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:time"
import objc "core:sys/darwin/ObjectiveC"
import "../pdu"

// Native macOS single-user desktop backend for ordpd (macOS 12.3+).
// - Screen capture: ScreenCaptureKit (SCShareableContent + SCStream -> BGRA32 CVPixelBuffer)
//   with a POSIX wake pipe so session.odin's poll() loop wakes only on real frame updates.
// - Input injection: CoreGraphics CGEvent (mouse move/drag/click/scroll, Set-1 keymap, Unicode).
// - Clipboard: AppKit NSPasteboard (changeCount-gated zero-overhead bidirectional UTF-8 sync).

foreign import libc_darwin "system:c"
foreign import CoreGraphics "system:CoreGraphics.framework"
foreign import CoreVideo_Mac "system:CoreVideo.framework"
foreign import CoreMedia_Mac "system:CoreMedia.framework"
foreign import ScreenCaptureKit "system:ScreenCaptureKit.framework"
foreign import AppKit_Mac "system:AppKit.framework"

@(private)
CGDirectDisplayID :: u32
@(private)
CGEventRef :: rawptr
@(private)
CGEventSourceRef :: rawptr
@(private)
CGEventType :: u32
@(private)
CGMouseButton :: u32
@(private)
CGEventFlags :: u64
@(private)
CGEventTapLocation :: u32
@(private)
CGScrollEventUnit :: u32
@(private)
CGKeyCode :: u16
@(private)
UniChar :: u16

@(private)
CGPoint :: struct {
	x: f64,
	y: f64,
}

@(private)
CGSize :: struct {
	width:  f64,
	height: f64,
}

@(private)
CGRect :: struct {
	origin: CGPoint,
	size:   CGSize,
}

@(private)
kCGHIDEventTap :: CGEventTapLocation(0)
@(private)
kCGScrollEventUnitLine :: CGScrollEventUnit(1)
@(private)
kCGMouseButtonLeft :: CGMouseButton(0)
@(private)
kCGMouseButtonRight :: CGMouseButton(1)
@(private)
kCGMouseButtonCenter :: CGMouseButton(2)

@(private)
kCGEventLeftMouseDown :: CGEventType(1)
@(private)
kCGEventLeftMouseUp :: CGEventType(2)
@(private)
kCGEventRightMouseDown :: CGEventType(3)
@(private)
kCGEventRightMouseUp :: CGEventType(4)
@(private)
kCGEventMouseMoved :: CGEventType(5)
@(private)
kCGEventLeftMouseDragged :: CGEventType(6)
@(private)
kCGEventRightMouseDragged :: CGEventType(7)
@(private)
kCGEventOtherMouseDown :: CGEventType(25)
@(private)
kCGEventOtherMouseUp :: CGEventType(26)
@(private)
kCGEventOtherMouseDragged :: CGEventType(27)

@(private)
kCGEventFlagMaskShift :: CGEventFlags(0x00020000)
@(private)
kCGEventFlagMaskControl :: CGEventFlags(0x00040000)
@(private)
kCGEventFlagMaskAlternate :: CGEventFlags(0x00080000)
@(private)
kCGEventFlagMaskCommand :: CGEventFlags(0x00100000)

@(private)
kCVPixelFormatType_32BGRA :: u32(0x42475241) // 'BGRA'
@(private)
kCVPixelBufferLock_ReadOnly :: u64(1)

@(private)
dispatch_queue_t :: rawptr

@(default_calling_convention = "c")
foreign libc_darwin {
	_NSConcreteStackBlock: intrinsics.objc_class
	dispatch_queue_create :: proc(label: cstring, attr: rawptr) -> dispatch_queue_t ---
	dispatch_release :: proc(object: rawptr) ---
}

@(default_calling_convention = "c")
foreign CoreGraphics {
	CGPreflightScreenCaptureAccess :: proc() -> bool ---
	CGRequestScreenCaptureAccess :: proc() -> bool ---
	CGMainDisplayID :: proc() -> CGDirectDisplayID ---
	CGDisplayBounds :: proc(display: CGDirectDisplayID) -> CGRect ---
	CGDisplayPixelsWide :: proc(display: CGDirectDisplayID) -> c.size_t ---
	CGDisplayPixelsHigh :: proc(display: CGDirectDisplayID) -> c.size_t ---

	CGEventCreateMouseEvent :: proc(
		source: CGEventSourceRef,
		mouseType: CGEventType,
		mouseCursorPosition: CGPoint,
		mouseButton: CGMouseButton,
	) -> CGEventRef ---
	CGEventCreateScrollWheelEvent :: proc(
		source: CGEventSourceRef,
		units: CGScrollEventUnit,
		wheelCount: u32,
		wheel1: i32,
		wheel2: i32,
	) -> CGEventRef ---
	CGEventCreateKeyboardEvent :: proc(
		source: CGEventSourceRef,
		virtualKey: CGKeyCode,
		keyDown: bool,
	) -> CGEventRef ---
	CGEventSetFlags :: proc(event: CGEventRef, flags: CGEventFlags) ---
	CGEventKeyboardSetUnicodeString :: proc(event: CGEventRef, stringLength: c.ulong, unicodeString: ^UniChar) ---
	CGEventPost :: proc(tap: CGEventTapLocation, event: CGEventRef) ---
}

@(default_calling_convention = "c")
foreign CoreVideo_Mac {
	CVPixelBufferGetWidth :: proc(pb: CVPixelBufferRef) -> c.size_t ---
	CVPixelBufferGetHeight :: proc(pb: CVPixelBufferRef) -> c.size_t ---
	CVPixelBufferGetBytesPerRow :: proc(pb: CVPixelBufferRef) -> c.size_t ---
	CVPixelBufferGetBaseAddress :: proc(pb: CVPixelBufferRef) -> [^]u8 ---
}

@(default_calling_convention = "c")
foreign CoreMedia_Mac {
	CMSampleBufferIsValid :: proc(sbuf: rawptr) -> u8 ---
	CMSampleBufferGetImageBuffer :: proc(sbuf: rawptr) -> rawptr ---
}

// Objective-C class stubs for ScreenCaptureKit & AppKit NSPasteboard.
@(private, objc_class = "NSObject")
Mac_NSObject :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "NSString")
Mac_NSString :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "NSArray")
Mac_NSArray :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "NSPasteboard")
Mac_NSPasteboard :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "SCShareableContent")
Mac_SCShareableContent :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "SCDisplay")
Mac_SCDisplay :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "SCContentFilter")
Mac_SCContentFilter :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "SCStreamConfiguration")
Mac_SCStreamConfiguration :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "SCStream")
Mac_SCStream :: struct { using _: intrinsics.objc_object }

@(private)
mac_ns_str :: proc(s: cstring) -> ^Mac_NSString {
	return intrinsics.objc_send(^Mac_NSString, Mac_NSString, "stringWithUTF8String:", s)
}

// ============================================================================
// Standard Clang Objective-C Block ABI (arm64 & x86_64) for ScreenCaptureKit
// ============================================================================

@(private)
ObjC_Block_Descriptor :: struct {
	reserved: c.ulong,
	size:     c.ulong,
}

@(private)
SC_Content_Wait :: struct {
	mu:      sync.Mutex,
	cond:    sync.Cond,
	done:    bool,
	content: ^Mac_SCShareableContent,
}

@(private)
SC_Content_Block :: struct {
	isa:        rawptr,
	flags:      c.int,
	reserved:   c.int,
	invoke:     proc "c" (blk: ^SC_Content_Block, content: ^Mac_SCShareableContent, err: rawptr),
	descriptor: ^ObjC_Block_Descriptor,
	wait:       ^SC_Content_Wait,
}

@(private)
g_content_block_desc := ObjC_Block_Descriptor{reserved = 0, size = size_of(SC_Content_Block)}

@(private)
sc_content_completion_cb :: proc "c" (blk: ^SC_Content_Block, content: ^Mac_SCShareableContent, err: rawptr) {
	_ = err
	if blk == nil || blk.wait == nil {
		return
	}
	w := blk.wait
	sync.mutex_lock(&w.mu)
	if content != nil {
		w.content = intrinsics.objc_send(^Mac_SCShareableContent, content, "retain")
	}
	w.done = true
	sync.cond_signal(&w.cond)
	sync.mutex_unlock(&w.mu)
}

@(private)
SC_Err_Wait :: struct {
	mu:   sync.Mutex,
	cond: sync.Cond,
	done: bool,
	ok:   bool,
}

@(private)
SC_Err_Block :: struct {
	isa:        rawptr,
	flags:      c.int,
	reserved:   c.int,
	invoke:     proc "c" (blk: ^SC_Err_Block, err: rawptr),
	descriptor: ^ObjC_Block_Descriptor,
	wait:       ^SC_Err_Wait,
}

@(private)
g_err_block_desc := ObjC_Block_Descriptor{reserved = 0, size = size_of(SC_Err_Block)}

@(private)
sc_err_completion_cb :: proc "c" (blk: ^SC_Err_Block, err: rawptr) {
	if blk == nil || blk.wait == nil {
		return
	}
	w := blk.wait
	sync.mutex_lock(&w.mu)
	w.ok = (err == nil)
	w.done = true
	sync.cond_signal(&w.cond)
	sync.mutex_unlock(&w.mu)
}

// ============================================================================
// Single-User Desktop Session Arbitration & Active Frame Sink
// ============================================================================

@(private)
g_mac_desktop_mu: sync.Mutex
@(private)
g_mac_active_gen: u64 = 0
@(private)
g_mac_active_backend: rawptr = nil

macos_desktop_claim_gen :: proc() -> u64 {
	sync.mutex_lock(&g_mac_desktop_mu)
	defer sync.mutex_unlock(&g_mac_desktop_mu)
	g_mac_active_gen += 1
	return g_mac_active_gen
}

macos_desktop_is_owner :: proc(gen: u64) -> bool {
	sync.mutex_lock(&g_mac_desktop_mu)
	defer sync.mutex_unlock(&g_mac_desktop_mu)
	return g_mac_active_gen == gen
}

MacOS_Backend :: struct {
	active:          bool,
	verbose:         bool,
	attach_gen:      u64,
	width:           int, // Captured BGRA pixel width (even)
	height:          int, // Captured BGRA pixel height (even)
	logical_w:       f64, // CoreGraphics logical point width for mouse coordinate mapping
	logical_h:       f64, // CoreGraphics logical point height
	origin_x:        f64,
	origin_y:        f64,

	// ScreenCaptureKit objects
	stream:          ^Mac_SCStream,
	delegate:        ^Mac_NSObject,
	sample_queue:    dispatch_queue_t,

	// Latest BGRA frame protected by frame_mu; wake_fds[0] is polled in session.odin
	frame_mu:        sync.Mutex,
	latest_bgra:     []u8,
	frame_dirty:     bool,
	wake_fds:        [2]posix.FD,

	// Live mouse/keyboard state for accurate CGEvent drags and modifier flags
	mouse_x:         f64,
	mouse_y:         f64,
	left_down:       bool,
	right_down:      bool,
	middle_down:     bool,
	mod_flags:       CGEventFlags,

	// NSPasteboard change tracking
	last_pb_change:  c.long,
}

@(private)
ordp_sc_did_output_sample :: proc "c" (self: objc.id, _cmd: objc.SEL, stream: rawptr, sample_buf: rawptr, output_type: c.long) {
	_ = self
	_ = _cmd
	_ = stream
	// SCStreamOutputTypeScreen == 0
	if output_type != 0 || sample_buf == nil || CMSampleBufferIsValid(sample_buf) == 0 {
		return
	}
	pb := CMSampleBufferGetImageBuffer(sample_buf)
	if pb == nil {
		return
	}

	sync.mutex_lock(&g_mac_desktop_mu)
	b := cast(^MacOS_Backend)g_mac_active_backend
	if b == nil || !b.active {
		sync.mutex_unlock(&g_mac_desktop_mu)
		return
	}
	sync.mutex_lock(&b.frame_mu)
	sync.mutex_unlock(&g_mac_desktop_mu)
	defer sync.mutex_unlock(&b.frame_mu)

	if CVPixelBufferLockBaseAddress(pb, kCVPixelBufferLock_ReadOnly) != 0 {
		return
	}
	defer _ = CVPixelBufferUnlockBaseAddress(pb, kCVPixelBufferLock_ReadOnly)

	pw := int(CVPixelBufferGetWidth(pb))
	ph := int(CVPixelBufferGetHeight(pb))
	bpr := int(CVPixelBufferGetBytesPerRow(pb))
	base := CVPixelBufferGetBaseAddress(pb)
	if base == nil || pw <= 0 || ph <= 0 {
		return
	}

	copy_w := min(pw, b.width)
	copy_h := min(ph, b.height)
	dst_stride := b.width * 4
	row_bytes := copy_w * 4
	if len(b.latest_bgra) >= b.height * dst_stride {
		for y in 0 ..< copy_h {
			mem.copy(&b.latest_bgra[y * dst_stride], base[y * bpr:], row_bytes)
		}
		b.frame_dirty = true
		if b.wake_fds[1] >= 0 {
			sig: u8 = 1
			_ = posix.write(b.wake_fds[1], &sig, 1)
		}
	}
}

@(private)
make_sc_delegate :: proc() -> ^Mac_NSObject {
	cls := objc.objc_lookUpClass("ORDPStreamOutput")
	if cls == nil {
		ns_obj_cls := objc.objc_getClass("NSObject")
		cls = objc.objc_allocateClassPair(ns_obj_cls, "ORDPStreamOutput", 0)
		if cls == nil {
			return nil
		}
		sel := objc.sel_registerName("stream:didOutputSampleBuffer:ofType:")
		_ = objc.class_addMethod(cls, sel, cast(objc.IMP)ordp_sc_did_output_sample, "v@:@@q")
		objc.objc_registerClassPair(cls)
	}
	inst := cast(^Mac_NSObject)objc.class_createInstance(cls, 0)
	if inst == nil {
		return nil
	}
	return intrinsics.objc_send(^Mac_NSObject, inst, "init")
}

macos_backend_open :: proc(b: ^MacOS_Backend, req_w, req_h: int, verbose: bool) -> bool {
	b^ = {
		verbose  = verbose,
		wake_fds = {-1, -1},
	}

	if !CGPreflightScreenCaptureAccess() {
		_ = CGRequestScreenCaptureAccess()
		fmt.eprintln("[ordpd] macOS Screen Recording permission is required.")
		fmt.eprintln("[ordpd] Grant access in System Settings -> Privacy & Security -> Screen & System Audio Recording, then restart ordpd.")
		return false
	}

	// Verify ScreenCaptureKit is available (macOS 12.3+).
	if objc.objc_lookUpClass("SCShareableContent") == nil {
		fmt.eprintln("[ordpd] ScreenCaptureKit is unavailable (macOS 12.3+ required)")
		return false
	}

	main_id := CGMainDisplayID()
	bounds := CGDisplayBounds(main_id)
	b.origin_x = bounds.origin.x
	b.origin_y = bounds.origin.y
	b.logical_w = bounds.size.width if bounds.size.width > 0 else 1280
	b.logical_h = bounds.size.height if bounds.size.height > 0 else 720

	// Capture at logical display resolution by default (crisp 1:1 desktop, fast H.264), clamped even.
	pix_w := int(CGDisplayPixelsWide(main_id))
	pix_h := int(CGDisplayPixelsHigh(main_id))
	cap_w := int(b.logical_w)
	cap_h := int(b.logical_h)
	if req_w >= 640 && req_h >= 400 && pix_w >= req_w && pix_h >= req_h {
		cap_w = min(req_w, pix_w)
		cap_h = min(req_h, pix_h)
	}
	b.width = max(cap_w & ~int(1), 200)
	b.height = max(cap_h & ~int(1), 200)

	// 1. Query shareable displays via SCShareableContent.
	cwait := new(SC_Content_Wait)
	cblk := SC_Content_Block {
		isa        = &_NSConcreteStackBlock,
		invoke     = sc_content_completion_cb,
		descriptor = &g_content_block_desc,
		wait       = cwait,
	}
	intrinsics.objc_send(nil, Mac_SCShareableContent, "getShareableContentWithCompletionHandler:", &cblk)

	sync.mutex_lock(&cwait.mu)
	for !cwait.done {
		if !sync.cond_wait_with_timeout(&cwait.cond, &cwait.mu, 3 * time.Second) {
			break
		}
	}
	got_content := cwait.done
	content := cwait.content
	sync.mutex_unlock(&cwait.mu)
	if got_content {
		free(cwait)
	}
	if content == nil {
		fmt.eprintln("[ordpd] ScreenCaptureKit failed to enumerate displays (check Screen Recording permission)")
		return false
	}
	defer intrinsics.objc_send(nil, content, "release")

	displays := intrinsics.objc_send(^Mac_NSArray, content, "displays")
	if displays == nil {
		return false
	}
	disp_count := intrinsics.objc_send(c.ulong, displays, "count")
	if disp_count == 0 {
		return false
	}

	target_disp: ^Mac_SCDisplay = nil
	for i in 0 ..< disp_count {
		d := intrinsics.objc_send(^Mac_SCDisplay, displays, "objectAtIndex:", i)
		if d == nil {
			continue
		}
		if target_disp == nil {
			target_disp = d
		}
		did := intrinsics.objc_send(CGDirectDisplayID, d, "displayID")
		if did == main_id {
			target_disp = d
			break
		}
	}
	if target_disp == nil {
		return false
	}

	// 2. Build SCContentFilter + SCStreamConfiguration.
	empty_arr := intrinsics.objc_send(^Mac_NSArray, Mac_NSArray, "array")
	filter_alloc := intrinsics.objc_send(^Mac_SCContentFilter, Mac_SCContentFilter, "alloc")
	filter := intrinsics.objc_send(^Mac_SCContentFilter, filter_alloc, "initWithDisplay:excludingWindows:", target_disp, empty_arr)
	if filter == nil {
		return false
	}
	defer intrinsics.objc_send(nil, filter, "release")

	cfg_alloc := intrinsics.objc_send(^Mac_SCStreamConfiguration, Mac_SCStreamConfiguration, "alloc")
	sc_cfg := intrinsics.objc_send(^Mac_SCStreamConfiguration, cfg_alloc, "init")
	if sc_cfg == nil {
		return false
	}
	defer intrinsics.objc_send(nil, sc_cfg, "release")

	intrinsics.objc_send(nil, sc_cfg, "setWidth:", c.size_t(b.width))
	intrinsics.objc_send(nil, sc_cfg, "setHeight:", c.size_t(b.height))
	intrinsics.objc_send(nil, sc_cfg, "setPixelFormat:", kCVPixelFormatType_32BGRA)
	intrinsics.objc_send(nil, sc_cfg, "setShowsCursor:", u8(1))
	intrinsics.objc_send(nil, sc_cfg, "setQueueDepth:", c.long(3))
	min_interval := CMTime{value = 1, timescale = 60, flags = 1, epoch = 0}
	intrinsics.objc_send(nil, sc_cfg, "setMinimumFrameInterval:", min_interval)

	// 3. Create wake pipe & backing framebuffer.
	if posix.pipe(&b.wake_fds) != .OK {
		return false
	}
	for fd in b.wake_fds {
		flags := posix.fcntl(fd, .GETFL)
		_ = posix.fcntl(fd, .SETFL, flags | i32(posix.O_NONBLOCK))
	}
	b.latest_bgra = make([]u8, b.width * b.height * 4)

	// 4. Create SCStream, attach output delegate, and start capture.
	delegate := make_sc_delegate()
	if delegate == nil {
		macos_backend_close(b)
		return false
	}
	b.delegate = delegate

	q := dispatch_queue_create("org.ordp.scstream", nil)
	b.sample_queue = q

	stream_alloc := intrinsics.objc_send(^Mac_SCStream, Mac_SCStream, "alloc")
	stream := intrinsics.objc_send(^Mac_SCStream, stream_alloc, "initWithFilter:configuration:delegate:", filter, sc_cfg, rawptr(nil))
	if stream == nil {
		macos_backend_close(b)
		return false
	}
	b.stream = stream

	add_err: rawptr = nil
	added := intrinsics.objc_send(u8, stream, "addStreamOutput:type:sampleHandlerQueue:error:", delegate, c.long(0), q, &add_err)
	if added == 0 {
		fmt.eprintln("[ordpd] SCStream addStreamOutput failed")
		macos_backend_close(b)
		return false
	}

	// Claim exclusive active desktop slot before starting capture callbacks.
	sync.mutex_lock(&g_mac_desktop_mu)
	g_mac_active_gen += 1
	b.attach_gen = g_mac_active_gen
	b.active = true
	g_mac_active_backend = rawptr(b)
	sync.mutex_unlock(&g_mac_desktop_mu)

	swait := new(SC_Err_Wait)
	sblk := SC_Err_Block {
		isa        = &_NSConcreteStackBlock,
		invoke     = sc_err_completion_cb,
		descriptor = &g_err_block_desc,
		wait       = swait,
	}
	intrinsics.objc_send(nil, stream, "startCaptureWithCompletionHandler:", &sblk)

	sync.mutex_lock(&swait.mu)
	for !swait.done {
		if !sync.cond_wait_with_timeout(&swait.cond, &swait.mu, 3 * time.Second) {
			break
		}
	}
	start_done := swait.done
	start_ok := swait.ok
	sync.mutex_unlock(&swait.mu)
	if start_done {
		free(swait)
	}
	if !start_ok {
		fmt.eprintln("[ordpd] ScreenCaptureKit startCapture failed")
		macos_backend_close(b)
		return false
	}

	// Seed initial clipboard changeCount so we don't immediately echo pre-existing pasteboard contents.
	if pb := intrinsics.objc_send(^Mac_NSPasteboard, Mac_NSPasteboard, "generalPasteboard"); pb != nil {
		b.last_pb_change = intrinsics.objc_send(c.long, pb, "changeCount")
	}

	if verbose {
		fmt.printf("[ordpd-macos] ScreenCaptureKit active (%dx%d BGRA, logical %.0fx%.0f)\n",
			b.width, b.height, b.logical_w, b.logical_h)
	}
	return true
}

macos_backend_close :: proc(b: ^MacOS_Backend) {
	if b == nil {
		return
	}
	sync.mutex_lock(&g_mac_desktop_mu)
	if g_mac_active_backend == rawptr(b) {
		g_mac_active_backend = nil
	}
	b.active = false
	sync.mutex_unlock(&g_mac_desktop_mu)

	if b.stream != nil {
		swait := new(SC_Err_Wait)
		sblk := SC_Err_Block {
			isa        = &_NSConcreteStackBlock,
			invoke     = sc_err_completion_cb,
			descriptor = &g_err_block_desc,
			wait       = swait,
		}
		intrinsics.objc_send(nil, b.stream, "stopCaptureWithCompletionHandler:", &sblk)
		sync.mutex_lock(&swait.mu)
		for !swait.done {
			if !sync.cond_wait_with_timeout(&swait.cond, &swait.mu, 1 * time.Second) {
				break
			}
		}
		done := swait.done
		sync.mutex_unlock(&swait.mu)
		if done {
			free(swait)
		}
		intrinsics.objc_send(nil, b.stream, "release")
		b.stream = nil
	}
	if b.delegate != nil {
		intrinsics.objc_send(nil, b.delegate, "release")
		b.delegate = nil
	}
	if b.sample_queue != nil {
		dispatch_release(b.sample_queue)
		b.sample_queue = nil
	}
	for &fd in b.wake_fds {
		if fd >= 0 {
			posix.close(fd)
			fd = -1
		}
	}
	delete(b.latest_bgra)
	b.latest_bgra = nil
}

// Drain wake pipe notifications and check NSPasteboard for local clipboard changes.
macos_poll_events :: proc(b: ^MacOS_Backend, allocator := context.temp_allocator) -> (frame_dirty: bool, new_clip_text: string, has_new_clip: bool) {
	if b == nil || !b.active {
		return false, "", false
	}
	if b.wake_fds[0] >= 0 {
		drain: [64]u8
		for posix.read(b.wake_fds[0], &drain[0], len(drain)) > 0 {}
	}
	sync.mutex_lock(&b.frame_mu)
	frame_dirty = b.frame_dirty
	sync.mutex_unlock(&b.frame_mu)

	if pb := intrinsics.objc_send(^Mac_NSPasteboard, Mac_NSPasteboard, "generalPasteboard"); pb != nil {
		cc := intrinsics.objc_send(c.long, pb, "changeCount")
		if cc != b.last_pb_change {
			b.last_pb_change = cc
			if ns_txt := intrinsics.objc_send(^Mac_NSString, pb, "stringForType:", mac_ns_str("public.utf8-plain-text")); ns_txt != nil {
				if utf8 := intrinsics.objc_send(cstring, ns_txt, "UTF8String"); utf8 != nil {
					new_clip_text = strings.clone(string(utf8), allocator)
					has_new_clip = true
				}
			}
		}
	}
	return frame_dirty, new_clip_text, has_new_clip
}

macos_capture_copy :: proc(b: ^MacOS_Backend, dst_fb: []u8, w, h: int) -> bool {
	if b == nil || !b.active || w != b.width || h != b.height || len(dst_fb) < w * h * 4 {
		return false
	}
	sync.mutex_lock(&b.frame_mu)
	defer sync.mutex_unlock(&b.frame_mu)
	if len(b.latest_bgra) < w * h * 4 {
		return false
	}
	copy(dst_fb[:w * h * 4], b.latest_bgra[:w * h * 4])
	b.frame_dirty = false
	return true
}

macos_clipboard_set_text :: proc(b: ^MacOS_Backend, text: string) {
	if b == nil || !b.active {
		return
	}
	pb := intrinsics.objc_send(^Mac_NSPasteboard, Mac_NSPasteboard, "generalPasteboard")
	if pb == nil {
		return
	}
	_ = intrinsics.objc_send(c.long, pb, "clearContents")
	c_text := strings.clone_to_cstring(text, context.temp_allocator)
	_ = intrinsics.objc_send(u8, pb, "setString:forType:", mac_ns_str(c_text), mac_ns_str("public.utf8-plain-text"))
	b.last_pb_change = intrinsics.objc_send(c.long, pb, "changeCount")
}

// ============================================================================
// CoreGraphics Input Injection (Mouse & Keyboard)
// ============================================================================

macos_inject_mouse :: proc(b: ^MacOS_Backend, ptr_flags: u16, x, y: u16, is_ex: bool) {
	if b == nil || !b.active || b.width <= 0 || b.height <= 0 {
		return
	}

	// Map captured pixel coordinates to macOS CoreGraphics display point coordinates.
	gx := b.origin_x + (f64(x) * b.logical_w) / f64(b.width)
	gy := b.origin_y + (f64(y) * b.logical_h) / f64(b.height)
	b.mouse_x = gx
	b.mouse_y = gy
	pt := CGPoint{x = gx, y = gy}

	if is_ex {
		// Extended pointer buttons (XButton1 / XButton2) -> move cursor for now.
		if ev := CGEventCreateMouseEvent(nil, kCGEventMouseMoved, pt, kCGMouseButtonLeft); ev != nil {
			CGEventPost(kCGHIDEventTap, ev)
			CFRelease(ev)
		}
		return
	}

	// Scroll wheel events
	if (ptr_flags & pdu.PTRFLAGS_WHEEL) != 0 || (ptr_flags & pdu.PTRFLAGS_HWHEEL) != 0 {
		rot := i32(ptr_flags & 0x00FF)
		if (ptr_flags & pdu.PTRFLAGS_WHEEL_NEGATIVE) != 0 {
			rot = -(256 - rot)
		}
		steps := rot / 40
		if steps == 0 {
			steps = 1 if rot > 0 else -1
		}
		ev: CGEventRef
		if (ptr_flags & pdu.PTRFLAGS_HWHEEL) != 0 {
			ev = CGEventCreateScrollWheelEvent(nil, kCGScrollEventUnitLine, 2, 0, -steps)
		} else {
			ev = CGEventCreateScrollWheelEvent(nil, kCGScrollEventUnitLine, 1, steps, 0)
		}
		if ev != nil {
			CGEventPost(kCGHIDEventTap, ev)
			CFRelease(ev)
		}
		return
	}

	down := (ptr_flags & pdu.PTRFLAGS_DOWN) != 0
	ev_type := kCGEventMouseMoved
	btn := kCGMouseButtonLeft

	if (ptr_flags & pdu.PTRFLAGS_BUTTON1) != 0 {
		b.left_down = down
		ev_type = kCGEventLeftMouseDown if down else kCGEventLeftMouseUp
		btn = kCGMouseButtonLeft
	} else if (ptr_flags & pdu.PTRFLAGS_BUTTON2) != 0 {
		b.right_down = down
		ev_type = kCGEventRightMouseDown if down else kCGEventRightMouseUp
		btn = kCGMouseButtonRight
	} else if (ptr_flags & pdu.PTRFLAGS_BUTTON3) != 0 {
		b.middle_down = down
		ev_type = kCGEventOtherMouseDown if down else kCGEventOtherMouseUp
		btn = kCGMouseButtonCenter
	} else if (ptr_flags & pdu.PTRFLAGS_MOVE) != 0 {
		if b.left_down {
			ev_type = kCGEventLeftMouseDragged
			btn = kCGMouseButtonLeft
		} else if b.right_down {
			ev_type = kCGEventRightMouseDragged
			btn = kCGMouseButtonRight
		} else if b.middle_down {
			ev_type = kCGEventOtherMouseDragged
			btn = kCGMouseButtonCenter
		} else {
			ev_type = kCGEventMouseMoved
			btn = kCGMouseButtonLeft
		}
	} else {
		return
	}

	if ev := CGEventCreateMouseEvent(nil, ev_type, pt, btn); ev != nil {
		if b.mod_flags != 0 {
			CGEventSetFlags(ev, b.mod_flags)
		}
		CGEventPost(kCGHIDEventTap, ev)
		CFRelease(ev)
	}
}

macos_inject_key :: proc(b: ^MacOS_Backend, scancode: u8, extended: bool, release: bool) {
	if b == nil || !b.active {
		return
	}
	vk, ok := rdp_scancode_to_macos_keycode(scancode, extended)
	if !ok {
		return
	}

	// Update tracked modifier flags so subsequent key/mouse events carry macOS modifier state.
	mod_bit: CGEventFlags = 0
	switch vk {
	case 0x38, 0x3C: mod_bit = kCGEventFlagMaskShift
	case 0x3B, 0x3E: mod_bit = kCGEventFlagMaskControl
	case 0x3A, 0x3D: mod_bit = kCGEventFlagMaskAlternate
	case 0x37, 0x36: mod_bit = kCGEventFlagMaskCommand
	}
	if mod_bit != 0 {
		if release {
			b.mod_flags &= ~mod_bit
		} else {
			b.mod_flags |= mod_bit
		}
	}

	if ev := CGEventCreateKeyboardEvent(nil, CGKeyCode(vk), !release); ev != nil {
		if b.mod_flags != 0 {
			CGEventSetFlags(ev, b.mod_flags)
		}
		CGEventPost(kCGHIDEventTap, ev)
		CFRelease(ev)
	}
}

macos_inject_unicode :: proc(b: ^MacOS_Backend, codepoint: u16, release: bool) {
	if b == nil || !b.active || codepoint == 0 {
		return
	}
	if ev := CGEventCreateKeyboardEvent(nil, 0, !release); ev != nil {
		ch := UniChar(codepoint)
		CGEventKeyboardSetUnicodeString(ev, 1, &ch)
		CGEventPost(kCGHIDEventTap, ev)
		CFRelease(ev)
	}
}
