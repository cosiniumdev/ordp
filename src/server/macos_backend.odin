#+build darwin
package server

import "base:intrinsics"
import "core:c"
import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:time"
import objc "core:sys/darwin/ObjectiveC"
import "../egfx"
import "../pdu"

// Native macOS single-user desktop backend for ordpd (macOS 12.3+).
// - Screen capture: ScreenCaptureKit (SCShareableContent + SCStream -> BGRA32 CVPixelBuffer)
//   with a POSIX wake pipe so session.odin's poll() loop wakes only on real frame updates.
// - Input injection: CoreGraphics CGEvent (mouse move/drag/click/scroll, Set-1 keymap, Unicode).
// - Clipboard: AppKit NSPasteboard (changeCount-gated zero-overhead bidirectional UTF-8 sync).

foreign import libc_darwin "system:c"
foreign import libobjc_darwin "system:objc"
foreign import CoreGraphics "system:CoreGraphics.framework"
foreign import CoreVideo_Mac "system:CoreVideo.framework"
foreign import CoreMedia_Mac "system:CoreMedia.framework"
foreign import ScreenCaptureKit "system:ScreenCaptureKit.framework"
foreign import AppKit_Mac "system:AppKit.framework"
foreign import IOKit_Mac "system:IOKit.framework"

@(private)
CGDirectDisplayID :: u32
@(private)
CGDisplayModeRef :: rawptr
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
kCGEventFlagsChanged :: CGEventType(12)
@(private)
kCGEventOtherMouseDown :: CGEventType(25)
@(private)
kCGEventOtherMouseUp :: CGEventType(26)
@(private)
kCGEventOtherMouseDragged :: CGEventType(27)

@(private)
kCGEventSourceStatePrivate :: i32(-1)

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
kAudioFormatFlagIsFloat :: u32(0x1)
@(private)
kAudioFormatFlagIsSignedInteger :: u32(0x4)
@(private)
kAudioFormatFlagIsNonInterleaved :: u32(0x20)
@(private)
kCMSampleBufferFlag_AudioBufferList_Assure16ByteAlignment :: u32(1)
@(private)
MACOS_AUDIO_RING_BYTES :: 65536

@(private)
AudioBuffer :: struct {
	mNumberChannels: u32,
	mDataByteSize:   u32,
	mData:           rawptr,
}
#assert(size_of(AudioBuffer) == 16)

@(private)
AudioBufferList_8 :: struct {
	mNumberBuffers: u32,
	mBuffers:       [8]AudioBuffer,
}
#assert(offset_of(AudioBufferList_8, mBuffers) == 8)

@(private)
AudioStreamBasicDescription :: struct {
	mSampleRate:       f64,
	mFormatID:         u32,
	mFormatFlags:      u32,
	mBytesPerPacket:   u32,
	mFramesPerPacket:  u32,
	mBytesPerFrame:    u32,
	mChannelsPerFrame: u32,
	mBitsPerChannel:   u32,
	mReserved:         u32,
}
#assert(size_of(AudioStreamBasicDescription) == 40)

@(private)
dispatch_queue_t :: rawptr
@(private)
IOPMAssertionID :: u32
@(private)
IOPMAssertionLevel :: u32
@(private)
IOReturn :: i32
@(private)
kIOPMAssertionLevelOn :: IOPMAssertionLevel(255)

@(default_calling_convention = "c")
foreign libc_darwin {
	_NSConcreteStackBlock: intrinsics.objc_class
	dispatch_queue_create :: proc(label: cstring, attr: rawptr) -> dispatch_queue_t ---
	dispatch_release :: proc(object: rawptr) ---
}

@(default_calling_convention = "c")
foreign libobjc_darwin {
	objc_autoreleasePoolPush :: proc() -> rawptr ---
	objc_autoreleasePoolPop :: proc(pool: rawptr) ---
}

// Reference public exported constants from ScreenCaptureKit and AppKit so both
// frameworks stay linked in the Mach-O binary and are loaded by dyld before Odin's
// startup runtime caches @(objc_class) class pointers.
@(default_calling_convention = "c")
foreign ScreenCaptureKit {
	SCStreamErrorDomain: ^Mac_NSString
	SCStreamFrameInfoStatus: CFStringRef
	SCStreamFrameInfoDirtyRects: CFStringRef
}

@(default_calling_convention = "c")
foreign AppKit_Mac {
	NSPasteboardTypeString: ^Mac_NSString
}

@(default_calling_convention = "c")
foreign CoreGraphics {
	CGPreflightScreenCaptureAccess :: proc() -> bool ---
	CGRequestScreenCaptureAccess :: proc() -> bool ---
	CGPreflightPostEventAccess :: proc() -> bool ---
	CGRequestPostEventAccess :: proc() -> bool ---
	CGMainDisplayID :: proc() -> CGDirectDisplayID ---
	CGDisplayBounds :: proc(display: CGDirectDisplayID) -> CGRect ---
	CGDisplayPixelsWide :: proc(display: CGDirectDisplayID) -> c.size_t ---
	CGDisplayPixelsHigh :: proc(display: CGDirectDisplayID) -> c.size_t ---
	CGDisplayCopyDisplayMode :: proc(display: CGDirectDisplayID) -> CGDisplayModeRef ---
	CGDisplayModeGetPixelWidth :: proc(mode: CGDisplayModeRef) -> c.size_t ---
	CGDisplayModeGetPixelHeight :: proc(mode: CGDisplayModeRef) -> c.size_t ---
	CGDisplayModeRelease :: proc(mode: CGDisplayModeRef) ---
	CGRectMakeWithDictionaryRepresentation :: proc(dict: CFDictionaryRef, rect: ^CGRect) -> bool ---

	CGEventSourceCreate :: proc(stateID: i32) -> CGEventSourceRef ---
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
	CGEventSetType :: proc(event: CGEventRef, type: CGEventType) ---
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
	CMSampleBufferGetNumSamples :: proc(sbuf: rawptr) -> c.long ---
	CMAudioFormatDescriptionGetStreamBasicDescription :: proc(desc: CMFormatDescriptionRef) -> ^AudioStreamBasicDescription ---
	CMSampleBufferCopyPCMDataIntoAudioBufferList :: proc(
		sbuf: rawptr,
		frameOffset: i32,
		numFrames: i32,
		bufferList: ^AudioBufferList_8,
	) -> OSStatus ---
}

@(default_calling_convention = "c")
foreign IOKit_Mac {
	IOPMAssertionCreateWithName :: proc(
		assertionType: CFStringRef,
		assertionLevel: IOPMAssertionLevel,
		assertionName: CFStringRef,
		assertionID: ^IOPMAssertionID,
	) -> IOReturn ---
	IOPMAssertionRelease :: proc(assertionID: IOPMAssertionID) -> IOReturn ---
}

// Objective-C class stubs for ScreenCaptureKit & AppKit NSPasteboard.
@(private, objc_class = "NSObject")
Mac_NSObject :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "NSString")
Mac_NSString :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "NSArray")
Mac_NSArray :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "NSMutableArray")
Mac_NSMutableArray :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "NSError")
Mac_NSError :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "NSPasteboard")
Mac_NSPasteboard :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "NSPasteboardItem")
Mac_NSPasteboardItem :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "NSURL")
Mac_NSURL :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "NSData")
Mac_NSData :: struct { using _: intrinsics.objc_object }
@(private, objc_class = "NSBitmapImageRep")
Mac_NSBitmapImageRep :: struct { using _: intrinsics.objc_object }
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

@(private)
mac_nserror_info :: proc(err: ^Mac_NSError) -> (code: c.long, desc: cstring) {
	if err == nil {
		return 0, nil
	}
	code = intrinsics.objc_send(c.long, err, "code")
	if ns_desc := intrinsics.objc_send(^Mac_NSString, err, "localizedDescription"); ns_desc != nil {
		desc = intrinsics.objc_send(cstring, ns_desc, "UTF8String")
	}
	return code, desc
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
	err:     ^Mac_NSError,
}

@(private)
SC_Content_Block :: struct {
	isa:        rawptr,
	flags:      c.int,
	reserved:   c.int,
	invoke:     proc "c" (blk: ^SC_Content_Block, content: ^Mac_SCShareableContent, err: ^Mac_NSError),
	descriptor: ^ObjC_Block_Descriptor,
	wait:       ^SC_Content_Wait,
}

@(private)
g_content_block_desc := ObjC_Block_Descriptor{reserved = 0, size = size_of(SC_Content_Block)}

@(private)
sc_content_completion_cb :: proc "c" (blk: ^SC_Content_Block, content: ^Mac_SCShareableContent, err: ^Mac_NSError) {
	if blk == nil || blk.wait == nil {
		return
	}
	w := blk.wait
	sync.mutex_lock(&w.mu)
	if content != nil {
		w.content = intrinsics.objc_send(^Mac_SCShareableContent, content, "retain")
	}
	if err != nil {
		w.err = intrinsics.objc_send(^Mac_NSError, err, "retain")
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
	err:  ^Mac_NSError,
}

@(private)
SC_Err_Block :: struct {
	isa:        rawptr,
	flags:      c.int,
	reserved:   c.int,
	invoke:     proc "c" (blk: ^SC_Err_Block, err: ^Mac_NSError),
	descriptor: ^ObjC_Block_Descriptor,
	wait:       ^SC_Err_Wait,
}

@(private)
g_err_block_desc := ObjC_Block_Descriptor{reserved = 0, size = size_of(SC_Err_Block)}

@(private)
sc_err_completion_cb :: proc "c" (blk: ^SC_Err_Block, err: ^Mac_NSError) {
	if blk == nil || blk.wait == nil {
		return
	}
	w := blk.wait
	sync.mutex_lock(&w.mu)
	w.ok = (err == nil)
	if err != nil {
		w.err = intrinsics.objc_send(^Mac_NSError, err, "retain")
	}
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

@(private)
Mac_Mod_Key :: enum {
	LShift,
	RShift,
	LCtrl,
	RCtrl,
	LAlt,
	RAlt,
	LCmd,
	RCmd,
}

@(private)
macos_mod_key_for_vk :: proc(vk: u16) -> (key: Mac_Mod_Key, is_mod: bool) {
	switch vk {
	case 0x38: return .LShift, true
	case 0x3C: return .RShift, true
	case 0x3B: return .LCtrl, true
	case 0x3E: return .RCtrl, true
	case 0x3A: return .LAlt, true
	case 0x3D: return .RAlt, true
	case 0x37: return .LCmd, true
	case 0x36: return .RCmd, true
	}
	return .LShift, false
}

@(private)
macos_compute_mod_flags :: proc(held: bit_set[Mac_Mod_Key]) -> CGEventFlags {
	flags: CGEventFlags = 0
	if .LShift in held || .RShift in held {
		flags |= kCGEventFlagMaskShift
	}
	if .LCtrl in held || .RCtrl in held {
		flags |= kCGEventFlagMaskControl
	}
	if .LAlt in held || .RAlt in held {
		flags |= kCGEventFlagMaskAlternate
	}
	if .LCmd in held || .RCmd in held {
		flags |= kCGEventFlagMaskCommand
	}
	return flags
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
	display_id:      CGDirectDisplayID,
	backing_w:       int,
	backing_h:       int,
	req_w:           int,
	req_h:           int,
	desktop_scale:   u32,

	// ScreenCaptureKit objects
	stream:          ^Mac_SCStream,
	delegate:        ^Mac_NSObject,
	sample_queue:    dispatch_queue_t,
	audio_queue:     dispatch_queue_t,

	// ScreenCaptureKit system audio (SCStreamOutputTypeAudio, macOS 13+) -> S16LE ring buffer
	enable_audio:        bool,
	audio_active:        bool,
	audio_ready:         bool,
	audio_mu:            sync.Mutex,
	audio_ring:          []u8,
	audio_rpos:          int,
	audio_wpos:          int,
	audio_len:           int,
	audio_out_rate:      u32,
	audio_out_channels:  u16,
	audio_chunk_bytes:   int,
	audio_silent_streak: int,
	// Audio diagnostics (atomic / audio_mu-protected, logged in -v mode)
	audio_cb_count:      u64,
	audio_abl_err_count: u64,
	audio_last_abl_err:  OSStatus,
	audio_ingested:      u64,
	audio_chunks_sent:   u64,
	audio_chunks_silent: u64,
	audio_logged_fmt:    bool,
	audio_last_asbd:     AudioStreamBasicDescription,
	audio_last_nbufs:    u32,

	// Latest frame & stream health protected by frame_mu; wake_fds[0] is polled in session.odin
	zero_copy_nv12:   bool, // True when SCStream outputs 420v IOSurface CVPixelBuffer directly for VideoToolbox
	frame_mu:         sync.Mutex,
	latest_pb:        CVPixelBufferRef, // Retained 420v IOSurface CVPixelBuffer (zero-copy fast path)
	dirty_rects:      [32]egfx.Rect16,
	dirty_count:      int,
	dirty_full:       bool,
	have_first_frame: bool,
	latest_bgra:      []u8,
	frame_dirty:      bool,
	stream_stopped:   bool,
	stop_err:         ^Mac_NSError,
	wake_fds:         [2]posix.FD,
	last_disp_check:  time.Tick,
	last_reopen_try:  time.Tick,
	last_pb_check:    time.Tick,

	// Live mouse/keyboard state for accurate CGEvent drags and isolated private event source
	event_src:       CGEventSourceRef,
	mouse_x:         f64,
	mouse_y:         f64,
	left_down:       bool,
	right_down:      bool,
	middle_down:     bool,
	held_mods:       bit_set[Mac_Mod_Key],
	mod_flags:       CGEventFlags,

	// NSPasteboard change tracking
	last_pb_change:     c.long,
	injected_pb_change: c.long,
	has_injected_pb:    bool,

	// IOKit PreventUserIdleDisplaySleep assertion held for active session lifetime
	pm_assertion_id:  IOPMAssertionID,
	has_pm_assertion: bool,
}

@(private)
f32_to_i16_sample :: #force_inline proc "contextless" (v: f32) -> i16 {
	clamped := clamp(v, -1.0, 1.0)
	scaled := clamped * 32767.0
	if scaled >= 32767.0 {
		return 32767
	}
	if scaled <= -32768.0 {
		return -32768
	}
	return i16(scaled)
}

@(private)
macos_audio_ring_push_s16 :: proc "contextless" (b: ^MacOS_Backend, sample: i16) {
	cap_n := len(b.audio_ring)
	if cap_n < 8 {
		return
	}
	if b.audio_len + 2 > cap_n {
		// Drop oldest 4-byte aligned audio frame so latency stays low.
		drop := min(4, b.audio_len)
		b.audio_rpos = (b.audio_rpos + drop) % cap_n
		b.audio_len -= drop
	}
	u := u16(sample)
	b.audio_ring[b.audio_wpos] = u8(u & 0xFF)
	b.audio_wpos = (b.audio_wpos + 1) % cap_n
	b.audio_ring[b.audio_wpos] = u8((u >> 8) & 0xFF)
	b.audio_wpos = (b.audio_wpos + 1) % cap_n
	b.audio_len += 2
}

@(private)
macos_audio_read_sample_f32 :: proc "contextless" (
	abl: ^AudioBufferList_8,
	is_float: bool,
	is_non_interleaved: bool,
	is_s16: bool,
	in_ch: int,
	frame_idx: int,
	ch: int,
) -> f32 {
	c_idx := ch if ch < in_ch else 0
	if is_non_interleaved {
		if c_idx >= int(abl.mNumberBuffers) {
			return 0
		}
		buf := abl.mBuffers[c_idx]
		if buf.mData == nil {
			return 0
		}
		if is_float {
			if (frame_idx + 1) * 4 > int(buf.mDataByteSize) {
				return 0
			}
			return (cast([^]f32)buf.mData)[frame_idx]
		}
		if is_s16 {
			if (frame_idx + 1) * 2 > int(buf.mDataByteSize) {
				return 0
			}
			return f32((cast([^]i16)buf.mData)[frame_idx]) / 32768.0
		}
		return 0
	}
	if abl.mNumberBuffers == 0 || abl.mBuffers[0].mData == nil {
		return 0
	}
	buf := abl.mBuffers[0]
	idx := frame_idx * in_ch + c_idx
	if is_float {
		if (idx + 1) * 4 > int(buf.mDataByteSize) {
			return 0
		}
		return (cast([^]f32)buf.mData)[idx]
	}
	if is_s16 {
		if (idx + 1) * 2 > int(buf.mDataByteSize) {
			return 0
		}
		return f32((cast([^]i16)buf.mData)[idx]) / 32768.0
	}
	return 0
}

// Convert ScreenCaptureKit LPCM AudioBufferList (planar/interleaved Float32 or S16) into S16LE
// interleaved frames in b.audio_ring (contextless so safe inside GCD proc "c" callbacks).
macos_audio_ingest_abl :: proc "contextless" (
	b: ^MacOS_Backend,
	asbd: ^AudioStreamBasicDescription,
	abl: ^AudioBufferList_8,
	num_frames: int,
) -> bool {
	if b == nil || asbd == nil || abl == nil || num_frames <= 0 || abl.mNumberBuffers == 0 {
		return false
	}
	in_rate := int(asbd.mSampleRate + 0.5)
	in_ch := int(asbd.mChannelsPerFrame)
	if in_rate < 8000 || in_rate > 192000 || in_ch < 1 || in_ch > 8 {
		return false
	}
	is_float := (asbd.mFormatFlags & kAudioFormatFlagIsFloat) != 0 && asbd.mBitsPerChannel == 32
	is_s16 := (asbd.mFormatFlags & kAudioFormatFlagIsSignedInteger) != 0 && asbd.mBitsPerChannel == 16
	is_non_interleaved := (asbd.mFormatFlags & kAudioFormatFlagIsNonInterleaved) != 0
	if !is_float && !is_s16 {
		return false
	}

	sync.mutex_lock(&b.audio_mu)
	defer sync.mutex_unlock(&b.audio_mu)
	if !b.audio_ready || len(b.audio_ring) < 8 || b.audio_out_rate == 0 || b.audio_out_channels == 0 {
		return false
	}

	out_rate := int(b.audio_out_rate)
	out_ch := int(b.audio_out_channels)

	if in_rate == out_rate {
		for f in 0 ..< num_frames {
			if out_ch == 1 {
				if in_ch >= 2 {
					l := macos_audio_read_sample_f32(abl, is_float, is_non_interleaved, is_s16, in_ch, f, 0)
					r := macos_audio_read_sample_f32(abl, is_float, is_non_interleaved, is_s16, in_ch, f, 1)
					macos_audio_ring_push_s16(b, f32_to_i16_sample(0.5 * (l + r)))
				} else {
					s := macos_audio_read_sample_f32(abl, is_float, is_non_interleaved, is_s16, in_ch, f, 0)
					macos_audio_ring_push_s16(b, f32_to_i16_sample(s))
				}
			} else {
				for ch in 0 ..< out_ch {
					s := macos_audio_read_sample_f32(abl, is_float, is_non_interleaved, is_s16, in_ch, f, ch)
					macos_audio_ring_push_s16(b, f32_to_i16_sample(s))
				}
			}
		}
	} else {
		// Linear resampling when client negotiated a different sample rate (e.g. 48kHz -> 44.1kHz).
		out_frames := max((num_frames * out_rate) / in_rate, 1)
		step := f64(in_rate) / f64(out_rate)
		for of in 0 ..< out_frames {
			src_pos := f64(of) * step
			i0 := min(int(src_pos), num_frames - 1)
			i1 := min(i0 + 1, num_frames - 1)
			frac := f32(src_pos - f64(i0))
			if out_ch == 1 {
				s0 := macos_audio_read_sample_f32(abl, is_float, is_non_interleaved, is_s16, in_ch, i0, 0)
				s1 := macos_audio_read_sample_f32(abl, is_float, is_non_interleaved, is_s16, in_ch, i1, 0)
				if in_ch >= 2 {
					s0 = 0.5 * (s0 + macos_audio_read_sample_f32(abl, is_float, is_non_interleaved, is_s16, in_ch, i0, 1))
					s1 = 0.5 * (s1 + macos_audio_read_sample_f32(abl, is_float, is_non_interleaved, is_s16, in_ch, i1, 1))
				}
				macos_audio_ring_push_s16(b, f32_to_i16_sample(s0 + (s1 - s0) * frac))
			} else {
				for ch in 0 ..< out_ch {
					s0 := macos_audio_read_sample_f32(abl, is_float, is_non_interleaved, is_s16, in_ch, i0, ch)
					s1 := macos_audio_read_sample_f32(abl, is_float, is_non_interleaved, is_s16, in_ch, i1, ch)
					macos_audio_ring_push_s16(b, f32_to_i16_sample(s0 + (s1 - s0) * frac))
				}
			}
		}
	}

	b.audio_ingested += u64(num_frames)
	return b.audio_len >= b.audio_chunk_bytes && b.audio_chunk_bytes > 0
}

@(private)
ordp_sc_did_output_sample :: proc "c" (self: objc.id, _cmd: objc.SEL, stream: rawptr, sample_buf: rawptr, output_type: c.long) {
	_ = self
	_ = _cmd
	pool := objc_autoreleasePoolPush()
	defer objc_autoreleasePoolPop(pool)
	if sample_buf == nil || CMSampleBufferIsValid(sample_buf) == 0 {
		return
	}

	// SCStreamOutputTypeAudio == 1 (macOS 13+ native system audio capture)
	if output_type == 1 {
		num_samples := int(CMSampleBufferGetNumSamples(sample_buf))
		if num_samples <= 0 {
			return
		}
		fdesc := CMSampleBufferGetFormatDescription(sample_buf)
		if fdesc == nil {
			return
		}
		asbd := CMAudioFormatDescriptionGetStreamBasicDescription(fdesc)
		if asbd == nil {
			return
		}
		in_ch := int(asbd.mChannelsPerFrame)
		bpf := int(asbd.mBytesPerFrame)
		if in_ch < 1 || in_ch > 8 || bpf < 1 || bpf > 32 {
			return
		}
		is_non_interleaved := (asbd.mFormatFlags & kAudioFormatFlagIsNonInterleaved) != 0

		sync.mutex_lock(&g_mac_desktop_mu)
		b := cast(^MacOS_Backend)g_mac_active_backend
		if b == nil || !b.active || rawptr(b.stream) != stream {
			sync.mutex_unlock(&g_mac_desktop_mu)
			return
		}

		// Copy PCM frames out of CMSampleBuffer into a contiguous stack AudioBufferList
		// using CMSampleBufferCopyPCMDataIntoAudioBufferList (handles multi-segment /
		// discontiguous CoreMedia block buffers cleanly without ArrayTooSmall -12737).
		AUDIO_COPY_CHUNK :: 512
		pcm_scratch: [8 * AUDIO_COPY_CHUNK * 4]u8
		max_chunk := min(AUDIO_COPY_CHUNK, len(pcm_scratch) / max(in_ch * bpf, 1))
		if max_chunk < 1 {
			sync.mutex_unlock(&g_mac_desktop_mu)
			return
		}

		last_st: OSStatus = 0
		last_nbufs: u32 = 0
		should_wake := false
		offset := 0
		for offset < num_samples {
			chunk := min(max_chunk, num_samples - offset)
			abl: AudioBufferList_8
			if is_non_interleaved {
				abl.mNumberBuffers = u32(in_ch)
				stride := chunk * bpf
				for c_idx in 0 ..< in_ch {
					abl.mBuffers[c_idx] = AudioBuffer{
						mNumberChannels = 1,
						mDataByteSize   = u32(stride),
						mData           = &pcm_scratch[c_idx * stride],
					}
				}
			} else {
				abl.mNumberBuffers = 1
				abl.mBuffers[0] = AudioBuffer{
					mNumberChannels = u32(in_ch),
					mDataByteSize   = u32(chunk * bpf),
					mData           = &pcm_scratch[0],
				}
			}
			last_nbufs = abl.mNumberBuffers
			st := CMSampleBufferCopyPCMDataIntoAudioBufferList(sample_buf, i32(offset), i32(chunk), &abl)
			if st != 0 {
				last_st = st
				break
			}
			if macos_audio_ingest_abl(b, asbd, &abl, chunk) {
				should_wake = true
			}
			offset += chunk
		}

		sync.mutex_lock(&b.audio_mu)
		b.audio_cb_count += 1
		b.audio_last_asbd = asbd^
		b.audio_last_nbufs = last_nbufs
		if last_st != 0 {
			b.audio_abl_err_count += 1
			b.audio_last_abl_err = last_st
		}
		sync.mutex_unlock(&b.audio_mu)

		wake_fd := b.wake_fds[1]
		sync.mutex_unlock(&g_mac_desktop_mu)
		if should_wake && wake_fd >= 0 {
			sig: u8 = 2
			_ = posix.write(wake_fd, &sig, 1)
		}
		return
	}

	// SCStreamOutputTypeScreen == 0
	if output_type != 0 {
		return
	}

	// Inspect ScreenCaptureKit frame attachment metadata: skip Idle / Blank / Suspended / Stopped frames.
	att_dict: CFDictionaryRef = nil
	is_started_frame := false
	if attachments := CMSampleBufferGetSampleAttachmentsArray(sample_buf, 0); attachments != nil && CFArrayGetCount(attachments) > 0 {
		att_dict = cast(CFDictionaryRef)CFArrayGetValueAtIndex(attachments, 0)
		if att_dict != nil && SCStreamFrameInfoStatus != nil {
			if st_num := cast(CFNumberRef)CFDictionaryGetValue(att_dict, rawptr(SCStreamFrameInfoStatus)); st_num != nil {
				status_val: i64 = 0
				if CFNumberGetValue(st_num, kCFNumberSInt64Type, &status_val) != 0 {
					// SCFrameStatusComplete == 0, SCFrameStatusStarted == 4
					if status_val != 0 && status_val != 4 {
						return
					}
					is_started_frame = (status_val == 4)
				}
			}
		}
	}

	pb := CMSampleBufferGetImageBuffer(sample_buf)
	if pb == nil {
		return
	}

	sync.mutex_lock(&g_mac_desktop_mu)
	b := cast(^MacOS_Backend)g_mac_active_backend
	if b == nil || !b.active || rawptr(b.stream) != stream {
		sync.mutex_unlock(&g_mac_desktop_mu)
		return
	}
	sync.mutex_lock(&b.frame_mu)
	sync.mutex_unlock(&g_mac_desktop_mu)

	// Zero-copy 420v IOSurface fast path: retain CVPixelBufferRef directly for VideoToolbox
	// and accumulate ScreenCaptureKit's hardware dirty rects (zero CPU pixel copies / tile diffing).
	if b.zero_copy_nv12 {
		if int(CVPixelBufferGetWidth(pb)) != b.width || int(CVPixelBufferGetHeight(pb)) != b.height {
			sync.mutex_unlock(&b.frame_mu)
			return
		}
		if !b.have_first_frame || is_started_frame {
			b.dirty_full = true
		} else if !b.dirty_full {
			added_any := false
			if att_dict != nil && SCStreamFrameInfoDirtyRects != nil {
				if arr := cast(CFArrayRef)CFDictionaryGetValue(att_dict, rawptr(SCStreamFrameInfoDirtyRects)); arr != nil {
					cnt := int(CFArrayGetCount(arr))
					dict_tid := CFDictionaryGetTypeID()
					if cnt == 0 {
						// Complete frame with empty dirty rects -> nothing changed visually; skip.
						sync.mutex_unlock(&b.frame_mu)
						return
					}
					for i in 0 ..< cnt {
						elem := CFArrayGetValueAtIndex(arr, CFIndex(i))
						if elem == nil || CFGetTypeID(elem) != dict_tid {
							b.dirty_full = true
							break
						}
						rc: CGRect
						if !CGRectMakeWithDictionaryRepresentation(cast(CFDictionaryRef)elem, &rc) {
							b.dirty_full = true
							break
						}
						if rc.size.width <= 0 || rc.size.height <= 0 {
							continue
						}
						x0 := clamp(int(rc.origin.x) & ~int(1), 0, b.width)
						y0 := clamp(int(rc.origin.y) & ~int(1), 0, b.height)
						x1 := clamp((int(rc.origin.x + rc.size.width + 0.999) + 1) & ~int(1), 0, b.width)
						y1 := clamp((int(rc.origin.y + rc.size.height + 0.999) + 1) & ~int(1), 0, b.height)
						if x1 <= x0 || y1 <= y0 {
							continue
						}
						if b.dirty_count >= len(b.dirty_rects) {
							b.dirty_full = true
							break
						}
						b.dirty_rects[b.dirty_count] = egfx.Rect16{
							left   = u16(x0),
							top    = u16(y0),
							right  = u16(x1),
							bottom = u16(y1),
						}
						b.dirty_count += 1
						added_any = true
					}
				} else {
					b.dirty_full = true
				}
			} else {
				b.dirty_full = true
			}
			if !b.dirty_full && !added_any {
				sync.mutex_unlock(&b.frame_mu)
				return
			}
		}

		old_pb := b.latest_pb
		b.latest_pb = CVPixelBufferRetain(pb)
		b.have_first_frame = true
		b.frame_dirty = true
		wake_fd := b.wake_fds[1]
		sync.mutex_unlock(&b.frame_mu)

		if old_pb != nil {
			CVPixelBufferRelease(old_pb)
		}
		if wake_fd >= 0 {
			sig: u8 = 1
			_ = posix.write(wake_fd, &sig, 1)
		}
		return
	}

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
		b.have_first_frame = true
		b.frame_dirty = true
		if b.wake_fds[1] >= 0 {
			sig: u8 = 1
			_ = posix.write(b.wake_fds[1], &sig, 1)
		}
	}
}

@(private)
ordp_sc_did_stop_with_error :: proc "c" (self: objc.id, _cmd: objc.SEL, stream: rawptr, err: ^Mac_NSError) {
	_ = self
	_ = _cmd
	sync.mutex_lock(&g_mac_desktop_mu)
	b := cast(^MacOS_Backend)g_mac_active_backend
	if b == nil || !b.active || rawptr(b.stream) != stream {
		sync.mutex_unlock(&g_mac_desktop_mu)
		return
	}
	sync.mutex_lock(&b.frame_mu)
	sync.mutex_unlock(&g_mac_desktop_mu)
	defer sync.mutex_unlock(&b.frame_mu)

	b.stream_stopped = true
	if err != nil {
		if b.stop_err != nil {
			intrinsics.objc_send(nil, b.stop_err, "release")
		}
		b.stop_err = intrinsics.objc_send(^Mac_NSError, err, "retain")
	}
	if b.wake_fds[1] >= 0 {
		sig: u8 = 1
		_ = posix.write(b.wake_fds[1], &sig, 1)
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
		stop_sel := objc.sel_registerName("stream:didStopWithError:")
		_ = objc.class_addMethod(cls, stop_sel, cast(objc.IMP)ordp_sc_did_stop_with_error, "v@:@@")
		objc.objc_registerClassPair(cls)
	}
	inst := cast(^Mac_NSObject)objc.class_createInstance(cls, 0)
	if inst == nil {
		return nil
	}
	return intrinsics.objc_send(^Mac_NSObject, inst, "init")
}

// Check macOS Screen Recording permission and trigger the system prompt if not yet granted.
macos_check_screen_recording_permission :: proc() -> bool {
	if CGPreflightScreenCaptureAccess() {
		return true
	}
	_ = CGRequestScreenCaptureAccess()
	fmt.eprintln("[ordpd] macOS Screen Recording permission is required.")
	fmt.eprintln("[ordpd] Grant access to your terminal (or ordpd) in System Settings -> Privacy & Security -> Screen & System Audio Recording, then restart ordpd.")
	return false
}

// Check macOS Accessibility (PostEvent) permission needed for CGEvent mouse/keyboard injection.
macos_check_accessibility_permission :: proc() -> bool {
	if CGPreflightPostEventAccess() {
		return true
	}
	_ = CGRequestPostEventAccess()
	fmt.eprintln("[ordpd] macOS Accessibility permission is required for remote mouse/keyboard input.")
	fmt.eprintln("[ordpd] Grant access to your terminal (or ordpd) in System Settings -> Privacy & Security -> Accessibility, then restart ordpd.")
	return false
}

// Acquire an IOKit display-sleep prevention assertion so macOS does not idle-sleep/lock mid-session.
macos_sleep_assertion_acquire :: proc() -> (id: IOPMAssertionID, ok: bool) {
	pool := objc_autoreleasePoolPush()
	defer objc_autoreleasePoolPop(pool)

	assert_type := cast(CFStringRef)mac_ns_str("PreventUserIdleDisplaySleep")
	assert_name := cast(CFStringRef)mac_ns_str("ordpd active remote desktop session")
	if IOPMAssertionCreateWithName(assert_type, kIOPMAssertionLevelOn, assert_name, &id) == 0 {
		return id, true
	}
	return 0, false
}

macos_sleep_assertion_release :: proc(id: IOPMAssertionID) {
	_ = IOPMAssertionRelease(id)
}

@(private)
MACOS_MAX_CAPTURE_W :: 3840
@(private)
MACOS_MAX_CAPTURE_H :: 2160

@(private)
fit_capture_aspect :: proc(src_w, src_h, max_w, max_h: int) -> (int, int) {
	w := max(src_w, 200)
	h := max(src_h, 200)
	if w > max_w || h > max_h {
		scale_w := f64(max_w) / f64(w)
		scale_h := f64(max_h) / f64(h)
		scale := min(scale_w, scale_h)
		w = int(f64(w) * scale + 0.5)
		h = int(f64(h) * scale + 0.5)
	}
	w = max(min(w, max_w) & ~int(1), 200)
	h = max(min(h, max_h) & ~int(1), 200)
	return w, h
}

// Choose the sharpest aspect-preserving ScreenCaptureKit output size for the active display.
// On macOS single-user mirror mode, always capture at the display's full native backing pixel
// resolution (e.g. 3840x2160 on a 4K Retina Mac, aspect-preserving capped at 4K UHD) so clients
// never get downgraded to 1x logical (1920x1080) on reconnect or when desktopScaleFactor is 100%.
macos_choose_capture_size :: proc(
	logical_w, logical_h: int,
	backing_w, backing_h: int,
	req_w, req_h: int,
	desktop_scale: u32,
) -> (cap_w, cap_h: int) {
	_ = req_w
	_ = req_h
	_ = desktop_scale
	bw := backing_w if backing_w >= 200 else logical_w
	bh := backing_h if backing_h >= 200 else logical_h
	return fit_capture_aspect(bw, bh, MACOS_MAX_CAPTURE_W, MACOS_MAX_CAPTURE_H)
}

// Pump the main-thread CoreFoundation RunLoop briefly inside an autorelease pool so
// CoreGraphics/SkyLight processes display reconfiguration events without leaking ObjC objects.
macos_pump_runloop :: proc() {
	pool := objc_autoreleasePoolPush()
	defer objc_autoreleasePoolPop(pool)
	_ = CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.0, 1)
}

@(private)
macos_query_display_id_geometry :: proc(did: CGDirectDisplayID) -> (bounds: CGRect, pix_w, pix_h: int, ok: bool) {
	if did == 0 {
		return {}, 0, 0, false
	}
	bounds = CGDisplayBounds(did)
	lw := int(bounds.size.width)
	lh := int(bounds.size.height)
	pw := int(CGDisplayPixelsWide(did))
	ph := int(CGDisplayPixelsHigh(did))
	if mode := CGDisplayCopyDisplayMode(did); mode != nil {
		mw := int(CGDisplayModeGetPixelWidth(mode))
		mh := int(CGDisplayModeGetPixelHeight(mode))
		CGDisplayModeRelease(mode)
		if mw >= 200 && mh >= 200 {
			pw = mw
			ph = mh
		}
	}
	// Our own CGVirtualDisplay is explicitly configured for HiDPI backing pixels (e.g. 3840x2160);
	// guard against transient/cached 1x logical mode reports right after display creation.
	if did == macos_virtual_display_active_id() {
		if vbw, vbh, vact := macos_virtual_display_target_backing(); vact && vbw >= 200 && vbh >= 200 {
			pw = max(pw, vbw)
			ph = max(ph, vbh)
			if lw < 200 || lh < 200 {
				bounds = CGRect{origin = {0, 0}, size = {f64(vbw / 2), f64(vbh / 2)}}
				lw = vbw / 2
				lh = vbh / 2
			}
		}
	}
	if lw >= 200 && lh >= 200 && pw >= 200 && ph >= 200 {
		return bounds, pw, ph, true
	}
	return bounds, pw, ph, false
}

@(private)
macos_query_main_display_geometry :: proc() -> (main_id: CGDirectDisplayID, bounds: CGRect, pix_w, pix_h: int) {
	// 1. If ordpd created a virtual 4K HiDPI display (--virtual-display), prefer it.
	if vdid := macos_virtual_display_active_id(); vdid != 0 {
		if vb, vpw, vph, vok := macos_query_display_id_geometry(vdid); vok {
			return vdid, vb, vpw, vph
		}
	}

	// 2. Try CGMainDisplayID() if it is actually online/valid (macOS can briefly report a stale
	//    1x1 offline display ID from CGMainDisplayID() after virtual display teardown).
	cid := CGMainDisplayID()
	if cb, cpw, cph, cok := macos_query_display_id_geometry(cid); cok {
		return cid, cb, cpw, cph
	}

	// 3. Fall back to scanning CGGetActiveDisplayList / CGGetOnlineDisplayList for the best valid display.
	best_id: CGDirectDisplayID = 0
	best_bounds: CGRect
	best_pw, best_ph := 0, 0
	lists := [2]proc "c" (u32, [^]CGDirectDisplayID, ^u32) -> CGError{CGGetActiveDisplayList, CGGetOnlineDisplayList}
	for list_fn in lists {
		ids: [16]CGDirectDisplayID
		cnt: u32 = 0
		if list_fn(len(ids), &ids[0], &cnt) != 0 {
			continue
		}
		for i in 0 ..< int(cnt) {
			did := ids[i]
			if db, dpw, dph, dok := macos_query_display_id_geometry(did); dok {
				if best_id == 0 || (db.origin.x == 0 && db.origin.y == 0) || (dpw * dph > best_pw * best_ph) {
					best_id = did
					best_bounds = db
					best_pw = dpw
					best_ph = dph
				}
			}
		}
		if best_id != 0 {
			return best_id, best_bounds, best_pw, best_ph
		}
	}

	// Final fallback if no valid display was found yet.
	return cid, CGDisplayBounds(cid), max(int(CGDisplayPixelsWide(cid)), 1280), max(int(CGDisplayPixelsHigh(cid)), 720)
}

@(private)
macos_backend_stop_stream :: proc(b: ^MacOS_Backend, skip_stop_call: bool) {
	if b == nil {
		return
	}
	sync.mutex_lock(&g_mac_desktop_mu)
	sync.mutex_lock(&b.frame_mu)
	old_stream := b.stream
	b.stream = nil
	b.stream_stopped = false
	old_stop_err := b.stop_err
	b.stop_err = nil
	old_pb := b.latest_pb
	b.latest_pb = nil
	b.frame_dirty = false
	b.have_first_frame = false
	b.dirty_count = 0
	b.dirty_full = true
	sync.mutex_unlock(&b.frame_mu)
	sync.mutex_unlock(&g_mac_desktop_mu)

	if old_pb != nil {
		CVPixelBufferRelease(old_pb)
	}
	if old_stop_err != nil {
		intrinsics.objc_send(nil, old_stop_err, "release")
	}
	if old_stream != nil {
		if !skip_stop_call {
			swait := new(SC_Err_Wait)
			sblk := SC_Err_Block {
				isa        = &_NSConcreteStackBlock,
				invoke     = sc_err_completion_cb,
				descriptor = &g_err_block_desc,
				wait       = swait,
			}
			intrinsics.objc_send(nil, old_stream, "stopCaptureWithCompletionHandler:", &sblk)
			sync.mutex_lock(&swait.mu)
			for !swait.done {
				if !sync.cond_wait_with_timeout(&swait.cond, &swait.mu, 1 * time.Second) {
					break
				}
			}
			done := swait.done
			stop_err := swait.err
			sync.mutex_unlock(&swait.mu)
			if stop_err != nil {
				intrinsics.objc_send(nil, stop_err, "release")
			}
			if done {
				free(swait)
			}
		}
		intrinsics.objc_send(nil, old_stream, "release")
	}
	if b.delegate != nil {
		intrinsics.objc_send(nil, b.delegate, "release")
		b.delegate = nil
	}
	if b.sample_queue != nil {
		dispatch_release(b.sample_queue)
		b.sample_queue = nil
	}
	if b.audio_queue != nil {
		dispatch_release(b.audio_queue)
		b.audio_queue = nil
	}
	b.audio_active = false
}

@(private)
macos_backend_start_stream :: proc(b: ^MacOS_Backend, is_reopen: bool) -> (ok: bool, resized: bool) {
	pool := objc_autoreleasePoolPush()
	defer objc_autoreleasePoolPop(pool)

	// If --virtual-display is armed and macOS fell back to a headless/low-res display (e.g.
	// after Apple Screen Sharing disconnected), bring up the virtual 4K HiDPI display now.
	_ = macos_virtual_display_ensure_active()

	main_id, bounds, pix_w, pix_h := macos_query_main_display_geometry()
	logical_w := bounds.size.width if bounds.size.width > 0 else 1280
	logical_h := bounds.size.height if bounds.size.height > 0 else 720
	cap_w, cap_h := macos_choose_capture_size(
		int(logical_w), int(logical_h),
		pix_w, pix_h,
		b.req_w, b.req_h,
		b.desktop_scale,
	)

	// 1. Query shareable displays via SCShareableContent.
	// When a virtual 4K HiDPI display was just brought online, ScreenCaptureKit's XPC daemon
	// may take ~150-500ms to index it; retry briefly instead of falling back to a 1080p dummy display.
	required_vdisp := macos_virtual_display_active_id()
	max_sc_tries := 6 if required_vdisp != 0 else 1
	content: ^Mac_SCShareableContent = nil
	target_disp: ^Mac_SCDisplay = nil
	target_did: CGDirectDisplayID = 0

	for attempt in 0 ..< max_sc_tries {
		if content != nil {
			intrinsics.objc_send(nil, content, "release")
			content = nil
		}
		cwait := new(SC_Content_Wait)
		cblk := SC_Content_Block {
			isa        = &_NSConcreteStackBlock,
			invoke     = sc_content_completion_cb,
			descriptor = &g_content_block_desc,
			wait       = cwait,
		}
		intrinsics.objc_send(nil, Mac_SCShareableContent, "getShareableContentWithCompletionHandler:", &cblk)

		content_timeout := (3 * time.Second) if is_reopen else (15 * time.Second)
		sync.mutex_lock(&cwait.mu)
		for !cwait.done {
			if !sync.cond_wait_with_timeout(&cwait.cond, &cwait.mu, content_timeout) {
				break
			}
		}
		got_content := cwait.done
		content = cwait.content
		content_err := cwait.err
		sync.mutex_unlock(&cwait.mu)
		if got_content {
			free(cwait)
		}
		if content == nil {
			if !is_reopen && attempt == max_sc_tries - 1 {
				if content_err != nil {
					code, desc := mac_nserror_info(content_err)
					if desc != nil {
						fmt.eprintf("[ordpd] ScreenCaptureKit failed to enumerate displays (code %d: %s)\n", code, desc)
					} else {
						fmt.eprintf("[ordpd] ScreenCaptureKit failed to enumerate displays (code %d)\n", code)
					}
					// SCStreamErrorUserDeclined == -3801
					if code == -3801 {
						_ = CGRequestScreenCaptureAccess()
						fmt.eprintln("[ordpd] Grant access in System Settings -> Privacy & Security -> Screen & System Audio Recording, then restart ordpd.")
					}
				} else if !got_content {
					fmt.eprintln("[ordpd] ScreenCaptureKit timed out waiting for displays (check Screen Recording permission prompt)")
				} else {
					fmt.eprintln("[ordpd] ScreenCaptureKit failed to enumerate displays (check Screen Recording permission)")
				}
			}
			if content_err != nil {
				intrinsics.objc_send(nil, content_err, "release")
			}
			return false, false
		}
		if content_err != nil {
			intrinsics.objc_send(nil, content_err, "release")
		}

		displays := intrinsics.objc_send(^Mac_NSArray, content, "displays")
		if displays != nil {
			disp_count := intrinsics.objc_send(c.ulong, displays, "count")
			target_disp = nil
			target_did = 0
			for i in 0 ..< disp_count {
				d := intrinsics.objc_send(^Mac_SCDisplay, displays, "objectAtIndex:", i)
				if d == nil {
					continue
				}
				did := intrinsics.objc_send(CGDirectDisplayID, d, "displayID")
				if did == main_id {
					target_disp = d
					target_did = did
					break
				}
				if required_vdisp == 0 && target_disp == nil {
					target_disp = d
					target_did = did
				}
			}
		}
		if target_disp != nil {
			break
		}
		if attempt + 1 < max_sc_tries {
			time.sleep(150 * time.Millisecond)
		}
	}
	defer if content != nil {
		intrinsics.objc_send(nil, content, "release")
	}
	if target_disp == nil {
		return false, false
	}

	// Ensure capture geometry matches the actual SCDisplay we selected (in case CGMainDisplayID
	// differed from SCShareableContent's live display).
	if target_did != 0 && target_did != main_id {
		if tb, tpw, tph, tok := macos_query_display_id_geometry(target_did); tok {
			main_id = target_did
			bounds = tb
			pix_w = tpw
			pix_h = tph
			logical_w = bounds.size.width if bounds.size.width >= 200 else 1280
			logical_h = bounds.size.height if bounds.size.height >= 200 else 720
			cap_w, cap_h = macos_choose_capture_size(
				int(logical_w), int(logical_h),
				pix_w, pix_h,
				b.req_w, b.req_h,
				b.desktop_scale,
			)
		}
	}

	// If --virtual-display is armed and ScreenCaptureKit only saw a low-res fallback display
	// (e.g. 1920x1080 right as Apple Screen Sharing tore down), activate the virtual 4K HiDPI
	// display now and abort this attempt so reopen immediately binds to the 4K virtual display.
	if is_reopen && macos_virtual_display_needs_activation(pix_w, pix_h) {
		if macos_virtual_display_ensure_active(force = true) {
			return false, false
		}
	}

	// 2. Build SCContentFilter + SCStreamConfiguration.
	empty_arr := intrinsics.objc_send(^Mac_NSArray, Mac_NSArray, "array")
	filter_alloc := intrinsics.objc_send(^Mac_SCContentFilter, Mac_SCContentFilter, "alloc")
	filter := intrinsics.objc_send(^Mac_SCContentFilter, filter_alloc, "initWithDisplay:excludingWindows:", target_disp, empty_arr)
	if filter == nil {
		return false, false
	}
	defer intrinsics.objc_send(nil, filter, "release")

	cfg_alloc := intrinsics.objc_send(^Mac_SCStreamConfiguration, Mac_SCStreamConfiguration, "alloc")
	sc_cfg := intrinsics.objc_send(^Mac_SCStreamConfiguration, cfg_alloc, "init")
	if sc_cfg == nil {
		return false, false
	}
	defer intrinsics.objc_send(nil, sc_cfg, "release")

	intrinsics.objc_send(nil, sc_cfg, "setWidth:", c.size_t(cap_w))
	intrinsics.objc_send(nil, sc_cfg, "setHeight:", c.size_t(cap_h))
	pix_fmt := kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange if b.zero_copy_nv12 else kCVPixelFormatType_32BGRA
	intrinsics.objc_send(nil, sc_cfg, "setPixelFormat:", pix_fmt)
	intrinsics.objc_send(nil, sc_cfg, "setScalesToFit:", u8(1))
	intrinsics.objc_send(nil, sc_cfg, "setShowsCursor:", u8(1))
	intrinsics.objc_send(nil, sc_cfg, "setQueueDepth:", c.long(3))
	// Prefer native Retina backing capture resolution (SCCaptureResolutionBest == 1, macOS 14+).
	if res_sel := objc.sel_registerName("setCaptureResolution:"); intrinsics.objc_send(u8, sc_cfg, "respondsToSelector:", res_sel) != 0 {
		intrinsics.objc_send(nil, sc_cfg, "setCaptureResolution:", c.long(1))
	}
	// Enable native macOS 13+ ScreenCaptureKit system audio capture when audio is enabled.
	want_sc_audio := false
	if b.enable_audio {
		if aud_sel := objc.sel_registerName("setCapturesAudio:"); intrinsics.objc_send(u8, sc_cfg, "respondsToSelector:", aud_sel) != 0 {
			intrinsics.objc_send(nil, sc_cfg, "setCapturesAudio:", u8(1))
			intrinsics.objc_send(nil, sc_cfg, "setSampleRate:", c.long(48000))
			intrinsics.objc_send(nil, sc_cfg, "setChannelCount:", c.long(2))
			if excl_sel := objc.sel_registerName("setExcludesCurrentProcessAudio:"); intrinsics.objc_send(u8, sc_cfg, "respondsToSelector:", excl_sel) != 0 {
				intrinsics.objc_send(nil, sc_cfg, "setExcludesCurrentProcessAudio:", u8(1))
			}
			want_sc_audio = true
		}
	}
	min_interval := CMTime{value = 1, timescale = 60, flags = 1, epoch = 0}
	intrinsics.objc_send(nil, sc_cfg, "setMinimumFrameInterval:", min_interval)

	// 3. Create SCStream (with delegate for stream:didStopWithError:), attach output, and start capture.
	delegate := make_sc_delegate()
	if delegate == nil {
		return false, false
	}
	q := dispatch_queue_create("org.ordp.scstream", nil)
	stream_alloc := intrinsics.objc_send(^Mac_SCStream, Mac_SCStream, "alloc")
	stream := intrinsics.objc_send(^Mac_SCStream, stream_alloc, "initWithFilter:configuration:delegate:", filter, sc_cfg, rawptr(delegate))
	if stream == nil {
		intrinsics.objc_send(nil, delegate, "release")
		if q != nil {
			dispatch_release(q)
		}
		return false, false
	}

	add_err: rawptr = nil
	added := intrinsics.objc_send(u8, stream, "addStreamOutput:type:sampleHandlerQueue:error:", delegate, c.long(0), q, &add_err)
	if added == 0 {
		if !is_reopen {
			fmt.eprintln("[ordpd] SCStream addStreamOutput failed")
		}
		intrinsics.objc_send(nil, stream, "release")
		intrinsics.objc_send(nil, delegate, "release")
		if q != nil {
			dispatch_release(q)
		}
		return false, false
	}

	aq: dispatch_queue_t = nil
	audio_attached := false
	if want_sc_audio {
		aq = dispatch_queue_create("org.ordp.scaudio", nil)
		aud_err: rawptr = nil
		if intrinsics.objc_send(u8, stream, "addStreamOutput:type:sampleHandlerQueue:error:", delegate, c.long(1), aq, &aud_err) != 0 {
			audio_attached = true
		} else {
			if aq != nil {
				dispatch_release(aq)
				aq = nil
			}
			if !is_reopen && b.verbose {
				fmt.eprintln("[audio] ScreenCaptureKit audio output unavailable; continuing video-only")
			}
		}
	}

	old_w := b.width
	old_h := b.height
	sync.mutex_lock(&g_mac_desktop_mu)
	sync.mutex_lock(&b.frame_mu)
	b.origin_x = bounds.origin.x
	b.origin_y = bounds.origin.y
	b.logical_w = logical_w
	b.logical_h = logical_h
	b.display_id = main_id
	b.backing_w = pix_w
	b.backing_h = pix_h
	b.width = cap_w
	b.height = cap_h
	if b.zero_copy_nv12 {
		delete(b.latest_bgra)
		b.latest_bgra = nil
	} else {
		need_bytes := cap_w * cap_h * 4
		if len(b.latest_bgra) != need_bytes {
			delete(b.latest_bgra)
			b.latest_bgra = make([]u8, need_bytes)
		}
	}
	b.frame_dirty = false
	b.have_first_frame = false
	b.dirty_count = 0
	b.dirty_full = true
	b.stream_stopped = false
	b.delegate = delegate
	b.sample_queue = q
	b.audio_queue = aq
	b.audio_active = audio_attached
	b.stream = stream
	b.last_disp_check = time.tick_now()
	if !is_reopen {
		g_mac_active_gen += 1
		b.attach_gen = g_mac_active_gen
	}
	b.active = true
	g_mac_active_backend = rawptr(b)
	sync.mutex_unlock(&b.frame_mu)
	sync.mutex_unlock(&g_mac_desktop_mu)

	swait := new(SC_Err_Wait)
	sblk := SC_Err_Block {
		isa        = &_NSConcreteStackBlock,
		invoke     = sc_err_completion_cb,
		descriptor = &g_err_block_desc,
		wait       = swait,
	}
	intrinsics.objc_send(nil, stream, "startCaptureWithCompletionHandler:", &sblk)

	start_timeout := (3 * time.Second) if is_reopen else (5 * time.Second)
	sync.mutex_lock(&swait.mu)
	for !swait.done {
		if !sync.cond_wait_with_timeout(&swait.cond, &swait.mu, start_timeout) {
			break
		}
	}
	start_done := swait.done
	start_ok := swait.ok
	start_err := swait.err
	sync.mutex_unlock(&swait.mu)
	if start_done {
		free(swait)
	}
	defer if start_err != nil {
		intrinsics.objc_send(nil, start_err, "release")
	}
	if !start_ok {
		if !is_reopen || b.verbose {
			if start_err != nil {
				code, desc := mac_nserror_info(start_err)
				if desc != nil {
					fmt.eprintf("[ordpd] ScreenCaptureKit startCapture failed (code %d: %s)\n", code, desc)
				} else {
					fmt.eprintf("[ordpd] ScreenCaptureKit startCapture failed (code %d)\n", code)
				}
			} else if !start_done {
				fmt.eprintln("[ordpd] ScreenCaptureKit startCapture timed out")
			} else {
				fmt.eprintln("[ordpd] ScreenCaptureKit startCapture failed")
			}
		}
		macos_backend_stop_stream(b, skip_stop_call = true)
		return false, false
	}

	return true, (cap_w != old_w || cap_h != old_h)
}

macos_backend_open :: proc(b: ^MacOS_Backend, req_w, req_h: int, desktop_scale: u32, enable_audio: bool, zero_copy_nv12: bool, verbose: bool) -> bool {
	pool := objc_autoreleasePoolPush()
	defer objc_autoreleasePoolPop(pool)

	b^ = {
		verbose        = verbose,
		req_w          = req_w,
		req_h          = req_h,
		desktop_scale  = desktop_scale,
		enable_audio   = enable_audio,
		zero_copy_nv12 = zero_copy_nv12,
		wake_fds       = {-1, -1},
	}
	if enable_audio {
		b.audio_ring = make([]u8, MACOS_AUDIO_RING_BYTES)
	}

	if !macos_check_screen_recording_permission() {
		return false
	}

	// Verify ScreenCaptureKit is available (macOS 12.3+).
	if SCStreamErrorDomain == nil || objc.objc_lookUpClass("SCShareableContent") == nil {
		fmt.eprintln("[ordpd] ScreenCaptureKit is unavailable (macOS 12.3+ required)")
		return false
	}

	if posix.pipe(&b.wake_fds) != .OK {
		return false
	}
	for fd in b.wake_fds {
		flags := posix.fcntl(fd, .GETFL)
		_ = posix.fcntl(fd, .SETFL, flags | i32(posix.O_NONBLOCK))
	}

	ok, _ := macos_backend_start_stream(b, is_reopen = false)
	if !ok {
		macos_backend_close(b)
		return false
	}

	// Create a private CGEventSource so local HID modifier state never leaks into injected events.
	b.event_src = CGEventSourceCreate(kCGEventSourceStatePrivate)

	// Warn (non-fatal) if Accessibility permission is missing so remote input issues are obvious.
	_ = macos_check_accessibility_permission()

	// Prevent idle display sleep / auto-lock while an RDP session is actively connected.
	if aid, aok := macos_sleep_assertion_acquire(); aok {
		b.pm_assertion_id = aid
		b.has_pm_assertion = true
	}

	// Seed initial clipboard changeCount so we don't immediately echo pre-existing pasteboard contents.
	if pb := intrinsics.objc_send(^Mac_NSPasteboard, Mac_NSPasteboard, "generalPasteboard"); pb != nil {
		b.last_pb_change = intrinsics.objc_send(c.long, pb, "changeCount")
	}

	fmt.printf("[ordpd-macos] ScreenCaptureKit active: %dx%d %s (backing %dx%d, logical %.0fx%.0f; client req %dx%d @ %d%%)\n",
		b.width, b.height, "420v-zerocopy" if b.zero_copy_nv12 else "BGRA", b.backing_w, b.backing_h, b.logical_w, b.logical_h, req_w, req_h, desktop_scale)
	return true
}

// Recover ScreenCaptureKit after macOS stops the stream or reconfigures displays
// (e.g., when Apple Screen Sharing disconnects and tears down its virtual display).
macos_backend_reopen :: proc(b: ^MacOS_Backend) -> (ok: bool, resized: bool) {
	if b == nil || !b.active {
		return false, false
	}
	if b.last_reopen_try._nsec != 0 && time.tick_since(b.last_reopen_try) < 1 * time.Second {
		return false, false
	}
	b.last_reopen_try = time.tick_now()

	pool := objc_autoreleasePoolPush()
	defer objc_autoreleasePoolPop(pool)

	sync.mutex_lock(&b.frame_mu)
	was_stopped := b.stream_stopped
	stop_err := b.stop_err
	b.stop_err = nil
	sync.mutex_unlock(&b.frame_mu)
	if stop_err != nil {
		code, desc := mac_nserror_info(stop_err)
		if desc != nil {
			fmt.printf("[ordpd-macos] ScreenCaptureKit stream stopped (code %d: %s); reattaching...\n", code, desc)
		} else {
			fmt.printf("[ordpd-macos] ScreenCaptureKit stream stopped (code %d); reattaching...\n", code)
		}
		intrinsics.objc_send(nil, stop_err, "release")
	} else if was_stopped {
		fmt.println("[ordpd-macos] ScreenCaptureKit stream stopped; reattaching...")
	}

	macos_backend_stop_stream(b, skip_stop_call = was_stopped || b.stream == nil)

	ok, resized = macos_backend_start_stream(b, is_reopen = true)
	if ok {
		fmt.printf("[ordpd-macos] ScreenCaptureKit recovered: %dx%d (backing %dx%d, logical %.0fx%.0f)\n",
			b.width, b.height, b.backing_w, b.backing_h, b.logical_w, b.logical_h)
	}
	return ok, resized
}

macos_backend_close :: proc(b: ^MacOS_Backend) {
	if b == nil {
		return
	}
	if b.mod_flags != 0 {
		b.held_mods = {}
		b.mod_flags = 0
		if ev := CGEventCreateKeyboardEvent(b.event_src, 0x37, false); ev != nil {
			CGEventSetType(ev, kCGEventFlagsChanged)
			CGEventSetFlags(ev, 0)
			CGEventPost(kCGHIDEventTap, ev)
			CFRelease(ev)
		}
	}
	if b.event_src != nil {
		CFRelease(b.event_src)
		b.event_src = nil
	}
	if b.has_pm_assertion {
		macos_sleep_assertion_release(b.pm_assertion_id)
		b.pm_assertion_id = 0
		b.has_pm_assertion = false
	}
	sync.mutex_lock(&g_mac_desktop_mu)
	if g_mac_active_backend == rawptr(b) {
		g_mac_active_backend = nil
	}
	b.active = false
	sync.mutex_unlock(&g_mac_desktop_mu)

	macos_backend_stop_stream(b, skip_stop_call = false)

	for &fd in b.wake_fds {
		if fd >= 0 {
			posix.close(fd)
			fd = -1
		}
	}
	delete(b.latest_bgra)
	b.latest_bgra = nil
	sync.mutex_lock(&b.audio_mu)
	b.audio_ready = false
	delete(b.audio_ring)
	b.audio_ring = nil
	b.audio_rpos = 0
	b.audio_wpos = 0
	b.audio_len = 0
	sync.mutex_unlock(&b.audio_mu)
}

// Configure negotiated RDPSND output format (typically 48kHz or 44.1kHz, 2ch, 16-bit PCM).
macos_audio_configure :: proc(b: ^MacOS_Backend, sample_rate: u32, channels: u16) -> bool {
	if b == nil || !b.audio_active || sample_rate < 8000 || sample_rate > 96000 || channels < 1 || channels > 2 {
		return false
	}
	chunk_bytes := int(sample_rate) * int(channels) * 2 / 50 // 20ms frame
	chunk_bytes &= ~int(3)
	if chunk_bytes < 256 {
		chunk_bytes = 256
	}
	sync.mutex_lock(&b.audio_mu)
	if len(b.audio_ring) < MACOS_AUDIO_RING_BYTES {
		delete(b.audio_ring)
		b.audio_ring = make([]u8, MACOS_AUDIO_RING_BYTES)
	}
	b.audio_out_rate = sample_rate
	b.audio_out_channels = channels
	b.audio_chunk_bytes = chunk_bytes
	b.audio_rpos = 0
	b.audio_wpos = 0
	b.audio_len = 0
	b.audio_silent_streak = 0
	b.audio_ready = true
	sync.mutex_unlock(&b.audio_mu)

	fmt.printf("[audio] capture active: ScreenCaptureKit (%d Hz, %dch 16-bit PCM)\n", sample_rate, channels)
	return true
}

@(private)
macos_pcm16_is_silent :: proc(data: []u8) -> bool {
	n := len(data) / 2
	for i in 0 ..< n {
		s, _ := endian.get_i16(data[i * 2:i * 2 + 2], .Little)
		if s > 2 || s < -2 {
			return false
		}
	}
	return true
}

// Pop one 20ms S16LE PCM chunk from the ScreenCaptureKit audio ring buffer with silence suppression.
macos_audio_pop_chunk :: proc(b: ^MacOS_Backend, out_chunk: ^[dynamic]u8) -> bool {
	if b == nil || !b.active {
		return false
	}
	sync.mutex_lock(&b.audio_mu)
	if !b.audio_ready || b.audio_chunk_bytes <= 0 || b.audio_len < b.audio_chunk_bytes || len(b.audio_ring) == 0 {
		sync.mutex_unlock(&b.audio_mu)
		return false
	}

	cap_n := len(b.audio_ring)
	chunk := b.audio_chunk_bytes
	// Drop stale backlog > 3 chunks (~60ms) to keep remote audio latency tight.
	if b.audio_len > chunk * 3 {
		drop := (b.audio_len - chunk) & ~int(3)
		b.audio_rpos = (b.audio_rpos + drop) % cap_n
		b.audio_len -= drop
	}

	resize(out_chunk, chunk)
	first := min(chunk, cap_n - b.audio_rpos)
	copy(out_chunk[:first], b.audio_ring[b.audio_rpos:b.audio_rpos + first])
	if first < chunk {
		copy(out_chunk[first:chunk], b.audio_ring[:chunk - first])
	}
	b.audio_rpos = (b.audio_rpos + chunk) % cap_n
	b.audio_len -= chunk
	sync.mutex_unlock(&b.audio_mu)

	if macos_pcm16_is_silent(out_chunk[:]) {
		b.audio_silent_streak += 1
		b.audio_chunks_silent += 1
		if b.audio_silent_streak > 10 {
			return false
		}
	} else {
		b.audio_silent_streak = 0
	}
	b.audio_chunks_sent += 1
	return true
}

macos_audio_log_diag :: proc(b: ^MacOS_Backend, on_close := false) {
	if b == nil || !b.verbose {
		return
	}
	sync.mutex_lock(&b.audio_mu)
	cb := b.audio_cb_count
	errs := b.audio_abl_err_count
	last_err := b.audio_last_abl_err
	ing := b.audio_ingested
	asbd := b.audio_last_asbd
	nbufs := b.audio_last_nbufs
	sent := b.audio_chunks_sent
	silent := b.audio_chunks_silent
	need_first := !b.audio_logged_fmt && cb > 0
	if need_first {
		b.audio_logged_fmt = true
	}
	sync.mutex_unlock(&b.audio_mu)

	if need_first {
		fmt.printf("[audio-macos] first SCStream audio cb: %.0fHz %dch %dbit flags=0x%x nbufs=%d abl_err=%d (ingested=%d)\n",
			asbd.mSampleRate, asbd.mChannelsPerFrame, asbd.mBitsPerChannel, asbd.mFormatFlags, nbufs, last_err, ing)
	}
	if on_close && b.enable_audio {
		fmt.printf("[audio-macos] stats: cb=%d abl_errs=%d (last=%d) ingested_frames=%d chunks_sent=%d chunks_silent=%d\n",
			cb, errs, last_err, ing, sent, silent)
	}
}

Mac_Clip_Kind :: enum {
	None,
	Text,
	PNG,
	Files,
}

Mac_Clip_Change :: struct {
	kind:  Mac_Clip_Kind,
	text:  string,
	png:   []u8,
	files: []string,
}

@(private)
macos_pasteboard_read_files :: proc(pb: ^Mac_NSPasteboard, allocator: mem.Allocator) -> (paths: []string, ok: bool) {
	items := intrinsics.objc_send(^Mac_NSArray, pb, "pasteboardItems")
	if items == nil {
		return nil, false
	}
	count := int(intrinsics.objc_send(c.ulong, items, "count"))
	if count <= 0 {
		return nil, false
	}
	type_file_url := mac_ns_str("public.file-url")
	out := make([dynamic]string, 0, count, allocator)
	for i in 0 ..< count {
		item := intrinsics.objc_send(^Mac_NSPasteboardItem, items, "objectAtIndex:", c.ulong(i))
		if item == nil {
			continue
		}
		url_str := intrinsics.objc_send(^Mac_NSString, item, "stringForType:", type_file_url)
		if url_str == nil {
			continue
		}
		url := intrinsics.objc_send(^Mac_NSURL, Mac_NSURL, "URLWithString:", url_str)
		if url == nil || !intrinsics.objc_send(bool, url, "isFileURL") {
			continue
		}
		// Resolve Finder file-reference URLs (file:///.file/id=...) to real POSIX file paths.
		if fp := intrinsics.objc_send(^Mac_NSURL, url, "filePathURL"); fp != nil {
			url = fp
		}
		path_ns := intrinsics.objc_send(^Mac_NSString, url, "path")
		if path_ns == nil {
			continue
		}
		cpath := intrinsics.objc_send(cstring, path_ns, "UTF8String")
		if cpath != nil && len(cpath) > 0 {
			append(&out, strings.clone(string(cpath), allocator))
		}
	}
	if len(out) == 0 {
		delete(out)
		return nil, false
	}
	return out[:], true
}

@(private)
macos_pasteboard_read_png :: proc(pb: ^Mac_NSPasteboard, allocator: mem.Allocator) -> (png: []u8, ok: bool) {
	data := intrinsics.objc_send(^Mac_NSData, pb, "dataForType:", mac_ns_str("public.png"))
	if data == nil {
		tiff := intrinsics.objc_send(^Mac_NSData, pb, "dataForType:", mac_ns_str("public.tiff"))
		if tiff != nil {
			rep := intrinsics.objc_send(^Mac_NSBitmapImageRep, Mac_NSBitmapImageRep, "imageRepWithData:", tiff)
			if rep != nil {
				// NSBitmapImageFileTypePNG == 4
				data = intrinsics.objc_send(^Mac_NSData, rep, "representationUsingType:properties:", c.ulong(4), rawptr(nil))
			}
		}
	}
	if data == nil {
		return nil, false
	}
	n := int(intrinsics.objc_send(c.ulong, data, "length"))
	ptr := intrinsics.objc_send(rawptr, data, "bytes")
	if n <= 0 || ptr == nil {
		return nil, false
	}
	src := ([^]u8)(ptr)[:n]
	return slice.clone(src, allocator), true
}

// Per-tick autorelease pool helpers for background session worker threads
// (prevents CGEventPost / VideoToolbox / CoreFoundation autoreleased CFData from accumulating).
macos_autorelease_push :: proc() -> rawptr {
	return objc_autoreleasePoolPush()
}

macos_autorelease_pop :: proc(pool: rawptr) {
	objc_autoreleasePoolPop(pool)
}

// Drain wake pipe notifications, check stream/display health, and poll NSPasteboard for local clipboard changes.
macos_poll_events :: proc(b: ^MacOS_Backend, allocator := context.temp_allocator) -> (frame_dirty: bool, needs_reopen: bool, clip: Mac_Clip_Change) {
	if b == nil || !b.active {
		return false, false, {}
	}
	if b.wake_fds[0] >= 0 {
		drain: [64]u8
		for posix.read(b.wake_fds[0], &drain[0], len(drain)) > 0 {}
	}
	sync.mutex_lock(&b.frame_mu)
	frame_dirty = b.frame_dirty
	needs_reopen = b.stream_stopped || b.stream == nil
	sync.mutex_unlock(&b.frame_mu)

	if !needs_reopen && time.tick_since(b.last_disp_check) >= 500 * time.Millisecond {
		b.last_disp_check = time.tick_now()
		dpool := objc_autoreleasePoolPush()
		defer objc_autoreleasePoolPop(dpool)
		macos_virtual_display_ensure_unified()
		cur_id, cur_bounds, cur_pw, cur_ph := macos_query_main_display_geometry()
		vdid := macos_virtual_display_active_id()
		if (vdid != 0 && b.display_id != vdid) ||
		   macos_virtual_display_needs_activation(b.backing_w, b.backing_h) ||
		   cur_id != b.display_id || cur_pw != b.backing_w || cur_ph != b.backing_h ||
		   cur_bounds.size.width != b.logical_w || cur_bounds.size.height != b.logical_h {
			needs_reopen = true
		}
	}

	// Throttle NSPasteboard polling to 250ms to eliminate 60 Hz idle ObjC wakeups.
	if b.last_pb_check._nsec == 0 || time.tick_since(b.last_pb_check) >= 250 * time.Millisecond {
		b.last_pb_check = time.tick_now()
		pool := objc_autoreleasePoolPush()
		defer objc_autoreleasePoolPop(pool)

		if pb := intrinsics.objc_send(^Mac_NSPasteboard, Mac_NSPasteboard, "generalPasteboard"); pb != nil {
			cc := intrinsics.objc_send(c.long, pb, "changeCount")
			if cc != b.last_pb_change {
				b.last_pb_change = cc
				// 1. Files first (Finder also writes icon TIFF + filename string on Cmd+C).
				if files, fok := macos_pasteboard_read_files(pb, allocator); fok && len(files) > 0 {
					clip = Mac_Clip_Change{kind = .Files, files = files}
				} else if png, pok := macos_pasteboard_read_png(pb, allocator); pok && len(png) > 0 {
					// 2. PNG/TIFF image second.
					clip = Mac_Clip_Change{kind = .PNG, png = png}
				} else if ns_txt := intrinsics.objc_send(^Mac_NSString, pb, "stringForType:", NSPasteboardTypeString); ns_txt != nil {
					// 3. Plain UTF-8 text fallback.
					if utf8 := intrinsics.objc_send(cstring, ns_txt, "UTF8String"); utf8 != nil {
						clip = Mac_Clip_Change{kind = .Text, text = strings.clone(string(utf8), allocator)}
					}
				}
			}
		}
	}
	return frame_dirty, needs_reopen, clip
}

// Acquire a retained reference to the latest zero-copy 420v IOSurface CVPixelBuffer along
// with its accumulated ScreenCaptureKit dirty rectangles. Caller must CVPixelBufferRelease(pb).
macos_capture_take_pixel_buffer :: proc(
	b: ^MacOS_Backend,
	out_dirty: ^[dynamic]egfx.Rect16,
	force_full: bool,
) -> (pb: CVPixelBufferRef, ok: bool) {
	if b == nil || !b.active || !b.zero_copy_nv12 || b.width <= 0 || b.height <= 0 {
		return nil, false
	}
	sync.mutex_lock(&b.frame_mu)
	defer sync.mutex_unlock(&b.frame_mu)
	if b.latest_pb == nil || (!force_full && !b.frame_dirty) {
		return nil, false
	}
	pb = CVPixelBufferRetain(b.latest_pb)
	clear(out_dirty)
	if force_full || b.dirty_full || b.dirty_count == 0 {
		append(out_dirty, egfx.Rect16{0, 0, u16(b.width), u16(b.height)})
	} else {
		for i in 0 ..< b.dirty_count {
			append(out_dirty, b.dirty_rects[i])
		}
	}
	b.frame_dirty = false
	b.dirty_count = 0
	b.dirty_full = false
	return pb, pb != nil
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
	pool := objc_autoreleasePoolPush()
	defer objc_autoreleasePoolPop(pool)

	pb := intrinsics.objc_send(^Mac_NSPasteboard, Mac_NSPasteboard, "generalPasteboard")
	if pb == nil {
		return
	}
	_ = intrinsics.objc_send(c.long, pb, "clearContents")
	c_text := strings.clone_to_cstring(text, context.temp_allocator)
	_ = intrinsics.objc_send(u8, pb, "setString:forType:", mac_ns_str(c_text), NSPasteboardTypeString)
	cc := intrinsics.objc_send(c.long, pb, "changeCount")
	b.last_pb_change = cc
	b.injected_pb_change = cc
	b.has_injected_pb = true
}

macos_clipboard_set_files :: proc(b: ^MacOS_Backend, paths: []string) {
	if b == nil || !b.active || len(paths) == 0 {
		return
	}
	pool := objc_autoreleasePoolPush()
	defer objc_autoreleasePoolPop(pool)

	pb := intrinsics.objc_send(^Mac_NSPasteboard, Mac_NSPasteboard, "generalPasteboard")
	if pb == nil {
		return
	}
	arr := intrinsics.objc_send(^Mac_NSMutableArray, Mac_NSMutableArray, "arrayWithCapacity:", c.ulong(len(paths)))
	if arr == nil {
		return
	}
	for p in paths {
		if len(p) == 0 {
			continue
		}
		cp := strings.clone_to_cstring(p, context.temp_allocator)
		url := intrinsics.objc_send(^Mac_NSURL, Mac_NSURL, "fileURLWithPath:", mac_ns_str(cp))
		if url != nil {
			intrinsics.objc_send(nil, arr, "addObject:", url)
		}
	}
	if intrinsics.objc_send(c.ulong, arr, "count") == 0 {
		return
	}
	_ = intrinsics.objc_send(c.long, pb, "clearContents")
	_ = intrinsics.objc_send(bool, pb, "writeObjects:", arr)
	cc := intrinsics.objc_send(c.long, pb, "changeCount")
	b.last_pb_change = cc
	b.injected_pb_change = cc
	b.has_injected_pb = true
}

macos_clipboard_set_png :: proc(b: ^MacOS_Backend, png_bytes: []u8) {
	if b == nil || !b.active || len(png_bytes) == 0 {
		return
	}
	pool := objc_autoreleasePoolPush()
	defer objc_autoreleasePoolPop(pool)

	pb := intrinsics.objc_send(^Mac_NSPasteboard, Mac_NSPasteboard, "generalPasteboard")
	if pb == nil {
		return
	}
	data := intrinsics.objc_send(^Mac_NSData, Mac_NSData, "dataWithBytes:length:", raw_data(png_bytes), c.ulong(len(png_bytes)))
	if data == nil {
		return
	}
	_ = intrinsics.objc_send(c.long, pb, "clearContents")
	_ = intrinsics.objc_send(bool, pb, "setData:forType:", data, mac_ns_str("public.png"))
	cc := intrinsics.objc_send(c.long, pb, "changeCount")
	b.last_pb_change = cc
	b.injected_pb_change = cc
	b.has_injected_pb = true
}

// Clear NSPasteboard ONLY if its changeCount still matches the copy ordpd injected from
// the RDP client; if the user copied anything else locally, leave NSPasteboard untouched.
macos_clipboard_clear_if_injected :: proc(b: ^MacOS_Backend) -> bool {
	if b == nil || !b.active || !b.has_injected_pb {
		return false
	}
	b.has_injected_pb = false
	pool := objc_autoreleasePoolPush()
	defer objc_autoreleasePoolPop(pool)

	pb := intrinsics.objc_send(^Mac_NSPasteboard, Mac_NSPasteboard, "generalPasteboard")
	if pb == nil {
		return false
	}
	cur_cc := intrinsics.objc_send(c.long, pb, "changeCount")
	if cur_cc != b.injected_pb_change {
		return false
	}
	_ = intrinsics.objc_send(c.long, pb, "clearContents")
	b.last_pb_change = intrinsics.objc_send(c.long, pb, "changeCount")
	return true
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
		if ev := CGEventCreateMouseEvent(b.event_src, kCGEventMouseMoved, pt, kCGMouseButtonLeft); ev != nil {
			CGEventSetFlags(ev, b.mod_flags)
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
			ev = CGEventCreateScrollWheelEvent(b.event_src, kCGScrollEventUnitLine, 2, 0, -steps)
		} else {
			ev = CGEventCreateScrollWheelEvent(b.event_src, kCGScrollEventUnitLine, 1, steps, 0)
		}
		if ev != nil {
			CGEventSetFlags(ev, b.mod_flags)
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

	if ev := CGEventCreateMouseEvent(b.event_src, ev_type, pt, btn); ev != nil {
		CGEventSetFlags(ev, b.mod_flags)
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

	// Track left/right modifiers independently and post kCGEventFlagsChanged for modifier keys.
	// Always call CGEventSetFlags unconditionally (including 0) so releasing Cmd/Ctrl/Alt/Shift
	// clears WindowServer's modifier state instead of leaving Command stuck on subsequent keys.
	if mk, is_mod := macos_mod_key_for_vk(vk); is_mod {
		if release {
			b.held_mods -= {mk}
		} else {
			b.held_mods += {mk}
		}
		b.mod_flags = macos_compute_mod_flags(b.held_mods)
		if ev := CGEventCreateKeyboardEvent(b.event_src, CGKeyCode(vk), !release); ev != nil {
			CGEventSetType(ev, kCGEventFlagsChanged)
			CGEventSetFlags(ev, b.mod_flags)
			CGEventPost(kCGHIDEventTap, ev)
			CFRelease(ev)
		}
		return
	}

	if ev := CGEventCreateKeyboardEvent(b.event_src, CGKeyCode(vk), !release); ev != nil {
		CGEventSetFlags(ev, b.mod_flags)
		CGEventPost(kCGHIDEventTap, ev)
		CFRelease(ev)
	}
}

macos_inject_unicode :: proc(b: ^MacOS_Backend, codepoint: u16, release: bool) {
	if b == nil || !b.active || codepoint == 0 {
		return
	}
	if ev := CGEventCreateKeyboardEvent(b.event_src, 0, !release); ev != nil {
		CGEventSetFlags(ev, b.mod_flags)
		ch := UniChar(codepoint)
		CGEventKeyboardSetUnicodeString(ev, 1, &ch)
		CGEventPost(kCGHIDEventTap, ev)
		CFRelease(ev)
	}
}
