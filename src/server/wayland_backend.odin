#+build linux, freebsd
package server

import "core:c"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:sys/posix"
import "core:time"
import "../pdu"

// Pure-Odin headless Wayland desktop backend for ordpd (Linux & FreeBSD).
// Connects to a wlroots-compatible Wayland compositor (labwc, sway, wayfire, etc.)
// over its Wayland Unix socket using wayland_wire.odin with zero C library build deps:
//   - Screen capture: ext-image-copy-capture-v1 (preferred) or zwlr-screencopy-v1 (v1..v3)
//   - Dynamic resize & HiDPI scaling: zwlr-output-management-v1
//   - Mouse injection: zwlr-virtual-pointer-v1 (absolute coords, buttons, scroll wheels)
//   - Keyboard injection: zwp-virtual-keyboard-v1 + wayland_xkb.odin
//   - Bidirectional clipboard: ext-data-control-v1 / zwlr-data-control-v1 (wayland_clipboard.odin)

// Core wl_shm / wl_output opcodes & formats
@(private)
WL_SHM_REQ_CREATE_POOL :: u16(0)
@(private)
WL_SHM_POOL_REQ_CREATE_BUFFER :: u16(0)
@(private)
WL_SHM_POOL_REQ_DESTROY       :: u16(1)
@(private)
WL_BUFFER_REQ_DESTROY         :: u16(0)

@(private)
WL_SHM_FORMAT_ARGB8888 :: u32(0)
@(private)
WL_SHM_FORMAT_XRGB8888 :: u32(1)
@(private)
WL_SHM_FORMAT_ABGR8888 :: u32(0x34324241) // 'AB24'
@(private)
WL_SHM_FORMAT_XBGR8888 :: u32(0x34324258) // 'XB24'

@(private)
WL_OUTPUT_EVT_MODE  :: u16(1)
@(private)
WL_OUTPUT_EVT_DONE  :: u16(2)
@(private)
WL_OUTPUT_EVT_SCALE :: u16(3)

// ext-image-capture-source-v1 + ext-image-copy-capture-v1 opcodes
@(private)
EXT_OUT_SRC_MGR_REQ_CREATE_SOURCE :: u16(0)
@(private)
EXT_OUT_SRC_MGR_REQ_DESTROY       :: u16(1)
@(private)
EXT_CAPTURE_SRC_REQ_DESTROY       :: u16(0)

@(private)
EXT_COPY_MGR_REQ_CREATE_SESSION   :: u16(0)
@(private)
EXT_COPY_MGR_REQ_DESTROY          :: u16(2)
@(private)
EXT_COPY_OPT_PAINT_CURSORS        :: u32(1)

@(private)
EXT_COPY_SES_REQ_CREATE_FRAME     :: u16(0)
@(private)
EXT_COPY_SES_REQ_DESTROY          :: u16(1)
@(private)
EXT_COPY_SES_EVT_BUFFER_SIZE      :: u16(0)
@(private)
EXT_COPY_SES_EVT_SHM_FORMAT       :: u16(1)
@(private)
EXT_COPY_SES_EVT_DONE             :: u16(4)
@(private)
EXT_COPY_SES_EVT_STOPPED          :: u16(5)

@(private)
EXT_COPY_FRAME_REQ_DESTROY        :: u16(0)
@(private)
EXT_COPY_FRAME_REQ_ATTACH_BUFFER  :: u16(1)
@(private)
EXT_COPY_FRAME_REQ_DAMAGE_BUFFER  :: u16(2)
@(private)
EXT_COPY_FRAME_REQ_CAPTURE        :: u16(3)
@(private)
EXT_COPY_FRAME_EVT_TRANSFORM      :: u16(0)
@(private)
EXT_COPY_FRAME_EVT_DAMAGE         :: u16(1)
@(private)
EXT_COPY_FRAME_EVT_READY          :: u16(3)
@(private)
EXT_COPY_FRAME_EVT_FAILED         :: u16(4)

// zwlr-screencopy-v1 opcodes
@(private)
WLR_SC_MGR_REQ_CAPTURE_OUTPUT     :: u16(0)
@(private)
WLR_SC_MGR_REQ_DESTROY            :: u16(2)

@(private)
WLR_SC_FRAME_REQ_COPY             :: u16(0)
@(private)
WLR_SC_FRAME_REQ_DESTROY          :: u16(1)
@(private)
WLR_SC_FRAME_REQ_COPY_WITH_DAMAGE :: u16(2)
@(private)
WLR_SC_FRAME_EVT_BUFFER           :: u16(0)
@(private)
WLR_SC_FRAME_EVT_FLAGS            :: u16(1)
@(private)
WLR_SC_FRAME_EVT_READY            :: u16(2)
@(private)
WLR_SC_FRAME_EVT_FAILED           :: u16(3)
@(private)
WLR_SC_FRAME_EVT_DAMAGE           :: u16(4)
@(private)
WLR_SC_FRAME_EVT_BUFFER_DONE      :: u16(6)
@(private)
WLR_SC_FLAG_Y_INVERT              :: u32(1)

// zwlr-output-management-v1 opcodes
@(private)
WLR_OM_REQ_CREATE_CONFIG          :: u16(0)
@(private)
WLR_OM_REQ_STOP                   :: u16(1)
@(private)
WLR_OM_EVT_HEAD                   :: u16(0)
@(private)
WLR_OM_EVT_DONE                   :: u16(1)
@(private)
WLR_OM_EVT_FINISHED               :: u16(2)

@(private)
WLR_HEAD_REQ_RELEASE              :: u16(0)
@(private)
WLR_HEAD_EVT_MODE                 :: u16(3)
@(private)
WLR_HEAD_EVT_ENABLED              :: u16(4)
@(private)
WLR_HEAD_EVT_FINISHED             :: u16(9)

@(private)
WLR_MODE_REQ_RELEASE              :: u16(0)
@(private)
WLR_MODE_EVT_FINISHED             :: u16(3)

@(private)
WLR_OCFG_REQ_ENABLE_HEAD          :: u16(0)
@(private)
WLR_OCFG_REQ_DISABLE_HEAD         :: u16(1)
@(private)
WLR_OCFG_REQ_APPLY                :: u16(2)
@(private)
WLR_OCFG_REQ_DESTROY              :: u16(4)
@(private)
WLR_OCFG_EVT_SUCCEEDED            :: u16(0)
@(private)
WLR_OCFG_EVT_FAILED               :: u16(1)
@(private)
WLR_OCFG_EVT_CANCELLED            :: u16(2)

@(private)
WLR_OHEAD_CFG_REQ_SET_CUSTOM_MODE :: u16(1)
@(private)
WLR_OHEAD_CFG_REQ_SET_SCALE       :: u16(4)

// zwlr-virtual-pointer-v1 opcodes
@(private)
WLR_VP_MGR_REQ_CREATE             :: u16(0)
@(private)
WLR_VP_MGR_REQ_DESTROY            :: u16(1)
@(private)
WLR_VP_MGR_REQ_CREATE_WITH_OUTPUT :: u16(2)

@(private)
WLR_VP_REQ_MOTION_ABSOLUTE        :: u16(1)
@(private)
WLR_VP_REQ_BUTTON                 :: u16(2)
@(private)
WLR_VP_REQ_AXIS                   :: u16(3)
@(private)
WLR_VP_REQ_FRAME                  :: u16(4)
@(private)
WLR_VP_REQ_AXIS_SOURCE            :: u16(5)
@(private)
WLR_VP_REQ_AXIS_DISCRETE          :: u16(7)
@(private)
WLR_VP_REQ_DESTROY                :: u16(8)

// Linux input-event-codes.h pointer buttons
@(private)
LINUX_BTN_LEFT   :: u32(0x110)
@(private)
LINUX_BTN_RIGHT  :: u32(0x111)
@(private)
LINUX_BTN_MIDDLE :: u32(0x112)
@(private)
LINUX_BTN_SIDE   :: u32(0x113)
@(private)
LINUX_BTN_EXTRA  :: u32(0x114)

// zwp-virtual-keyboard-v1 opcodes
@(private)
ZWP_VK_MGR_REQ_CREATE             :: u16(0)
@(private)
ZWP_VK_REQ_KEYMAP                 :: u16(0)
@(private)
ZWP_VK_REQ_KEY                    :: u16(1)
@(private)
ZWP_VK_REQ_MODIFIERS              :: u16(2)
@(private)
ZWP_VK_REQ_DESTROY                :: u16(3)

@(private)
WL_Capture_Proto :: enum {
	None,
	Ext_Image_Copy,
	Wlr_Screencopy,
}

@(private)
WL_Output_Head :: struct {
	id:       u32,
	enabled:  bool,
	finished: bool,
}

@(private)
WL_Resize_State :: enum {
	Idle,
	Pending,
	Succeeded,
	Failed,
	Cancelled,
}

Wayland_Backend :: struct {
	conn:        WL_Conn,
	reg_id:      u32,
	width:       int,
	height:      int,
	scale:       u32, // RDP desktopScaleFactor (100..500)
	start_tick:  time.Tick,
	verbose:     bool,

	// Core globals
	shm_id:      u32,
	seat_id:     u32,
	output_id:   u32,
	output_w:    int,
	output_h:    int,

	// Capture globals & state
	capture_proto:       WL_Capture_Proto,
	ext_src_mgr_id:      u32,
	ext_copy_mgr_id:     u32,
	ext_src_id:          u32,
	ext_ses_id:          u32,
	ext_ses_ready:       bool,
	ext_ses_w:           int,
	ext_ses_h:           int,
	ext_ses_fmt:         u32,
	ext_ses_has_fmt:     bool,

	wlr_sc_mgr_id:       u32,
	wlr_sc_ver:          u32,
	wlr_sc_has_buf:      bool,
	wlr_sc_pending_fmt:  u32,
	wlr_sc_pending_w:    int,
	wlr_sc_pending_h:    int,
	wlr_sc_pending_str:  int,

	// Active capture frame & reusable SHM buffer
	frame_id:            u32,
	frame_inflight:      bool,
	frame_ready:         bool,
	frame_y_invert:      bool,
	frame_need_full:     bool,
	frame_last_arm:      time.Tick,
	shm_ptr:             [^]u8,
	shm_size:            int,
	shm_pool_id:         u32,
	shm_buf_id:          u32,
	shm_w:               int,
	shm_h:               int,
	shm_stride:          int,
	shm_format:          u32,

	// Output management (dynamic resize)
	om_id:               u32,
	om_ver:              u32,
	om_serial:           u32,
	om_has_serial:       bool,
	om_heads:            [dynamic]WL_Output_Head,
	om_modes:            [dynamic]u32,
	om_cfg_id:           u32,
	om_resize_state:     WL_Resize_State,
	output_resized:      bool,

	// Virtual input
	vp_mgr_id:           u32,
	vp_mgr_ver:          u32,
	vp_id:               u32,
	vk_mgr_id:           u32,
	vk_id:               u32,
	xkb:                 Wayland_XKB,
	unicode_active_ev:   u32,
	unicode_active_sh:   bool,

	// Data-control clipboard
	dc_mgr_id:           u32,
	dc_is_ext:           bool,
	clip:                Wayland_Clipboard,
}

@(private)
wl_timestamp_ms :: proc(b: ^Wayland_Backend) -> u32 {
	ms := i64(time.duration_milliseconds(time.tick_since(b.start_tick)))
	return u32(u64(ms) & 0xFFFFFFFF)
}

@(private)
wl_format_priority :: proc(fmt_id: u32) -> int {
	switch fmt_id {
	case WL_SHM_FORMAT_XRGB8888: return 4
	case WL_SHM_FORMAT_ARGB8888: return 3
	case WL_SHM_FORMAT_XBGR8888: return 2
	case WL_SHM_FORMAT_ABGR8888: return 1
	}
	return 0
}

@(private)
wl_shm_buffer_destroy :: proc(b: ^Wayland_Backend) {
	need_flush := false
	if b.shm_buf_id != 0 && !b.conn.closed {
		m := wl_msg_begin(&b.conn, b.shm_buf_id, WL_BUFFER_REQ_DESTROY)
		wl_msg_end(&m)
		need_flush = true
	}
	if b.shm_pool_id != 0 && !b.conn.closed {
		m := wl_msg_begin(&b.conn, b.shm_pool_id, WL_SHM_POOL_REQ_DESTROY)
		wl_msg_end(&m)
		need_flush = true
	}
	if need_flush {
		_ = wl_conn_flush(&b.conn)
	}
	b.shm_buf_id = 0
	b.shm_pool_id = 0

	if b.shm_ptr != nil && b.shm_size > 0 {
		_ = posix.munmap(b.shm_ptr, c.size_t(b.shm_size))
		b.shm_ptr = nil
		b.shm_size = 0
	}
	b.shm_w = 0
	b.shm_h = 0
	b.shm_stride = 0
	b.shm_format = 0
}

@(private)
wl_shm_buffer_ensure :: proc(b: ^Wayland_Backend, w, h, stride: int, fmt_id: u32) -> bool {
	if w <= 0 || h <= 0 || stride < w * 4 || b.shm_id == 0 {
		return false
	}
	if b.shm_buf_id != 0 && b.shm_w == w && b.shm_h == h && b.shm_stride == stride && b.shm_format == fmt_id {
		return true
	}
	wl_shm_buffer_destroy(b)

	size := stride * h
	fd, ok := wl_create_shm_fd(size)
	if !ok {
		return false
	}
	defer posix.close(fd) // Kernel keeps anonymous memfd alive via mmap + compositor dup'd FD

	ptr := posix.mmap(nil, c.size_t(size), {.READ, .WRITE}, {.SHARED}, fd, 0)
	if ptr == nil || ptr == posix.MAP_FAILED {
		return false
	}

	pool_id := wl_conn_alloc_id(&b.conn)
	mp := wl_msg_begin(&b.conn, b.shm_id, WL_SHM_REQ_CREATE_POOL)
	wl_msg_u32(&mp, pool_id)
	wl_msg_fd(&mp, fd)
	wl_msg_i32(&mp, i32(size))
	wl_msg_end(&mp)

	buf_id := wl_conn_alloc_id(&b.conn)
	mb := wl_msg_begin(&b.conn, pool_id, WL_SHM_POOL_REQ_CREATE_BUFFER)
	wl_msg_u32(&mb, buf_id)
	wl_msg_i32(&mb, 0) // offset
	wl_msg_i32(&mb, i32(w))
	wl_msg_i32(&mb, i32(h))
	wl_msg_i32(&mb, i32(stride))
	wl_msg_u32(&mb, fmt_id)
	wl_msg_end(&mb)
	_ = wl_conn_flush(&b.conn)

	b.shm_ptr = cast([^]u8)ptr
	b.shm_size = size
	b.shm_pool_id = pool_id
	b.shm_buf_id = buf_id
	b.shm_w = w
	b.shm_h = h
	b.shm_stride = stride
	b.shm_format = fmt_id
	b.frame_need_full = true
	return true
}

@(private)
wl_ext_capture_start_session :: proc(b: ^Wayland_Backend) {
	if b.ext_ses_id != 0 && !b.conn.closed {
		m := wl_msg_begin(&b.conn, b.ext_ses_id, EXT_COPY_SES_REQ_DESTROY)
		wl_msg_end(&m)
		b.ext_ses_id = 0
	}
	if b.ext_src_id != 0 && !b.conn.closed {
		m := wl_msg_begin(&b.conn, b.ext_src_id, EXT_CAPTURE_SRC_REQ_DESTROY)
		wl_msg_end(&m)
		b.ext_src_id = 0
	}
	b.ext_ses_ready = false
	b.ext_ses_has_fmt = false
	if b.ext_src_mgr_id == 0 || b.ext_copy_mgr_id == 0 || b.output_id == 0 {
		return
	}

	src_id := wl_conn_alloc_id(&b.conn)
	ms := wl_msg_begin(&b.conn, b.ext_src_mgr_id, EXT_OUT_SRC_MGR_REQ_CREATE_SOURCE)
	wl_msg_u32(&ms, src_id)
	wl_msg_u32(&ms, b.output_id)
	wl_msg_end(&ms)
	b.ext_src_id = src_id

	ses_id := wl_conn_alloc_id(&b.conn)
	mc := wl_msg_begin(&b.conn, b.ext_copy_mgr_id, EXT_COPY_MGR_REQ_CREATE_SESSION)
	wl_msg_u32(&mc, ses_id)
	wl_msg_u32(&mc, src_id)
	wl_msg_u32(&mc, EXT_COPY_OPT_PAINT_CURSORS)
	wl_msg_end(&mc)
	b.ext_ses_id = ses_id
	_ = wl_conn_flush(&b.conn)
}

// Arm the next compositor screen capture request (blocks in compositor until damage occurs).
wayland_arm_capture :: proc(b: ^Wayland_Backend) {
	if b == nil || b.conn.closed || b.frame_inflight || b.frame_ready || b.output_id == 0 {
		return
	}
	b.frame_y_invert = false

	switch b.capture_proto {
	case .Ext_Image_Copy:
		if !b.ext_ses_ready || b.ext_ses_id == 0 || !b.ext_ses_has_fmt || b.ext_ses_w <= 0 || b.ext_ses_h <= 0 {
			return
		}
		if !wl_shm_buffer_ensure(b, b.ext_ses_w, b.ext_ses_h, b.ext_ses_w * 4, b.ext_ses_fmt) {
			return
		}
		fid := wl_conn_alloc_id(&b.conn)
		m0 := wl_msg_begin(&b.conn, b.ext_ses_id, EXT_COPY_SES_REQ_CREATE_FRAME)
		wl_msg_u32(&m0, fid)
		wl_msg_end(&m0)

		m1 := wl_msg_begin(&b.conn, fid, EXT_COPY_FRAME_REQ_ATTACH_BUFFER)
		wl_msg_u32(&m1, b.shm_buf_id)
		wl_msg_end(&m1)

		// Damage entire buffer on first capture after alloc/resize so compositor fills all pixels.
		if b.frame_need_full {
			m2 := wl_msg_begin(&b.conn, fid, EXT_COPY_FRAME_REQ_DAMAGE_BUFFER)
			wl_msg_i32(&m2, 0)
			wl_msg_i32(&m2, 0)
			wl_msg_i32(&m2, i32(b.shm_w))
			wl_msg_i32(&m2, i32(b.shm_h))
			wl_msg_end(&m2)
		}

		m3 := wl_msg_begin(&b.conn, fid, EXT_COPY_FRAME_REQ_CAPTURE)
		wl_msg_end(&m3)
		_ = wl_conn_flush(&b.conn)

		b.frame_id = fid
		b.frame_inflight = true
		b.frame_last_arm = time.tick_now()

	case .Wlr_Screencopy:
		if b.wlr_sc_mgr_id == 0 {
			return
		}
		fid := wl_conn_alloc_id(&b.conn)
		m := wl_msg_begin(&b.conn, b.wlr_sc_mgr_id, WLR_SC_MGR_REQ_CAPTURE_OUTPUT)
		wl_msg_u32(&m, fid)
		wl_msg_i32(&m, 1) // overlay_cursor = true
		wl_msg_u32(&m, b.output_id)
		wl_msg_end(&m)
		_ = wl_conn_flush(&b.conn)

		b.frame_id = fid
		b.frame_inflight = true
		b.wlr_sc_has_buf = false
		b.wlr_sc_pending_fmt = 0
		b.frame_last_arm = time.tick_now()

	case .None:
	}
}

@(private)
wl_wlr_sc_submit_copy :: proc(b: ^Wayland_Backend) {
	if !b.wlr_sc_has_buf || b.frame_id == 0 {
		return
	}
	was_same := (b.shm_buf_id != 0 && b.shm_w == b.wlr_sc_pending_w && b.shm_h == b.wlr_sc_pending_h &&
	             b.shm_stride == b.wlr_sc_pending_str && b.shm_format == b.wlr_sc_pending_fmt)
	if !wl_shm_buffer_ensure(b, b.wlr_sc_pending_w, b.wlr_sc_pending_h, b.wlr_sc_pending_str, b.wlr_sc_pending_fmt) {
		md := wl_msg_begin(&b.conn, b.frame_id, WLR_SC_FRAME_REQ_DESTROY)
		wl_msg_end(&md)
		_ = wl_conn_flush(&b.conn)
		b.frame_id = 0
		b.frame_inflight = false
		return
	}

	// First copy on a fresh/resized buffer must use full `copy`; subsequent copies use `copy_with_damage`
	// (when v2+) so the compositor sleeps until the output actually updates.
	op := WLR_SC_FRAME_REQ_COPY_WITH_DAMAGE if (b.wlr_sc_ver >= 2 && was_same && !b.frame_need_full) else WLR_SC_FRAME_REQ_COPY
	m := wl_msg_begin(&b.conn, b.frame_id, op)
	wl_msg_u32(&m, b.shm_buf_id)
	wl_msg_end(&m)
	_ = wl_conn_flush(&b.conn)
}

@(private)
wl_dispatch_event :: proc(user_data: rawptr, ev: WL_Event) {
	b := cast(^Wayland_Backend)user_data

	// 1. Registry global advertisement
	if ev.obj_id == b.reg_id {
		if ev.opcode == WL_REGISTRY_EVT_GLOBAL {
			r := wl_reader_init(ev.payload)
			name, ok0 := wl_read_u32(&r)
			iface, ok1 := wl_read_string(&r)
			ver, ok2 := wl_read_u32(&r)
			if !ok0 || !ok1 || !ok2 {
				return
			}
			switch iface {
			case "wl_shm":
				if b.shm_id == 0 {
					b.shm_id = wl_registry_bind(&b.conn, b.reg_id, name, iface, 1)
				}
			case "wl_seat":
				if b.seat_id == 0 {
					b.seat_id = wl_registry_bind(&b.conn, b.reg_id, name, iface, min(ver, 5))
				}
			case "wl_output":
				if b.output_id == 0 {
					b.output_id = wl_registry_bind(&b.conn, b.reg_id, name, iface, min(ver, 4))
				}
			case "ext_output_image_capture_source_manager_v1":
				if b.ext_src_mgr_id == 0 {
					b.ext_src_mgr_id = wl_registry_bind(&b.conn, b.reg_id, name, iface, 1)
				}
			case "ext_image_copy_capture_manager_v1":
				if b.ext_copy_mgr_id == 0 {
					b.ext_copy_mgr_id = wl_registry_bind(&b.conn, b.reg_id, name, iface, 1)
				}
			case "zwlr_screencopy_manager_v1":
				if b.wlr_sc_mgr_id == 0 {
					b.wlr_sc_ver = min(ver, 3)
					b.wlr_sc_mgr_id = wl_registry_bind(&b.conn, b.reg_id, name, iface, b.wlr_sc_ver)
				}
			case "zwlr_output_manager_v1":
				if b.om_id == 0 {
					b.om_ver = min(ver, 4)
					b.om_id = wl_registry_bind(&b.conn, b.reg_id, name, iface, b.om_ver)
				}
			case "zwlr_virtual_pointer_manager_v1":
				if b.vp_mgr_id == 0 {
					b.vp_mgr_ver = min(ver, 2)
					b.vp_mgr_id = wl_registry_bind(&b.conn, b.reg_id, name, iface, b.vp_mgr_ver)
				}
			case "zwp_virtual_keyboard_manager_v1":
				if b.vk_mgr_id == 0 {
					b.vk_mgr_id = wl_registry_bind(&b.conn, b.reg_id, name, iface, 1)
				}
			case "ext_data_control_manager_v1":
				if b.dc_mgr_id == 0 || !b.dc_is_ext {
					b.dc_mgr_id = wl_registry_bind(&b.conn, b.reg_id, name, iface, 1)
					b.dc_is_ext = true
				}
			case "zwlr_data_control_manager_v1":
				if b.dc_mgr_id == 0 {
					b.dc_mgr_id = wl_registry_bind(&b.conn, b.reg_id, name, iface, min(ver, 2))
					b.dc_is_ext = false
				}
			}
		}
		return
	}

	// 2. Clipboard data-control events
	if wayland_clipboard_handle_event(&b.clip, &b.conn, ev) {
		return
	}

	// 3. wl_output geometry / mode events
	if b.output_id != 0 && ev.obj_id == b.output_id {
		if ev.opcode == WL_OUTPUT_EVT_MODE {
			r := wl_reader_init(ev.payload)
			flags, _ := wl_read_u32(&r)
			mw, _ := wl_read_i32(&r)
			mh, _ := wl_read_i32(&r)
			if (flags & 1) != 0 && mw > 0 && mh > 0 {
				b.output_w = int(mw)
				b.output_h = int(mh)
				if b.width > 0 && (b.output_w != b.width || b.output_h != b.height) {
					b.width = b.output_w
					b.height = b.output_h
					b.output_resized = true
				}
			}
		}
		return
	}

	// 4. ext-image-copy-capture session events
	if b.ext_ses_id != 0 && ev.obj_id == b.ext_ses_id {
		r := wl_reader_init(ev.payload)
		switch ev.opcode {
		case EXT_COPY_SES_EVT_BUFFER_SIZE:
			w, _ := wl_read_u32(&r)
			h, _ := wl_read_u32(&r)
			if w > 0 && h > 0 {
				b.ext_ses_w = int(w)
				b.ext_ses_h = int(h)
				if b.width > 0 && (int(w) != b.width || int(h) != b.height) {
					b.width = int(w)
					b.height = int(h)
					b.output_resized = true
				}
			}
		case EXT_COPY_SES_EVT_SHM_FORMAT:
			fmt_id, _ := wl_read_u32(&r)
			if wl_format_priority(fmt_id) > (wl_format_priority(b.ext_ses_fmt) if b.ext_ses_has_fmt else 0) {
				b.ext_ses_fmt = fmt_id
				b.ext_ses_has_fmt = true
			}
		case EXT_COPY_SES_EVT_DONE:
			b.ext_ses_ready = true
			if !b.frame_inflight && !b.frame_ready {
				wayland_arm_capture(b)
			}
		case EXT_COPY_SES_EVT_STOPPED:
			b.ext_ses_ready = false
		}
		return
	}

	// 5. Active capture frame events (ext-image-copy-capture OR zwlr-screencopy)
	if b.frame_id != 0 && ev.obj_id == b.frame_id {
		r := wl_reader_init(ev.payload)
		switch b.capture_proto {
		case .Ext_Image_Copy:
			switch ev.opcode {
			case EXT_COPY_FRAME_EVT_READY:
				md := wl_msg_begin(&b.conn, b.frame_id, EXT_COPY_FRAME_REQ_DESTROY)
				wl_msg_end(&md)
				b.frame_id = 0
				b.frame_inflight = false
				b.frame_ready = true
				b.frame_need_full = false
			case EXT_COPY_FRAME_EVT_FAILED:
				reason, _ := wl_read_u32(&r)
				md := wl_msg_begin(&b.conn, b.frame_id, EXT_COPY_FRAME_REQ_DESTROY)
				wl_msg_end(&md)
				_ = wl_conn_flush(&b.conn)
				b.frame_id = 0
				b.frame_inflight = false
				b.frame_need_full = true
				if reason == 2 { // stopped
					wl_ext_capture_start_session(b)
				}
			}

		case .Wlr_Screencopy:
			switch ev.opcode {
			case WLR_SC_FRAME_EVT_BUFFER:
				fmt_id, _ := wl_read_u32(&r)
				w, _ := wl_read_u32(&r)
				h, _ := wl_read_u32(&r)
				stride, _ := wl_read_u32(&r)
				if wl_format_priority(fmt_id) > (wl_format_priority(b.wlr_sc_pending_fmt) if b.wlr_sc_has_buf else 0) {
					b.wlr_sc_pending_fmt = fmt_id
					b.wlr_sc_pending_w = int(w)
					b.wlr_sc_pending_h = int(h)
					b.wlr_sc_pending_str = int(stride)
					b.wlr_sc_has_buf = true
				}
				if b.wlr_sc_ver < 3 {
					wl_wlr_sc_submit_copy(b)
				}
			case WLR_SC_FRAME_EVT_BUFFER_DONE:
				wl_wlr_sc_submit_copy(b)
			case WLR_SC_FRAME_EVT_FLAGS:
				flags, _ := wl_read_u32(&r)
				b.frame_y_invert = (flags & WLR_SC_FLAG_Y_INVERT) != 0
			case WLR_SC_FRAME_EVT_READY:
				md := wl_msg_begin(&b.conn, b.frame_id, WLR_SC_FRAME_REQ_DESTROY)
				wl_msg_end(&md)
				b.frame_id = 0
				b.frame_inflight = false
				b.frame_ready = true
				b.frame_need_full = false
				if b.shm_w > 0 && b.shm_h > 0 && (b.shm_w != b.width || b.shm_h != b.height) {
					b.width = b.shm_w
					b.height = b.shm_h
					b.output_resized = true
				}
			case WLR_SC_FRAME_EVT_FAILED:
				md := wl_msg_begin(&b.conn, b.frame_id, WLR_SC_FRAME_REQ_DESTROY)
				wl_msg_end(&md)
				_ = wl_conn_flush(&b.conn)
				b.frame_id = 0
				b.frame_inflight = false
				b.frame_need_full = true
			}

		case .None:
		}
		return
	}

	// 6. zwlr_output_manager_v1 events
	if b.om_id != 0 && ev.obj_id == b.om_id {
		r := wl_reader_init(ev.payload)
		switch ev.opcode {
		case WLR_OM_EVT_HEAD:
			hid, ok := wl_read_u32(&r)
			if ok && hid != 0 && len(b.om_heads) < 16 {
				exists := false
				for h in b.om_heads {
					if h.id == hid {
						exists = true
						break
					}
				}
				if !exists {
					append(&b.om_heads, WL_Output_Head{id = hid, enabled = true})
				}
			}
		case WLR_OM_EVT_DONE:
			ser, ok := wl_read_u32(&r)
			if ok {
				b.om_serial = ser
				b.om_has_serial = true
			}
		case WLR_OM_EVT_FINISHED:
			b.om_id = 0
		}
		return
	}

	// 7. zwlr_output_configuration_v1 result events
	if b.om_cfg_id != 0 && ev.obj_id == b.om_cfg_id {
		switch ev.opcode {
		case WLR_OCFG_EVT_SUCCEEDED:
			b.om_resize_state = .Succeeded
		case WLR_OCFG_EVT_FAILED:
			b.om_resize_state = .Failed
		case WLR_OCFG_EVT_CANCELLED:
			b.om_resize_state = .Cancelled
		}
		return
	}

	// 8. zwlr_output_head_v1 events
	for &h, i in b.om_heads {
		if h.id == ev.obj_id {
			r := wl_reader_init(ev.payload)
			switch ev.opcode {
			case WLR_HEAD_EVT_MODE:
				mid, ok := wl_read_u32(&r)
				if ok && mid != 0 && len(b.om_modes) < 128 {
					exists := false
					for m in b.om_modes {
						if m == mid {
							exists = true
							break
						}
					}
					if !exists {
						append(&b.om_modes, mid)
					}
				}
			case WLR_HEAD_EVT_ENABLED:
				en, _ := wl_read_i32(&r)
				h.enabled = (en != 0)
			case WLR_HEAD_EVT_FINISHED:
				h.finished = true
				if b.om_ver >= 3 && !b.conn.closed {
					mr := wl_msg_begin(&b.conn, h.id, WLR_HEAD_REQ_RELEASE)
					wl_msg_end(&mr)
				}
				ordered_remove(&b.om_heads, i)
			}
			return
		}
	}

	// 9. zwlr_output_mode_v1 finished cleanup
	for mid, i in b.om_modes {
		if mid == ev.obj_id {
			if ev.opcode == WLR_MODE_EVT_FINISHED {
				if b.om_ver >= 3 && !b.conn.closed {
					mr := wl_msg_begin(&b.conn, mid, WLR_MODE_REQ_RELEASE)
					wl_msg_end(&mr)
				}
				ordered_remove(&b.om_modes, i)
			}
			return
		}
	}
}

@(private)
wl_setup_virtual_input :: proc(b: ^Wayland_Backend) {
	if b.vp_mgr_id != 0 {
		vp_id := wl_conn_alloc_id(&b.conn)
		if b.vp_mgr_ver >= 2 && b.output_id != 0 {
			m := wl_msg_begin(&b.conn, b.vp_mgr_id, WLR_VP_MGR_REQ_CREATE_WITH_OUTPUT)
			wl_msg_u32(&m, b.seat_id)
			wl_msg_u32(&m, b.output_id)
			wl_msg_u32(&m, vp_id)
			wl_msg_end(&m)
		} else {
			m := wl_msg_begin(&b.conn, b.vp_mgr_id, WLR_VP_MGR_REQ_CREATE)
			wl_msg_u32(&m, b.seat_id)
			wl_msg_u32(&m, vp_id)
			wl_msg_end(&m)
		}
		b.vp_id = vp_id
	}

	if b.vk_mgr_id != 0 && b.seat_id != 0 {
		wayland_xkb_init(&b.xkb)
		vk_id := wl_conn_alloc_id(&b.conn)
		m := wl_msg_begin(&b.conn, b.vk_mgr_id, ZWP_VK_MGR_REQ_CREATE)
		wl_msg_u32(&m, b.seat_id)
		wl_msg_u32(&m, vk_id)
		wl_msg_end(&m)
		b.vk_id = vk_id

		km_bytes := transmute([]u8)b.xkb.keymap_text
		if km_fd, fd_ok := wl_create_memfd_with_bytes(km_bytes); fd_ok {
			mk := wl_msg_begin(&b.conn, vk_id, ZWP_VK_REQ_KEYMAP)
			wl_msg_u32(&mk, 1) // WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1
			wl_msg_fd(&mk, km_fd)
			wl_msg_u32(&mk, u32(len(km_bytes)))
			wl_msg_end(&mk)
			_ = wl_conn_flush(&b.conn)
			posix.close(km_fd)
		}
		// Release the ~64KB serialized keymap string immediately after upload.
		wayland_xkb_release_keymap_text(&b.xkb)
	}
}

@(private)
wl_on_delete_id :: proc(user_data: rawptr, id: u32) {
	b := cast(^Wayland_Backend)user_data
	if b != nil {
		wayland_clipboard_on_delete_id(&b.clip, id)
	}
}

// Open and initialize a Wayland backend connection against a running headless compositor.
wayland_backend_open :: proc(
	b: ^Wayland_Backend,
	runtime_dir, wayland_display: string,
	req_w, req_h: int,
	desktop_scale: u32 = 100,
	enable_clipboard := true,
	verbose := false,
	force_wlr_fallback := false,
) -> bool {
	if b == nil {
		return false
	}
	b^ = {}
	b.conn.fd = -1
	b.clip.read_fd = -1

	conn, cok := wl_conn_connect(runtime_dir, wayland_display, verbose)
	if !cok {
		return false
	}

	b.conn = conn
	b.conn.on_delete_id = wl_on_delete_id
	b.conn.on_delete_data = b
	b.start_tick = time.tick_now()
	b.scale = desktop_scale if (desktop_scale >= 100 && desktop_scale <= 500) else 100
	b.verbose = verbose
	b.om_heads = make([dynamic]WL_Output_Head, 0, 4)
	b.om_modes = make([dynamic]u32, 0, 16)
	b.frame_need_full = true

	// Roundtrip 1: discover globals via wl_registry
	b.reg_id = wl_display_get_registry(&b.conn)
	if !wl_conn_roundtrip(&b.conn, 3000, b, wl_dispatch_event) {
		wayland_backend_close(b)
		return false
	}

	// Wait briefly if the compositor is still finishing headless output creation.
	for attempt := 0; attempt < 20 && b.output_id == 0 && !b.conn.closed; attempt += 1 {
		time.sleep(50 * time.Millisecond)
		if !wl_conn_roundtrip(&b.conn, 1000, b, wl_dispatch_event) {
			break
		}
	}

	// Roundtrip 2: receive wl_output.mode, zwlr_output_manager_v1.head/done, etc.
	if !wl_conn_roundtrip(&b.conn, 3000, b, wl_dispatch_event) {
		wayland_backend_close(b)
		return false
	}

	if b.shm_id == 0 || b.output_id == 0 {
		if verbose {
			fmt.eprintf("[wayland] compositor missing wl_shm (%d) or wl_output (%d)\n", b.shm_id, b.output_id)
		}
		wayland_backend_close(b)
		return false
	}

	// Choose capture protocol: prefer standardized ext-image-copy-capture-v1, fallback to zwlr-screencopy-v1.
	if !force_wlr_fallback && b.ext_copy_mgr_id != 0 && b.ext_src_mgr_id != 0 {
		b.capture_proto = .Ext_Image_Copy
	} else if b.wlr_sc_mgr_id != 0 {
		b.capture_proto = .Wlr_Screencopy
	} else if b.ext_copy_mgr_id != 0 && b.ext_src_mgr_id != 0 {
		b.capture_proto = .Ext_Image_Copy
	} else {
		if verbose {
			fmt.eprintln("[wayland] compositor supports neither ext-image-copy-capture-v1 nor zwlr-screencopy-v1")
		}
		wayland_backend_close(b)
		return false
	}

	b.width = b.output_w if b.output_w > 0 else clamp(req_w, 200, 8192) & ~int(1)
	b.height = b.output_h if b.output_h > 0 else clamp(req_h, 200, 8192)

	// Setup virtual pointer & keyboard + optional data-control clipboard
	wl_setup_virtual_input(b)
	if enable_clipboard && b.dc_mgr_id != 0 && b.seat_id != 0 {
		_ = wayland_clipboard_init(&b.clip, &b.conn, b.dc_mgr_id, b.seat_id, b.dc_is_ext, verbose)
	}
	_ = wl_conn_roundtrip(&b.conn, 2000, b, wl_dispatch_event)

	// Match client's initial resolution & scale if supported by zwlr_output_manager_v1
	want_w := clamp(req_w, 200, 8192) & ~int(1)
	want_h := clamp(req_h, 200, 8192)
	if b.om_id != 0 && b.om_has_serial && (b.width != want_w || b.height != want_h || b.scale != 100) {
		_ = wayland_resize(b, want_w, want_h, b.scale)
	}
	b.output_resized = false

	// Initialize capture pipeline and wait briefly for first full frame metadata
	if b.capture_proto == .Ext_Image_Copy {
		wl_ext_capture_start_session(b)
		_ = wl_conn_roundtrip(&b.conn, 2000, b, wl_dispatch_event)
	}
	wayland_arm_capture(b)

	if verbose {
		fmt.printf(
			"[wayland] connected to %s/%s (%dx%d, scale=%d%%, capture=%v, vptr=%v, vkbd=%v, om=%v, clip=%v)\n",
			runtime_dir, wayland_display, b.width, b.height, b.scale, b.capture_proto,
			b.vp_id != 0, b.vk_id != 0, b.om_id != 0, b.clip.active,
		)
	}
	return true
}

wayland_backend_close :: proc(b: ^Wayland_Backend) {
	if b == nil {
		return
	}
	wayland_clipboard_destroy(&b.clip, &b.conn)
	wayland_xkb_destroy(&b.xkb)

	if !b.conn.closed && b.conn.fd >= 0 {
		if b.frame_id != 0 {
			op := EXT_COPY_FRAME_REQ_DESTROY if b.capture_proto == .Ext_Image_Copy else WLR_SC_FRAME_REQ_DESTROY
			m := wl_msg_begin(&b.conn, b.frame_id, op)
			wl_msg_end(&m)
		}
		if b.ext_ses_id != 0 {
			m := wl_msg_begin(&b.conn, b.ext_ses_id, EXT_COPY_SES_REQ_DESTROY)
			wl_msg_end(&m)
		}
		if b.ext_src_id != 0 {
			m := wl_msg_begin(&b.conn, b.ext_src_id, EXT_CAPTURE_SRC_REQ_DESTROY)
			wl_msg_end(&m)
		}
		if b.vp_id != 0 {
			m := wl_msg_begin(&b.conn, b.vp_id, WLR_VP_REQ_DESTROY)
			wl_msg_end(&m)
		}
		if b.vk_id != 0 {
			m := wl_msg_begin(&b.conn, b.vk_id, ZWP_VK_REQ_DESTROY)
			wl_msg_end(&m)
		}
		if b.om_id != 0 {
			m := wl_msg_begin(&b.conn, b.om_id, WLR_OM_REQ_STOP)
			wl_msg_end(&m)
		}
		_ = wl_conn_flush(&b.conn)
	}

	wl_shm_buffer_destroy(b)
	wl_conn_close(&b.conn)
	delete(b.om_heads)
	delete(b.om_modes)
	b^ = {}
	b.conn.fd = -1
	b.clip.read_fd = -1
}

// Drain Wayland socket events & clipboard pipe I/O.
wayland_poll_events :: proc(
	b: ^Wayland_Backend,
	allocator := context.temp_allocator,
) -> (damaged: bool, resized: bool, clip_ev: Wayland_Clip_Event) {
	if b == nil || b.conn.closed || b.conn.fd < 0 {
		return false, false, clip_ev
	}

	_ = wl_conn_read_nonblock(&b.conn)
	for !b.conn.closed {
		ev, ok := wl_conn_next_event(&b.conn)
		if !ok {
			break
		}
		wl_dispatch_event(b, ev)
	}

	// Re-arm capture automatically if a prior capture failed (e.g. during resize) or v1 screencopy needs polling.
	if !b.conn.closed && !b.frame_inflight && !b.frame_ready {
		if time.tick_since(b.frame_last_arm) >= 30 * time.Millisecond {
			wayland_arm_capture(b)
		}
	}

	if b.output_resized {
		resized = true
		b.output_resized = false
	}
	if b.frame_ready {
		damaged = true
	}
	clip_ev = wayland_clipboard_poll_io(&b.clip, allocator)
	return damaged, resized, clip_ev
}

// Return a BGRX32 view of the latest captured Wayland frame (zero-copy when tight XRGB/ARGB and not Y-inverted).
// Only allocates `fallback_bgrx^` lazily when format conversion, Y-flip, or stride compaction is actually needed.
// Call `wayland_frame_consumed(b)` immediately after encoding/copying from the returned view to arm the next frame.
wayland_capture_view :: proc(
	b: ^Wayland_Backend,
	fallback_bgrx: ^[]u8,
	dst_w, dst_h: int,
) -> (view: []u8, ok: bool) {
	if b == nil || b.shm_ptr == nil || b.shm_w <= 0 || b.shm_h <= 0 || dst_w <= 0 || dst_h <= 0 {
		return nil, false
	}
	// If no new frame arrived yet (e.g. forced full_redraw after EGFX CapsAdvertise), reuse last SHM contents.
	if !b.frame_ready && b.frame_need_full {
		return nil, false
	}

	is_bgrx := (b.shm_format == WL_SHM_FORMAT_XRGB8888 || b.shm_format == WL_SHM_FORMAT_ARGB8888)
	if is_bgrx && !b.frame_y_invert && b.shm_w == dst_w && b.shm_h == dst_h && b.shm_stride == dst_w * 4 {
		return b.shm_ptr[:dst_w * dst_h * 4], true
	}

	if fallback_bgrx == nil {
		return nil, false
	}
	need := dst_w * dst_h * 4
	if len(fallback_bgrx^) < need {
		delete(fallback_bgrx^)
		fallback_bgrx^ = make([]u8, need)
	}
	dst := fallback_bgrx^

	w := min(b.shm_w, dst_w)
	h := min(b.shm_h, dst_h)
	row_bytes := w * 4
	for y in 0 ..< h {
		src_y := (b.shm_h - 1 - y) if b.frame_y_invert else y
		src_off := src_y * b.shm_stride
		dst_off := y * dst_w * 4
		if is_bgrx {
			copy(dst[dst_off : dst_off + row_bytes], b.shm_ptr[src_off : src_off + row_bytes])
		} else {
			// XBGR8888 / ABGR8888 (memory order R, G, B, X) -> BGRX32 (B, G, R, 0xFF)
			for x in 0 ..< w {
				s := src_off + x * 4
				d := dst_off + x * 4
				dst[d + 0] = b.shm_ptr[s + 2]
				dst[d + 1] = b.shm_ptr[s + 1]
				dst[d + 2] = b.shm_ptr[s + 0]
				dst[d + 3] = 0xFF
			}
		}
	}
	return dst[:need], true
}

// Mark the current SHM frame consumed and arm the compositor for the next damaged frame.
wayland_frame_consumed :: proc(b: ^Wayland_Backend) {
	if b == nil || b.conn.closed {
		return
	}
	if b.frame_ready {
		b.frame_ready = false
		// For zwlr_screencopy v1 (no copy_with_damage), re-arming happens in poll_events on interval.
		if b.capture_proto == .Ext_Image_Copy || b.wlr_sc_ver >= 2 {
			wayland_arm_capture(b)
		}
	}
}

// Wait up to `timeout_ms` for a captured frame to become ready (used by headless integration tests).
wayland_wait_for_frame :: proc(b: ^Wayland_Backend, timeout_ms: c.int) -> bool {
	if b == nil || b.conn.closed {
		return false
	}
	elapsed := c.int(0)
	step :: c.int(20)
	for !b.frame_ready && !b.conn.closed && elapsed < timeout_ms {
		_, _, _ = wayland_poll_events(b)
		if b.frame_ready || b.conn.closed {
			break
		}
		pfd := posix.pollfd{fd = b.conn.fd, events = {.IN}}
		pr := posix.poll(&pfd, 1, min(step, timeout_ms - elapsed))
		if pr == 0 {
			elapsed += step
		}
	}
	return b.frame_ready
}

// Dynamically resize the headless Wayland output via zwlr_output_manager_v1.
wayland_resize :: proc(b: ^Wayland_Backend, new_w, new_h: int, desktop_scale: u32 = 0) -> bool {
	if b == nil || b.conn.closed || b.om_id == 0 || !b.om_has_serial || len(b.om_heads) == 0 {
		return false
	}
	w := clamp(new_w, 200, 8192) & ~int(1)
	h := clamp(new_h, 200, 8192)
	target_scale := desktop_scale if (desktop_scale >= 100 && desktop_scale <= 500) else b.scale
	if target_scale < 100 || target_scale > 500 {
		target_scale = 100
	}
	if w == b.width && h == b.height && target_scale == b.scale {
		return true
	}

	// Retry up to 2 times in case serial went stale (`cancelled`).
	for _ in 0 ..< 2 {
		if b.conn.closed || !b.om_has_serial || len(b.om_heads) == 0 {
			return false
		}
		cfg_id := wl_conn_alloc_id(&b.conn)
		m := wl_msg_begin(&b.conn, b.om_id, WLR_OM_REQ_CREATE_CONFIG)
		wl_msg_u32(&m, cfg_id)
		wl_msg_u32(&m, b.om_serial)
		wl_msg_end(&m)

		// Configure head 0 with custom mode (+ scale) and keep any additional heads explicitly handled.
		for head, idx in b.om_heads {
			if idx == 0 {
				ch_id := wl_conn_alloc_id(&b.conn)
				me := wl_msg_begin(&b.conn, cfg_id, WLR_OCFG_REQ_ENABLE_HEAD)
				wl_msg_u32(&me, ch_id)
				wl_msg_u32(&me, head.id)
				wl_msg_end(&me)

				mm := wl_msg_begin(&b.conn, ch_id, WLR_OHEAD_CFG_REQ_SET_CUSTOM_MODE)
				wl_msg_i32(&mm, i32(w))
				wl_msg_i32(&mm, i32(h))
				wl_msg_i32(&mm, 60000) // 60 Hz in mHz
				wl_msg_end(&mm)

				if target_scale != 100 {
					ms := wl_msg_begin(&b.conn, ch_id, WLR_OHEAD_CFG_REQ_SET_SCALE)
					wl_msg_fixed(&ms, f64(target_scale) / 100.0)
					wl_msg_end(&ms)
				}
			} else {
				md := wl_msg_begin(&b.conn, cfg_id, WLR_OCFG_REQ_DISABLE_HEAD)
				wl_msg_u32(&md, head.id)
				wl_msg_end(&md)
			}
		}

		ma := wl_msg_begin(&b.conn, cfg_id, WLR_OCFG_REQ_APPLY)
		wl_msg_end(&ma)
		_ = wl_conn_flush(&b.conn)

		b.om_cfg_id = cfg_id
		b.om_resize_state = .Pending

		elapsed := c.int(0)
		step :: c.int(20)
		for b.om_resize_state == .Pending && !b.conn.closed && elapsed < 1500 {
			_ = wl_conn_read_nonblock(&b.conn)
			for !b.conn.closed {
				ev, ok := wl_conn_next_event(&b.conn)
				if !ok {
					break
				}
				wl_dispatch_event(b, ev)
			}
			if b.om_resize_state != .Pending || b.conn.closed {
				break
			}
			pfd := posix.pollfd{fd = b.conn.fd, events = {.IN}}
			pr := posix.poll(&pfd, 1, min(step, 1500 - elapsed))
			if pr == 0 {
				elapsed += step
			}
		}

		if !b.conn.closed {
			mdest := wl_msg_begin(&b.conn, cfg_id, WLR_OCFG_REQ_DESTROY)
			wl_msg_end(&mdest)
			_ = wl_conn_flush(&b.conn)
		}
		b.om_cfg_id = 0

		res := b.om_resize_state
		b.om_resize_state = .Idle
		if res == .Succeeded {
			b.width = w
			b.height = h
			b.scale = target_scale
			b.frame_ready = false
			b.frame_need_full = true
			b.output_resized = false
			// Drain follow-up output/head done events so serial & buffer constraints are fresh.
			_ = wl_conn_roundtrip(&b.conn, 1000, b, wl_dispatch_event)
			if !b.frame_inflight {
				wayland_arm_capture(b)
			}
			if b.verbose {
				fmt.printf("[wayland] zwlr-output-management resized output to %dx%d (scale=%d%%)\n", w, h, target_scale)
			}
			return true
		}
		if res == .Cancelled {
			// Refresh serial and retry once
			_ = wl_conn_roundtrip(&b.conn, 500, b, wl_dispatch_event)
			continue
		}
		return false
	}
	return false
}

// ============================================================================
// Input Injection (Mouse, Keyboard Scancodes, Unicode, Lock Sync)
// ============================================================================

wayland_inject_mouse :: proc(b: ^Wayland_Backend, ptr_flags: u16, x, y: u16, is_ex: bool) {
	if b == nil || b.conn.closed || b.vp_id == 0 || b.width <= 0 || b.height <= 0 {
		return
	}
	ts := wl_timestamp_ms(b)
	cx := u32(clamp(int(x), 0, b.width))
	cy := u32(clamp(int(y), 0, b.height))

	if is_ex {
		mm := wl_msg_begin(&b.conn, b.vp_id, WLR_VP_REQ_MOTION_ABSOLUTE)
		wl_msg_u32(&mm, ts)
		wl_msg_u32(&mm, cx)
		wl_msg_u32(&mm, cy)
		wl_msg_u32(&mm, u32(b.width))
		wl_msg_u32(&mm, u32(b.height))
		wl_msg_end(&mm)

		state := u32(1) if (ptr_flags & pdu.PTRXFLAGS_DOWN) != 0 else u32(0)
		if (ptr_flags & pdu.PTRXFLAGS_BUTTON1) != 0 {
			mb := wl_msg_begin(&b.conn, b.vp_id, WLR_VP_REQ_BUTTON)
			wl_msg_u32(&mb, ts)
			wl_msg_u32(&mb, LINUX_BTN_SIDE)
			wl_msg_u32(&mb, state)
			wl_msg_end(&mb)
		}
		if (ptr_flags & pdu.PTRXFLAGS_BUTTON2) != 0 {
			mb := wl_msg_begin(&b.conn, b.vp_id, WLR_VP_REQ_BUTTON)
			wl_msg_u32(&mb, ts)
			wl_msg_u32(&mb, LINUX_BTN_EXTRA)
			wl_msg_u32(&mb, state)
			wl_msg_end(&mb)
		}
		mf := wl_msg_begin(&b.conn, b.vp_id, WLR_VP_REQ_FRAME)
		wl_msg_end(&mf)
		_ = wl_conn_flush(&b.conn)
		return
	}

	if (ptr_flags & (pdu.PTRFLAGS_WHEEL | pdu.PTRFLAGS_HWHEEL)) != 0 {
		is_horiz := (ptr_flags & pdu.PTRFLAGS_HWHEEL) != 0
		axis := u32(1) if is_horiz else u32(0)
		neg := (ptr_flags & pdu.PTRFLAGS_WHEEL_NEGATIVE) != 0
		// RDP vertical wheel: negative = scroll down (+1 in Wayland); positive = scroll up (-1 in Wayland).
		// RDP horizontal wheel: negative = scroll left (-1 in Wayland); positive = scroll right (+1 in Wayland).
		step: i32
		if is_horiz {
			step = -1 if neg else 1
		} else {
			step = 1 if neg else -1
		}

		msrc := wl_msg_begin(&b.conn, b.vp_id, WLR_VP_REQ_AXIS_SOURCE)
		wl_msg_u32(&msrc, 0) // WL_POINTER_AXIS_SOURCE_WHEEL
		wl_msg_end(&msrc)

		md := wl_msg_begin(&b.conn, b.vp_id, WLR_VP_REQ_AXIS_DISCRETE)
		wl_msg_u32(&md, ts)
		wl_msg_u32(&md, axis)
		wl_msg_fixed(&md, f64(step) * 15.0)
		wl_msg_i32(&md, step)
		wl_msg_end(&md)

		mf := wl_msg_begin(&b.conn, b.vp_id, WLR_VP_REQ_FRAME)
		wl_msg_end(&mf)
		_ = wl_conn_flush(&b.conn)
		return
	}

	mm := wl_msg_begin(&b.conn, b.vp_id, WLR_VP_REQ_MOTION_ABSOLUTE)
	wl_msg_u32(&mm, ts)
	wl_msg_u32(&mm, cx)
	wl_msg_u32(&mm, cy)
	wl_msg_u32(&mm, u32(b.width))
	wl_msg_u32(&mm, u32(b.height))
	wl_msg_end(&mm)

	state := u32(1) if (ptr_flags & pdu.PTRFLAGS_DOWN) != 0 else u32(0)
	if (ptr_flags & pdu.PTRFLAGS_BUTTON1) != 0 {
		mb := wl_msg_begin(&b.conn, b.vp_id, WLR_VP_REQ_BUTTON)
		wl_msg_u32(&mb, ts)
		wl_msg_u32(&mb, LINUX_BTN_LEFT)
		wl_msg_u32(&mb, state)
		wl_msg_end(&mb)
	}
	if (ptr_flags & pdu.PTRFLAGS_BUTTON2) != 0 {
		mb := wl_msg_begin(&b.conn, b.vp_id, WLR_VP_REQ_BUTTON)
		wl_msg_u32(&mb, ts)
		wl_msg_u32(&mb, LINUX_BTN_RIGHT)
		wl_msg_u32(&mb, state)
		wl_msg_end(&mb)
	}
	if (ptr_flags & pdu.PTRFLAGS_BUTTON3) != 0 {
		mb := wl_msg_begin(&b.conn, b.vp_id, WLR_VP_REQ_BUTTON)
		wl_msg_u32(&mb, ts)
		wl_msg_u32(&mb, LINUX_BTN_MIDDLE)
		wl_msg_u32(&mb, state)
		wl_msg_end(&mb)
	}

	mf := wl_msg_begin(&b.conn, b.vp_id, WLR_VP_REQ_FRAME)
	wl_msg_end(&mf)
	_ = wl_conn_flush(&b.conn)
}

@(private)
wl_send_vk_key_and_mods :: proc(b: ^Wayland_Backend, evdev: u32, pressed: bool) {
	if b.vk_id == 0 || b.conn.closed || evdev == 0 {
		return
	}
	ts := wl_timestamp_ms(b)
	mk := wl_msg_begin(&b.conn, b.vk_id, ZWP_VK_REQ_KEY)
	wl_msg_u32(&mk, ts)
	wl_msg_u32(&mk, evdev)
	wl_msg_u32(&mk, u32(1) if pressed else u32(0))
	wl_msg_end(&mk)

	if wayland_xkb_update_key(&b.xkb, evdev, pressed) {
		mm := wl_msg_begin(&b.conn, b.vk_id, ZWP_VK_REQ_MODIFIERS)
		wl_msg_u32(&mm, b.xkb.mods_depressed)
		wl_msg_u32(&mm, b.xkb.mods_latched)
		wl_msg_u32(&mm, b.xkb.mods_locked)
		wl_msg_u32(&mm, b.xkb.group)
		wl_msg_end(&mm)
	}
	_ = wl_conn_flush(&b.conn)
}

wayland_inject_key :: proc(b: ^Wayland_Backend, scancode: u8, extended, release: bool) {
	if b == nil || b.conn.closed || b.vk_id == 0 {
		return
	}
	evdev := rdp_scancode_to_evdev(scancode, extended)
	if evdev == 0 {
		return
	}
	wl_send_vk_key_and_mods(b, evdev, !release)
}

wayland_inject_unicode :: proc(b: ^Wayland_Backend, codepoint: u16, release: bool) {
	if b == nil || b.conn.closed || b.vk_id == 0 || codepoint == 0 {
		return
	}
	if release {
		if b.unicode_active_ev != 0 {
			ev := b.unicode_active_ev
			sh := b.unicode_active_sh
			b.unicode_active_ev = 0
			b.unicode_active_sh = false
			wl_send_vk_key_and_mods(b, ev, false)
			if sh {
				wl_send_vk_key_and_mods(b, 42, false) // KEY_LEFTSHIFT
			}
		}
		return
	}

	// Release any previous held Unicode key before pressing a new one so Shift never sticks.
	if b.unicode_active_ev != 0 {
		prev_ev := b.unicode_active_ev
		prev_sh := b.unicode_active_sh
		b.unicode_active_ev = 0
		b.unicode_active_sh = false
		wl_send_vk_key_and_mods(b, prev_ev, false)
		if prev_sh {
			wl_send_vk_key_and_mods(b, 42, false)
		}
	}

	ev, need_shift, ok := wayland_xkb_lookup_unicode(&b.xkb, codepoint)
	if !ok || ev == 0 {
		return
	}
	shift_was_down := (b.xkb.mods_depressed & 1) != 0
	synth_shift := need_shift && !shift_was_down
	if synth_shift {
		wl_send_vk_key_and_mods(b, 42, true) // KEY_LEFTSHIFT
	}
	wl_send_vk_key_and_mods(b, ev, true)
	b.unicode_active_ev = ev
	b.unicode_active_sh = synth_shift
}

wayland_sync_locks :: proc(b: ^Wayland_Backend, sync_flags: u8) {
	if b == nil || b.conn.closed || b.vk_id == 0 {
		return
	}
	if wayland_xkb_sync_locks(&b.xkb, sync_flags) {
		mm := wl_msg_begin(&b.conn, b.vk_id, ZWP_VK_REQ_MODIFIERS)
		wl_msg_u32(&mm, b.xkb.mods_depressed)
		wl_msg_u32(&mm, b.xkb.mods_latched)
		wl_msg_u32(&mm, b.xkb.mods_locked)
		wl_msg_u32(&mm, b.xkb.group)
		wl_msg_end(&mm)
		_ = wl_conn_flush(&b.conn)
	}
}
