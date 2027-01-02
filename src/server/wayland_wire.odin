#+build linux, freebsd
package server

import "core:c"
import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:strings"
import "core:sync"
import "core:sys/posix"

// Pure-Odin Wayland wire-protocol client transport (Linux & FreeBSD).
// Implements Wayland binary message framing, SCM_RIGHTS FD passing over AF_UNIX,
// object ID lifecycle recycling (via wl_display.delete_id), and anonymous SHM
// allocation (memfd_create with shm_open fallback) with zero external C library deps.

foreign import libc_wl "system:c"

@(default_calling_convention = "c")
foreign libc_wl {
	memfd_create :: proc(name: cstring, flags: c.uint) -> posix.FD ---
}

@(private)
WL_MFD_CLOEXEC :: c.uint(1)

when ODIN_OS == .Linux {
	@(private)
	WL_MSG_CMSG_CLOEXEC :: c.int(0x40000000)
	@(private)
	WL_MSG_NOSIGNAL     :: c.int(0x4000)
} else when ODIN_OS == .FreeBSD {
	@(private)
	WL_MSG_CMSG_CLOEXEC :: c.int(0x00040000)
	@(private)
	WL_MSG_NOSIGNAL     :: c.int(0x00020000)
} else {
	@(private)
	WL_MSG_CMSG_CLOEXEC :: c.int(0)
	@(private)
	WL_MSG_NOSIGNAL     :: c.int(0)
}

WL_DISPLAY_ID :: u32(1)

// Core Wayland opcodes (verified against /usr/share/wayland/wayland.xml)
WL_DISPLAY_REQ_SYNC         :: u16(0)
WL_DISPLAY_REQ_GET_REGISTRY :: u16(1)
WL_DISPLAY_EVT_ERROR        :: u16(0)
WL_DISPLAY_EVT_DELETE_ID    :: u16(1)

WL_REGISTRY_REQ_BIND          :: u16(0)
WL_REGISTRY_EVT_GLOBAL        :: u16(0)
WL_REGISTRY_EVT_GLOBAL_REMOVE :: u16(1)

WL_CALLBACK_EVT_DONE :: u16(0)

// Native size_t-aligned CMSG helpers (Linux glibc & FreeBSD LP64 align to sizeof(size_t), not 4 bytes).
@(private)
wl_cmsg_align :: #force_inline proc "contextless" (n: uintptr) -> uintptr {
	a :: size_of(c.size_t) - 1
	return (n + a) & ~uintptr(a)
}

@(private)
wl_cmsg_len :: #force_inline proc "contextless" (data_len: uintptr) -> uintptr {
	return wl_cmsg_align(size_of(posix.cmsghdr)) + data_len
}

@(private)
wl_cmsg_space :: #force_inline proc "contextless" (data_len: uintptr) -> uintptr {
	return wl_cmsg_align(size_of(posix.cmsghdr)) + wl_cmsg_align(data_len)
}

@(private)
wl_cmsg_data :: #force_inline proc "contextless" (cm: ^posix.cmsghdr) -> rawptr {
	return rawptr(uintptr(cm) + wl_cmsg_align(size_of(posix.cmsghdr)))
}

@(private)
wl_cmsg_first :: #force_inline proc "contextless" (mh: ^posix.msghdr) -> ^posix.cmsghdr {
	if uintptr(mh.msg_controllen) < size_of(posix.cmsghdr) || mh.msg_control == nil {
		return nil
	}
	return cast(^posix.cmsghdr)mh.msg_control
}

@(private)
wl_cmsg_next :: #force_inline proc "contextless" (mh: ^posix.msghdr, cm: ^posix.cmsghdr) -> ^posix.cmsghdr {
	if cm == nil {
		return wl_cmsg_first(mh)
	}
	step := wl_cmsg_align(uintptr(cm.cmsg_len))
	if step < size_of(posix.cmsghdr) {
		return nil
	}
	next_ptr := uintptr(cm) + step
	end_ptr := uintptr(mh.msg_control) + uintptr(mh.msg_controllen)
	if next_ptr + size_of(posix.cmsghdr) > end_ptr {
		return nil
	}
	next := cast(^posix.cmsghdr)next_ptr
	if uintptr(next.cmsg_len) < size_of(posix.cmsghdr) || next_ptr + uintptr(next.cmsg_len) > end_ptr {
		return nil
	}
	return next
}

WL_Conn :: struct {
	fd:             posix.FD,
	next_id:        u32,
	free_ids:       [dynamic]u32,
	rx_buf:         [dynamic]u8,
	rx_pos:         int,
	rx_fds:         [dynamic]posix.FD,
	tx_buf:         [dynamic]u8,
	tx_fds:         [dynamic]posix.FD,
	on_delete_id:   proc(user_data: rawptr, id: u32),
	on_delete_data: rawptr,
	protocol_error: bool,
	closed:         bool,
	verbose:        bool,
}

WL_Event :: struct {
	obj_id:  u32,
	opcode:  u16,
	payload: []u8,
}

WL_Reader :: struct {
	data: []u8,
	pos:  int,
}

wl_reader_init :: #force_inline proc(payload: []u8) -> WL_Reader {
	return WL_Reader{data = payload, pos = 0}
}

wl_read_u32 :: proc(r: ^WL_Reader) -> (v: u32, ok: bool) {
	if r.pos + 4 > len(r.data) {
		return 0, false
	}
	v, _ = endian.get_u32(r.data[r.pos:r.pos + 4], .Little)
	r.pos += 4
	return v, true
}

wl_read_i32 :: proc(r: ^WL_Reader) -> (v: i32, ok: bool) {
	u, uok := wl_read_u32(r)
	return i32(u), uok
}

wl_read_fixed :: proc(r: ^WL_Reader) -> (v: f64, ok: bool) {
	raw, rok := wl_read_i32(r)
	return f64(raw) / 256.0, rok
}

// Read a Wayland length-prefixed NUL-terminated string (returns view into payload without trailing NUL).
wl_read_string :: proc(r: ^WL_Reader) -> (s: string, ok: bool) {
	slen_u32, uok := wl_read_u32(r)
	if !uok {
		return "", false
	}
	slen := int(slen_u32)
	if slen == 0 {
		return "", true
	}
	padded := (slen + 3) & ~int(3)
	if padded < slen || r.pos + padded > len(r.data) {
		return "", false
	}
	raw := r.data[r.pos : r.pos + slen]
	r.pos += padded
	if len(raw) > 0 && raw[len(raw) - 1] == 0 {
		raw = raw[:len(raw) - 1]
	}
	return string(raw), true
}

wl_read_array :: proc(r: ^WL_Reader) -> (arr: []u8, ok: bool) {
	alen_u32, uok := wl_read_u32(r)
	if !uok {
		return nil, false
	}
	alen := int(alen_u32)
	padded := (alen + 3) & ~int(3)
	if padded < alen || r.pos + padded > len(r.data) {
		return nil, false
	}
	arr = r.data[r.pos : r.pos + alen]
	r.pos += padded
	return arr, true
}

wl_conn_pop_fd :: proc(c: ^WL_Conn) -> (fd: posix.FD, ok: bool) {
	if len(c.rx_fds) == 0 {
		return -1, false
	}
	fd = c.rx_fds[0]
	ordered_remove(&c.rx_fds, 0)
	return fd, true
}

// Connect to a Wayland compositor Unix domain socket.
// If `wayland_display` starts with '/', it is treated as an absolute socket path;
// otherwise it is resolved as `<runtime_dir>/<wayland_display>`.
wl_conn_connect :: proc(runtime_dir, wayland_display: string, verbose := false) -> (conn: WL_Conn, ok: bool) {
	conn.fd = -1
	if len(wayland_display) == 0 {
		return conn, false
	}
	sock_path := wayland_display
	if !strings.has_prefix(wayland_display, "/") {
		if len(runtime_dir) == 0 {
			return conn, false
		}
		sock_path = fmt.tprintf("%s/%s", runtime_dir, wayland_display)
	}

	addr, addr_len, aok := make_unix_addr(sock_path)
	if !aok {
		return conn, false
	}

	fd := posix.socket(.UNIX, .STREAM)
	if fd < 0 {
		return conn, false
	}
	_ = posix.fcntl(fd, .SETFD, posix.FD_CLOEXEC)

	if posix.connect(fd, cast(^posix.sockaddr)&addr, addr_len) != .OK {
		posix.close(fd)
		return conn, false
	}

	flags := posix.fcntl(fd, .GETFL, c.int(0))
	if flags >= 0 {
		_ = posix.fcntl(fd, .SETFL, flags | transmute(c.int)posix.O_Flags{.NONBLOCK})
	}

	conn.fd = fd
	conn.next_id = 2
	conn.free_ids = make([dynamic]u32, 0, 32)
	conn.rx_buf = make([dynamic]u8, 0, 8192)
	conn.rx_fds = make([dynamic]posix.FD, 0, 16)
	conn.tx_buf = make([dynamic]u8, 0, 4096)
	conn.tx_fds = make([dynamic]posix.FD, 0, 8)
	conn.verbose = verbose
	return conn, true
}

// Wrap an already-connected Unix socketpair FD (used by unit tests).
wl_conn_from_fd :: proc(fd: posix.FD, verbose := false) -> WL_Conn {
	flags := posix.fcntl(fd, .GETFL, c.int(0))
	if flags >= 0 {
		_ = posix.fcntl(fd, .SETFL, flags | transmute(c.int)posix.O_Flags{.NONBLOCK})
	}
	return WL_Conn {
		fd       = fd,
		next_id  = 2,
		free_ids = make([dynamic]u32, 0, 32),
		rx_buf   = make([dynamic]u8, 0, 8192),
		rx_fds   = make([dynamic]posix.FD, 0, 16),
		tx_buf   = make([dynamic]u8, 0, 4096),
		tx_fds   = make([dynamic]posix.FD, 0, 8),
		verbose  = verbose,
	}
}

wl_conn_close :: proc(conn: ^WL_Conn) {
	if conn == nil {
		return
	}
	for fd in conn.rx_fds {
		if fd >= 0 {
			posix.close(fd)
		}
	}
	if conn.fd >= 0 {
		posix.close(conn.fd)
		conn.fd = -1
	}
	delete(conn.free_ids)
	delete(conn.rx_buf)
	delete(conn.rx_fds)
	delete(conn.tx_buf)
	delete(conn.tx_fds)
	conn^ = {}
	conn.fd = -1
}

wl_conn_alloc_id :: proc(conn: ^WL_Conn) -> u32 {
	if len(conn.free_ids) > 0 {
		id := conn.free_ids[len(conn.free_ids) - 1]
		pop(&conn.free_ids)
		return id
	}
	id := conn.next_id
	conn.next_id += 1
	return id
}

@(private)
wl_conn_recycle_id :: proc(conn: ^WL_Conn, id: u32) {
	if id >= 2 && id < 0xFF000000 {
		append(&conn.free_ids, id)
	}
}

// ============================================================================
// Request Builder Helpers
// ============================================================================

WL_Msg_Builder :: struct {
	conn:      ^WL_Conn,
	start_off: int,
	obj_id:    u32,
	opcode:    u16,
	has_fd:    bool,
}

wl_msg_begin :: proc(conn: ^WL_Conn, obj_id: u32, opcode: u16) -> WL_Msg_Builder {
	// If previous messages queued FDs, flush first so ancillary FDs stay aligned with their messages.
	if len(conn.tx_fds) > 0 {
		_ = wl_conn_flush(conn)
	}
	start := len(conn.tx_buf)
	resize(&conn.tx_buf, start + 8)
	return WL_Msg_Builder {
		conn      = conn,
		start_off = start,
		obj_id    = obj_id,
		opcode    = opcode,
	}
}

wl_msg_u32 :: proc(m: ^WL_Msg_Builder, v: u32) {
	off := len(m.conn.tx_buf)
	resize(&m.conn.tx_buf, off + 4)
	endian.put_u32(m.conn.tx_buf[off:off + 4], .Little, v)
}

wl_msg_i32 :: proc(m: ^WL_Msg_Builder, v: i32) {
	wl_msg_u32(m, u32(v))
}

wl_msg_fixed :: proc(m: ^WL_Msg_Builder, v: f64) {
	raw := i32(v * 256.0)
	wl_msg_i32(m, raw)
}

wl_msg_string :: proc(m: ^WL_Msg_Builder, s: string) {
	slen := len(s) + 1 // includes NUL
	padded := (slen + 3) & ~int(3)
	wl_msg_u32(m, u32(slen))
	off := len(m.conn.tx_buf)
	resize(&m.conn.tx_buf, off + padded)
	copy(m.conn.tx_buf[off:off + len(s)], transmute([]u8)s)
	// Trailing NUL + padding bytes are zeroed explicitly.
	mem.zero(&m.conn.tx_buf[off + len(s)], padded - len(s))
}

wl_msg_fd :: proc(m: ^WL_Msg_Builder, fd: posix.FD) {
	append(&m.conn.tx_fds, fd)
	m.has_fd = true
}

wl_msg_end :: proc(m: ^WL_Msg_Builder) {
	msg_len := len(m.conn.tx_buf) - m.start_off
	endian.put_u32(m.conn.tx_buf[m.start_off : m.start_off + 4], .Little, m.obj_id)
	endian.put_u32(m.conn.tx_buf[m.start_off + 4 : m.start_off + 8], .Little, (u32(msg_len) << 16) | u32(m.opcode))
	if m.has_fd || len(m.conn.tx_buf) >= 4096 {
		_ = wl_conn_flush(m.conn)
	}
}

// Convenience core requests
wl_display_sync :: proc(conn: ^WL_Conn) -> u32 {
	cb_id := wl_conn_alloc_id(conn)
	m := wl_msg_begin(conn, WL_DISPLAY_ID, WL_DISPLAY_REQ_SYNC)
	wl_msg_u32(&m, cb_id)
	wl_msg_end(&m)
	return cb_id
}

wl_display_get_registry :: proc(conn: ^WL_Conn) -> u32 {
	reg_id := wl_conn_alloc_id(conn)
	m := wl_msg_begin(conn, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY)
	wl_msg_u32(&m, reg_id)
	wl_msg_end(&m)
	return reg_id
}

// wl_registry.bind uses untyped new_id: name(u32), interface(string), version(u32), id(u32).
wl_registry_bind :: proc(conn: ^WL_Conn, reg_id, name: u32, iface: string, version: u32) -> u32 {
	obj_id := wl_conn_alloc_id(conn)
	m := wl_msg_begin(conn, reg_id, WL_REGISTRY_REQ_BIND)
	wl_msg_u32(&m, name)
	wl_msg_string(&m, iface)
	wl_msg_u32(&m, version)
	wl_msg_u32(&m, obj_id)
	wl_msg_end(&m)
	return obj_id
}

// ============================================================================
// Socket Flush / Read / Event Framing
// ============================================================================

wl_conn_flush :: proc(conn: ^WL_Conn) -> bool {
	if conn == nil || conn.fd < 0 || conn.closed {
		return false
	}
	if len(conn.tx_buf) == 0 && len(conn.tx_fds) == 0 {
		return true
	}

	sent := 0
	for sent < len(conn.tx_buf) {
		rem := len(conn.tx_buf) - sent
		iov := posix.iovec {
			iov_base = &conn.tx_buf[sent],
			iov_len  = c.size_t(rem),
		}
		mh: posix.msghdr
		mh.msg_iov = &iov
		mh.msg_iovlen = 1

		cmsg_buf: [256]u8
		if len(conn.tx_fds) > 0 {
			nfds := min(len(conn.tx_fds), 32)
			data_bytes := uintptr(nfds) * size_of(c.int)
			space := wl_cmsg_space(data_bytes)
			mh.msg_control = raw_data(cmsg_buf[:])
			when ODIN_OS == .Linux {
				mh.msg_controllen = c.size_t(space)
			} else {
				mh.msg_controllen = posix.socklen_t(space)
			}

			cm := wl_cmsg_first(&mh)
			when ODIN_OS == .Linux {
				cm.cmsg_len = c.size_t(wl_cmsg_len(data_bytes))
			} else {
				cm.cmsg_len = posix.socklen_t(wl_cmsg_len(data_bytes))
			}
			cm.cmsg_level = posix.SOL_SOCKET
			cm.cmsg_type = posix.SCM_RIGHTS

			fd_dst := cast([^]c.int)wl_cmsg_data(cm)
			for i in 0 ..< nfds {
				fd_dst[i] = c.int(conn.tx_fds[i])
			}
		}

		n := posix.sendmsg(conn.fd, &mh, transmute(posix.Msg_Flags)WL_MSG_NOSIGNAL)
		if n > 0 {
			sent += int(n)
			// Ancillary FDs are transferred atomically with the first byte(s) accepted by sendmsg.
			clear(&conn.tx_fds)
			continue
		}
		err := posix.errno()
		if err == .EINTR {
			continue
		}
		if err == .EAGAIN || err == .EWOULDBLOCK {
			pfd := posix.pollfd{fd = conn.fd, events = {.OUT}}
			if posix.poll(&pfd, 1, 2000) <= 0 {
				conn.closed = true
				clear(&conn.tx_buf)
				clear(&conn.tx_fds)
				return false
			}
			continue
		}
		conn.closed = true
		clear(&conn.tx_buf)
		clear(&conn.tx_fds)
		return false
	}

	clear(&conn.tx_buf)
	clear(&conn.tx_fds)
	if cap(conn.tx_buf) > 65536 {
		delete(conn.tx_buf)
		conn.tx_buf = make([dynamic]u8, 0, 4096)
	}
	return true
}

// Drain all currently available bytes and ancillary FDs from the non-blocking Wayland socket.
wl_conn_read_nonblock :: proc(conn: ^WL_Conn) -> bool {
	if conn == nil || conn.fd < 0 || conn.closed {
		return false
	}
	// Compact already-consumed prefix before appending more bytes.
	if conn.rx_pos > 0 {
		rem := len(conn.rx_buf) - conn.rx_pos
		if rem > 0 {
			copy(conn.rx_buf[:rem], conn.rx_buf[conn.rx_pos:])
		}
		resize(&conn.rx_buf, rem)
		conn.rx_pos = 0
		if rem == 0 && cap(conn.rx_buf) > 65536 {
			delete(conn.rx_buf)
			conn.rx_buf = make([dynamic]u8, 0, 8192)
		}
	}

	scratch: [8192]u8
	cmsg_buf: [1024]u8

	for {
		iov := posix.iovec {
			iov_base = raw_data(scratch[:]),
			iov_len  = len(scratch),
		}
		mh: posix.msghdr
		mh.msg_iov = &iov
		mh.msg_iovlen = 1
		mh.msg_control = raw_data(cmsg_buf[:])
		when ODIN_OS == .Linux {
			mh.msg_controllen = len(cmsg_buf)
		} else {
			mh.msg_controllen = posix.socklen_t(len(cmsg_buf))
		}

		n := posix.recvmsg(conn.fd, &mh, transmute(posix.Msg_Flags)WL_MSG_CMSG_CLOEXEC)
		if n > 0 {
			append(&conn.rx_buf, ..scratch[:int(n)])
			for cm := wl_cmsg_first(&mh); cm != nil; cm = wl_cmsg_next(&mh, cm) {
				if cm.cmsg_level == posix.SOL_SOCKET && cm.cmsg_type == posix.SCM_RIGHTS {
					hdr_len := wl_cmsg_len(0)
					if uintptr(cm.cmsg_len) > hdr_len {
						nfds := int((uintptr(cm.cmsg_len) - hdr_len) / size_of(c.int))
						fd_src := cast([^]c.int)wl_cmsg_data(cm)
						for i in 0 ..< nfds {
							fd := posix.FD(fd_src[i])
							_ = posix.fcntl(fd, .SETFD, posix.FD_CLOEXEC)
							append(&conn.rx_fds, fd)
						}
					}
				}
			}
			continue
		}
		if n == 0 {
			conn.closed = true
			return false
		}
		err := posix.errno()
		if err == .EINTR {
			continue
		}
		if err == .EAGAIN || err == .EWOULDBLOCK {
			return true
		}
		conn.closed = true
		return false
	}
}

// Pop the next complete Wayland event from rx_buf.
// Automatically handles wl_display.error and wl_display.delete_id internally.
// The returned `ev.payload` view remains valid until the next call to `wl_conn_next_event` or `wl_conn_read_nonblock`.
wl_conn_next_event :: proc(conn: ^WL_Conn) -> (ev: WL_Event, ok: bool) {
	for {
		avail := len(conn.rx_buf) - conn.rx_pos
		if avail < 8 {
			if conn.rx_pos > 0 && avail == 0 {
				clear(&conn.rx_buf)
				conn.rx_pos = 0
				if cap(conn.rx_buf) > 65536 {
					delete(conn.rx_buf)
					conn.rx_buf = make([dynamic]u8, 0, 8192)
				}
			}
			return ev, false
		}

		hdr := conn.rx_buf[conn.rx_pos : conn.rx_pos + 8]
		obj_id, _ := endian.get_u32(hdr[0:4], .Little)
		word1, _ := endian.get_u32(hdr[4:8], .Little)
		msg_size := int(word1 >> 16)
		opcode := u16(word1 & 0xFFFF)

		if msg_size < 8 || (msg_size & 3) != 0 {
			conn.protocol_error = true
			conn.closed = true
			return ev, false
		}
		if avail < msg_size {
			return ev, false
		}

		payload := conn.rx_buf[conn.rx_pos + 8 : conn.rx_pos + msg_size]
		conn.rx_pos += msg_size

		if obj_id == WL_DISPLAY_ID {
			r := wl_reader_init(payload)
			switch opcode {
			case WL_DISPLAY_EVT_ERROR:
				err_obj, _ := wl_read_u32(&r)
				err_code, _ := wl_read_u32(&r)
				err_msg, _ := wl_read_string(&r)
				fmt.eprintf("[wayland] protocol error on object %d (code=%d): %s\n", err_obj, err_code, err_msg)
				conn.protocol_error = true
				conn.closed = true
				return ev, false
			case WL_DISPLAY_EVT_DELETE_ID:
				del_id, dok := wl_read_u32(&r)
				if dok {
					if conn.on_delete_id != nil {
						conn.on_delete_id(conn.on_delete_data, del_id)
					}
					wl_conn_recycle_id(conn, del_id)
				}
			}
			continue
		}

		ev.obj_id = obj_id
		ev.opcode = opcode
		ev.payload = payload
		return ev, true
	}
}

// Perform a synchronous wl_display.sync roundtrip with a bounded timeout,
// dispatching all interleaved events through `on_event`.
wl_conn_roundtrip :: proc(
	conn: ^WL_Conn,
	timeout_ms: c.int,
	user_data: rawptr,
	on_event: proc(user_data: rawptr, ev: WL_Event),
) -> bool {
	if conn == nil || conn.fd < 0 || conn.closed {
		return false
	}
	cb_id := wl_display_sync(conn)
	if !wl_conn_flush(conn) {
		return false
	}

	done := false
	elapsed := c.int(0)
	step :: c.int(25)
	for !done && !conn.closed && elapsed < timeout_ms {
		for {
			ev, ok := wl_conn_next_event(conn)
			if !ok {
				break
			}
			if ev.obj_id == cb_id && ev.opcode == WL_CALLBACK_EVT_DONE {
				done = true
				continue
			}
			if on_event != nil {
				on_event(user_data, ev)
			}
		}
		if done || conn.closed {
			break
		}
		pfd := posix.pollfd{fd = conn.fd, events = {.IN}}
		pr := posix.poll(&pfd, 1, min(step, timeout_ms - elapsed))
		if pr > 0 {
			if !wl_conn_read_nonblock(conn) {
				break
			}
		} else if pr == 0 {
			elapsed += step
		} else if posix.errno() != .EINTR {
			break
		}
	}
	return done && !conn.closed
}

// ============================================================================
// Anonymous Shared-Memory FD Allocation (memfd_create + shm_open fallback)
// ============================================================================

@(private)
g_wl_shm_seq: u32

wl_create_shm_fd :: proc(size: int) -> (fd: posix.FD, ok: bool) {
	if size <= 0 {
		return -1, false
	}
	fd = memfd_create("ordpd-wl-shm", WL_MFD_CLOEXEC)
	if fd < 0 {
		seq := sync.atomic_add(&g_wl_shm_seq, 1)
		name := fmt.tprintf("/ordpd-wl-%d-%d", int(posix.getpid()), seq)
		c_name := strings.clone_to_cstring(name, context.temp_allocator)
		fd = posix.shm_open(c_name, {.RDWR, .CREAT, .EXCL}, {.IRUSR, .IWUSR})
		if fd < 0 {
			return -1, false
		}
		_ = posix.shm_unlink(c_name)
		_ = posix.fcntl(fd, .SETFD, posix.FD_CLOEXEC)
	}
	if posix.ftruncate(fd, posix.off_t(size)) != .OK {
		posix.close(fd)
		return -1, false
	}
	return fd, true
}

// Create a memfd populated with `data` (used for zwp_virtual_keyboard_v1.keymap).
wl_create_memfd_with_bytes :: proc(data: []u8) -> (fd: posix.FD, ok: bool) {
	if len(data) == 0 {
		return -1, false
	}
	fd, ok = wl_create_shm_fd(len(data))
	if !ok {
		return -1, false
	}
	rem := data
	for len(rem) > 0 {
		w := posix.write(fd, raw_data(rem), len(rem))
		if w <= 0 {
			if w < 0 && posix.errno() == .EINTR {
				continue
			}
			posix.close(fd)
			return -1, false
		}
		rem = rem[int(w):]
	}
	_ = posix.lseek(fd, 0, .SET)
	return fd, true
}
