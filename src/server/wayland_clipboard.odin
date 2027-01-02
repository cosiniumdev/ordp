#+build linux, freebsd
package server

import "core:c"
import "core:fmt"
import "core:mem"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:time"

// Bidirectional Wayland clipboard bridge using ext-data-control-v1 or zwlr-data-control-v1
// (identical wire opcodes across both protocols).
// Supports UTF-8 text, PNG images, and file URI lists (text/uri-list) with non-blocking
// pipe I/O, self-echo suppression via a private marker MIME, and TTL clear-if-owned.

@(private)
WL_DC_MGR_REQ_CREATE_DATA_SOURCE :: u16(0)
@(private)
WL_DC_MGR_REQ_GET_DATA_DEVICE    :: u16(1)
@(private)
WL_DC_MGR_REQ_DESTROY            :: u16(2)

@(private)
WL_DC_DEV_REQ_SET_SELECTION      :: u16(0)
@(private)
WL_DC_DEV_REQ_DESTROY            :: u16(1)
@(private)
WL_DC_DEV_EVT_DATA_OFFER         :: u16(0)
@(private)
WL_DC_DEV_EVT_SELECTION          :: u16(1)
@(private)
WL_DC_DEV_EVT_FINISHED           :: u16(2)
@(private)
WL_DC_DEV_EVT_PRIMARY_SELECTION  :: u16(3)

@(private)
WL_DC_SRC_REQ_OFFER              :: u16(0)
@(private)
WL_DC_SRC_REQ_DESTROY            :: u16(1)
@(private)
WL_DC_SRC_EVT_SEND               :: u16(0)
@(private)
WL_DC_SRC_EVT_CANCELLED          :: u16(1)

@(private)
WL_DC_OFFER_REQ_RECEIVE          :: u16(0)
@(private)
WL_DC_OFFER_REQ_DESTROY          :: u16(1)
@(private)
WL_DC_OFFER_EVT_OFFER            :: u16(0)

@(private)
WL_CLIP_SELF_MIME :: "application/x-ordpd-self"
@(private)
WL_CLIP_MAX_TEXT_BYTES          :: 4 * 1024 * 1024
@(private)
WL_CLIP_MAX_PNG_BYTES           :: 16 * 1024 * 1024
@(private)
WL_CLIP_MAX_PENDING_OFFERS      :: 16
@(private)
WL_CLIP_MAX_PENDING_WRITES      :: 4
@(private)
WL_CLIP_MAX_PENDING_WRITE_BYTES :: 32 * 1024 * 1024
@(private)
WL_CLIP_MAX_RETIRED_SRCS        :: 32

Wayland_Clip_Kind :: enum {
	None,
	Text,
	PNG,
	Files,
}

Wayland_Clip_Event :: struct {
	kind:  Wayland_Clip_Kind,
	text:  string,
	png:   []u8,
	files: []string,
}

@(private)
WL_Pending_Offer :: struct {
	id:          u32,
	is_self:     bool,
	has_utf8:    bool,
	utf8_mime:   string, // static literal
	has_png:     bool,
	has_urilist: bool,
}

@(private)
WL_Pending_Write :: struct {
	fd:         posix.FD,
	data:       []u8,
	offset:     int,
	started_at: time.Tick,
}

Wayland_Clipboard :: struct {
	active:       bool,
	mgr_id:       u32,
	dev_id:       u32,
	is_ext:       bool,
	verbose:      bool,

	// Pending offers announced via data_offer before selection / primary_selection binds them
	offers:       [dynamic]WL_Pending_Offer,

	// Our currently owned Wayland data source (RDP -> Wayland)
	src_id:       u32,
	// Recently destroyed source IDs awaiting wl_display.delete_id so in-flight send(mime, fd) FDs are always popped & closed
	retired_srcs: [dynamic]u32,
	owned_kind:   Wayland_Clip_Kind,
	owned_text:   string,
	owned_png:    []u8,
	owned_uris:   string, // text/uri-list payload for owned files

	// Active non-blocking pipe read from another Wayland client (Wayland -> RDP); allocated lazily & freed on completion
	read_fd:      posix.FD,
	read_kind:    Wayland_Clip_Kind,
	read_buf:     [dynamic]u8,
	read_started: time.Tick,

	// Active non-blocking pipe writes serving paste requests (RDP -> Wayland)
	writes:       [dynamic]WL_Pending_Write,
}

wayland_clipboard_init :: proc(
	clip: ^Wayland_Clipboard,
	conn: ^WL_Conn,
	mgr_id: u32,
	seat_id: u32,
	is_ext: bool,
	verbose := false,
) -> bool {
	wayland_clipboard_destroy(clip, conn)
	if clip == nil || conn == nil || mgr_id == 0 || seat_id == 0 {
		return false
	}
	dev_id := wl_conn_alloc_id(conn)
	m := wl_msg_begin(conn, mgr_id, WL_DC_MGR_REQ_GET_DATA_DEVICE)
	wl_msg_u32(&m, dev_id)
	wl_msg_u32(&m, seat_id)
	wl_msg_end(&m)

	clip.active = true
	clip.mgr_id = mgr_id
	clip.dev_id = dev_id
	clip.is_ext = is_ext
	clip.verbose = verbose
	clip.read_fd = -1
	clip.offers = make([dynamic]WL_Pending_Offer, 0, 4)
	clip.retired_srcs = make([dynamic]u32, 0, 4)

	if verbose {
		fmt.printf("[wl-clip] initialized (%s)\n", "ext-data-control-v1" if is_ext else "zwlr-data-control-v1")
	}
	return true
}

@(private)
wl_clip_destroy_offer_id :: proc(conn: ^WL_Conn, offer_id: u32) {
	if conn == nil || conn.closed || offer_id == 0 {
		return
	}
	m := wl_msg_begin(conn, offer_id, WL_DC_OFFER_REQ_DESTROY)
	wl_msg_end(&m)
}

@(private)
wl_clip_wipe_owned :: proc(clip: ^Wayland_Clipboard) {
	if len(clip.owned_text) > 0 {
		mem.zero_slice(transmute([]u8)clip.owned_text)
		delete(clip.owned_text)
		clip.owned_text = ""
	}
	if len(clip.owned_png) > 0 {
		mem.zero_slice(clip.owned_png)
		delete(clip.owned_png)
		clip.owned_png = nil
	}
	if len(clip.owned_uris) > 0 {
		mem.zero_slice(transmute([]u8)clip.owned_uris)
		delete(clip.owned_uris)
		clip.owned_uris = ""
	}
	clip.owned_kind = .None
}

@(private)
wl_clip_retire_source :: proc(clip: ^Wayland_Clipboard, conn: ^WL_Conn) {
	if clip.src_id == 0 {
		return
	}
	old_id := clip.src_id
	clip.src_id = 0
	if conn != nil && !conn.closed {
		md := wl_msg_begin(conn, old_id, WL_DC_SRC_REQ_DESTROY)
		wl_msg_end(&md)
	}
	if len(clip.retired_srcs) >= WL_CLIP_MAX_RETIRED_SRCS {
		ordered_remove(&clip.retired_srcs, 0)
	}
	append(&clip.retired_srcs, old_id)
}

// Prune retired source ID once the compositor confirms deletion via wl_display.delete_id.
wayland_clipboard_on_delete_id :: proc(clip: ^Wayland_Clipboard, id: u32) {
	if clip == nil || id == 0 {
		return
	}
	for sid, i in clip.retired_srcs {
		if sid == id {
			ordered_remove(&clip.retired_srcs, i)
			return
		}
	}
}

@(private)
wl_clip_cancel_read :: proc(clip: ^Wayland_Clipboard) {
	if clip.read_kind != .None && clip.read_fd >= 0 {
		posix.close(clip.read_fd)
	}
	clip.read_fd = -1
	clip.read_kind = .None
	if len(clip.read_buf) > 0 {
		mem.zero_slice(clip.read_buf[:])
	}
	delete(clip.read_buf)
	clip.read_buf = nil
}

@(private)
wl_clip_clear_writes :: proc(clip: ^Wayland_Clipboard) {
	for &w in clip.writes {
		if w.fd >= 0 {
			posix.close(w.fd)
		}
		if len(w.data) > 0 {
			mem.zero_slice(w.data)
			delete(w.data)
		}
	}
	delete(clip.writes)
	clip.writes = nil
}

wayland_clipboard_destroy :: proc(clip: ^Wayland_Clipboard, conn: ^WL_Conn = nil) {
	if clip == nil {
		return
	}
	wl_clip_cancel_read(clip)
	wl_clip_clear_writes(clip)

	if clip.active && conn != nil && !conn.closed {
		for o in clip.offers {
			wl_clip_destroy_offer_id(conn, o.id)
		}
		if clip.src_id != 0 {
			m := wl_msg_begin(conn, clip.src_id, WL_DC_SRC_REQ_DESTROY)
			wl_msg_end(&m)
		}
		if clip.dev_id != 0 {
			m := wl_msg_begin(conn, clip.dev_id, WL_DC_DEV_REQ_DESTROY)
			wl_msg_end(&m)
		}
		_ = wl_conn_flush(conn)
	}
	delete(clip.offers)
	delete(clip.retired_srcs)
	wl_clip_wipe_owned(clip)
	clip^ = {}
	clip.read_fd = -1
}

// Publish a new Wayland data source with the offered MIME types + self marker.
@(private)
wl_clip_publish_source :: proc(clip: ^Wayland_Clipboard, conn: ^WL_Conn, mimes: []string) {
	if !clip.active || conn == nil || conn.closed || clip.mgr_id == 0 || clip.dev_id == 0 {
		return
	}
	// Retire previous source (creating a fresh source avoids `used_source` protocol error
	// while keeping its ID tracked until delete_id so in-flight send FDs are closed cleanly).
	wl_clip_retire_source(clip, conn)

	src_id := wl_conn_alloc_id(conn)
	m := wl_msg_begin(conn, clip.mgr_id, WL_DC_MGR_REQ_CREATE_DATA_SOURCE)
	wl_msg_u32(&m, src_id)
	wl_msg_end(&m)

	for mime in mimes {
		mo := wl_msg_begin(conn, src_id, WL_DC_SRC_REQ_OFFER)
		wl_msg_string(&mo, mime)
		wl_msg_end(&mo)
	}
	ms := wl_msg_begin(conn, src_id, WL_DC_SRC_REQ_OFFER)
	wl_msg_string(&ms, WL_CLIP_SELF_MIME)
	wl_msg_end(&ms)

	msel := wl_msg_begin(conn, clip.dev_id, WL_DC_DEV_REQ_SET_SELECTION)
	wl_msg_u32(&msel, src_id)
	wl_msg_end(&msel)
	_ = wl_conn_flush(conn)

	clip.src_id = src_id
}

wayland_clipboard_set_text :: proc(clip: ^Wayland_Clipboard, conn: ^WL_Conn, text: string) {
	if clip == nil || !clip.active {
		return
	}
	wl_clip_wipe_owned(clip)
	clip.owned_kind = .Text
	clip.owned_text = strings.clone(text)
	mimes := [3]string{"text/plain;charset=utf-8", "text/plain", "UTF8_STRING"}
	wl_clip_publish_source(clip, conn, mimes[:])
}

wayland_clipboard_set_png :: proc(clip: ^Wayland_Clipboard, conn: ^WL_Conn, png: []u8) {
	if clip == nil || !clip.active || len(png) == 0 {
		return
	}
	wl_clip_wipe_owned(clip)
	clip.owned_kind = .PNG
	clip.owned_png = make([]u8, len(png))
	copy(clip.owned_png, png)
	mimes := [1]string{"image/png"}
	wl_clip_publish_source(clip, conn, mimes[:])
}

// Percent-encode a POSIX path into a file:// URI line for text/uri-list.
@(private)
encode_file_uri :: proc(b: ^strings.Builder, path: string) {
	strings.write_string(b, "file://")
	for i in 0 ..< len(path) {
		ch := path[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
		   ch == '/' || ch == '-' || ch == '_' || ch == '.' || ch == '~' {
			strings.write_byte(b, ch)
		} else {
			fmt.sbprintf(b, "%%%02X", ch)
		}
	}
	strings.write_string(b, "\r\n")
}

// Decode a text/uri-list buffer into local POSIX file paths.
@(private)
parse_file_uri_list :: proc(raw: string, allocator := context.temp_allocator) -> []string {
	paths := make([dynamic]string, 0, 4, allocator)
	text := raw
	for line_raw in strings.split_lines_iterator(&text) {
		line := strings.trim_space(line_raw)
		if len(line) == 0 || strings.has_prefix(line, "#") {
			continue
		}
		rest: string
		if strings.has_prefix(line, "file://localhost/") {
			rest = line[len("file://localhost"):]
		} else if strings.has_prefix(line, "file:///") {
			rest = line[len("file://"):]
		} else {
			continue
		}
		sb := strings.builder_make(0, len(rest), allocator)
		for i := 0; i < len(rest); i += 1 {
			if rest[i] == '%' && i + 2 < len(rest) {
				if v, ok := strconv.parse_uint(rest[i + 1 : i + 3], 16); ok {
					strings.write_byte(&sb, u8(v))
					i += 2
					continue
				}
			}
			strings.write_byte(&sb, rest[i])
		}
		p := strings.to_string(sb)
		if len(p) > 0 {
			append(&paths, p)
		}
	}
	return paths[:]
}

wayland_clipboard_set_files :: proc(clip: ^Wayland_Clipboard, conn: ^WL_Conn, paths: []string) {
	if clip == nil || !clip.active || len(paths) == 0 {
		return
	}
	wl_clip_wipe_owned(clip)
	sb := strings.builder_make(0, 128)
	for p in paths {
		encode_file_uri(&sb, p)
	}
	clip.owned_kind = .Files
	clip.owned_uris = strings.to_string(sb)
	mimes := [1]string{"text/uri-list"}
	wl_clip_publish_source(clip, conn, mimes[:])
}

// Clear Wayland clipboard ONLY if ordpd still owns the selection; leaves user-copied data intact.
wayland_clipboard_clear_if_owned :: proc(clip: ^Wayland_Clipboard, conn: ^WL_Conn) -> bool {
	if clip == nil || !clip.active {
		return false
	}
	wl_clip_wipe_owned(clip)
	if clip.src_id != 0 && conn != nil && !conn.closed {
		m := wl_msg_begin(conn, clip.dev_id, WL_DC_DEV_REQ_SET_SELECTION)
		wl_msg_u32(&m, 0) // NULL source clears selection
		wl_msg_end(&m)

		wl_clip_retire_source(clip, conn)
		_ = wl_conn_flush(conn)
		return true
	}
	return false
}

@(private)
wl_clip_enqueue_send :: proc(clip: ^Wayland_Clipboard, fd: posix.FD, payload: []u8) {
	if fd < 0 {
		return
	}
	if len(payload) == 0 {
		posix.close(fd)
		return
	}
	flags := posix.fcntl(fd, .GETFL, c.int(0))
	if flags >= 0 {
		_ = posix.fcntl(fd, .SETFL, flags | transmute(c.int)posix.O_Flags{.NONBLOCK})
	}
	// Try immediate non-blocking write (fits completely in 64KB kernel pipe buffer for normal text).
	off := 0
	for off < len(payload) {
		rem := len(payload) - off
		n := posix.write(fd, &payload[off], c.size_t(rem))
		if n > 0 {
			off += int(n)
			continue
		}
		if n < 0 {
			err := posix.errno()
			if err == .EINTR {
				continue
			}
			if err == .EAGAIN || err == .EWOULDBLOCK {
				break
			}
		}
		posix.close(fd)
		return
	}
	if off >= len(payload) {
		posix.close(fd)
		return
	}
	// Bound queued async paste buffers so a hostile/stalled peer cannot grow memory unboundedly.
	rem_len := len(payload) - off
	total_queued := 0
	for w in clip.writes {
		total_queued += len(w.data) - w.offset
	}
	if len(clip.writes) >= WL_CLIP_MAX_PENDING_WRITES || total_queued + rem_len > WL_CLIP_MAX_PENDING_WRITE_BYTES {
		posix.close(fd)
		return
	}
	// Large payload (e.g. PNG > 64KB): queue remaining bytes for non-blocking drain in poll loop.
	rem := make([]u8, rem_len)
	copy(rem, payload[off:])
	append(&clip.writes, WL_Pending_Write{
		fd         = fd,
		data       = rem,
		offset     = 0,
		started_at = time.tick_now(),
	})
}

@(private)
wl_clip_prune_stale_offers :: proc(clip: ^Wayland_Clipboard, conn: ^WL_Conn, keep_max: int) {
	for len(clip.offers) > keep_max {
		wl_clip_destroy_offer_id(conn, clip.offers[0].id)
		ordered_remove(&clip.offers, 0)
	}
}

// Dispatch Wayland data-control events; returns true if the event belonged to the clipboard subsystem.
wayland_clipboard_handle_event :: proc(clip: ^Wayland_Clipboard, conn: ^WL_Conn, ev: WL_Event) -> bool {
	if clip == nil || conn == nil || !clip.active {
		return false
	}

	// 1. Device events (data_offer, selection, finished, primary_selection)
	if ev.obj_id == clip.dev_id {
		r := wl_reader_init(ev.payload)
		switch ev.opcode {
		case WL_DC_DEV_EVT_DATA_OFFER:
			offer_id, ok := wl_read_u32(&r)
			if ok && offer_id != 0 {
				wl_clip_prune_stale_offers(clip, conn, WL_CLIP_MAX_PENDING_OFFERS - 1)
				append(&clip.offers, WL_Pending_Offer{id = offer_id})
			}
		case WL_DC_DEV_EVT_SELECTION:
			sel_id, _ := wl_read_u32(&r)
			wl_clip_cancel_read(clip)
			if sel_id == 0 {
				wl_clip_prune_stale_offers(clip, conn, 4)
				return true
			}
			idx := -1
			for o, i in clip.offers {
				if o.id == sel_id {
					idx = i
					break
				}
			}
			if idx < 0 {
				wl_clip_destroy_offer_id(conn, sel_id)
				return true
			}
			offer := clip.offers[idx]
			ordered_remove(&clip.offers, idx)
			// Destroy any orphaned offers introduced earlier without a binding selection event.
			for j := idx - 1; j >= 0; j -= 1 {
				wl_clip_destroy_offer_id(conn, clip.offers[j].id)
				ordered_remove(&clip.offers, j)
			}
			defer wl_clip_destroy_offer_id(conn, offer.id)

			if offer.is_self {
				// Ignore echo from our own RDP -> Wayland selection.
				return true
			}

			target_mime := ""
			target_kind := Wayland_Clip_Kind.None
			if offer.has_urilist {
				target_mime = "text/uri-list"
				target_kind = .Files
			} else if offer.has_png {
				target_mime = "image/png"
				target_kind = .PNG
			} else if offer.has_utf8 && len(offer.utf8_mime) > 0 {
				target_mime = offer.utf8_mime
				target_kind = .Text
			}
			if target_kind == .None {
				return true
			}

			pfds: [2]posix.FD
			if posix.pipe(&pfds) != .OK {
				return true
			}
			_ = posix.fcntl(pfds[0], .SETFD, posix.FD_CLOEXEC)
			_ = posix.fcntl(pfds[1], .SETFD, posix.FD_CLOEXEC)
			rflags := posix.fcntl(pfds[0], .GETFL, c.int(0))
			if rflags >= 0 {
				_ = posix.fcntl(pfds[0], .SETFL, rflags | transmute(c.int)posix.O_Flags{.NONBLOCK})
			}

			m := wl_msg_begin(conn, offer.id, WL_DC_OFFER_REQ_RECEIVE)
			wl_msg_string(&m, target_mime)
			wl_msg_fd(&m, pfds[1])
			wl_msg_end(&m)
			_ = wl_conn_flush(conn)
			posix.close(pfds[1])

			clip.read_fd = pfds[0]
			clip.read_kind = target_kind
			clip.read_started = time.tick_now()
			clip.read_buf = make([dynamic]u8, 0, 4096)

		case WL_DC_DEV_EVT_PRIMARY_SELECTION:
			psel_id, _ := wl_read_u32(&r)
			if psel_id != 0 {
				for o, i in clip.offers {
					if o.id == psel_id {
						ordered_remove(&clip.offers, i)
						for j := i - 1; j >= 0; j -= 1 {
							wl_clip_destroy_offer_id(conn, clip.offers[j].id)
							ordered_remove(&clip.offers, j)
						}
						break
					}
				}
				wl_clip_destroy_offer_id(conn, psel_id)
			}

		case WL_DC_DEV_EVT_FINISHED:
			clip.active = false
			wl_clip_cancel_read(clip)
			wl_clip_clear_writes(clip)
			wl_clip_wipe_owned(clip)
			for o in clip.offers {
				wl_clip_destroy_offer_id(conn, o.id)
			}
			clear(&clip.offers)
		}
		return true
	}

	// 2. Active data source events (send, cancelled)
	if clip.src_id != 0 && ev.obj_id == clip.src_id {
		r := wl_reader_init(ev.payload)
		switch ev.opcode {
		case WL_DC_SRC_EVT_SEND:
			mime, _ := wl_read_string(&r)
			fd, fd_ok := wl_conn_pop_fd(conn)
			if !fd_ok || fd < 0 {
				return true
			}
			switch clip.owned_kind {
			case .Text:
				if mime == "text/plain;charset=utf-8" || mime == "text/plain" || mime == "UTF8_STRING" {
					wl_clip_enqueue_send(clip, fd, transmute([]u8)clip.owned_text)
				} else {
					posix.close(fd)
				}
			case .PNG:
				if mime == "image/png" {
					wl_clip_enqueue_send(clip, fd, clip.owned_png)
				} else {
					posix.close(fd)
				}
			case .Files:
				if mime == "text/uri-list" {
					wl_clip_enqueue_send(clip, fd, transmute([]u8)clip.owned_uris)
				} else {
					posix.close(fd)
				}
			case .None:
				posix.close(fd)
			}
		case WL_DC_SRC_EVT_CANCELLED:
			wl_clip_retire_source(clip, conn)
			wl_clip_wipe_owned(clip)
		}
		return true
	}

	// 2b. Recently destroyed data source events: MUST pop & close any in-flight send(mime, fd) FD
	// so conn.rx_fds never leaks FDs or desynchronizes FIFO order.
	for sid in clip.retired_srcs {
		if ev.obj_id == sid {
			if ev.opcode == WL_DC_SRC_EVT_SEND {
				if fd, fd_ok := wl_conn_pop_fd(conn); fd_ok && fd >= 0 {
					posix.close(fd)
				}
			}
			return true
		}
	}

	// 3. Pending offer MIME advertisements (offer(mime_type))
	for &o in clip.offers {
		if o.id == ev.obj_id {
			if ev.opcode == WL_DC_OFFER_EVT_OFFER {
				r := wl_reader_init(ev.payload)
				mime, ok := wl_read_string(&r)
				if ok {
					if mime == WL_CLIP_SELF_MIME {
						o.is_self = true
					} else if mime == "text/uri-list" {
						o.has_urilist = true
					} else if mime == "image/png" {
						o.has_png = true
					} else if mime == "text/plain;charset=utf-8" {
						o.has_utf8 = true
						o.utf8_mime = "text/plain;charset=utf-8"
					} else if mime == "UTF8_STRING" && len(o.utf8_mime) == 0 {
						o.has_utf8 = true
						o.utf8_mime = "UTF8_STRING"
					} else if mime == "text/plain" && len(o.utf8_mime) == 0 {
						o.has_utf8 = true
						o.utf8_mime = "text/plain"
					}
				}
			}
			return true
		}
	}

	return false
}

// Progress pending non-blocking clipboard pipe reads & writes; returns a completed clipboard event when ready.
wayland_clipboard_poll_io :: proc(
	clip: ^Wayland_Clipboard,
	allocator := context.temp_allocator,
) -> (ev: Wayland_Clip_Event) {
	if clip == nil || !clip.active {
		return ev
	}

	// 1. Drain pending paste writes
	for i := len(clip.writes) - 1; i >= 0; i -= 1 {
		w := &clip.writes[i]
		done := false
		for w.offset < len(w.data) {
			rem := len(w.data) - w.offset
			n := posix.write(w.fd, &w.data[w.offset], c.size_t(rem))
			if n > 0 {
				w.offset += int(n)
				continue
			}
			if n < 0 {
				err := posix.errno()
				if err == .EINTR {
					continue
				}
				if err == .EAGAIN || err == .EWOULDBLOCK {
					break
				}
			}
			done = true
			break
		}
		if w.offset >= len(w.data) || time.tick_since(w.started_at) > 5 * time.Second {
			done = true
		}
		if done {
			posix.close(w.fd)
			mem.zero_slice(w.data)
			delete(w.data)
			ordered_remove(&clip.writes, i)
		}
	}
	if len(clip.writes) == 0 && cap(clip.writes) > 0 {
		delete(clip.writes)
		clip.writes = nil
	}

	// 2. Drain active clipboard read pipe from Wayland app
	if clip.read_kind == .None || clip.read_fd < 0 {
		return ev
	}

	max_bytes := WL_CLIP_MAX_PNG_BYTES if clip.read_kind == .PNG else WL_CLIP_MAX_TEXT_BYTES
	scratch: [8192]u8
	eof := false
	for {
		n := posix.read(clip.read_fd, raw_data(scratch[:]), len(scratch))
		if n > 0 {
			if len(clip.read_buf) + int(n) > max_bytes {
				wl_clip_cancel_read(clip)
				return ev
			}
			append(&clip.read_buf, ..scratch[:int(n)])
			continue
		}
		if n == 0 {
			eof = true
			break
		}
		err := posix.errno()
		if err == .EINTR {
			continue
		}
		if err == .EAGAIN || err == .EWOULDBLOCK {
			if time.tick_since(clip.read_started) > 3 * time.Second {
				wl_clip_cancel_read(clip)
			}
			return ev
		}
		wl_clip_cancel_read(clip)
		return ev
	}

	if eof {
		kind := clip.read_kind
		if len(clip.read_buf) > 0 {
			switch kind {
			case .Text:
				ev.kind = .Text
				ev.text = strings.clone(string(clip.read_buf[:]), allocator)
			case .PNG:
				ev.kind = .PNG
				out := make([]u8, len(clip.read_buf), allocator)
				copy(out, clip.read_buf[:])
				ev.png = out
			case .Files:
				paths := parse_file_uri_list(string(clip.read_buf[:]), allocator)
				if len(paths) > 0 {
					ev.kind = .Files
					ev.files = paths
				}
			case .None:
			}
		}
		wl_clip_cancel_read(clip)
	}
	return ev
}
