#+build linux, freebsd
package server

import "core:c"
import "core:dynlib"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:sync"

// Bidirectional X11 CLIPBOARD bridge using runtime-loaded libX11 + libXfixes.
// Shares the active X11_Backend Display* so XDamage and selection notifications wake
// on the exact same poll() FD with zero polling overhead.

@(private)
XAtom :: c.ulong

@(private)
X_SelectionClear   :: c.int(29)
@(private)
X_SelectionRequest :: c.int(30)
@(private)
X_SelectionNotify  :: c.int(31)
@(private)
X_PropModeReplace  :: c.int(0)
@(private)
X_AnyPropertyType  :: XAtom(0)
@(private)
X_XA_ATOM          :: XAtom(4)
@(private)
X_XA_STRING        :: XAtom(31)
@(private)
X_FixesSetSelectionOwnerNotifyMask :: c.ulong(1)

// Exact LP64 ABI (verified against Xlib.h / Xfixes.h on Linux & FreeBSD).
@(private)
XSelectionRequestEvent :: struct {
	type:       c.int,
	serial:     c.ulong,
	send_event: c.int,
	display:    ^XDisplay,
	owner:      XWindow,
	requestor:  XWindow,
	selection:  XAtom,
	target:     XAtom,
	property:   XAtom,
	time:       XTime,
}

@(private)
XSelectionEvent :: struct {
	type:       c.int,
	serial:     c.ulong,
	send_event: c.int,
	display:    ^XDisplay,
	requestor:  XWindow,
	selection:  XAtom,
	target:     XAtom,
	property:   XAtom,
	time:       XTime,
}

@(private)
XFixesSelectionNotifyEvent :: struct {
	type:                c.int,
	serial:              c.ulong,
	send_event:          c.int,
	display:             ^XDisplay,
	window:              XWindow,
	subtype:             c.int,
	owner:               XWindow,
	selection:           XAtom,
	timestamp:           XTime,
	selection_timestamp: XTime,
}

@(private)
X11_Clip_API :: struct {
	loaded:     bool,
	available:  bool,
	has_xfixes: bool,

	XCreateSimpleWindow:  proc "c" (dpy: ^XDisplay, parent: XWindow, x, y: c.int, w, h, bw: c.uint, border, bg: c.ulong) -> XWindow,
	XDestroyWindow:       proc "c" (dpy: ^XDisplay, w: XWindow) -> c.int,
	XInternAtom:          proc "c" (dpy: ^XDisplay, name: cstring, only_if_exists: c.int) -> XAtom,
	XSetSelectionOwner:   proc "c" (dpy: ^XDisplay, sel: XAtom, owner: XWindow, t: XTime) -> c.int,
	XGetSelectionOwner:   proc "c" (dpy: ^XDisplay, sel: XAtom) -> XWindow,
	XConvertSelection:    proc "c" (dpy: ^XDisplay, sel, target, prop: XAtom, req: XWindow, t: XTime) -> c.int,
	XGetWindowProperty:   proc "c" (
		dpy: ^XDisplay,
		w: XWindow,
		prop: XAtom,
		offset, length: c.long,
		del: c.int,
		req_type: XAtom,
		actual_type: ^XAtom,
		actual_format: ^c.int,
		nitems: ^c.ulong,
		bytes_after: ^c.ulong,
		prop_out: ^[^]u8,
	) -> c.int,
	XChangeProperty: proc "c" (
		dpy: ^XDisplay,
		w: XWindow,
		prop, type: XAtom,
		format, mode: c.int,
		data: rawptr,
		nelements: c.int,
	) -> c.int,
	XDeleteProperty: proc "c" (dpy: ^XDisplay, w: XWindow, prop: XAtom) -> c.int,
	XSendEvent:      proc "c" (dpy: ^XDisplay, w: XWindow, propagate: c.int, ev_mask: c.long, ev: rawptr) -> c.int,
	XFree:           proc "c" (data: rawptr) -> c.int,

	XFixesQueryExtension:       proc "c" (dpy: ^XDisplay, ev_base, err_base: ^c.int) -> c.int,
	XFixesSelectSelectionInput: proc "c" (dpy: ^XDisplay, win: XWindow, selection: XAtom, event_mask: c.ulong),
}

@(private)
g_xclip: X11_Clip_API
@(private)
g_xclip_mu: sync.Mutex

@(private)
xclip_load_api :: proc() -> bool {
	sync.mutex_lock(&g_xclip_mu)
	defer sync.mutex_unlock(&g_xclip_mu)
	if g_xclip.loaded {
		return g_xclip.available
	}
	g_xclip.loaded = true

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
	ok &= load_sym(x11_lib, "XCreateSimpleWindow", &g_xclip.XCreateSimpleWindow)
	ok &= load_sym(x11_lib, "XDestroyWindow", &g_xclip.XDestroyWindow)
	ok &= load_sym(x11_lib, "XInternAtom", &g_xclip.XInternAtom)
	ok &= load_sym(x11_lib, "XSetSelectionOwner", &g_xclip.XSetSelectionOwner)
	ok &= load_sym(x11_lib, "XGetSelectionOwner", &g_xclip.XGetSelectionOwner)
	ok &= load_sym(x11_lib, "XConvertSelection", &g_xclip.XConvertSelection)
	ok &= load_sym(x11_lib, "XGetWindowProperty", &g_xclip.XGetWindowProperty)
	ok &= load_sym(x11_lib, "XChangeProperty", &g_xclip.XChangeProperty)
	ok &= load_sym(x11_lib, "XDeleteProperty", &g_xclip.XDeleteProperty)
	ok &= load_sym(x11_lib, "XSendEvent", &g_xclip.XSendEvent)
	ok &= load_sym(x11_lib, "XFree", &g_xclip.XFree)
	if !ok {
		return false
	}

	if fx_lib, ok_fx := load_first_lib({"libXfixes.so.3", "libXfixes.so"}); ok_fx {
		if load_sym(fx_lib, "XFixesQueryExtension", &g_xclip.XFixesQueryExtension) &&
		   load_sym(fx_lib, "XFixesSelectSelectionInput", &g_xclip.XFixesSelectSelectionInput) {
			g_xclip.has_xfixes = true
		}
	}

	g_xclip.available = true
	return true
}

X11_Clipboard :: struct {
	active:          bool,
	dpy:             ^XDisplay,
	win:             XWindow,
	atom_clipboard:  XAtom,
	atom_utf8:       XAtom,
	atom_text:       XAtom,
	atom_targets:    XAtom,
	atom_prop:       XAtom,
	has_xfixes:      bool,
	xfixes_ev_base:  c.int,
	owned_text:      string, // UTF-8 text received from RDP client, served on SelectionRequest
	fallback_tried:  bool,   // True after retrying XA_STRING if UTF8_STRING failed
}

x11_clipboard_init :: proc(clip: ^X11_Clipboard, xb: ^X11_Backend, verbose := false) -> bool {
	if clip == nil || xb == nil || xb.dpy == nil || !xclip_load_api() {
		return false
	}

	win := g_xclip.XCreateSimpleWindow(xb.dpy, xb.root, -10, -10, 1, 1, 0, 0, 0)
	if win == 0 {
		return false
	}

	clip.dpy = xb.dpy
	clip.win = win
	clip.atom_clipboard = g_xclip.XInternAtom(xb.dpy, "CLIPBOARD", 0)
	clip.atom_utf8 = g_xclip.XInternAtom(xb.dpy, "UTF8_STRING", 0)
	clip.atom_text = g_xclip.XInternAtom(xb.dpy, "TEXT", 0)
	clip.atom_targets = g_xclip.XInternAtom(xb.dpy, "TARGETS", 0)
	clip.atom_prop = g_xclip.XInternAtom(xb.dpy, "ORDPD_CLIP_PROP", 0)

	if g_xclip.has_xfixes {
		ev_base, err_base: c.int
		if g_xclip.XFixesQueryExtension(xb.dpy, &ev_base, &err_base) != 0 {
			g_xclip.XFixesSelectSelectionInput(xb.dpy, win, clip.atom_clipboard, X_FixesSetSelectionOwnerNotifyMask)
			clip.has_xfixes = true
			clip.xfixes_ev_base = ev_base
		}
	}

	_ = g_x11.XFlush(xb.dpy)
	clip.active = true
	if verbose {
		fmt.printf("[x11-clip] initialized (xfixes=%v)\n", clip.has_xfixes)
	}
	return true
}

x11_clipboard_destroy :: proc(clip: ^X11_Clipboard) {
	if clip == nil {
		return
	}
	if clip.active && clip.dpy != nil && clip.win != 0 {
		_ = g_xclip.XDestroyWindow(clip.dpy, clip.win)
		_ = g_x11.XFlush(clip.dpy)
	}
	delete(clip.owned_text)
	clip^ = {}
}

// Claim X11 CLIPBOARD ownership with UTF-8 text received from the RDP client.
x11_clipboard_set_text :: proc(clip: ^X11_Clipboard, text: string) {
	if clip == nil || !clip.active || clip.dpy == nil {
		return
	}
	if len(clip.owned_text) > 0 {
		mem.zero_slice(transmute([]u8)clip.owned_text)
		delete(clip.owned_text)
	}
	clip.owned_text = strings.clone(text)
	_ = g_xclip.XSetSelectionOwner(clip.dpy, clip.atom_clipboard, clip.win, X_CurrentTime)
	_ = g_x11.XFlush(clip.dpy)
}

// Clear X11 CLIPBOARD ONLY if ordpd still owns the selection; leaves user-copied data intact.
x11_clipboard_clear_if_owned :: proc(clip: ^X11_Clipboard) -> bool {
	if clip == nil || !clip.active || clip.dpy == nil {
		return false
	}
	if len(clip.owned_text) > 0 {
		mem.zero_slice(transmute([]u8)clip.owned_text)
		delete(clip.owned_text)
		clip.owned_text = ""
	}
	if g_xclip.XGetSelectionOwner(clip.dpy, clip.atom_clipboard) == clip.win {
		_ = g_xclip.XSetSelectionOwner(clip.dpy, clip.atom_clipboard, 0, X_CurrentTime)
		_ = g_x11.XFlush(clip.dpy)
		return true
	}
	return false
}

@(private)
x11_clipboard_handle_request :: proc(clip: ^X11_Clipboard, req: ^XSelectionRequestEvent) {
	reply: XSelectionEvent
	reply.type = X_SelectionNotify
	reply.display = req.display
	reply.requestor = req.requestor
	reply.selection = req.selection
	reply.target = req.target
	reply.time = req.time
	reply.property = 0

	prop := req.property if req.property != 0 else req.target
	if req.selection == clip.atom_clipboard {
		if req.target == clip.atom_targets {
			targets := [4]XAtom{clip.atom_targets, clip.atom_utf8, clip.atom_text, X_XA_STRING}
			_ = g_xclip.XChangeProperty(clip.dpy, req.requestor, prop, X_XA_ATOM, 32, X_PropModeReplace, raw_data(targets[:]), len(targets))
			reply.property = prop
		} else if req.target == clip.atom_utf8 || req.target == clip.atom_text || req.target == X_XA_STRING {
			data := transmute([]u8)clip.owned_text
			_ = g_xclip.XChangeProperty(clip.dpy, req.requestor, prop, req.target, 8, X_PropModeReplace, raw_data(data), c.int(len(data)))
			reply.property = prop
		}
	}

	ev_buf: XEvent_Buf
	(cast(^XSelectionEvent)&ev_buf)^ = reply
	_ = g_xclip.XSendEvent(clip.dpy, req.requestor, 0, 0, &ev_buf)
	_ = g_x11.XFlush(clip.dpy)
}

// Drain pending X11 events from `xb.dpy`, returning screen damage and any new UTF-8 text copied inside X11.
x11_poll_events :: proc(
	xb: ^X11_Backend,
	clip: ^X11_Clipboard,
	allocator := context.temp_allocator,
) -> (damaged: bool, new_x11_text: string, has_new_text: bool) {
	if xb == nil || xb.dpy == nil {
		return false, "", false
	}
	if !xb.use_damage {
		damaged = true
	}

	for g_x11.XPending(xb.dpy) > 0 {
		ev: XEvent_Buf
		_ = g_x11.XNextEvent(xb.dpy, &ev)

		if xb.use_damage && ev.type == xb.damage_ev {
			damaged = true
			continue
		}

		if clip == nil || !clip.active {
			continue
		}

		if ev.type == X_SelectionRequest {
			req := cast(^XSelectionRequestEvent)&ev
			x11_clipboard_handle_request(clip, req)
		} else if clip.has_xfixes && ev.type == clip.xfixes_ev_base {
			fnev := cast(^XFixesSelectionNotifyEvent)&ev
			// Only request clipboard text when another X11 client takes CLIPBOARD ownership (prevents echo loop).
			if fnev.selection == clip.atom_clipboard && fnev.owner != 0 && fnev.owner != clip.win {
				clip.fallback_tried = false
				_ = g_xclip.XConvertSelection(clip.dpy, clip.atom_clipboard, clip.atom_utf8, clip.atom_prop, clip.win, X_CurrentTime)
				_ = g_x11.XFlush(clip.dpy)
			}
		} else if ev.type == X_SelectionNotify {
			snev := cast(^XSelectionEvent)&ev
			if snev.selection != clip.atom_clipboard {
				continue
			}
			if snev.property == 0 {
				if !clip.fallback_tried && snev.target == clip.atom_utf8 {
					clip.fallback_tried = true
					_ = g_xclip.XConvertSelection(clip.dpy, clip.atom_clipboard, X_XA_STRING, clip.atom_prop, clip.win, X_CurrentTime)
					_ = g_x11.XFlush(clip.dpy)
				}
				continue
			}

			actual_type: XAtom
			actual_fmt: c.int
			nitems, bytes_after: c.ulong
			prop_ptr: [^]u8 = nil
			// Read up to 1 MB of clipboard text
			rc := g_xclip.XGetWindowProperty(
				clip.dpy,
				clip.win,
				clip.atom_prop,
				0,
				256 * 1024,
				1, // delete after read
				X_AnyPropertyType,
				&actual_type,
				&actual_fmt,
				&nitems,
				&bytes_after,
				&prop_ptr,
			)
			if rc == 0 && prop_ptr != nil {
				if actual_fmt == 8 && nitems > 0 {
					new_x11_text = strings.clone(string(prop_ptr[:int(nitems)]), allocator)
					has_new_text = true
				}
				_ = g_xclip.XFree(prop_ptr)
			}
		}
	}

	if xb.use_damage && damaged {
		g_x11.XDamageSubtract(xb.dpy, xb.damage, 0, 0)
	}
	return damaged, new_x11_text, has_new_text
}
