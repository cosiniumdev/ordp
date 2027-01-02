package display

import "core:c"
import "core:fmt"
import "core:math"
import "core:mem"
import "core:strings"
import sdl "vendor:sdl3"
import "../pdu"

// OS window host supporting multiple tabs, crisp anti-aliased tab bar, fullscreen, and keyboard grab.

TAB_BAR_HEIGHT  :: 32
FS_HOVER_SHOW_Y :: 4
FS_HOVER_HIDE_Y         :: TAB_BAR_HEIGHT + 10
RECONNECT_BANNER_HEIGHT :: 42

Reconnect_Banner_Info :: struct {
	visible: bool,
	message: string,
}

Tab_Info :: struct {
	label:             string,
	connected:         bool,
	clipboard_enabled: bool,
	audio_muted:       bool,
	mic_available:     bool,
	mic_enabled:       bool,
	lock_resolution:   bool,
}

Tab_Bar_Hit_Kind :: enum {
	None,
	Select_Tab,
	Close_Tab,
	New_Tab,
	New_Window,
	Detach_Tab,
	Toggle_Audio_Mute,
	Toggle_Mic,
	Toggle_Clipboard,
	Toggle_Lock_Resolution,
	Toggle_Grab,
	Toggle_Diag,
	Toggle_Pin,
	Toggle_Fullscreen,
	Show_About,
	Reconnect_Tab,
}

Tab_Bar_Hit :: struct {
	kind:      Tab_Bar_Hit_Kind,
	tab_index: int,
}

Tab_Bar_Hover_Kind :: enum {
	None,
	Tab,
	Close_Tab,
	New_Tab,
	Audio,
	Mic,
	Menu,
}

Window_Host :: struct {
	window:         ^sdl.Window,
	renderer:       ^sdl.Renderer,
	renderer_name:  string,
	window_id:      sdl.WindowID,
	win_w:          int, // Logical window width (points)
	win_h:          int, // Logical window height (points)
	fullscreen:     bool,
	fs_bar_visible: bool,
	fs_bar_pinned:  bool,
	hover_in_bar:        bool,
	grabbed:             bool,
	lock_resolution:     bool,
	aspect_locked_ratio: f32,
	diag_visible:        bool,
	diag_tex:       ^sdl.Texture,
	diag_pix:       []u8,
	diag_tex_w:     int,
	diag_tex_h:     int,
	diag_dirty:     bool,
	diag_last_hash: u64,
	diag_has_hash:  bool,
	tab_bar_h:      int,
	tab_bar_tex:    ^sdl.Texture,
	tab_bar_pix:    []u8,
	tab_bar_tex_w:  int, // Physical texture width
	tab_bar_tex_h:   int, // Physical texture height
	tab_bar_dirty:   bool,
	bar_hover_kind:  Tab_Bar_Hover_Kind,
	bar_hover_tab:   int,
	menu_open:       bool,
	menu_hover:     int,
	menu_tex:       ^sdl.Texture,
	menu_pix:       []u8,
	menu_tex_w:     int,
	menu_tex_h:     int,
	menu_dirty:     bool,
	banner_visible: bool,
	banner_tex:     ^sdl.Texture,
	banner_pix:     []u8,
	banner_tex_w:   int,
	banner_tex_h:   int,
	banner_dirty:   bool,
	font:           ^Dialog_Font,
	allocator:      mem.Allocator,
}

sdl_video_ensure_init :: proc(sw_render: bool) -> bool {
	if sdl.WasInit({.VIDEO}) != {} {
		return true
	}
	if sw_render {
		// Prevent SDL3 from loading OpenGL / Mesa / libLLVM on Linux when --sw-render is requested.
		// Note: SDL_HINT_FRAMEBUFFER_ACCELERATION="0" disables Cocoa's framebuffer on macOS.
		_ = sdl.SetHint(sdl.HINT_RENDER_DRIVER, "software")
		when ODIN_OS == .Linux {
			_ = sdl.SetHint(sdl.HINT_FRAMEBUFFER_ACCELERATION, "0")
		}
	}
	if !sdl.Init({.VIDEO, .EVENTS}) {
		fmt.eprintf("[display] SDL_Init failed: %s\n", sdl.GetError())
		return false
	}
	_ = sdl.SetHint(sdl.HINT_MOUSE_DPI_SCALE_CURSORS, "1")
	ui_wake_register_event()
	app_menu_install()
	return true
}

sdl_video_shutdown :: proc() {
	ui_wake_reset_event()
	if sdl.WasInit({.VIDEO}) != {} {
		sdl.Quit()
	}
}

window_host_create :: proc(
	title: string,
	rdp_w, rdp_h: int,
	sw_render := false,
	font: ^Dialog_Font = nil,
	verbose := false,
	allocator := context.allocator,
) -> (w: Window_Host, ok: bool) {
	if !sdl_video_ensure_init(sw_render) {
		return w, false
	}

	init_w := max(rdp_w, 320)
	init_h := max(rdp_h, 200) + TAB_BAR_HEIGHT
	ctitle := strings.clone_to_cstring(title, context.temp_allocator)
	win_flags := sdl.WindowFlags{.RESIZABLE, .HIGH_PIXEL_DENSITY}
	when ODIN_OS == .Darwin {
		if !sw_render {
			win_flags += {.METAL}
		}
	}
	win := sdl.CreateWindow(ctitle, c.int(init_w), c.int(init_h), win_flags)
	if win == nil {
		fmt.eprintf("[display] SDL_CreateWindow failed: %s\n", sdl.GetError())
		return w, false
	}
	app_icon_apply_to_window(win)

	ren: ^sdl.Renderer
	if sw_render {
		ren = sdl.CreateRenderer(win, "software")
	} else {
		ren = sdl.CreateRenderer(win, nil)
		if ren == nil {
			ren = sdl.CreateRenderer(win, "software")
		}
	}
	if ren == nil {
		fmt.eprintf("[display] SDL_CreateRenderer failed: %s\n", sdl.GetError())
		sdl.DestroyWindow(win)
		return w, false
	}
	when ODIN_OS == .Darwin {
		if !sw_render {
			metal_configure_layer(sdl.GetRenderMetalLayer(ren))
		}
	}
	rname_c := sdl.GetRendererName(ren)
	rname_str := strings.clone(string(rname_c) if rname_c != nil else "unknown", allocator)
	if verbose {
		ow, oh, pw, ph: c.int
		_ = sdl.GetCurrentRenderOutputSize(ren, &ow, &oh)
		_ = sdl.GetWindowSizeInPixels(win, &pw, &ph)
		fmt.printf("[display] SDL3 renderer=%s logical=%dx%d output=%dx%d win_px=%dx%d density=%.2f\n",
			rname_str, init_w, init_h, ow, oh, pw, ph, sdl.GetWindowPixelDensity(win))
	}

	actual_w, actual_h: c.int
	_ = sdl.GetWindowSize(win, &actual_w, &actual_h)

	w = Window_Host {
		window        = win,
		renderer      = ren,
		renderer_name = rname_str,
		window_id     = sdl.GetWindowID(win),
		win_w         = max(int(actual_w), init_w),
		win_h         = max(int(actual_h), init_h),
		tab_bar_h     = TAB_BAR_HEIGHT,
		tab_bar_dirty = true,
		menu_hover    = -1,
		font          = font,
		allocator     = allocator,
	}

	_ = sdl.SetRenderDrawColor(ren, 0, 0, 0, 255)
	_ = sdl.RenderClear(ren)
	_ = sdl.RenderPresent(ren)
	return w, true
}

window_host_destroy :: proc(w: ^Window_Host) {
	window_host_close_menu(w, nil)
	if w.diag_tex != nil {
		sdl.DestroyTexture(w.diag_tex)
		w.diag_tex = nil
	}
	if w.diag_pix != nil {
		delete(w.diag_pix, w.allocator)
		w.diag_pix = nil
	}
	if w.tab_bar_tex != nil {
		sdl.DestroyTexture(w.tab_bar_tex)
		w.tab_bar_tex = nil
	}
	if w.tab_bar_pix != nil {
		delete(w.tab_bar_pix, w.allocator)
		w.tab_bar_pix = nil
	}
	if w.banner_tex != nil {
		sdl.DestroyTexture(w.banner_tex)
		w.banner_tex = nil
	}
	if w.banner_pix != nil {
		delete(w.banner_pix, w.allocator)
		w.banner_pix = nil
	}
	if len(w.renderer_name) > 0 {
		delete(w.renderer_name, w.allocator)
		w.renderer_name = ""
	}
	if w.renderer != nil {
		sdl.DestroyRenderer(w.renderer)
		w.renderer = nil
	}
	if w.window != nil {
		sdl.DestroyWindow(w.window)
		w.window = nil
	}
}

window_host_set_title :: proc(w: ^Window_Host, title: string) {
	if w.window == nil {
		return
	}
	ct := strings.clone_to_cstring(title, context.temp_allocator)
	_ = sdl.SetWindowTitle(w.window, ct)
}

window_host_rdp_size :: proc(w: ^Window_Host) -> (rw, rh: int) {
	return max(w.win_w, 200), max(w.win_h - w.tab_bar_h, 200)
}

window_host_pixel_density :: proc(w: ^Window_Host) -> f32 {
	if w == nil || w.window == nil {
		return 1.0
	}
	if d := sdl.GetWindowPixelDensity(w.window); d > 0.5 {
		return clamp(d, 1.0, 4.0)
	}
	if w.renderer != nil && w.win_w > 0 {
		ow, oh: c.int
		if sdl.GetCurrentRenderOutputSize(w.renderer, &ow, &oh) && ow > 0 {
			return clamp(f32(ow) / f32(w.win_w), 1.0, 4.0)
		}
	}
	return 1.0
}

// Maximum RDP desktop dimensions requested from the server (4K UHD).
// Windows RDP's H.264 / AVC444 encoder crashes and resets the connection above 4K.
RDP_MAX_WIDTH  :: 3840
RDP_MAX_HEIGHT :: 2160

// Cap requested RDP pixel dimensions to 4K (3840x2160) while preserving aspect ratio
// and adjusting Windows desktopScaleFactor so logical UI size stays consistent.
clamp_rdp_dimensions :: proc(px_w, px_h: int, density: f32) -> (out_w, out_h: int, desktop_scale: u32) {
	w := max(px_w, 200)
	h := max(px_h, 200)
	eff_density := density
	if w > RDP_MAX_WIDTH || h > RDP_MAX_HEIGHT {
		fit := min(f32(RDP_MAX_WIDTH) / f32(w), f32(RDP_MAX_HEIGHT) / f32(h))
		w = max(int(math.round(f32(w) * fit)), 200)
		h = max(int(math.round(f32(h) * fit)), 200)
		eff_density = max(density * fit, 1.0)
	}
	// Align to 4-pixel boundaries for clean Windows Indirect Display Driver & H.264 macroblock geometry.
	w = max(min(w, RDP_MAX_WIDTH) & ~int(3), 200)
	h = max(min(h, RDP_MAX_HEIGHT) & ~int(3), 200)
	return w, h, pdu.rdp_desktop_scale_from_density(eff_density)
}

// Compute the RDP desktop pixel dimensions and Windows desktopScaleFactor (100..500)
// for this host window. On 1x displays this always returns logical size at 100%.
// On Retina/HiDPI displays with hidpi=true this returns native physical pixels + quantized scale (e.g. 200%),
// capped at 4K (3840x2160) preserving aspect ratio so the remote H.264 encoder never crashes.
window_host_rdp_metrics :: proc(w: ^Window_Host, hidpi: bool) -> (rw, rh: int, desktop_scale: u32) {
	lw, lh := window_host_rdp_size(w)
	if !hidpi {
		cw, ch, _ := clamp_rdp_dimensions(lw, lh, 1.0)
		return cw, ch, 100
	}
	density := window_host_pixel_density(w)
	dsf := pdu.rdp_desktop_scale_from_density(density)
	if dsf <= 100 {
		cw, ch, _ := clamp_rdp_dimensions(lw, lh, 1.0)
		return cw, ch, 100
	}
	// Prefer exact physical output size minus physical tab bar height so pixels map 1:1 to screen.
	px_w := int(math.round(f32(lw) * density))
	px_h := int(math.round(f32(lh) * density))
	if w.renderer != nil && w.win_h > 0 {
		ow, oh: c.int
		if sdl.GetCurrentRenderOutputSize(w.renderer, &ow, &oh) && ow >= 200 && oh >= 200 {
			scale_y := f32(oh) / f32(w.win_h)
			bar_px := int(math.round(f32(w.tab_bar_h) * scale_y))
			px_w = int(ow)
			px_h = max(int(oh) - bar_px, 200)
		}
	}
	return clamp_rdp_dimensions(px_w, px_h, density)
}

// Query primary display content scale (e.g. 2.0 on macOS Retina) before a host window exists.
query_primary_display_density :: proc() -> f32 {
	if sdl.WasInit({.VIDEO}) == {} {
		return 1.0
	}
	did := sdl.GetPrimaryDisplay()
	if did == 0 {
		return 1.0
	}
	if sc := sdl.GetDisplayContentScale(did); sc > 0.5 {
		return clamp(sc, 1.0, 4.0)
	}
	return 1.0
}

// Compute the physical pixel dimensions of the RDP viewport inside this host window
// (native backing pixels minus physical tab bar height) so Display can scale oversized
// remote surfaces (e.g. 4K HiDPI server in a smaller client window) without losing local DPI sharpness.
window_host_viewport_pixels :: proc(w: ^Window_Host) -> (vp_w, vp_h: int) {
	if w == nil || w.renderer == nil {
		return 0, 0
	}
	ow, oh: c.int
	_ = sdl.GetCurrentRenderOutputSize(w.renderer, &ow, &oh)
	out_w := int(ow) if ow > 0 else max(w.win_w, 1)
	out_h := int(oh) if oh > 0 else max(w.win_h, 1)
	scale_y := f32(out_h) / f32(max(w.win_h, 1))
	bar_px := int(math.round(f32(w.tab_bar_h) * scale_y))
	return max(out_w, 1), max(out_h - bar_px, 1)
}

window_host_on_resize :: proc(w: ^Window_Host, new_w, new_h: int) {
	if new_w > 0 && new_h > 0 {
		w.win_w = new_w
		w.win_h = new_h
		w.tab_bar_dirty = true
		if w.diag_visible {
			w.diag_dirty = true
		}
	}
}

// Sync logical window dimensions & force HiDPI tab-bar redraw after display-scale / pixel-size changes.
window_host_refresh_metrics :: proc(w: ^Window_Host, d: ^Display) {
	if w == nil || w.window == nil {
		return
	}
	ww, wh: c.int
	if sdl.GetWindowSize(w.window, &ww, &wh) && ww > 0 && wh > 0 {
		w.win_w = int(ww)
		w.win_h = int(wh)
	}
	w.tab_bar_dirty = true
	if w.diag_visible {
		w.diag_dirty = true
	}
	if d != nil {
		vp_w, vp_h := window_host_viewport_pixels(w)
		display_set_viewport_pixels(d, vp_w, vp_h)
		d.dirty = true
	}
}

window_host_bar_visible_h :: proc(w: ^Window_Host) -> int {
	if w == nil {
		return 0
	}
	if !w.fullscreen {
		return w.tab_bar_h
	}
	return TAB_BAR_HEIGHT if (w.fs_bar_visible || w.fs_bar_pinned) else 0
}

window_host_toggle_fullscreen :: proc(w: ^Window_Host) -> (rdp_w, rdp_h: int) {
	next := !w.fullscreen
	if sdl.SetWindowFullscreen(w.window, next) {
		w.fullscreen = next
		w.tab_bar_h = 0 if w.fullscreen else TAB_BAR_HEIGHT
		// Show the floating hover bar briefly on entering fullscreen so controls are discoverable;
		// moving the cursor down onto the remote desktop auto-hides it unless pinned.
		w.fs_bar_visible = w.fullscreen
		w.fs_bar_pinned = false
		w.hover_in_bar = false
		w.tab_bar_dirty = true
		ww, wh: c.int
		if sdl.GetWindowSize(w.window, &ww, &wh) && ww > 0 && wh > 0 {
			w.win_w = int(ww)
			w.win_h = int(wh)
		}
	}
	return window_host_rdp_size(w)
}

window_host_toggle_pin :: proc(w: ^Window_Host) -> bool {
	if !w.fullscreen {
		return false
	}
	w.fs_bar_pinned = !w.fs_bar_pinned
	w.fs_bar_visible = true
	w.tab_bar_dirty = true
	return w.fs_bar_pinned
}

window_host_update_fullscreen_hover :: proc(w: ^Window_Host, d: ^Display, my: int) {
	if w == nil || !w.fullscreen {
		return
	}
	if !w.fs_bar_visible && my <= FS_HOVER_SHOW_Y {
		w.fs_bar_visible = true
		w.tab_bar_dirty = true
		if d != nil {
			d.dirty = true
		}
	} else if w.fs_bar_visible && !w.fs_bar_pinned && !w.menu_open && my > FS_HOVER_HIDE_Y {
		w.fs_bar_visible = false
		w.tab_bar_dirty = true
		if d != nil {
			d.dirty = true
		}
	}
}

window_host_toggle_grab :: proc(w: ^Window_Host) -> bool {
	next := !w.grabbed
	if sdl.SetWindowKeyboardGrab(w.window, next) {
		w.grabbed = next
		w.tab_bar_dirty = true
		w.diag_dirty = true
	}
	return w.grabbed
}

window_host_toggle_diag :: proc(w: ^Window_Host, d: ^Display) -> bool {
	w.diag_visible = !w.diag_visible
	if !w.diag_visible {
		if w.diag_tex != nil {
			sdl.DestroyTexture(w.diag_tex)
			w.diag_tex = nil
		}
		if w.diag_pix != nil {
			delete(w.diag_pix, w.allocator)
			w.diag_pix = nil
		}
		w.diag_tex_w = 0
		w.diag_tex_h = 0
	}
	w.diag_dirty = true
	w.diag_has_hash = false
	w.tab_bar_dirty = true
	if d != nil {
		d.dirty = true
	}
	return w.diag_visible
}

// ============================================================================
// Tab Bar Layout, Hamburger Menu, Hit-Testing, and Rendering
// ============================================================================

@(private)
HAMBURGER_MENU_W      :: 168
@(private)
HAMBURGER_MENU_ITEM_H :: 28
@(private)
HAMBURGER_MENU_PAD    :: 4

@(private)
Menu_Entry :: struct {
	label:     string,
	kind:      Tab_Bar_Hit_Kind,
	checkable: bool,
	checked:   bool,
}

@(private)
Tab_Bar_Layout :: struct {
	tab_w:   int,
	plus_x:  int,
	plus_w:  int,
	audio_x: int,
	audio_w: int,
	mic_x:   int,
	mic_w:   int,
	menu_x:  int,
	menu_w:  int,
}

@(private)
compute_tab_bar_layout :: proc(win_w, tab_count: int) -> Tab_Bar_Layout {
	l: Tab_Bar_Layout
	pad :: 4
	l.menu_w = 28
	l.mic_w = 28
	l.audio_w = 28
	l.plus_w = 26

	// Right-aligned live toggles + menu: [Audio/Mute] [Mic] [Menu]
	rx := win_w - pad - l.menu_w
	l.menu_x = rx
	rx -= pad + l.mic_w
	l.mic_x = rx
	rx -= pad + l.audio_w
	l.audio_x = rx

	avail_for_tabs := max(rx - pad - l.plus_w - pad, 60)
	if tab_count > 0 {
		l.tab_w = clamp(avail_for_tabs / tab_count, 72, 180)
	} else {
		l.tab_w = 120
	}
	l.plus_x = min(pad + tab_count * (l.tab_w + 2), rx - l.plus_w - pad)
	return l
}

@(private)
build_hamburger_entries :: proc(w: ^Window_Host, tab_count: int, active_clip: bool, active_lock_res: bool, buf: ^[8]Menu_Entry) -> []Menu_Entry {
	n := 0
	if tab_count > 1 {
		buf[n] = Menu_Entry{label = "Detach Tab", kind = .Detach_Tab}
		n += 1
	}
	buf[n] = Menu_Entry{label = "Clipboard", kind = .Toggle_Clipboard, checkable = true, checked = active_clip}
	n += 1
	buf[n] = Menu_Entry{label = "Lock Resolution", kind = .Toggle_Lock_Resolution, checkable = true, checked = active_lock_res}
	n += 1
	buf[n] = Menu_Entry{label = "Keyboard Grab", kind = .Toggle_Grab, checkable = true, checked = w.grabbed}
	n += 1
	buf[n] = Menu_Entry{label = "Diagnostics", kind = .Toggle_Diag, checkable = true, checked = w.diag_visible}
	n += 1
	if w.fullscreen {
		buf[n] = Menu_Entry{label = "Pin Top Bar", kind = .Toggle_Pin, checkable = true, checked = w.fs_bar_pinned}
		n += 1
	}
	buf[n] = Menu_Entry{label = "Fullscreen", kind = .Toggle_Fullscreen, checkable = true, checked = w.fullscreen}
	n += 1
	buf[n] = Menu_Entry{label = "About ordp", kind = .Show_About}
	n += 1
	return buf[:n]
}

@(private)
hamburger_menu_rect :: proc(w: ^Window_Host, item_count: int) -> (x, y, rw, rh: int) {
	bar_h := window_host_bar_visible_h(w)
	rw = HAMBURGER_MENU_W
	rh = item_count * HAMBURGER_MENU_ITEM_H + HAMBURGER_MENU_PAD * 2
	x = max(w.win_w - rw - 4, 4)
	y = bar_h + 2
	return x, y, rw, rh
}

window_host_close_menu :: proc(w: ^Window_Host, d: ^Display) {
	if w == nil {
		return
	}
	was_open := w.menu_open
	w.menu_open = false
	w.menu_hover = -1
	w.menu_dirty = false
	if w.menu_tex != nil {
		sdl.DestroyTexture(w.menu_tex)
		w.menu_tex = nil
	}
	if w.menu_pix != nil {
		delete(w.menu_pix, w.allocator)
		w.menu_pix = nil
	}
	w.menu_tex_w = 0
	w.menu_tex_h = 0
	if was_open {
		w.tab_bar_dirty = true
		if d != nil {
			d.dirty = true
		}
	}
}

window_host_clear_bar_hover :: proc(w: ^Window_Host) {
	if w == nil {
		return
	}
	if w.bar_hover_kind != .None || w.bar_hover_tab != -1 {
		w.bar_hover_kind = .None
		w.bar_hover_tab = -1
		w.tab_bar_dirty = true
	}
}

window_host_tab_bar_on_motion :: proc(w: ^Window_Host, mx, my, tab_count: int) {
	if w == nil {
		return
	}
	next_kind := Tab_Bar_Hover_Kind.None
	next_tab := -1
	bar_h := window_host_bar_visible_h(w)
	if bar_h > 0 && my >= 0 && my < bar_h {
		l := compute_tab_bar_layout(w.win_w, tab_count)
		if mx >= l.audio_x && mx < l.audio_x + l.audio_w && my >= 5 && my < bar_h - 5 {
			next_kind = .Audio
		} else if mx >= l.mic_x && mx < l.mic_x + l.mic_w && my >= 5 && my < bar_h - 5 {
			next_kind = .Mic
		} else if mx >= l.menu_x && mx < l.menu_x + l.menu_w && my >= 5 && my < bar_h - 5 {
			next_kind = .Menu
		} else if mx >= l.plus_x && mx < l.plus_x + l.plus_w && my >= 5 && my < bar_h - 5 {
			next_kind = .New_Tab
		} else {
			x := 4
			for i in 0 ..< tab_count {
				if mx >= x && mx < x + l.tab_w && my >= 4 {
					if mx >= x + l.tab_w - 22 {
						next_kind = .Close_Tab
					} else {
						next_kind = .Tab
					}
					next_tab = i
					break
				}
				x += l.tab_w + 2
			}
		}
	}
	if next_kind != w.bar_hover_kind || next_tab != w.bar_hover_tab {
		w.bar_hover_kind = next_kind
		w.bar_hover_tab = next_tab
		w.tab_bar_dirty = true
	}
}

window_host_menu_on_motion :: proc(w: ^Window_Host, mx, my, tab_count: int) -> (in_menu: bool) {
	if w == nil || !w.menu_open {
		return false
	}
	buf: [8]Menu_Entry
	entries := build_hamburger_entries(w, tab_count, false, false, &buf)
	rx, ry, rw, rh := hamburger_menu_rect(w, len(entries))
	next_hover := -1
	if mx >= rx && mx < rx + rw && my >= ry && my < ry + rh {
		in_menu = true
		rel_y := my - (ry + HAMBURGER_MENU_PAD)
		if rel_y >= 0 {
			idx := rel_y / HAMBURGER_MENU_ITEM_H
			if idx >= 0 && idx < len(entries) {
				next_hover = idx
			}
		}
	}
	if next_hover != w.menu_hover {
		w.menu_hover = next_hover
		w.menu_dirty = true
	}
	return in_menu
}

window_host_hit_test_tab_bar :: proc(w: ^Window_Host, mx, my, tab_count: int, d: ^Display = nil) -> Tab_Bar_Hit {
	bar_h := window_host_bar_visible_h(w)
	l := compute_tab_bar_layout(w.win_w, tab_count)

	// If hamburger menu is open, handle clicks on menu items or dismiss it.
	if w.menu_open {
		buf: [8]Menu_Entry
		entries := build_hamburger_entries(w, tab_count, false, false, &buf)
		rx, ry, rw, rh := hamburger_menu_rect(w, len(entries))
		if mx >= rx && mx < rx + rw && my >= ry && my < ry + rh {
			rel_y := my - (ry + HAMBURGER_MENU_PAD)
			idx := rel_y / HAMBURGER_MENU_ITEM_H
			window_host_close_menu(w, d)
			if rel_y >= 0 && idx >= 0 && idx < len(entries) {
				return Tab_Bar_Hit{kind = entries[idx].kind}
			}
			return Tab_Bar_Hit{kind = .None}
		}
		// Clicking the hamburger button again or anywhere outside dismisses the menu.
		window_host_close_menu(w, d)
		if bar_h <= 0 || my < 0 || my >= bar_h || (mx >= l.menu_x && mx < l.menu_x + l.menu_w) {
			return Tab_Bar_Hit{kind = .None}
		}
	}

	if w.banner_visible && my >= bar_h && my < bar_h + RECONNECT_BANNER_HEIGHT {
		close_w :: 74
		recon_w :: 98
		close_x := w.win_w - 12 - close_w
		recon_x := close_x - 8 - recon_w
		by0 := bar_h + 7
		by1 := bar_h + RECONNECT_BANNER_HEIGHT - 7
		if my >= by0 && my < by1 {
			if mx >= recon_x && mx < recon_x + recon_w {
				return Tab_Bar_Hit{kind = .Reconnect_Tab}
			}
			if mx >= close_x && mx < close_x + close_w {
				return Tab_Bar_Hit{kind = .Close_Tab, tab_index = -1}
			}
		}
		return Tab_Bar_Hit{kind = .None}
	}

	if bar_h <= 0 || my < 0 || my >= bar_h {
		return Tab_Bar_Hit{kind = .None}
	}

	// Right-side live audio/mic toggles and rounded hamburger button
	if mx >= l.audio_x && mx < l.audio_x + l.audio_w {
		return Tab_Bar_Hit{kind = .Toggle_Audio_Mute}
	}
	if mx >= l.mic_x && mx < l.mic_x + l.mic_w {
		return Tab_Bar_Hit{kind = .Toggle_Mic}
	}
	if mx >= l.menu_x && mx < l.menu_x + l.menu_w {
		w.menu_open = true
		w.menu_hover = -1
		w.menu_dirty = true
		w.tab_bar_dirty = true
		return Tab_Bar_Hit{kind = .None}
	}

	if mx >= l.plus_x && mx < l.plus_x + l.plus_w {
		return Tab_Bar_Hit{kind = .New_Tab}
	}

	// Individual tabs
	x := 4
	for i in 0 ..< tab_count {
		if mx >= x && mx < x + l.tab_w {
			// Rightmost 22px of each tab is the close 'x' target.
			if mx >= x + l.tab_w - 22 {
				return Tab_Bar_Hit{kind = .Close_Tab, tab_index = i}
			}
			return Tab_Bar_Hit{kind = .Select_Tab, tab_index = i}
		}
		x += l.tab_w + 2
	}
	return Tab_Bar_Hit{kind = .None}
}

// Upload a full ARGB8888/BGRA32 UI canvas into a streaming texture using LockTexture
// (linear staging buffer + GPU copy) to avoid Metal's per-call AGX staging texture allocation
// and CPU compression inside SDL_UpdateTexture -> replaceRegion.
@(private)
upload_streaming_rgba :: proc(tex: ^sdl.Texture, pixels: []u8, px_w, px_h: int) {
	if tex == nil || len(pixels) < px_w * px_h * 4 || px_w <= 0 || px_h <= 0 {
		return
	}
	src_stride := px_w * 4
	dst_ptr: rawptr
	dst_pitch_c: c.int
	if sdl.LockTexture(tex, nil, &dst_ptr, &dst_pitch_c) && dst_ptr != nil && int(dst_pitch_c) >= src_stride {
		dst_pitch := int(dst_pitch_c)
		dst_bytes := ([^]u8)(dst_ptr)
		if dst_pitch == src_stride {
			mem.copy(dst_bytes, raw_data(pixels), px_h * src_stride)
		} else {
			for row in 0 ..< px_h {
				mem.copy(&dst_bytes[row * dst_pitch], &pixels[row * src_stride], src_stride)
			}
		}
		sdl.UnlockTexture(tex)
		return
	}
	_ = sdl.UpdateTexture(tex, nil, raw_data(pixels), c.int(src_stride))
}

@(private)
window_host_update_tab_bar :: proc(w: ^Window_Host, tabs: []Tab_Info, active_idx: int, px_w, px_h: int, ui_scale: f32) {
	bar_h := window_host_bar_visible_h(w)
	if bar_h <= 0 || px_w <= 0 || px_h <= 0 {
		return
	}
	if w.tab_bar_tex == nil || w.tab_bar_tex_w != px_w || w.tab_bar_tex_h != px_h {
		if w.tab_bar_tex != nil {
			sdl.DestroyTexture(w.tab_bar_tex)
		}
		if w.tab_bar_pix != nil {
			delete(w.tab_bar_pix, w.allocator)
		}
		w.tab_bar_tex = sdl.CreateTexture(w.renderer, .ARGB8888, .STREAMING, c.int(px_w), c.int(px_h))
		if w.tab_bar_tex != nil {
			_ = sdl.SetTextureScaleMode(w.tab_bar_tex, .NEAREST)
		}
		w.tab_bar_pix = make([]u8, px_w * px_h * 4, w.allocator)
		w.tab_bar_tex_w = px_w
		w.tab_bar_tex_h = px_h
		w.tab_bar_dirty = true
	}
	if !w.tab_bar_dirty || w.tab_bar_tex == nil {
		return
	}
	w.tab_bar_dirty = false

	cv := Canvas{pixels = w.tab_bar_pix, w = px_w, h = px_h, scale = ui_scale}
	canvas_clear(&cv, 24, 25, 31)
	// Subtle bottom divider (stronger accent when floating over fullscreen desktop)
	if w.fullscreen {
		canvas_fill_rect(&cv, 0, bar_h - 2, w.win_w, 2, 74, 158, 255)
	} else {
		canvas_fill_rect(&cv, 0, bar_h - 1, w.win_w, 1, 52, 55, 68)
	}

	l := compute_tab_bar_layout(w.win_w, len(tabs))

	// Draw tabs
	x := 4
	for t, i in tabs {
		is_active := i == active_idx
		tab_hovered := (w.bar_hover_kind == .Tab || w.bar_hover_kind == .Close_Tab) && w.bar_hover_tab == i
		close_hovered := w.bar_hover_kind == .Close_Tab && w.bar_hover_tab == i
		if is_active {
			if tab_hovered && !close_hovered {
				canvas_fill_rect(&cv, x, 4, l.tab_w, bar_h - 4, 34, 76, 138)
			} else {
				canvas_fill_rect(&cv, x, 4, l.tab_w, bar_h - 4, 28, 64, 118)
			}
		} else {
			if tab_hovered {
				canvas_fill_rect(&cv, x, 5, l.tab_w, bar_h - 6, 56, 60, 72)
			} else {
				canvas_fill_rect(&cv, x, 5, l.tab_w, bar_h - 6, 42, 44, 52)
			}
		}

		if w.font != nil {
			tr: u8 = 244 if is_active else (216 if tab_hovered else 176)
			tg: u8 = 247 if is_active else (222 if tab_hovered else 182)
			tb: u8 = 252 if is_active else (234 if tab_hovered else 194)
			_ = draw_text_aa(&cv, w.font, x + 10, 9, 13, t.label, tr, tg, tb, x + l.tab_w - 24)
		}

		// Close 'X' button (larger geometric vector cross + brighter rounded pill on hover)
		close_bx := x + l.tab_w - 21
		close_by := 7
		close_bw := 18
		close_bh := bar_h - 14
		if close_hovered {
			if is_active {
				canvas_fill_rounded_rect(&cv, close_bx, close_by, close_bw, close_bh, 4.0, 58, 108, 182)
			} else {
				canvas_fill_rounded_rect(&cv, close_bx, close_by, close_bw, close_bh, 4.0, 82, 88, 106)
			}
		}
		xcx := f32(close_bx) + f32(close_bw) * 0.5
		xcy := f32(close_by) + f32(close_bh) * 0.5
		xr: u8 = 252 if close_hovered else (204 if is_active else 160)
		xg: u8 = 252 if close_hovered else (218 if is_active else 168)
		xb: u8 = 255 if close_hovered else (240 if is_active else 184)
		canvas_draw_line_aa(&cv, xcx - 4.2, xcy - 4.2, xcx + 4.2, xcy + 4.2, 1.7, xr, xg, xb)
		canvas_draw_line_aa(&cv, xcx + 4.2, xcy - 4.2, xcx - 4.2, xcy + 4.2, 1.7, xr, xg, xb)

		x += l.tab_w + 2
	}

	// New Tab '+' button (rounded box + larger crisp geometric plus, brighter on hover)
	{
		bx, by, bw, bh := l.plus_x, 5, l.plus_w, bar_h - 10
		plus_hovered := w.bar_hover_kind == .New_Tab
		if plus_hovered {
			canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 64, 69, 86)
		} else {
			canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 40, 43, 54)
		}
		pcx := f32(bx) + f32(bw) * 0.5
		pcy := f32(by) + f32(bh) * 0.5
		pr: u8 = 250 if plus_hovered else 214
		pg: u8 = 252 if plus_hovered else 220
		pb: u8 = 255 if plus_hovered else 234
		canvas_draw_line_aa(&cv, pcx - 5.5, pcy, pcx + 5.5, pcy, 1.9, pr, pg, pb)
		canvas_draw_line_aa(&cv, pcx, pcy - 5.5, pcx, pcy + 5.5, 1.9, pr, pg, pb)
	}

	active_muted := active_idx >= 0 && active_idx < len(tabs) && tabs[active_idx].audio_muted
	active_mic_avail := active_idx >= 0 && active_idx < len(tabs) && tabs[active_idx].mic_available
	active_mic := active_mic_avail && tabs[active_idx].mic_enabled

	// Right-aligned live Audio/Mute icon button
	{
		bx, by, bw, bh := l.audio_x, 5, l.audio_w, bar_h - 10
		audio_hovered := w.bar_hover_kind == .Audio
		if active_muted {
			if audio_hovered {
				canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 128, 56, 66)
			} else {
				canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 96, 40, 48)
			}
		} else {
			if audio_hovered {
				canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 64, 69, 86)
				canvas_stroke_rounded_rect(&cv, bx, by, bw, bh, 5.0, 1.0, 98, 106, 128)
			} else {
				canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 40, 43, 54)
				canvas_stroke_rounded_rect(&cv, bx, by, bw, bh, 5.0, 1.0, 74, 80, 98)
			}
		}
		cx := f32(bx) + f32(bw) * 0.5
		cy := f32(by) + f32(bh) * 0.5
		ir: u8 = 240 if audio_hovered else (210 if active_muted else 214)
		ig: u8 = 244 if audio_hovered else (166 if active_muted else 222)
		ib: u8 = 252 if audio_hovered else (172 if active_muted else 236)
		// Speaker body + flared cone
		canvas_fill_rect(&cv, bx + 6, by + 9, 4, 5, ir, ig, ib)
		canvas_draw_line_aa(&cv, cx - 4.0, cy - 2.0, cx + 0.5, cy - 5.0, 1.8, ir, ig, ib)
		canvas_draw_line_aa(&cv, cx - 4.0, cy + 2.0, cx + 0.5, cy + 5.0, 1.8, ir, ig, ib)
		canvas_draw_line_aa(&cv, cx + 0.5, cy - 5.0, cx + 0.5, cy + 5.0, 2.0, ir, ig, ib)
		canvas_draw_line_aa(&cv, cx - 2.0, cy - 2.5, cx - 0.5, cy - 2.5, 2.5, ir, ig, ib)
		canvas_draw_line_aa(&cv, cx - 2.0, cy + 2.5, cx - 0.5, cy + 2.5, 2.5, ir, ig, ib)
		if active_muted {
			// Diagonal mute slash
			canvas_draw_line_aa(&cv, cx - 6.0, cy - 5.5, cx + 6.0, cy + 5.5, 1.7, 242, 108, 114)
		} else {
			// Sound waves
			canvas_draw_line_aa(&cv, cx + 3.5, cy - 2.6, cx + 4.3, cy,       1.3, 134, 218, 162)
			canvas_draw_line_aa(&cv, cx + 4.3, cy,       cx + 3.5, cy + 2.6, 1.3, 134, 218, 162)
			canvas_draw_line_aa(&cv, cx + 6.0, cy - 4.4, cx + 7.2, cy,       1.3, 134, 218, 162)
			canvas_draw_line_aa(&cv, cx + 7.2, cy,       cx + 6.0, cy + 4.4, 1.3, 134, 218, 162)
		}
	}

	// Right-aligned live Microphone on/off icon button
	{
		bx, by, bw, bh := l.mic_x, 5, l.mic_w, bar_h - 10
		mic_hovered := w.bar_hover_kind == .Mic && active_mic_avail
		if active_mic {
			if mic_hovered {
				canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 46, 136, 84)
			} else {
				canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 34, 108, 66)
			}
		} else if active_mic_avail {
			if mic_hovered {
				canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 64, 69, 86)
				canvas_stroke_rounded_rect(&cv, bx, by, bw, bh, 5.0, 1.0, 98, 106, 128)
			} else {
				canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 40, 43, 54)
				canvas_stroke_rounded_rect(&cv, bx, by, bw, bh, 5.0, 1.0, 74, 80, 98)
			}
		} else {
			canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 30, 32, 40)
			canvas_stroke_rounded_rect(&cv, bx, by, bw, bh, 5.0, 1.0, 50, 54, 66)
		}
		cx := f32(bx) + f32(bw) * 0.5
		cy := f32(by) + f32(bh) * 0.5
		mr: u8 = 248 if (active_mic || mic_hovered) else (166 if active_mic_avail else 86)
		mg: u8 = 252 if (active_mic || mic_hovered) else (174 if active_mic_avail else 92)
		mb: u8 = 250 if (active_mic || mic_hovered) else (192 if active_mic_avail else 106)
		// Mic capsule (rounded pill)
		canvas_fill_rounded_rect(&cv, bx + 11, by + 4, 6, 9, 3.0, mr, mg, mb)
		// Cradle sides & bottom arc + stand stem + base
		canvas_draw_line_aa(&cv, cx - 4.5, cy - 0.5, cx - 4.5, cy + 1.5, 1.3, mr, mg, mb)
		canvas_draw_line_aa(&cv, cx + 4.5, cy - 0.5, cx + 4.5, cy + 1.5, 1.3, mr, mg, mb)
		canvas_draw_line_aa(&cv, cx - 4.5, cy + 1.5, cx - 2.2, cy + 3.6, 1.3, mr, mg, mb)
		canvas_draw_line_aa(&cv, cx + 4.5, cy + 1.5, cx + 2.2, cy + 3.6, 1.3, mr, mg, mb)
		canvas_draw_line_aa(&cv, cx - 2.2, cy + 3.6, cx + 2.2, cy + 3.6, 1.3, mr, mg, mb)
		canvas_draw_line_aa(&cv, cx,       cy + 3.6, cx,       cy + 6.4, 1.3, mr, mg, mb)
		canvas_draw_line_aa(&cv, cx - 3.0, cy + 6.4, cx + 3.0, cy + 6.4, 1.4, mr, mg, mb)
		if !active_mic {
			sr: u8 = 228 if active_mic_avail else 96
			sg: u8 = 112 if active_mic_avail else 100
			sb: u8 = 118 if active_mic_avail else 114
			canvas_draw_line_aa(&cv, cx - 6.0, cy - 5.5, cx + 6.0, cy + 5.5, 1.7, sr, sg, sb)
		}
	}

	// Right-aligned rounded-box hamburger menu button
	{
		bx := l.menu_x
		by := 5
		bw := l.menu_w
		bh := bar_h - 10
		menu_hovered := w.bar_hover_kind == .Menu
		if w.menu_open {
			if menu_hovered {
				canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 46, 98, 176)
			} else {
				canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 34, 78, 146)
			}
		} else if menu_hovered {
			canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 64, 69, 86)
			canvas_stroke_rounded_rect(&cv, bx, by, bw, bh, 5.0, 1.0, 98, 106, 128)
		} else {
			canvas_fill_rounded_rect(&cv, bx, by, bw, bh, 5.0, 40, 43, 54)
			canvas_stroke_rounded_rect(&cv, bx, by, bw, bh, 5.0, 1.0, 74, 80, 98)
		}
		// Three crisp horizontal hamburger lines
		lx0 := f32(bx) + 7.0
		lx1 := f32(bx + bw) - 7.0
		cy := f32(by) + f32(bh) * 0.5
		lr: u8 = 250 if (w.menu_open || menu_hovered) else 212
		lg: u8 = 252 if (w.menu_open || menu_hovered) else 218
		lb: u8 = 255 if (w.menu_open || menu_hovered) else 230
		canvas_draw_line_aa(&cv, lx0, cy - 4.0, lx1, cy - 4.0, 1.6, lr, lg, lb)
		canvas_draw_line_aa(&cv, lx0, cy,       lx1, cy,       1.6, lr, lg, lb)
		canvas_draw_line_aa(&cv, lx0, cy + 4.0, lx1, cy + 4.0, 1.6, lr, lg, lb)
	}

	upload_streaming_rgba(w.tab_bar_tex, w.tab_bar_pix, px_w, px_h)
}

@(private)
window_host_update_hamburger_menu :: proc(w: ^Window_Host, tabs: []Tab_Info, active_idx: int, ui_scale: f32) -> (rx, ry, rw, rh: int, ok: bool) {
	if w == nil || !w.menu_open || w.renderer == nil {
		return 0, 0, 0, 0, false
	}
	active_clip := active_idx >= 0 && active_idx < len(tabs) && tabs[active_idx].clipboard_enabled
	active_lock_res := active_idx >= 0 && active_idx < len(tabs) && tabs[active_idx].lock_resolution
	buf: [8]Menu_Entry
	entries := build_hamburger_entries(w, len(tabs), active_clip, active_lock_res, &buf)
	rx, ry, rw, rh = hamburger_menu_rect(w, len(entries))

	s := clamp(ui_scale, 1.0, 4.0)
	px_w := max(int(math.round(f32(rw) * s)), 1)
	px_h := max(int(math.round(f32(rh) * s)), 1)

	if w.menu_tex == nil || w.menu_tex_w != px_w || w.menu_tex_h != px_h {
		if w.menu_tex != nil {
			sdl.DestroyTexture(w.menu_tex)
		}
		if w.menu_pix != nil {
			delete(w.menu_pix, w.allocator)
		}
		w.menu_tex = sdl.CreateTexture(w.renderer, .ARGB8888, .STREAMING, c.int(px_w), c.int(px_h))
		if w.menu_tex != nil {
			_ = sdl.SetTextureScaleMode(w.menu_tex, .NEAREST)
			_ = sdl.SetTextureBlendMode(w.menu_tex, sdl.BLENDMODE_BLEND)
		}
		w.menu_pix = make([]u8, px_w * px_h * 4, w.allocator)
		w.menu_tex_w = px_w
		w.menu_tex_h = px_h
		w.menu_dirty = true
	}
	if w.menu_tex == nil {
		return 0, 0, 0, 0, false
	}
	if !w.menu_dirty {
		return rx, ry, rw, rh, true
	}
	w.menu_dirty = false

	cv := Canvas{pixels = w.menu_pix, w = px_w, h = px_h, scale = s}
	canvas_clear_rgba(&cv, 24, 26, 34, 242)
	// Crisp 1-physical-pixel light border
	br, bg, bb, ba: u8 = 148, 158, 178, 225
	for px in 0 ..< px_w {
		ti := px * 4
		cv.pixels[ti + 0], cv.pixels[ti + 1], cv.pixels[ti + 2], cv.pixels[ti + 3] = bb, bg, br, ba
		bi := ((px_h - 1) * px_w + px) * 4
		cv.pixels[bi + 0], cv.pixels[bi + 1], cv.pixels[bi + 2], cv.pixels[bi + 3] = bb, bg, br, ba
	}
	for py in 0 ..< px_h {
		li := (py * px_w) * 4
		cv.pixels[li + 0], cv.pixels[li + 1], cv.pixels[li + 2], cv.pixels[li + 3] = bb, bg, br, ba
		ri := (py * px_w + px_w - 1) * 4
		cv.pixels[ri + 0], cv.pixels[ri + 1], cv.pixels[ri + 2], cv.pixels[ri + 3] = bb, bg, br, ba
	}

	for entry, i in entries {
		iy := HAMBURGER_MENU_PAD + i * HAMBURGER_MENU_ITEM_H
		if i == w.menu_hover {
			canvas_fill_rect(&cv, 3, iy, rw - 6, HAMBURGER_MENU_ITEM_H, 42, 68, 114)
		}
		if entry.checkable {
			ccx := f32(15)
			ccy := f32(iy) + f32(HAMBURGER_MENU_ITEM_H) * 0.5
			if entry.checked {
				canvas_fill_circle(&cv, ccx, ccy, 6.0, 46, 184, 92)
				canvas_draw_line_aa(&cv, ccx - 2.6, ccy + 0.1, ccx - 0.7, ccy + 2.2, 1.6, 250, 252, 255)
				canvas_draw_line_aa(&cv, ccx - 0.7, ccy + 2.2, ccx + 3.0, ccy - 2.0, 1.6, 250, 252, 255)
			} else {
				canvas_stroke_circle(&cv, ccx, ccy, 5.5, 1.2, 92, 98, 118)
			}
		}
		if w.font != nil {
			tr: u8 = 244 if (i == w.menu_hover || entry.checked) else 212
			tg: u8 = 247 if (i == w.menu_hover || entry.checked) else 218
			tb: u8 = 252 if (i == w.menu_hover || entry.checked) else 230
			_ = draw_text_aa(&cv, w.font, 28, iy + 7, 13, entry.label, tr, tg, tb, rw - 8)
		}
	}

	upload_streaming_rgba(w.menu_tex, w.menu_pix, px_w, px_h)
	return rx, ry, rw, rh, true
}

@(private)
window_host_update_banner :: proc(w: ^Window_Host, info: ^Reconnect_Banner_Info, px_w, px_h: int, ui_scale: f32) {
	if w.renderer == nil || px_w <= 0 || px_h <= 0 || info == nil {
		return
	}
	if w.banner_tex == nil || w.banner_tex_w != px_w || w.banner_tex_h != px_h {
		if w.banner_tex != nil {
			sdl.DestroyTexture(w.banner_tex)
		}
		if w.banner_pix != nil {
			delete(w.banner_pix, w.allocator)
		}
		w.banner_tex = sdl.CreateTexture(w.renderer, .ARGB8888, .STREAMING, c.int(px_w), c.int(px_h))
		if w.banner_tex != nil {
			_ = sdl.SetTextureScaleMode(w.banner_tex, .NEAREST)
			_ = sdl.SetTextureBlendMode(w.banner_tex, sdl.BLENDMODE_BLEND)
		}
		w.banner_pix = make([]u8, px_w * px_h * 4, w.allocator)
		w.banner_tex_w = px_w
		w.banner_tex_h = px_h
		w.banner_dirty = true
	}
	if !w.banner_dirty || w.banner_tex == nil {
		return
	}
	w.banner_dirty = false

	cv := Canvas{pixels = w.banner_pix, w = px_w, h = px_h, scale = ui_scale}
	// Translucent dark crimson-charcoal banner with crisp bottom accent line.
	for i := 0; i + 3 < len(w.banner_pix); i += 4 {
		w.banner_pix[i + 0] = 36  // B
		w.banner_pix[i + 1] = 28  // G
		w.banner_pix[i + 2] = 48  // R
		w.banner_pix[i + 3] = 240 // A
	}
	canvas_fill_rect(&cv, 0, RECONNECT_BANNER_HEIGHT - 1, w.win_w, 1, 152, 74, 84)

	close_w :: 74
	recon_w :: 98
	close_x := w.win_w - 12 - close_w
	recon_x := close_x - 8 - recon_w
	btn_y :: 7
	btn_h :: RECONNECT_BANNER_HEIGHT - 14

	// Status dot + message text
	canvas_fill_circle(&cv, 18.0, f32(RECONNECT_BANNER_HEIGHT) * 0.5, 4.5, 240, 148, 72)
	msg := info.message if len(info.message) > 0 else "Connection lost"
	_ = draw_text_aa(&cv, w.font, 32, 13, 13, msg, 242, 236, 238, max(recon_x - 12, 40))

	// [Reconnect] primary blue button (flat, no border)
	canvas_fill_rounded_rect(&cv, recon_x, btn_y, recon_w, btn_h, 5.0, 45, 127, 249)
	rw_txt := measure_text_px(w.font, 13, "Reconnect")
	_ = draw_text_aa(&cv, w.font, recon_x + max((recon_w - rw_txt) / 2, 4), btn_y + 7, 13, "Reconnect", 250, 252, 255, recon_x + recon_w - 4)

	// [Close] dark grey button (flat, no border)
	canvas_fill_rounded_rect(&cv, close_x, btn_y, close_w, btn_h, 5.0, 66, 70, 86)
	cw_txt := measure_text_px(w.font, 13, "Close")
	_ = draw_text_aa(&cv, w.font, close_x + max((close_w - cw_txt) / 2, 4), btn_y + 7, 13, "Close", 224, 228, 238, close_x + close_w - 4)

	upload_streaming_rgba(w.banner_tex, w.banner_pix, px_w, px_h)
}

@(private)
window_host_compute_fit_rect :: proc(vp_x, vp_y, vp_w, vp_h: f32, rdp_w, rdp_h: int, lock_aspect: bool) -> (x, y, w, h: f32) {
	if rdp_w <= 0 || rdp_h <= 0 || vp_w <= 0 || vp_h <= 0 {
		return vp_x, vp_y, vp_w, vp_h
	}
	scale := min(vp_w / f32(rdp_w), vp_h / f32(rdp_h))
	fit_w := f32(rdp_w) * scale
	fit_h := f32(rdp_h) * scale
	fit_x := vp_x + (vp_w - fit_w) * 0.5
	fit_y := vp_y + (vp_h - fit_h) * 0.5
	return fit_x, fit_y, fit_w, fit_h
}

// Lock or unlock the OS window's aspect ratio to match the remote desktop's proportions (accounting for the tab bar).
window_host_sync_aspect_lock :: proc(w: ^Window_Host, rdp_w, rdp_h: int, lock: bool, snap_size: bool) {
	if w == nil || w.window == nil {
		return
	}
	if !lock || w.fullscreen || rdp_w <= 0 || rdp_h <= 0 {
		when ODIN_OS != .Darwin {
			if w.aspect_locked_ratio > 0 {
				_ = sdl.SetWindowAspectRatio(w.window, 0.0, 0.0)
				w.aspect_locked_ratio = 0
			}
		}
		return
	}
	target_h := max(int(math.round(f32(w.win_w) * f32(rdp_h) / f32(rdp_w))) + w.tab_bar_h, w.tab_bar_h + 64)
	if snap_size && abs(w.win_h - target_h) > 1 {
		_ = sdl.SetWindowSize(w.window, c.int(w.win_w), c.int(target_h))
		w.win_h = target_h
		w.tab_bar_dirty = true
	}
	// On macOS, SDL_SetWindowAspectRatio calls -[NSWindow setContentAspectRatio:], which zeroes
	// resizeIncrements and can trigger an AppKit NaN frame crash during live drag resizing.
	// Post-resize height snapping via SetWindowSize above keeps the window aligned without it.
	when ODIN_OS != .Darwin {
		win_aspect := f32(w.win_w) / f32(max(target_h, 1))
		if abs(win_aspect - w.aspect_locked_ratio) > 0.002 {
			_ = sdl.SetWindowAspectRatio(w.window, win_aspect, win_aspect)
			w.aspect_locked_ratio = win_aspect
		}
	}
}

// Present the active tab's display surfaces plus the optional diagnostics HUD and tab bar / fullscreen hover bar.
// Returns true if a frame was actually rendered and presented.
window_host_present :: proc(
	w: ^Window_Host,
	active_disp: ^Display,
	tabs: []Tab_Info,
	active_idx: int,
	diag: ^Diag_Snapshot = nil,
	banner: ^Reconnect_Banner_Info = nil,
) -> bool {
	want_lock := active_idx >= 0 && active_idx < len(tabs) && tabs[active_idx].lock_resolution
	lock_toggled := want_lock != w.lock_resolution
	w.lock_resolution = want_lock
	if lock_toggled && active_disp != nil {
		active_disp.dirty = true
	}
	want_banner := banner != nil && banner.visible
	banner_toggled := want_banner != w.banner_visible
	w.banner_visible = want_banner
	if banner_toggled {
		w.banner_dirty = true
		if active_disp != nil {
			active_disp.dirty = true
		}
	}
	disp_ready := active_disp != nil && active_disp.dirty && !active_disp.in_egfx_frame
	need_draw := w.tab_bar_dirty || disp_ready || (w.diag_visible && w.diag_dirty) || (w.menu_open && w.menu_dirty) || (w.banner_visible && w.banner_dirty) || banner_toggled || lock_toggled
	if !need_draw {
		return false
	}

	out_w_c, out_h_c: c.int
	_ = sdl.GetCurrentRenderOutputSize(w.renderer, &out_w_c, &out_h_c)
	out_w := int(out_w_c) if out_w_c > 0 else max(w.win_w, 1)
	out_h := int(out_h_c) if out_h_c > 0 else max(w.win_h, 1)
	scale_px_y := f32(out_h) / f32(max(w.win_h, 1))

	_ = sdl.SetRenderDrawColor(w.renderer, 0, 0, 0, 255)
	_ = sdl.RenderClear(w.renderer)

	if active_disp != nil {
		vp_y := math.round(f32(w.tab_bar_h) * scale_px_y)
		vp_w := f32(max(out_w, 1))
		vp_h := f32(max(f32(out_h) - vp_y, 1.0))
		display_set_viewport_pixels(active_disp, int(vp_w), int(vp_h))
		fit_x, fit_y, fit_w, fit_h := window_host_compute_fit_rect(0, vp_y, vp_w, vp_h, active_disp.width, active_disp.height, w.lock_resolution)
		scale_x := fit_w / f32(max(active_disp.width, 1))
		scale_y := fit_h / f32(max(active_disp.height, 1))

		has_egfx_mapped := false
		for id, _ in active_disp.surfaces {
			s := &active_disp.surfaces[id]
			if id != PRIMARY_FALLBACK_SURFACE_ID && s.mapped && s.texture != nil {
				has_egfx_mapped = true
				if !active_disp.in_egfx_frame {
					surface_flush_texture(s)
				}
				src := sdl.FRect {
					x = 0,
					y = 0,
					w = f32(min(s.width, s.tex_width)),
					h = f32(min(s.height, s.tex_height)),
				}
				dst_w := f32(s.target_width if s.target_width > 0 else s.width) * scale_x
				dst_h := f32(s.target_height if s.target_height > 0 else s.height) * scale_y
				dst := sdl.FRect {
					x = fit_x + f32(s.origin_x) * scale_x,
					y = fit_y + f32(s.origin_y) * scale_y,
					w = dst_w,
					h = dst_h,
				}
				_ = sdl.RenderTexture(w.renderer, s.texture, &src, &dst)
			}
		}
		if has_egfx_mapped {
			// New surface has a live frame; release any previous resize-transition texture.
			display_release_stale_texture(active_disp)
		} else if active_disp.stale_texture != nil {
			// Soft-stretch the previous frame across the resized viewport until the first new frame arrives.
			src := sdl.FRect{x = 0, y = 0, w = f32(active_disp.stale_w), h = f32(active_disp.stale_h)}
			dst := sdl.FRect{x = fit_x, y = fit_y, w = fit_w, h = fit_h}
			_ = sdl.RenderTexture(w.renderer, active_disp.stale_texture, &src, &dst)
		} else {
			if s, ok := &active_disp.surfaces[PRIMARY_FALLBACK_SURFACE_ID]; ok && s.texture != nil {
				if !active_disp.in_egfx_frame {
					surface_flush_texture(s)
				}
				dst := sdl.FRect{x = fit_x, y = fit_y, w = fit_w, h = fit_h}
				_ = sdl.RenderTexture(w.renderer, s.texture, nil, &dst)
			}
		}
		if !active_disp.in_egfx_frame {
			active_disp.dirty = false
		}
	}

	// Draw semi-transparent diagnostics overlay in top-right corner of the RDP viewport.
	if w.diag_visible {
		if diag != nil {
			window_host_update_diag_hud(w, diag, scale_px_y)
		}
		if w.diag_tex != nil {
			margin_px := math.round(f32(DIAG_HUD_MARGIN) * scale_px_y)
			top_px := math.round(f32(w.tab_bar_h) * scale_px_y) + margin_px
			dst_diag := sdl.FRect {
				x = max(f32(out_w) - f32(w.diag_tex_w) - margin_px, margin_px),
				y = top_px,
				w = f32(w.diag_tex_w),
				h = f32(w.diag_tex_h),
			}
			_ = sdl.RenderTexture(w.renderer, w.diag_tex, nil, &dst_diag)
		}
	} else {
		w.diag_dirty = false
	}

	// Draw docked tab bar (windowed) or floating hover overlay bar (fullscreen) on top at native physical DPI.
	bar_h := window_host_bar_visible_h(w)
	bar_px_h := 0
	if bar_h > 0 {
		bar_px_h = max(int(math.round(f32(bar_h) * scale_px_y)), 1)
		window_host_update_tab_bar(w, tabs, active_idx, out_w, bar_px_h, scale_px_y)
		if w.tab_bar_tex != nil {
			dst_bar := sdl.FRect{x = 0, y = 0, w = f32(out_w), h = f32(bar_px_h)}
			_ = sdl.RenderTexture(w.renderer, w.tab_bar_tex, nil, &dst_bar)
		}
	} else {
		w.tab_bar_dirty = false
	}

	// Draw in-tab reconnect banner directly beneath the tab bar when transiently disconnected.
	if w.banner_visible && banner != nil {
		banner_px_h := max(int(math.round(f32(RECONNECT_BANNER_HEIGHT) * scale_px_y)), 1)
		window_host_update_banner(w, banner, out_w, banner_px_h, scale_px_y)
		if w.banner_tex != nil {
			dst_banner := sdl.FRect{x = 0, y = f32(bar_px_h), w = f32(out_w), h = f32(banner_px_h)}
			_ = sdl.RenderTexture(w.renderer, w.banner_tex, nil, &dst_banner)
		}
	} else {
		w.banner_dirty = false
	}

	// Draw hamburger dropdown menu on top of everything when open.
	if w.menu_open {
		if mx, my, mw, mh, m_ok := window_host_update_hamburger_menu(w, tabs, active_idx, scale_px_y); m_ok && w.menu_tex != nil {
			scale_px_x := f32(out_w) / f32(max(w.win_w, 1))
			dst_menu := sdl.FRect {
				x = math.round(f32(mx) * scale_px_x),
				y = math.round(f32(my) * scale_px_y),
				w = f32(w.menu_tex_w),
				h = f32(w.menu_tex_h),
			}
			_ = sdl.RenderTexture(w.renderer, w.menu_tex, nil, &dst_menu)
		}
	}

	_ = sdl.RenderPresent(w.renderer)
	return true
}

// Convert window mouse coordinates into remote RDP desktop coordinates.
// Returns ok=false if the pointer is inside the visible tab bar / fullscreen hover bar area.
window_host_map_mouse :: proc(w: ^Window_Host, d: ^Display, mx, my: f32) -> (rx, ry: u16, in_rdp: bool) {
	if int(my) < window_host_bar_visible_h(w) {
		return 0, 0, false
	}
	vp_w := f32(max(w.win_w, 1))
	vp_h := f32(max(w.win_h - w.tab_bar_h, 1))
	fit_x, fit_y, fit_w, fit_h := window_host_compute_fit_rect(0, f32(w.tab_bar_h), vp_w, vp_h, d.width, d.height, w.lock_resolution)
	nx := ((mx - fit_x) / max(fit_w, 1.0)) * f32(max(d.width, 1))
	ny := ((my - fit_y) / max(fit_h, 1.0)) * f32(max(d.height, 1))
	return u16(clamp(int(nx), 0, max(d.width - 1, 0))), u16(clamp(int(ny), 0, max(d.height - 1, 0))), true
}
