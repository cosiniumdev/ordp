#+build linux, freebsd
package server

import "core:c"
import "core:dynlib"
import "core:strings"
import "core:sync"

// Runtime-loaded libxkbcommon helper for Wayland virtual keyboard keymap generation,
// accurate modifier mask serialization, lock-key sync, and Unicode keysym lookup.
// Falls back cleanly to an embedded US-evdev XKB keymap + bitmask tracker if libxkbcommon is absent.

foreign import libc_xkb "system:c"

@(default_calling_convention = "c")
foreign libc_xkb {
	@(link_name = "free")
	xkb_c_free :: proc(ptr: rawptr) ---
}

@(private)
XKB_Context :: struct {}
@(private)
XKB_Keymap :: struct {}
@(private)
XKB_State :: struct {}

@(private)
XKB_KEYMAP_FORMAT_TEXT_V1 :: c.int(1)
@(private)
XKB_KEY_UP   :: c.int(0)
@(private)
XKB_KEY_DOWN :: c.int(1)

@(private)
XKB_STATE_MODS_DEPRESSED    :: c.int(1 << 0)
@(private)
XKB_STATE_MODS_LATCHED      :: c.int(1 << 1)
@(private)
XKB_STATE_MODS_LOCKED       :: c.int(1 << 2)
@(private)
XKB_STATE_LAYOUT_EFFECTIVE  :: c.int(1 << 7)

@(private)
XKB_API :: struct {
	loaded:    bool,
	available: bool,

	xkb_context_new:                  proc "c" (flags: c.int) -> ^XKB_Context,
	xkb_context_unref:                proc "c" (ctx: ^XKB_Context),
	xkb_keymap_new_from_names:        proc "c" (ctx: ^XKB_Context, names: rawptr, flags: c.int) -> ^XKB_Keymap,
	xkb_keymap_unref:                 proc "c" (km: ^XKB_Keymap),
	xkb_keymap_get_as_string:         proc "c" (km: ^XKB_Keymap, format: c.int) -> [^]u8,
	xkb_keymap_mod_get_index:         proc "c" (km: ^XKB_Keymap, name: cstring) -> u32,
	xkb_keymap_min_keycode:           proc "c" (km: ^XKB_Keymap) -> u32,
	xkb_keymap_max_keycode:           proc "c" (km: ^XKB_Keymap) -> u32,
	xkb_keymap_key_get_syms_by_level: proc "c" (km: ^XKB_Keymap, key, layout, level: u32, syms_out: ^[^]u32) -> c.int,
	xkb_utf32_to_keysym:              proc "c" (ucs: u32) -> u32,
	xkb_state_new:                    proc "c" (km: ^XKB_Keymap) -> ^XKB_State,
	xkb_state_unref:                  proc "c" (st: ^XKB_State),
	xkb_state_update_key:             proc "c" (st: ^XKB_State, key: u32, dir: c.int) -> c.int,
	xkb_state_update_mask:            proc "c" (st: ^XKB_State, dep, lat, lock, dep_l, lat_l, lock_l: u32) -> c.int,
	xkb_state_serialize_mods:         proc "c" (st: ^XKB_State, comps: c.int) -> u32,
	xkb_state_serialize_layout:       proc "c" (st: ^XKB_State, comps: c.int) -> u32,
}

@(private)
g_xkb: XKB_API
@(private)
g_xkb_mu: sync.Mutex

@(private)
xkb_load_api :: proc() -> bool {
	sync.mutex_lock(&g_xkb_mu)
	defer sync.mutex_unlock(&g_xkb_mu)
	if g_xkb.loaded {
		return g_xkb.available
	}
	g_xkb.loaded = true

	lib, ok_lib := load_first_lib({"libxkbcommon.so.0", "libxkbcommon.so"})
	if !ok_lib {
		return false
	}

	load_sym :: proc(l: dynlib.Library, name: string, dst: ^$T) -> bool {
		ptr, ok := dynlib.symbol_address(l, name)
		if !ok || ptr == nil {
			return false
		}
		dst^ = cast(T)ptr
		return true
	}

	ok := true
	ok &= load_sym(lib, "xkb_context_new", &g_xkb.xkb_context_new)
	ok &= load_sym(lib, "xkb_context_unref", &g_xkb.xkb_context_unref)
	ok &= load_sym(lib, "xkb_keymap_new_from_names", &g_xkb.xkb_keymap_new_from_names)
	ok &= load_sym(lib, "xkb_keymap_unref", &g_xkb.xkb_keymap_unref)
	ok &= load_sym(lib, "xkb_keymap_get_as_string", &g_xkb.xkb_keymap_get_as_string)
	ok &= load_sym(lib, "xkb_keymap_mod_get_index", &g_xkb.xkb_keymap_mod_get_index)
	ok &= load_sym(lib, "xkb_keymap_min_keycode", &g_xkb.xkb_keymap_min_keycode)
	ok &= load_sym(lib, "xkb_keymap_max_keycode", &g_xkb.xkb_keymap_max_keycode)
	ok &= load_sym(lib, "xkb_keymap_key_get_syms_by_level", &g_xkb.xkb_keymap_key_get_syms_by_level)
	ok &= load_sym(lib, "xkb_utf32_to_keysym", &g_xkb.xkb_utf32_to_keysym)
	ok &= load_sym(lib, "xkb_state_new", &g_xkb.xkb_state_new)
	ok &= load_sym(lib, "xkb_state_unref", &g_xkb.xkb_state_unref)
	ok &= load_sym(lib, "xkb_state_update_key", &g_xkb.xkb_state_update_key)
	ok &= load_sym(lib, "xkb_state_update_mask", &g_xkb.xkb_state_update_mask)
	ok &= load_sym(lib, "xkb_state_serialize_mods", &g_xkb.xkb_state_serialize_mods)
	ok &= load_sym(lib, "xkb_state_serialize_layout", &g_xkb.xkb_state_serialize_layout)
	g_xkb.available = ok
	return ok
}

Wayland_XKB :: struct {
	use_libxkb:     bool,
	ctx:            ^XKB_Context,
	keymap:         ^XKB_Keymap,
	state:          ^XKB_State,
	keymap_text:    string, // NUL-terminated XKB v1 keymap string (len includes NUL for Wayland keymap size)
	mods_depressed: u32,
	mods_latched:   u32,
	mods_locked:    u32,
	group:          u32,
	// Modifier bitmasks for lock sync (resolved from keymap)
	mask_caps:      u32,
	mask_num:       u32,
	// Fallback left/right depressed bit tracking when libxkbcommon is absent
	fb_lshift:      bool,
	fb_rshift:      bool,
	fb_lctrl:       bool,
	fb_rctrl:       bool,
	fb_lalt:        bool,
	fb_ralt:        bool,
	fb_lsuper:      bool,
	fb_rsuper:      bool,
}

// Minimal valid XKB v1 US-evdev keymap used only if libxkbcommon.so.0 is unavailable.
@(private)
FALLBACK_XKB_KEYMAP :: `xkb_keymap {
xkb_keycodes "evdev" {
	minimum = 8;
	maximum = 255;
	<ESC> = 9;
	<AE01> = 10; <AE02> = 11; <AE03> = 12; <AE04> = 13; <AE05> = 14;
	<AE06> = 15; <AE07> = 16; <AE08> = 17; <AE09> = 18; <AE10> = 19;
	<AE11> = 20; <AE12> = 21; <BKSP> = 22;
	<TAB> = 23;
	<AD01> = 24; <AD02> = 25; <AD03> = 26; <AD04> = 27; <AD05> = 28;
	<AD06> = 29; <AD07> = 30; <AD08> = 31; <AD09> = 32; <AD10> = 33;
	<AD11> = 34; <AD12> = 35; <RTRN> = 36;
	<LCTL> = 37;
	<AC01> = 38; <AC02> = 39; <AC03> = 40; <AC04> = 41; <AC05> = 42;
	<AC06> = 43; <AC07> = 44; <AC08> = 45; <AC09> = 46; <AC10> = 47;
	<AC11> = 48; <TLDE> = 49;
	<LFSH> = 50; <BKSL> = 51;
	<AB01> = 52; <AB02> = 53; <AB03> = 54; <AB04> = 55; <AB05> = 56;
	<AB06> = 57; <AB07> = 58; <AB08> = 59; <AB09> = 60; <AB10> = 61;
	<RTSH> = 62; <LALT> = 64; <SPCE> = 65; <CAPS> = 66;
	<RCTL> = 105; <RALT> = 108; <HOME> = 110; <UP> = 111; <PGUP> = 112;
	<LEFT> = 113; <RGHT> = 114; <END> = 115; <DOWN> = 116; <PGDN> = 117;
	<INS> = 118; <DELE> = 119; <LWIN> = 133; <RWIN> = 134;
};
xkb_types "minimal" {
	virtual_modifiers NumLock,Alt,Super;
	type "ONE_LEVEL" { modifiers= none; };
	type "TWO_LEVEL" { modifiers= Shift; map[Shift]= Level2; };
	type "ALPHABETIC" { modifiers= Shift+Lock; map[Shift]= Level2; map[Lock]= Level2; };
};
xkb_compatibility "minimal" {
	interpret Any+AnyOf(all) { action= SetMods(modifiers=modMapMods,clearLocks); };
};
xkb_symbols "us" {
	key <ESC>  { [ Escape ] };
	key <AE01> { [ 1, exclam ] }; key <AE02> { [ 2, at ] }; key <AE03> { [ 3, numbersign ] };
	key <AE04> { [ 4, dollar ] }; key <AE05> { [ 5, percent ] }; key <AE06> { [ 6, asciicircum ] };
	key <AE07> { [ 7, ampersand ] }; key <AE08> { [ 8, asterisk ] }; key <AE09> { [ 9, parenleft ] };
	key <AE10> { [ 0, parenright ] }; key <AE11> { [ minus, underscore ] }; key <AE12> { [ equal, plus ] };
	key <BKSP> { [ BackSpace ] }; key <TAB> { [ Tab ] };
	key <AD01> { [ q, Q ] }; key <AD02> { [ w, W ] }; key <AD03> { [ e, E ] }; key <AD04> { [ r, R ] };
	key <AD05> { [ t, T ] }; key <AD06> { [ y, Y ] }; key <AD07> { [ u, U ] }; key <AD08> { [ i, I ] };
	key <AD09> { [ o, O ] }; key <AD10> { [ p, P ] }; key <AD11> { [ bracketleft, braceleft ] };
	key <AD12> { [ bracketright, braceright ] }; key <RTRN> { [ Return ] };
	key <AC01> { [ a, A ] }; key <AC02> { [ s, S ] }; key <AC03> { [ d, D ] }; key <AC04> { [ f, F ] };
	key <AC05> { [ g, G ] }; key <AC06> { [ h, H ] }; key <AC07> { [ j, J ] }; key <AC08> { [ k, K ] };
	key <AC09> { [ l, L ] }; key <AC10> { [ semicolon, colon ] }; key <AC11> { [ apostrophe, quotedbl ] };
	key <TLDE> { [ grave, asciitilde ] }; key <BKSL> { [ backslash, bar ] };
	key <AB01> { [ z, Z ] }; key <AB02> { [ x, X ] }; key <AB03> { [ c, C ] }; key <AB04> { [ v, V ] };
	key <AB05> { [ b, B ] }; key <AB06> { [ n, N ] }; key <AB07> { [ m, M ] }; key <AB08> { [ comma, less ] };
	key <AB09> { [ period, greater ] }; key <AB10> { [ slash, question ] };
	key <SPCE> { [ space ] };
	key <LFSH> { [ Shift_L ] }; key <RTSH> { [ Shift_R ] };
	key <LCTL> { [ Control_L ] }; key <RCTL> { [ Control_R ] };
	key <LALT> { [ Alt_L ] }; key <RALT> { [ Alt_R ] };
	key <CAPS> { [ Caps_Lock ] };
	key <LWIN> { [ Super_L ] }; key <RWIN> { [ Super_R ] };
	key <HOME> { [ Home ] }; key <UP> { [ Up ] }; key <PGUP> { [ Prior ] };
	key <LEFT> { [ Left ] }; key <RGHT> { [ Right ] }; key <END> { [ End ] };
	key <DOWN> { [ Down ] }; key <PGDN> { [ Next ] }; key <INS> { [ Insert ] }; key <DELE> { [ Delete ] };
	modifier_map Shift   { <LFSH>, <RTSH> };
	modifier_map Lock    { <CAPS> };
	modifier_map Control { <LCTL>, <RCTL> };
	modifier_map Mod1    { <LALT>, <RALT> };
	modifier_map Mod4    { <LWIN>, <RWIN> };
};
};
`

wayland_xkb_init :: proc(x: ^Wayland_XKB) {
	wayland_xkb_destroy(x)
	x.mask_caps = 1 << 1 // Standard XKB Lock = Mod bit 1
	x.mask_num = 1 << 4  // Standard XKB Mod2 = Mod bit 4

	if xkb_load_api() {
		ctx := g_xkb.xkb_context_new(0)
		if ctx != nil {
			km := g_xkb.xkb_keymap_new_from_names(ctx, nil, 0)
			if km != nil {
				st := g_xkb.xkb_state_new(km)
				raw_s := g_xkb.xkb_keymap_get_as_string(km, XKB_KEYMAP_FORMAT_TEXT_V1)
				if st != nil && raw_s != nil {
					defer xkb_c_free(raw_s)
					s := string(cstring(raw_s))
					// Keep trailing NUL byte included in slice as expected by zwp_virtual_keyboard_v1.keymap
					buf := make([]u8, len(s) + 1)
					copy(buf[:len(s)], transmute([]u8)s)
					buf[len(s)] = 0
					x.use_libxkb = true
					x.ctx = ctx
					x.keymap = km
					x.state = st
					x.keymap_text = string(buf)

					if ci := g_xkb.xkb_keymap_mod_get_index(km, "Lock"); ci < 32 {
						x.mask_caps = u32(1) << ci
					}
					if ni := g_xkb.xkb_keymap_mod_get_index(km, "Mod2"); ni < 32 {
						x.mask_num = u32(1) << ni
					}
					return
				}
				if raw_s != nil {
					xkb_c_free(raw_s)
				}
				if st != nil {
					g_xkb.xkb_state_unref(st)
				}
				g_xkb.xkb_keymap_unref(km)
			}
			g_xkb.xkb_context_unref(ctx)
		}
	}

	// Fallback embedded US keymap (NUL-terminated)
	fb := FALLBACK_XKB_KEYMAP
	buf := make([]u8, len(fb) + 1)
	copy(buf[:len(fb)], transmute([]u8)fb)
	buf[len(fb)] = 0
	x.keymap_text = string(buf)
}

// Free the ~64KB serialized XKB keymap string once uploaded to the compositor.
wayland_xkb_release_keymap_text :: proc(x: ^Wayland_XKB) {
	if x == nil || len(x.keymap_text) == 0 {
		return
	}
	delete(transmute([]u8)x.keymap_text)
	x.keymap_text = ""
}

wayland_xkb_destroy :: proc(x: ^Wayland_XKB) {
	if x == nil {
		return
	}
	if x.use_libxkb {
		if x.state != nil {
			g_xkb.xkb_state_unref(x.state)
		}
		if x.keymap != nil {
			g_xkb.xkb_keymap_unref(x.keymap)
		}
		if x.ctx != nil {
			g_xkb.xkb_context_unref(x.ctx)
		}
	}
	wayland_xkb_release_keymap_text(x)
	x^ = {}
}

// Update tracked keyboard modifier state for an evdev key press/release.
// Returns true if serialized Wayland modifier masks changed.
wayland_xkb_update_key :: proc(x: ^Wayland_XKB, evdev: u32, pressed: bool) -> bool {
	old_dep := x.mods_depressed
	old_lat := x.mods_latched
	old_lock := x.mods_locked
	old_grp := x.group

	if x.use_libxkb && x.state != nil {
		dir := XKB_KEY_DOWN if pressed else XKB_KEY_UP
		_ = g_xkb.xkb_state_update_key(x.state, evdev + 8, dir)
		x.mods_depressed = g_xkb.xkb_state_serialize_mods(x.state, XKB_STATE_MODS_DEPRESSED)
		x.mods_latched = g_xkb.xkb_state_serialize_mods(x.state, XKB_STATE_MODS_LATCHED)
		x.mods_locked = g_xkb.xkb_state_serialize_mods(x.state, XKB_STATE_MODS_LOCKED)
		x.group = g_xkb.xkb_state_serialize_layout(x.state, XKB_STATE_LAYOUT_EFFECTIVE)
	} else {
		switch evdev {
		case 42:  x.fb_lshift = pressed
		case 54:  x.fb_rshift = pressed
		case 29:  x.fb_lctrl = pressed
		case 97:  x.fb_rctrl = pressed
		case 56:  x.fb_lalt = pressed
		case 100: x.fb_ralt = pressed
		case 125: x.fb_lsuper = pressed
		case 126: x.fb_rsuper = pressed
		case 58:
			if pressed {
				x.mods_locked ~= x.mask_caps
			}
		case 69:
			if pressed {
				x.mods_locked ~= x.mask_num
			}
		}
		dep: u32 = 0
		if x.fb_lshift || x.fb_rshift { dep |= 1 << 0 } // Shift
		if x.fb_lctrl || x.fb_rctrl   { dep |= 1 << 2 } // Control
		if x.fb_lalt || x.fb_ralt     { dep |= 1 << 3 } // Mod1 (Alt)
		if x.fb_lsuper || x.fb_rsuper { dep |= 1 << 6 } // Mod4 (Super)
		x.mods_depressed = dep
	}

	return x.mods_depressed != old_dep || x.mods_latched != old_lat || x.mods_locked != old_lock || x.group != old_grp
}

// Synchronize lock-key state from RDP Fast-Path Sync flags (bit1=NumLock, bit2=CapsLock).
wayland_xkb_sync_locks :: proc(x: ^Wayland_XKB, sync_flags: u8) -> bool {
	old_lock := x.mods_locked
	new_lock := x.mods_locked & ~(x.mask_caps | x.mask_num)
	if (sync_flags & 0x04) != 0 { // FASTPATH_INPUT_SYNC_CAPS_LOCK
		new_lock |= x.mask_caps
	}
	if (sync_flags & 0x02) != 0 { // FASTPATH_INPUT_SYNC_NUM_LOCK
		new_lock |= x.mask_num
	}
	if new_lock == old_lock {
		return false
	}
	x.mods_locked = new_lock
	if x.use_libxkb && x.state != nil {
		_ = g_xkb.xkb_state_update_mask(x.state, x.mods_depressed, x.mods_latched, x.mods_locked, 0, 0, x.group)
	}
	return true
}

// Lookup an evdev keycode + shift requirement for a Unicode codepoint in the active XKB keymap.
wayland_xkb_lookup_unicode :: proc(x: ^Wayland_XKB, codepoint: u16) -> (evdev: u32, need_shift: bool, ok: bool) {
	if codepoint == 0 {
		return 0, false, false
	}
	if x.use_libxkb && x.keymap != nil {
		ks := g_xkb.xkb_utf32_to_keysym(u32(codepoint))
		if ks == 0 {
			return 0, false, false
		}
		min_kc := g_xkb.xkb_keymap_min_keycode(x.keymap)
		max_kc := g_xkb.xkb_keymap_max_keycode(x.keymap)
		// Pass 1: unshifted level 0; Pass 2: shifted level 1.
		for level in u32(0) ..< u32(2) {
			for kc := min_kc; kc <= max_kc; kc += 1 {
				if kc < 9 {
					continue
				}
				syms: [^]u32 = nil
				n := g_xkb.xkb_keymap_key_get_syms_by_level(x.keymap, kc, x.group, level, &syms)
				if n == 1 && syms != nil && syms[0] == ks {
					return kc - 8, (level == 1), true
				}
			}
		}
		return 0, false, false
	}

	// Simple US ASCII fallback table when libxkbcommon is unavailable.
	switch codepoint {
	case 'a' ..= 'z':
		table := [26]u32{30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44}
		return table[codepoint - 'a'], false, true
	case 'A' ..= 'Z':
		table := [26]u32{30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44}
		return table[codepoint - 'A'], true, true
	case '1' ..= '9':
		return u32(codepoint - '1') + 2, false, true
	case '0': return 11, false, true
	case ' ': return 57, false, true
	case '\r', '\n': return 28, false, true
	case '\t': return 15, false, true
	case '-': return 12, false, true
	case '_': return 12, true, true
	case '=': return 13, false, true
	case '+': return 13, true, true
	case '.': return 52, false, true
	case ',': return 51, false, true
	case '/': return 53, false, true
	case ';': return 39, false, true
	case ':': return 39, true, true
	}
	return 0, false, false
}
