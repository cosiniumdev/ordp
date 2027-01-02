package server

// RDP PC/AT Set-1 scancode (MS-RDPBCGR 2.2.8.1.1.3.1.1.1) -> Linux/FreeBSD evdev & X11 keycode translation.
// On both Linux (evdev) and FreeBSD (xf86-input-libinput / wlroots / Xorg / Xvfb):
//   - Wayland virtual-keyboard uses raw evdev keycodes (linux/input-event-codes.h).
//   - X11 keycodes are `evdev_code + 8`.
// Standard non-extended AT scancodes 0x01..0x58 map directly to the same evdev code
// (except 0x54 SysRq -> KEY_SYSRQ 99).

// Translate an RDP Fast-Path scancode + extended flag to a Linux evdev keycode (0 if unmapped).
rdp_scancode_to_evdev :: proc(scancode: u8, extended: bool) -> u32 {
	if !extended {
		if scancode == 0x54 {
			return 99 // KEY_SYSRQ
		}
		if scancode >= 0x01 && scancode <= 0x58 {
			return u32(scancode)
		}
		return 0
	}

	// Extended (E0-prefixed) AT Set-1 scancodes -> evdev keycodes (linux/input-event-codes.h)
	switch scancode {
	case 0x1C: return 96  // KEY_KPENTER
	case 0x1D: return 97  // KEY_RIGHTCTRL
	case 0x35: return 98  // KEY_KPSLASH
	case 0x37: return 99  // KEY_SYSRQ
	case 0x38: return 100 // KEY_RIGHTALT
	case 0x46: return 119 // KEY_PAUSE
	case 0x47: return 102 // KEY_HOME
	case 0x48: return 103 // KEY_UP
	case 0x49: return 104 // KEY_PAGEUP
	case 0x4B: return 105 // KEY_LEFT
	case 0x4D: return 106 // KEY_RIGHT
	case 0x4F: return 107 // KEY_END
	case 0x50: return 108 // KEY_DOWN
	case 0x51: return 109 // KEY_PAGEDOWN
	case 0x52: return 110 // KEY_INSERT
	case 0x53: return 111 // KEY_DELETE
	case 0x5B: return 125 // KEY_LEFTMETA
	case 0x5C: return 126 // KEY_RIGHTMETA
	case 0x5D: return 127 // KEY_COMPOSE
	case 0x20: return 113 // KEY_MUTE
	case 0x2E: return 114 // KEY_VOLUMEDOWN
	case 0x30: return 115 // KEY_VOLUMEUP
	}
	return 0
}

// Translate an RDP Fast-Path scancode + extended flag to an X11 evdev keycode (0 if unmapped).
rdp_scancode_to_x11_keycode :: proc(scancode: u8, extended: bool) -> u32 {
	ev := rdp_scancode_to_evdev(scancode, extended)
	return (ev + 8) if ev != 0 else 0
}
