package server

// RDP PC/AT Set-1 scancode (MS-RDPBCGR 2.2.8.1.1.3.1.1.1) -> X11 evdev keycode translation.
// On both Linux (evdev) and FreeBSD (xf86-input-libinput / Xorg / Xvfb), X11 keycodes are
// `linux_input_event_code + 8`. Standard non-extended AT scancodes map directly to `scancode + 8`
// (except 0x56 = ISO backslash -> keycode 94, 0x57 = F11 -> 95, 0x58 = F12 -> 96, which ALSO match +8!).

// Translate an RDP Fast-Path scancode + extended flag to an X11 evdev keycode (0 if unmapped).
rdp_scancode_to_x11_keycode :: proc(scancode: u8, extended: bool) -> u32 {
	if !extended {
		if scancode >= 0x01 && scancode <= 0x58 {
			return u32(scancode) + 8
		}
		// Special non-extended keys (e.g. PrintScreen / SysRq 0x54, F13..F24)
		switch scancode {
		case 0x54: return 107 // SysRq / PrintScreen
		}
		return 0
	}

	// Extended (E0-prefixed) AT Set-1 scancodes -> X11 evdev keycodes (evdev + 8)
	switch scancode {
	case 0x1C: return 104 // KP_Enter (evdev 96 + 8)
	case 0x1D: return 105 // Control_R (evdev 97 + 8)
	case 0x35: return 106 // KP_Divide (evdev 98 + 8)
	case 0x37: return 107 // Print (evdev 99 + 8)
	case 0x38: return 108 // Alt_R / ISO_Level3_Shift (evdev 100 + 8)
	case 0x46: return 127 // Break / Pause (evdev 119 + 8)
	case 0x47: return 110 // Home (evdev 102 + 8)
	case 0x48: return 111 // Up (evdev 103 + 8)
	case 0x49: return 112 // Prior / Page_Up (evdev 104 + 8)
	case 0x4B: return 113 // Left (evdev 105 + 8)
	case 0x4D: return 114 // Right (evdev 106 + 8)
	case 0x4F: return 115 // End (evdev 107 + 8)
	case 0x50: return 116 // Down (evdev 108 + 8)
	case 0x51: return 117 // Next / Page_Down (evdev 109 + 8)
	case 0x52: return 118 // Insert (evdev 110 + 8)
	case 0x53: return 119 // Delete (evdev 111 + 8)
	case 0x5B: return 133 // Super_L (evdev 125 + 8)
	case 0x5C: return 134 // Super_R (evdev 126 + 8)
	case 0x5D: return 135 // Menu (evdev 127 + 8)
	case 0x20: return 121 // AudioMute (evdev 113 + 8)
	case 0x2E: return 122 // AudioLowerVolume (evdev 114 + 8)
	case 0x30: return 123 // AudioRaiseVolume (evdev 115 + 8)
	}
	return 0
}
