package server

// RDP PC/AT Set-1 scancode (MS-RDPBCGR 2.2.8.1.1.3.1.1.1) -> macOS CoreGraphics virtual keycode
// (Carbon Events.h kVK_* constants) translation table. Kept OS-neutral so it is unit-tested on all platforms.

rdp_scancode_to_macos_keycode :: proc(scancode: u8, extended: bool) -> (keycode: u16, ok: bool) {
	if extended {
		switch scancode {
		case 0x1C: return 0x4C, true // Numpad Enter (kVK_ANSI_KeypadEnter)
		case 0x1D: return 0x3E, true // Right Control (kVK_RightControl)
		case 0x35: return 0x4B, true // Numpad / (kVK_ANSI_KeypadDivide)
		case 0x38: return 0x3D, true // Right Alt / Option (kVK_RightOption)
		case 0x47: return 0x73, true // Home (kVK_Home)
		case 0x48: return 0x7E, true // Up Arrow (kVK_UpArrow)
		case 0x49: return 0x74, true // Page Up (kVK_PageUp)
		case 0x4B: return 0x7B, true // Left Arrow (kVK_LeftArrow)
		case 0x4D: return 0x7C, true // Right Arrow (kVK_RightArrow)
		case 0x4F: return 0x77, true // End (kVK_End)
		case 0x50: return 0x7D, true // Down Arrow (kVK_DownArrow)
		case 0x51: return 0x79, true // Page Down (kVK_PageDown)
		case 0x52: return 0x72, true // Insert / Help (kVK_Help)
		case 0x53: return 0x75, true // Forward Delete (kVK_ForwardDelete)
		case 0x5B: return 0x37, true // Left Super / Command (kVK_Command)
		case 0x5C: return 0x36, true // Right Super / Command (kVK_RightCommand)
		}
		return 0, false
	}

	switch scancode {
	// Top row: Esc, 1..0, -, =, Backspace
	case 0x01: return 0x35, true // Escape
	case 0x02: return 0x12, true // 1
	case 0x03: return 0x13, true // 2
	case 0x04: return 0x14, true // 3
	case 0x05: return 0x15, true // 4
	case 0x06: return 0x17, true // 5
	case 0x07: return 0x16, true // 6
	case 0x08: return 0x1A, true // 7
	case 0x09: return 0x1C, true // 8
	case 0x0A: return 0x19, true // 9
	case 0x0B: return 0x1D, true // 0
	case 0x0C: return 0x1B, true // -
	case 0x0D: return 0x18, true // =
	case 0x0E: return 0x33, true // Backspace (kVK_Delete)

	// QWERTY row
	case 0x0F: return 0x30, true // Tab
	case 0x10: return 0x0C, true // Q
	case 0x11: return 0x0D, true // W
	case 0x12: return 0x0E, true // E
	case 0x13: return 0x0F, true // R
	case 0x14: return 0x11, true // T
	case 0x15: return 0x10, true // Y
	case 0x16: return 0x20, true // U
	case 0x17: return 0x22, true // I
	case 0x18: return 0x1F, true // O
	case 0x19: return 0x23, true // P
	case 0x1A: return 0x21, true // [
	case 0x1B: return 0x1E, true // ]
	case 0x1C: return 0x24, true // Return

	// ASDF row
	case 0x1D: return 0x3B, true // Left Control
	case 0x1E: return 0x00, true // A
	case 0x1F: return 0x01, true // S
	case 0x20: return 0x02, true // D
	case 0x21: return 0x03, true // F
	case 0x22: return 0x05, true // G
	case 0x23: return 0x04, true // H
	case 0x24: return 0x26, true // J
	case 0x25: return 0x28, true // K
	case 0x26: return 0x25, true // L
	case 0x27: return 0x29, true // ;
	case 0x28: return 0x27, true // '
	case 0x29: return 0x32, true // ` (Grave)

	// ZXCV row
	case 0x2A: return 0x38, true // Left Shift
	case 0x2B: return 0x2A, true // \ (Backslash)
	case 0x2C: return 0x06, true // Z
	case 0x2D: return 0x07, true // X
	case 0x2E: return 0x08, true // C
	case 0x2F: return 0x09, true // V
	case 0x30: return 0x0B, true // B
	case 0x31: return 0x2D, true // N
	case 0x32: return 0x2E, true // M
	case 0x33: return 0x2B, true // ,
	case 0x34: return 0x2F, true // .
	case 0x35: return 0x2C, true // /
	case 0x36: return 0x3C, true // Right Shift

	// Modifiers & Space
	case 0x37: return 0x43, true // Numpad *
	case 0x38: return 0x3A, true // Left Alt / Option
	case 0x39: return 0x31, true // Space
	case 0x3A: return 0x39, true // Caps Lock

	// Function keys F1..F12
	case 0x3B: return 0x7A, true // F1
	case 0x3C: return 0x78, true // F2
	case 0x3D: return 0x63, true // F3
	case 0x3E: return 0x76, true // F4
	case 0x3F: return 0x60, true // F5
	case 0x40: return 0x61, true // F6
	case 0x41: return 0x62, true // F7
	case 0x42: return 0x64, true // F8
	case 0x43: return 0x65, true // F9
	case 0x44: return 0x6D, true // F10
	case 0x56: return 0x0A, true // ISO Section
	case 0x57: return 0x67, true // F11
	case 0x58: return 0x6F, true // F12

	// Numpad
	case 0x47: return 0x59, true // KP 7
	case 0x48: return 0x5B, true // KP 8
	case 0x49: return 0x5C, true // KP 9
	case 0x4A: return 0x4E, true // KP -
	case 0x4B: return 0x56, true // KP 4
	case 0x4C: return 0x57, true // KP 5
	case 0x4D: return 0x58, true // KP 6
	case 0x4E: return 0x45, true // KP +
	case 0x4F: return 0x53, true // KP 1
	case 0x50: return 0x54, true // KP 2
	case 0x51: return 0x55, true // KP 3
	case 0x52: return 0x52, true // KP 0
	case 0x53: return 0x41, true // KP .
	}
	return 0, false
}
