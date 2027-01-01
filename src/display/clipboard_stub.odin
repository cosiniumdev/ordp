#+build !darwin
package display

import "core:mem"

// Non-macOS fallback stubs for rich clipboard (text clipboard continues via SDL3).

display_get_clipboard_change_count :: proc() -> int {
	return 0
}

display_get_clipboard_files :: proc(allocator := context.temp_allocator) -> (paths: []string, ok: bool) {
	return nil, false
}

display_set_clipboard_files :: proc(paths: []string) {
}

display_get_clipboard_png :: proc(allocator := context.temp_allocator) -> (png: []u8, ok: bool) {
	return nil, false
}

display_set_clipboard_png :: proc(png_bytes: []u8) {
}

// On non-macOS platforms without pasteboard generation counters, clear SDL clipboard text
// ONLY if it still exactly matches the transferred text we injected.
display_clear_clipboard_if_unchanged :: proc(expected_change_count: int, expected_text: string = "") -> (cleared: bool, new_change_count: int) {
	_ = expected_change_count
	if len(expected_text) == 0 {
		return false, 0
	}
	if cur, ok := display_get_clipboard_text(context.temp_allocator); ok && cur == expected_text {
		display_set_clipboard_text("")
		return true, 0
	}
	return false, 0
}
