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
