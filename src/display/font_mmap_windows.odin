#+build windows
package display

import "core:mem"
import "core:os"

@(private)
font_file_map :: proc(path: string, allocator: mem.Allocator) -> (data: []u8, is_mmap: bool, ok: bool) {
	raw, err := os.read_entire_file(path, allocator)
	if err != nil || len(raw) == 0 {
		if raw != nil {
			delete(raw, allocator)
		}
		return nil, false, false
	}
	return raw, false, true
}

@(private)
font_file_unmap :: proc(data: []u8, is_mmap: bool, allocator: mem.Allocator) {
	_ = is_mmap
	if len(data) > 0 {
		delete(data, allocator)
	}
}
