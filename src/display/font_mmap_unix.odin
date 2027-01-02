#+build !windows
package display

import "core:c"
import "core:mem"
import "core:os"
import "core:slice"
import "core:strings"
import "core:sys/posix"

// Map a system TrueType/TTC font file read-only so its full multi-megabyte contents
// (e.g. macOS 7.5 MB SFNS.ttf) stay clean file-backed pages (0 bytes dirty heap) rather
// than pinning a large Malloc allocation in physical footprint.
@(private)
font_file_map :: proc(path: string, allocator: mem.Allocator) -> (data: []u8, is_mmap: bool, ok: bool) {
	cpath := strings.clone_to_cstring(path, context.temp_allocator)
	fd := posix.open(cpath, {})
	if fd >= 0 {
		defer posix.close(fd)
		st: posix.stat_t
		if posix.fstat(fd, &st) == .OK && st.st_size > 0 {
			size := int(st.st_size)
			ptr := posix.mmap(nil, c.size_t(size), {.READ}, {.PRIVATE}, fd, 0)
			if ptr != nil && ptr != posix.MAP_FAILED {
				return slice.from_ptr(cast(^u8)ptr, size), true, true
			}
		}
	}
	// Fallback to standard heap read if mmap is unavailable.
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
	if len(data) == 0 {
		return
	}
	if is_mmap {
		_ = posix.munmap(raw_data(data), c.size_t(len(data)))
	} else {
		delete(data, allocator)
	}
}
