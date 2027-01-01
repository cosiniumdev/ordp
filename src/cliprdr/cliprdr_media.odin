#+build !js
package cliprdr

import "base:runtime"
import "core:c"
import "core:encoding/endian"
import "core:fmt"
import "core:os"
import "core:strings"
import "core:unicode/utf16"
import stbi "vendor:stb/image"
import "../wire"

// Rich clipboard codecs for MS-RDPECLIP:
// - Image conversion: Windows CF_DIB (24/32-bit BI_RGB / BI_BITFIELDS) <-> PNG
// - File transfer: FileGroupDescriptorW (FILEDESCRIPTORW) + CB_FILECONTENTS_REQUEST / RESPONSE

CF_DIB :: u32(8)

// Client-local registered format IDs used in outgoing CB_FORMAT_LIST (MS-RDPECLIP 2.2.3.1).
CF_LOCAL_PNG  :: u32(0xC001)
CF_LOCAL_FGDW :: u32(0xC002)

// Additional CLIPRDR_GENERAL_CAPABILITY.generalFlags (MS-RDPECLIP 2.2.2.1.1.1)
CB_STREAM_FILECLIP_ENABLED    :: u32(0x00000004)
CB_FILECLIP_NO_FILE_PATHS     :: u32(0x00000008)
CB_HUGE_FILE_SUPPORT_ENABLED  :: u32(0x00000020)

// CB_FILECONTENTS_REQUEST.dwFlags
FILECONTENTS_SIZE  :: u32(0x00000001)
FILECONTENTS_RANGE :: u32(0x00000002)

// FILEDESCRIPTORW.flags
FD_ATTRIBUTES :: u32(0x00000004)
FD_WRITESTIME :: u32(0x00000020)
FD_FILESIZE   :: u32(0x00000040)
FD_PROGRESSUI :: u32(0x00004000)

FILE_ATTR_DIRECTORY :: u32(0x00000010)
FILE_ATTR_ARCHIVE   :: u32(0x00000020)

FILEDESCRIPTORW_SIZE     :: 592
CLIP_FILE_CHUNK_SIZE     :: u32(64 * 1024)
CLIP_MAX_REMOTE_FILES    :: 256
CLIP_MAX_REMOTE_BYTES    :: u64(256 * 1024 * 1024) // 256 MiB safety cap for automatic staging
CLIP_MAX_LOCAL_FILES     :: 512

FILETIME_UNIX_OFFSET :: u64(116444736000000000)

Clip_File_Entry :: struct {
	rel_win_path: string, // Windows relative path using '\' (e.g. "report.pdf" or "dir\a.txt")
	host_path:    string, // Local POSIX path
	is_dir:       bool,
	size:         u64,
	mtime_ft:     u64,
}

@(private)
Clip_FS_File :: ^os.File

@(private)
clip_fs_pid :: proc() -> int {
	return os.get_pid()
}

@(private)
clip_fs_mkdir_all :: proc(path: string) {
	_ = os.make_directory_all(path)
}

@(private)
clip_fs_remove_all :: proc(path: string) {
	if len(path) > 0 {
		_ = os.remove_all(path)
	}
}

@(private)
clip_fs_create :: proc(path: string) -> (Clip_FS_File, bool) {
	f, err := os.create(path)
	return f, err == nil
}

@(private)
clip_fs_read_file_range :: proc(path: string, offset: i64, dst: []u8) -> (int, bool) {
	f, err := os.open(path, {.Read})
	if err != nil {
		return 0, false
	}
	defer _ = os.close(f)
	n, _ := os.read_at(f, dst, offset)
	return max(n, 0), true
}

@(private)
clip_fs_write_at :: proc(f: Clip_FS_File, data: []u8, offset: i64) {
	if f != nil {
		_, _ = os.write_at(f, data, offset)
	}
}

@(private)
clip_fs_close :: proc(f: ^Clip_FS_File) {
	if f^ != nil {
		_ = os.close(f^)
		f^ = nil
	}
}

// ============================================================================
// Image Conversion: CF_DIB <-> PNG
// ============================================================================

@(private)
stbi_png_write_cb :: proc "c" (ctx: rawptr, data: rawptr, size: c.int) {
	if ctx == nil || data == nil || size <= 0 {
		return
	}
	context = runtime.default_context()
	buf := cast(^[dynamic]u8)ctx
	src := ([^]u8)(data)[:int(size)]
	append(buf, ..src)
}

// Convert Windows CF_DIB (BITMAPINFOHEADER + 24/32-bit pixel data) to PNG bytes.
dib_to_png :: proc(dib: []u8, allocator := context.allocator) -> (png: []u8, ok: bool) {
	if len(dib) < 40 {
		return nil, false
	}
	hdr_size, _ := endian.get_u32(dib[0:4], .Little)
	w_i32, _ := endian.get_i32(dib[4:8], .Little)
	h_i32, _ := endian.get_i32(dib[8:12], .Little)
	bpp, _ := endian.get_u16(dib[14:16], .Little)
	comp, _ := endian.get_u32(dib[16:20], .Little)
	clr_used, _ := endian.get_u32(dib[32:36], .Little)

	if hdr_size < 40 || w_i32 <= 0 || h_i32 == 0 || w_i32 > 16384 {
		return nil, false
	}
	top_down := h_i32 < 0
	w := int(w_i32)
	h := int(-h_i32 if top_down else h_i32)
	if h > 16384 || (bpp != 24 && bpp != 32) {
		return nil, false
	}
	if comp != 0 && comp != 3 { // BI_RGB = 0, BI_BITFIELDS = 3
		return nil, false
	}

	pix_off := int(hdr_size)
	if comp == 3 && hdr_size == 40 {
		pix_off += 12 // 3 DWORD color masks follow a 40-byte BITMAPINFOHEADER for BI_BITFIELDS
	}
	if clr_used > 0 && bpp <= 8 {
		pix_off += int(clr_used) * 4
	}

	src_stride := ((w * int(bpp) + 31) / 32) * 4
	if pix_off + src_stride * h > len(dib) {
		return nil, false
	}

	rgba := make([]u8, w * h * 4, context.temp_allocator)
	for y in 0 ..< h {
		sy := y if top_down else (h - 1 - y)
		src_row := dib[pix_off + sy * src_stride:]
		dst_row := rgba[y * w * 4:]
		if bpp == 32 {
			for x in 0 ..< w {
				dst_row[x * 4 + 0] = src_row[x * 4 + 2] // R
				dst_row[x * 4 + 1] = src_row[x * 4 + 1] // G
				dst_row[x * 4 + 2] = src_row[x * 4 + 0] // B
				// Many Windows apps leave alpha=0 in 32-bit BI_RGB CF_DIB; force opaque 255 if all-zero below.
				dst_row[x * 4 + 3] = src_row[x * 4 + 3]
			}
		} else {
			for x in 0 ..< w {
				dst_row[x * 4 + 0] = src_row[x * 3 + 2] // R
				dst_row[x * 4 + 1] = src_row[x * 3 + 1] // G
				dst_row[x * 4 + 2] = src_row[x * 3 + 0] // B
				dst_row[x * 4 + 3] = 255
			}
		}
	}

	// If 32-bit DIB had all alpha bytes == 0 (standard GDI XRGB), set alpha = 255 so macOS doesn't see a blank image.
	if bpp == 32 {
		any_alpha := false
		for i := 3; i < len(rgba); i += 4 {
			if rgba[i] != 0 {
				any_alpha = true
				break
			}
		}
		if !any_alpha {
			for i := 3; i < len(rgba); i += 4 {
				rgba[i] = 255
			}
		}
	}

	out := make([dynamic]u8, 0, w * h, allocator)
	res := stbi.write_png_to_func(stbi_png_write_cb, &out, c.int(w), c.int(h), 4, raw_data(rgba), c.ptrdiff_t(w * 4))
	if res == 0 || len(out) == 0 {
		delete(out)
		return nil, false
	}
	return out[:], true
}

// Convert PNG bytes to Windows CF_DIB (40-byte BITMAPINFOHEADER + bottom-up 32-bit BGRA).
png_to_dib :: proc(png_bytes: []u8, allocator := context.allocator) -> (dib: []u8, ok: bool) {
	if len(png_bytes) == 0 {
		return nil, false
	}
	w_c, h_c, ch_c: c.int
	px := stbi.load_from_memory(raw_data(png_bytes), c.int(len(png_bytes)), &w_c, &h_c, &ch_c, 4)
	if px == nil || w_c <= 0 || h_c <= 0 {
		return nil, false
	}
	defer stbi.image_free(px)

	w, h := int(w_c), int(h_c)
	img_size := w * h * 4
	b := wire.write_buf_init(40 + img_size, allocator)
	wire.write_u32_le(&b, 40)             // biSize
	wire.write_u32_le(&b, u32(w))         // biWidth
	wire.write_u32_le(&b, u32(h))         // biHeight (positive = bottom-up)
	wire.write_u16_le(&b, 1)              // biPlanes
	wire.write_u16_le(&b, 32)             // biBitCount
	wire.write_u32_le(&b, 0)              // biCompression = BI_RGB
	wire.write_u32_le(&b, u32(img_size))  // biSizeImage
	wire.write_u32_le(&b, 3780)           // biXPelsPerMeter (~96 DPI)
	wire.write_u32_le(&b, 3780)           // biYPelsPerMeter
	wire.write_u32_le(&b, 0)              // biClrUsed
	wire.write_u32_le(&b, 0)              // biClrImportant

	row_buf := make([]u8, w * 4, context.temp_allocator)
	for y := h - 1; y >= 0; y -= 1 {
		src_off := y * w * 4
		for x in 0 ..< w {
			s := src_off + x * 4
			row_buf[x * 4 + 0] = px[s + 2] // B
			row_buf[x * 4 + 1] = px[s + 1] // G
			row_buf[x * 4 + 2] = px[s + 0] // R
			row_buf[x * 4 + 3] = px[s + 3] // A
		}
		wire.write_bytes(&b, row_buf)
	}
	return b.data[:], true
}

// ============================================================================
// FileGroupDescriptorW & CB_FILECONTENTS_REQUEST / RESPONSE
// ============================================================================

// Encode FileGroupDescriptorW from a list of local files/directories.
encode_file_group_descriptor_w :: proc(files: []Clip_File_Entry, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(4 + len(files) * FILEDESCRIPTORW_SIZE, allocator)
	wire.write_u32_le(&b, u32(len(files)))
	for f in files {
		flags := FD_ATTRIBUTES | FD_WRITESTIME | FD_FILESIZE | FD_PROGRESSUI
		attrs := FILE_ATTR_DIRECTORY if f.is_dir else FILE_ATTR_ARCHIVE
		wire.write_u32_le(&b, flags)
		wire.write_zeros(&b, 32) // reserved1 (CLSID + SIZEL + POINTL)
		wire.write_u32_le(&b, attrs)
		wire.write_zeros(&b, 16) // reserved2 (CreationTime + LastAccessTime)
		wire.write_u64_le(&b, f.mtime_ft if f.mtime_ft > 0 else FILETIME_UNIX_OFFSET)
		wire.write_u32_le(&b, u32(f.size >> 32))
		wire.write_u32_le(&b, u32(f.size & 0xFFFFFFFF))

		// cFileName: 260 UTF-16LE code units (520 bytes), NUL-terminated
		name_u16 := make([]u16, 260, context.temp_allocator)
		n := utf16.encode_string(name_u16[:259], f.rel_win_path)
		name_u16[n] = 0
		for u in name_u16 {
			wire.write_u16_le(&b, u)
		}
	}
	return b.data[:]
}

// Decode FileGroupDescriptorW from server CB_FORMAT_DATA_RESPONSE payload.
decode_file_group_descriptor_w :: proc(raw: []u8, allocator := context.allocator) -> (entries: [dynamic]Clip_File_Entry, ok: bool) {
	entries = make([dynamic]Clip_File_Entry, 0, 8, allocator)
	if len(raw) < 4 {
		return entries, false
	}
	c := wire.read_cursor_init(raw)
	count, e0 := wire.read_u32_le(&c)
	if e0 != .None || count == 0 {
		return entries, false
	}
	n_items := min(int(count), CLIP_MAX_REMOTE_FILES)
	for _ in 0 ..< n_items {
		if wire.remaining(&c) < FILEDESCRIPTORW_SIZE {
			break
		}
		flags, _ := wire.read_u32_le(&c)
		_ = wire.skip(&c, 32) // reserved1
		attrs, _ := wire.read_u32_le(&c)
		_ = wire.skip(&c, 16) // reserved2
		mtime, _ := wire.read_u64_le(&c)
		sz_hi, _ := wire.read_u32_le(&c)
		sz_lo, _ := wire.read_u32_le(&c)
		name_raw, _ := wire.read_slice(&c, 520)

		rel_path := windows_unicode_to_utf8(name_raw, context.temp_allocator)
		if len(rel_path) == 0 {
			continue
		}
		// Reject path traversal segments ("..")
		if !clip_is_safe_rel_path(rel_path) {
			continue
		}
		is_dir := (flags & FD_ATTRIBUTES) != 0 && (attrs & FILE_ATTR_DIRECTORY) != 0
		sz := (u64(sz_hi) << 32) | u64(sz_lo)
		append(&entries, Clip_File_Entry{
			rel_win_path = strings.clone(rel_path, allocator),
			is_dir       = is_dir,
			size         = sz,
			mtime_ft     = mtime,
		})
	}
	return entries, len(entries) > 0
}

@(private)
clip_is_safe_rel_path :: proc(rel: string) -> bool {
	i := 0
	for i < len(rel) {
		for i < len(rel) && (rel[i] == '\\' || rel[i] == '/') {
			i += 1
		}
		start := i
		for i < len(rel) && rel[i] != '\\' && rel[i] != '/' {
			if rel[i] == 0 {
				return false
			}
			i += 1
		}
		seg := rel[start:i]
		if seg == ".." {
			return false
		}
	}
	return true
}

// Convert a sanitized Windows relative path ("dir\file.txt") into a POSIX path under `root`.
clip_join_staged_path :: proc(root, rel_win: string, allocator := context.allocator) -> string {
	sb := strings.builder_make_len_cap(0, len(root) + len(rel_win) + 2, allocator)
	strings.write_string(&sb, strings.trim_right(root, "/"))
	i := 0
	for i < len(rel_win) {
		for i < len(rel_win) && (rel_win[i] == '\\' || rel_win[i] == '/') {
			i += 1
		}
		start := i
		for i < len(rel_win) && rel_win[i] != '\\' && rel_win[i] != '/' {
			i += 1
		}
		seg := rel_win[start:i]
		if len(seg) > 0 && seg != "." && seg != ".." {
			strings.write_byte(&sb, '/')
			strings.write_string(&sb, seg)
		}
	}
	return strings.to_string(sb)
}

// Expand a list of local host file/folder paths into flat Clip_File_Entry items for Windows paste.
clip_expand_local_paths :: proc(paths: []string, allocator := context.allocator) -> [dynamic]Clip_File_Entry {
	out := make([dynamic]Clip_File_Entry, 0, len(paths), allocator)
	add_recursive :: proc(out: ^[dynamic]Clip_File_Entry, host_path, rel_win: string, allocator: runtime.Allocator) {
		if len(out^) >= CLIP_MAX_LOCAL_FILES {
			return
		}
		fi, err := os.stat(host_path, context.temp_allocator)
		if err != nil {
			return
		}
		is_dir := fi.type == .Directory
		mt := u64(fi.modification_time._nsec / 100) + FILETIME_UNIX_OFFSET if fi.modification_time._nsec > 0 else FILETIME_UNIX_OFFSET
		append(out, Clip_File_Entry{
			rel_win_path = strings.clone(rel_win, allocator),
			host_path    = strings.clone(host_path, allocator),
			is_dir       = is_dir,
			size         = 0 if is_dir else u64(max(fi.size, 0)),
			mtime_ft     = mt,
		})
		if is_dir {
			df, derr := os.open(host_path, {.Read})
			if derr == nil {
				defer _ = os.close(df)
				children, rerr := os.read_dir(df, -1, context.temp_allocator)
				if rerr == nil {
					for ch in children {
						if len(out^) >= CLIP_MAX_LOCAL_FILES {
							break
						}
						child_rel := fmt.tprintf("%s\\%s", rel_win, ch.name)
						add_recursive(out, ch.fullpath, child_rel, allocator)
					}
				}
			}
		}
	}

	for raw in paths {
		clean := strings.trim_right(strings.trim_space(raw), "/")
		if len(clean) == 0 {
			continue
		}
		base := clean
		if idx := strings.last_index_byte(clean, '/'); idx >= 0 && idx + 1 < len(clean) {
			base = clean[idx + 1:]
		}
		add_recursive(&out, clean, base, allocator)
	}
	return out
}

encode_filecontents_request :: proc(
	stream_id, lindex, dw_flags: u32,
	offset: u64,
	cb_requested: u32,
	allocator := context.allocator,
) -> []u8 {
	b := wire.write_buf_init(36, allocator)
	write_header(&b, CB_FILECONTENTS_REQUEST, 0, 28)
	wire.write_u32_le(&b, stream_id)
	wire.write_u32_le(&b, lindex)
	wire.write_u32_le(&b, dw_flags)
	wire.write_u32_le(&b, u32(offset & 0xFFFFFFFF))
	wire.write_u32_le(&b, u32(offset >> 32))
	wire.write_u32_le(&b, cb_requested)
	wire.write_u32_le(&b, 0) // clipDataId (0 when locking not used)
	return b.data[:]
}

encode_filecontents_response_size :: proc(stream_id: u32, file_size: u64, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(20, allocator)
	write_header(&b, CB_FILECONTENTS_RESPONSE, CB_RESPONSE_OK, 12)
	wire.write_u32_le(&b, stream_id)
	wire.write_u64_le(&b, file_size)
	return b.data[:]
}

encode_filecontents_response_data :: proc(stream_id: u32, data: []u8, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(12 + len(data), allocator)
	write_header(&b, CB_FILECONTENTS_RESPONSE, CB_RESPONSE_OK, u32(4 + len(data)))
	wire.write_u32_le(&b, stream_id)
	if len(data) > 0 {
		wire.write_bytes(&b, data)
	}
	return b.data[:]
}

encode_filecontents_response_fail :: proc(stream_id: u32, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(12, allocator)
	write_header(&b, CB_FILECONTENTS_RESPONSE, CB_RESPONSE_FAIL, 4)
	wire.write_u32_le(&b, stream_id)
	return b.data[:]
}
