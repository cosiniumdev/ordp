#+build js
package cliprdr

import "../wire"

// Browser WASM stubs for rich clipboard media helpers (text + direct PNG work natively in WASM).

CF_DIB :: u32(8)

CF_LOCAL_PNG  :: u32(0xC001)
CF_LOCAL_FGDW :: u32(0xC002)

CB_STREAM_FILECLIP_ENABLED   :: u32(0x00000004)
CB_FILECLIP_NO_FILE_PATHS    :: u32(0x00000008)
CB_HUGE_FILE_SUPPORT_ENABLED :: u32(0x00000020)

FILECONTENTS_SIZE  :: u32(0x00000001)
FILECONTENTS_RANGE :: u32(0x00000002)

FILEDESCRIPTORW_SIZE  :: 592
CLIP_FILE_CHUNK_SIZE  :: u32(64 * 1024)
CLIP_MAX_REMOTE_FILES :: 256
CLIP_MAX_REMOTE_BYTES :: u64(256 * 1024 * 1024)
CLIP_MAX_LOCAL_FILES  :: 512

Clip_File_Entry :: struct {
	rel_win_path: string,
	host_path:    string,
	is_dir:       bool,
	size:         u64,
	mtime_ft:     u64,
}

@(private)
Clip_FS_File :: rawptr

@(private)
clip_fs_pid :: proc() -> int { return 0 }
@(private)
clip_fs_mkdir_all :: proc(path: string) {}
@(private)
clip_fs_remove_all :: proc(path: string) {}
@(private)
clip_fs_create :: proc(path: string) -> (Clip_FS_File, bool) { return nil, false }
@(private)
clip_fs_read_file_range :: proc(path: string, offset: i64, dst: []u8) -> (int, bool) { return 0, false }
@(private)
clip_fs_write_at :: proc(f: Clip_FS_File, data: []u8, offset: i64) {}
@(private)
clip_fs_close :: proc(f: ^Clip_FS_File) { f^ = nil }

dib_to_png :: proc(dib: []u8, allocator := context.allocator) -> ([]u8, bool) {
	return nil, false
}

png_to_dib :: proc(png_bytes: []u8, allocator := context.allocator) -> ([]u8, bool) {
	return nil, false
}

encode_file_group_descriptor_w :: proc(files: []Clip_File_Entry, allocator := context.allocator) -> []u8 {
	return nil
}

decode_file_group_descriptor_w :: proc(raw: []u8, allocator := context.allocator) -> ([dynamic]Clip_File_Entry, bool) {
	return make([dynamic]Clip_File_Entry, 0, 0, allocator), false
}

clip_join_staged_path :: proc(root, rel_win: string, allocator := context.allocator) -> string {
	return ""
}

clip_expand_local_paths :: proc(paths: []string, allocator := context.allocator) -> [dynamic]Clip_File_Entry {
	return make([dynamic]Clip_File_Entry, 0, 0, allocator)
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
	wire.write_u32_le(&b, 0)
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
