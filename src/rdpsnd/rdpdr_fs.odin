#+build !js
package rdpsnd

import "core:os"
import "core:strings"
import "core:time"
import "../wire"

// MS-RDPEFS ("rdpdr") Filesystem Drive Redirection (RDPDR_DTYP_FILESYSTEM).
// Handles Windows Explorer file/folder browsing, reading, writing, creating, deleting, and renaming
// with strict path sandboxing to each shared root directory.

RDPDR_DTYP_FILESYSTEM :: u32(0x00000008)
RDPDR_CAP_DRIVE_TYPE  :: u16(0x0004)
RDPDR_CAP_DRIVE_VER2  :: u32(0x00000002)

PAKID_CORE_DEVICE_IOREQUEST    :: u16(0x4952)
PAKID_CORE_DEVICE_IOCOMPLETION :: u16(0x4943)

// IRP Major Functions (MS-RDPEFS 2.2.1.4)
IRP_MJ_CREATE                   :: u32(0x00000000)
IRP_MJ_CLOSE                    :: u32(0x00000002)
IRP_MJ_READ                     :: u32(0x00000003)
IRP_MJ_WRITE                    :: u32(0x00000004)
IRP_MJ_QUERY_INFORMATION        :: u32(0x00000005)
IRP_MJ_SET_INFORMATION          :: u32(0x00000006)
IRP_MJ_QUERY_VOLUME_INFORMATION :: u32(0x0000000A)
IRP_MJ_DIRECTORY_CONTROL        :: u32(0x0000000C)
IRP_MJ_DEVICE_CONTROL           :: u32(0x0000000E)
IRP_MJ_LOCK_CONTROL             :: u32(0x00000011)

// IRP_MJ_DIRECTORY_CONTROL Minor Functions
IRP_MN_QUERY_DIRECTORY         :: u32(0x00000001)
IRP_MN_NOTIFY_CHANGE_DIRECTORY :: u32(0x00000002)

// NTSTATUS codes
STATUS_SUCCESS                  :: u32(0x00000000)
STATUS_NO_MORE_FILES            :: u32(0x80000006)
STATUS_UNSUCCESSFUL             :: u32(0xC0000001)
STATUS_INVALID_PARAMETER        :: u32(0xC000000D)
STATUS_NO_SUCH_FILE             :: u32(0xC000000F)
STATUS_ACCESS_DENIED            :: u32(0xC0000022)
STATUS_OBJECT_NAME_NOT_FOUND    :: u32(0xC0000034)
STATUS_OBJECT_NAME_COLLISION    :: u32(0xC0000035)
STATUS_NOT_A_DIRECTORY          :: u32(0xC0000103)
STATUS_FILE_IS_A_DIRECTORY      :: u32(0xC00000BA)
STATUS_NOT_SUPPORTED            :: u32(0xC00000BB)
STATUS_DIRECTORY_NOT_EMPTY      :: u32(0xC0000101)

// CreateDisposition values
FILE_SUPERSEDE    :: u32(0)
FILE_OPEN         :: u32(1)
FILE_CREATE       :: u32(2)
FILE_OPEN_IF      :: u32(3)
FILE_OVERWRITE    :: u32(4)
FILE_OVERWRITE_IF :: u32(5)

// CreateOptions flags
FILE_DIRECTORY_FILE     :: u32(0x00000001)
FILE_NON_DIRECTORY_FILE :: u32(0x00000040)
FILE_DELETE_ON_CLOSE    :: u32(0x00001000)

// Create completion Information values
FILE_SUPERSEDED  :: u8(0)
FILE_OPENED      :: u8(1)
FILE_CREATED     :: u8(2)
FILE_OVERWRITTEN :: u8(3)

// Windows File Attributes
FILE_ATTRIBUTE_DIRECTORY :: u32(0x00000010)
FILE_ATTRIBUTE_ARCHIVE   :: u32(0x00000020)
FILE_ATTRIBUTE_NORMAL    :: u32(0x00000080)

// File Information Classes (MS-FSCC 2.4)
FileDirectoryInformation     :: u32(1)
FileFullDirectoryInformation :: u32(2)
FileBothDirectoryInformation :: u32(3)
FileBasicInformation         :: u32(4)
FileStandardInformation      :: u32(5)
FileRenameInformation        :: u32(10)
FileNamesInformation         :: u32(12)
FileDispositionInformation   :: u32(13)
FileAllocationInformation    :: u32(19)
FileEndOfFileInformation     :: u32(20)
FileAttributeTagInformation  :: u32(35)

// Volume Information Classes (MS-FSCC 2.5)
FileFsVolumeInformation    :: u32(1)
FileFsSizeInformation      :: u32(3)
FileFsDeviceInformation    :: u32(4)
FileFsAttributeInformation :: u32(5)
FileFsFullSizeInformation  :: u32(7)

FILETIME_UNIX_EPOCH_OFFSET :: u64(116444736000000000)

Rdpdr_Drive :: struct {
	device_id: u32,
	name:      string,
	root_path: string,
}

Rdpdr_Dir_Entry :: struct {
	name:      string,
	full_path: string,
}

Rdpdr_Open_File :: struct {
	device_id:       u32,
	host_path:       string,
	is_dir:          bool,
	file:            ^os.File,
	delete_on_close: bool,
	dir_entries:     [dynamic]Rdpdr_Dir_Entry,
	dir_cursor:      int,
}

@(private)
rdpdr_open_file_destroy :: proc(of: ^Rdpdr_Open_File) {
	if of.file != nil {
		_ = os.close(of.file)
		of.file = nil
	}
	for e in of.dir_entries {
		delete(e.name)
		delete(e.full_path)
	}
	delete(of.dir_entries)
	delete(of.host_path)
	of^ = {}
}

@(private)
rdpdr_time_to_filetime :: proc(t: time.Time) -> u64 {
	if t._nsec <= 0 {
		return FILETIME_UNIX_EPOCH_OFFSET
	}
	return u64(t._nsec / 100) + FILETIME_UNIX_EPOCH_OFFSET
}

@(private)
rdpdr_file_attrs :: proc(fi: os.File_Info) -> u32 {
	if fi.type == .Directory {
		return FILE_ATTRIBUTE_DIRECTORY
	}
	return FILE_ATTRIBUTE_ARCHIVE
}

// Decode a UTF-16LE byte slice (stopping at first null terminator) to UTF-8.
@(private)
rdpdr_decode_utf16le :: proc(raw: []u8, allocator := context.temp_allocator) -> string {
	sb := strings.builder_make_len_cap(0, len(raw) / 2, allocator)
	for i := 0; i + 1 < len(raw); i += 2 {
		cp := u16(raw[i]) | (u16(raw[i + 1]) << 8)
		if cp == 0 {
			break
		}
		if cp >= 0xD800 && cp <= 0xDBFF && i + 3 < len(raw) {
			lo := u16(raw[i + 2]) | (u16(raw[i + 3]) << 8)
			if lo >= 0xDC00 && lo <= 0xDFFF {
				full := rune(0x10000 + ((u32(cp - 0xD800) << 10) | u32(lo - 0xDC00)))
				strings.write_rune(&sb, full)
				i += 2
				continue
			}
		}
		strings.write_rune(&sb, rune(cp))
	}
	return strings.to_string(sb)
}

// Strictly sandbox a Windows relative path (e.g. "\sub\file.txt") inside drive.root_path.
// Rejects any ".." segment or null byte so remote sessions cannot escape the shared root.
@(private)
rdpdr_resolve_path :: proc(root_path, win_rel: string, allocator := context.temp_allocator) -> (full: string, ok: bool) {
	if len(root_path) == 0 {
		return "", false
	}
	base := strings.trim_right(root_path, "/")
	if len(base) == 0 {
		base = "/"
	}
	sb := strings.builder_make_len_cap(0, len(base) + len(win_rel) + 2, allocator)
	strings.write_string(&sb, base)

	// Normalize separators and validate every path segment.
	i := 0
	for i < len(win_rel) {
		for i < len(win_rel) && (win_rel[i] == '\\' || win_rel[i] == '/') {
			i += 1
		}
		if i >= len(win_rel) {
			break
		}
		start := i
		for i < len(win_rel) && win_rel[i] != '\\' && win_rel[i] != '/' {
			if win_rel[i] == 0 {
				return "", false
			}
			i += 1
		}
		seg := win_rel[start:i]
		if len(seg) == 0 || seg == "." {
			continue
		}
		if seg == ".." {
			return "", false
		}
		if base != "/" {
			strings.write_byte(&sb, '/')
		} else if strings.builder_len(sb) > 1 {
			strings.write_byte(&sb, '/')
		}
		strings.write_string(&sb, seg)
	}
	return strings.to_string(sb), true
}

// Case-insensitive Windows wildcard matcher (* and ?). Treats "*.*" as "*".
@(private)
rdpdr_glob_match :: proc(pattern_raw, name_raw: string) -> bool {
	if len(pattern_raw) == 0 || pattern_raw == "*" || pattern_raw == "*.*" {
		return true
	}
	pat := strings.to_lower(pattern_raw, context.temp_allocator)
	str := strings.to_lower(name_raw, context.temp_allocator)

	pi, si := 0, 0
	star_pi, star_si := -1, 0
	for si < len(str) {
		if pi < len(pat) && (pat[pi] == '?' || pat[pi] == str[si]) {
			pi += 1
			si += 1
		} else if pi < len(pat) && pat[pi] == '*' {
			star_pi = pi
			star_si = si
			pi += 1
		} else if star_pi != -1 {
			pi = star_pi + 1
			star_si += 1
			si = star_si
		} else {
			return false
		}
	}
	for pi < len(pat) && pat[pi] == '*' {
		pi += 1
	}
	return pi == len(pat)
}

@(private)
rdpdr_find_drive :: proc(st: ^Rdpdr_Stub, device_id: u32) -> (d: Rdpdr_Drive, ok: bool) {
	for drv in st.drives {
		if drv.device_id == device_id {
			return drv, true
		}
	}
	return d, false
}

@(private)
rdpdr_encode_io_completion :: proc(
	device_id, completion_id, io_status: u32,
	body: []u8,
	allocator := context.temp_allocator,
) -> []u8 {
	b := wire.write_buf_init(16 + len(body), allocator)
	rdpdr_write_header(&b, PAKID_CORE_DEVICE_IOCOMPLETION)
	wire.write_u32_le(&b, device_id)
	wire.write_u32_le(&b, completion_id)
	wire.write_u32_le(&b, io_status)
	if len(body) > 0 {
		wire.write_bytes(&b, body)
	}
	return b.data[:]
}

@(private)
rdpdr_handle_io_request :: proc(
	st: ^Rdpdr_Stub,
	c: ^wire.Read_Cursor,
	allocator := context.temp_allocator,
) -> []u8 {
	dev_id, e0 := wire.read_u32_le(c)
	file_id, e1 := wire.read_u32_le(c)
	comp_id, e2 := wire.read_u32_le(c)
	major, e3 := wire.read_u32_le(c)
	minor, e4 := wire.read_u32_le(c)
	if e0 != .None || e1 != .None || e2 != .None || e3 != .None || e4 != .None {
		return nil
	}

	drv, drv_ok := rdpdr_find_drive(st, dev_id)
	if !drv_ok {
		pad: [5]u8
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_NO_SUCH_FILE, pad[:], allocator)
	}

	resp: []u8
	switch major {
	case IRP_MJ_CREATE:
		resp = rdpdr_fs_create(st, drv, comp_id, c, allocator)
	case IRP_MJ_CLOSE:
		resp = rdpdr_fs_close(st, dev_id, file_id, comp_id, allocator)
	case IRP_MJ_READ:
		resp = rdpdr_fs_read(st, dev_id, file_id, comp_id, c, allocator)
	case IRP_MJ_WRITE:
		resp = rdpdr_fs_write(st, dev_id, file_id, comp_id, c, allocator)
	case IRP_MJ_QUERY_INFORMATION:
		resp = rdpdr_fs_query_info(st, dev_id, file_id, comp_id, c, allocator)
	case IRP_MJ_SET_INFORMATION:
		resp = rdpdr_fs_set_info(st, drv, file_id, comp_id, c, allocator)
	case IRP_MJ_QUERY_VOLUME_INFORMATION:
		resp = rdpdr_fs_query_volume_info(st, drv, comp_id, c, allocator)
	case IRP_MJ_DIRECTORY_CONTROL:
		if minor == IRP_MN_QUERY_DIRECTORY {
			resp = rdpdr_fs_query_dir(st, dev_id, file_id, comp_id, c, allocator)
		} else {
			pad: [5]u8
			resp = rdpdr_encode_io_completion(dev_id, comp_id, STATUS_NOT_SUPPORTED, pad[:], allocator)
		}
	case IRP_MJ_DEVICE_CONTROL:
		pad: [4]u8
		resp = rdpdr_encode_io_completion(dev_id, comp_id, STATUS_NOT_SUPPORTED, pad[:], allocator)
	case IRP_MJ_LOCK_CONTROL:
		pad: [5]u8
		resp = rdpdr_encode_io_completion(dev_id, comp_id, STATUS_SUCCESS, pad[:], allocator)
	case:
		pad: [5]u8
		resp = rdpdr_encode_io_completion(dev_id, comp_id, STATUS_NOT_SUPPORTED, pad[:], allocator)
	}
	return resp
}

@(private)
rdpdr_fs_create :: proc(
	st: ^Rdpdr_Stub,
	drv: Rdpdr_Drive,
	comp_id: u32,
	c: ^wire.Read_Cursor,
	allocator := context.temp_allocator,
) -> []u8 {
	err_pad5: [5]u8
	desired_access, e0 := wire.read_u32_le(c)
	_, e1 := wire.read_u64_le(c) // AllocationSize
	_, e2 := wire.read_u32_le(c) // FileAttributes
	_, e3 := wire.read_u32_le(c) // SharedAccess
	disposition, e4 := wire.read_u32_le(c)
	create_opts, e5 := wire.read_u32_le(c)
	path_len, e6 := wire.read_u32_le(c)
	if e0 != .None || e1 != .None || e2 != .None || e3 != .None || e4 != .None || e5 != .None || e6 != .None {
		return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_INVALID_PARAMETER, err_pad5[:], allocator)
	}
	path_raw, e7 := wire.read_slice(c, int(path_len))
	if e7 != .None {
		return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_INVALID_PARAMETER, err_pad5[:], allocator)
	}

	rel_utf8 := rdpdr_decode_utf16le(path_raw, context.temp_allocator)
	host_path, path_ok := rdpdr_resolve_path(drv.root_path, rel_utf8, context.temp_allocator)
	if !path_ok {
		return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_ACCESS_DENIED, err_pad5[:], allocator)
	}

	fi, stat_err := os.stat(host_path, context.temp_allocator)
	exists := stat_err == nil
	is_dir_existing := exists && fi.type == .Directory
	want_dir := (create_opts & FILE_DIRECTORY_FILE) != 0
	want_non_dir := (create_opts & FILE_NON_DIRECTORY_FILE) != 0

	if exists && want_dir && !is_dir_existing {
		return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_NOT_A_DIRECTORY, err_pad5[:], allocator)
	}
	if exists && want_non_dir && is_dir_existing {
		return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_FILE_IS_A_DIRECTORY, err_pad5[:], allocator)
	}

	info_val: u8 = FILE_OPENED
	opened_dir := is_dir_existing
	opened_file: ^os.File = nil

	if want_dir || is_dir_existing {
		opened_dir = true
		switch disposition {
		case FILE_OPEN:
			if !exists {
				return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_OBJECT_NAME_NOT_FOUND, err_pad5[:], allocator)
			}
			info_val = FILE_OPENED
		case FILE_CREATE:
			if exists {
				return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_OBJECT_NAME_COLLISION, err_pad5[:], allocator)
			}
			if os.make_directory(host_path) != nil {
				return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_ACCESS_DENIED, err_pad5[:], allocator)
			}
			info_val = FILE_CREATED
		case FILE_OPEN_IF:
			if !exists {
				if os.make_directory(host_path) != nil {
					return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_ACCESS_DENIED, err_pad5[:], allocator)
				}
				info_val = FILE_CREATED
			} else {
				info_val = FILE_OPENED
			}
		case:
			if !exists {
				return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_OBJECT_NAME_NOT_FOUND, err_pad5[:], allocator)
			}
		}
	} else {
		// Regular file
		need_write := (desired_access & 0x40120116) != 0 || // GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE
			disposition == FILE_CREATE || disposition == FILE_SUPERSEDE ||
			disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF || disposition == FILE_OPEN_IF
		flags: os.File_Flags = {.Read, .Write} if need_write else {.Read}

		switch disposition {
		case FILE_OPEN:
			if !exists {
				return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_OBJECT_NAME_NOT_FOUND, err_pad5[:], allocator)
			}
			info_val = FILE_OPENED
		case FILE_CREATE:
			if exists {
				return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_OBJECT_NAME_COLLISION, err_pad5[:], allocator)
			}
			flags += {.Create, .Excl}
			info_val = FILE_CREATED
		case FILE_OPEN_IF:
			flags += {.Create}
			info_val = FILE_OPENED if exists else FILE_CREATED
		case FILE_OVERWRITE:
			if !exists {
				return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_OBJECT_NAME_NOT_FOUND, err_pad5[:], allocator)
			}
			flags += {.Trunc}
			info_val = FILE_OVERWRITTEN
		case FILE_OVERWRITE_IF, FILE_SUPERSEDE:
			flags += {.Create, .Trunc}
			info_val = (FILE_SUPERSEDED if disposition == FILE_SUPERSEDE else FILE_OVERWRITTEN) if exists else FILE_CREATED
		}

		f, ferr := os.open(host_path, flags, os.Permissions_Default_File)
		if ferr != nil && need_write && disposition == FILE_OPEN {
			// Fallback to read-only if file is read-only on host and caller just opened it.
			f, ferr = os.open(host_path, {.Read})
		}
		if ferr != nil {
			status := STATUS_OBJECT_NAME_NOT_FOUND if !exists else STATUS_ACCESS_DENIED
			return rdpdr_encode_io_completion(drv.device_id, comp_id, status, err_pad5[:], allocator)
		}
		opened_file = f
	}

	st.next_file_id += 1
	fid := st.next_file_id
	st.open_files[fid] = Rdpdr_Open_File {
		device_id       = drv.device_id,
		host_path       = strings.clone(host_path),
		is_dir          = opened_dir,
		file            = opened_file,
		delete_on_close = (create_opts & FILE_DELETE_ON_CLOSE) != 0,
	}

	body := wire.write_buf_init(5, context.temp_allocator)
	wire.write_u32_le(&body, fid)
	wire.write_u8(&body, info_val)
	return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_SUCCESS, wire.write_buf_bytes(&body), allocator)
}

@(private)
rdpdr_fs_close :: proc(
	st: ^Rdpdr_Stub,
	dev_id, file_id, comp_id: u32,
	allocator := context.temp_allocator,
) -> []u8 {
	if of, ok := &st.open_files[file_id]; ok {
		del_path := ""
		if of.delete_on_close && len(of.host_path) > 0 {
			del_path = strings.clone(of.host_path, context.temp_allocator)
		}
		rdpdr_open_file_destroy(of)
		delete_key(&st.open_files, file_id)
		if len(del_path) > 0 {
			_ = os.remove(del_path)
		}
	}
	pad: [5]u8
	return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_SUCCESS, pad[:], allocator)
}

@(private)
rdpdr_fs_read :: proc(
	st: ^Rdpdr_Stub,
	dev_id, file_id, comp_id: u32,
	c: ^wire.Read_Cursor,
	allocator := context.temp_allocator,
) -> []u8 {
	req_len, e0 := wire.read_u32_le(c)
	offset, e1 := wire.read_u64_le(c)
	if e0 != .None || e1 != .None {
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_INVALID_PARAMETER, nil, allocator)
	}
	of, ok := &st.open_files[file_id]
	if !ok || of.file == nil {
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_INVALID_PARAMETER, nil, allocator)
	}
	read_len := min(int(req_len), 256 * 1024)
	buf := make([]u8, read_len, context.temp_allocator)
	n, rerr := os.read_at(of.file, buf, i64(offset))
	if rerr != nil && n <= 0 {
		// EOF returns 0 bytes with STATUS_SUCCESS in MS-RDPEFS.
		n = 0
	}
	body := wire.write_buf_init(4 + n, context.temp_allocator)
	wire.write_u32_le(&body, u32(n))
	if n > 0 {
		wire.write_bytes(&body, buf[:n])
	}
	return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_SUCCESS, wire.write_buf_bytes(&body), allocator)
}

@(private)
rdpdr_fs_write :: proc(
	st: ^Rdpdr_Stub,
	dev_id, file_id, comp_id: u32,
	c: ^wire.Read_Cursor,
	allocator := context.temp_allocator,
) -> []u8 {
	req_len, e0 := wire.read_u32_le(c)
	offset, e1 := wire.read_u64_le(c)
	e2 := wire.skip(c, 20) // Padding
	if e0 != .None || e1 != .None || e2 != .None {
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_INVALID_PARAMETER, nil, allocator)
	}
	data, e3 := wire.read_slice(c, int(req_len))
	if e3 != .None {
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_INVALID_PARAMETER, nil, allocator)
	}
	of, ok := &st.open_files[file_id]
	if !ok || of.file == nil {
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_INVALID_PARAMETER, nil, allocator)
	}
	n, werr := os.write_at(of.file, data, i64(offset))
	if werr != nil && n <= 0 {
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_ACCESS_DENIED, nil, allocator)
	}
	body := wire.write_buf_init(5, context.temp_allocator)
	wire.write_u32_le(&body, u32(n))
	wire.write_u8(&body, 0)
	return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_SUCCESS, wire.write_buf_bytes(&body), allocator)
}

@(private)
rdpdr_fs_query_info :: proc(
	st: ^Rdpdr_Stub,
	dev_id, file_id, comp_id: u32,
	c: ^wire.Read_Cursor,
	allocator := context.temp_allocator,
) -> []u8 {
	err_pad: [5]u8
	info_class, e0 := wire.read_u32_le(c)
	if e0 != .None {
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_INVALID_PARAMETER, err_pad[:], allocator)
	}
	of, ok := &st.open_files[file_id]
	if !ok {
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_INVALID_PARAMETER, err_pad[:], allocator)
	}
	fi, serr := os.stat(of.host_path, context.temp_allocator)
	if serr != nil {
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_OBJECT_NAME_NOT_FOUND, err_pad[:], allocator)
	}

	payload := wire.write_buf_init(64, context.temp_allocator)
	switch info_class {
	case FileBasicInformation:
		ct := rdpdr_time_to_filetime(fi.creation_time)
		at := rdpdr_time_to_filetime(fi.access_time)
		mt := rdpdr_time_to_filetime(fi.modification_time)
		wire.write_u64_le(&payload, ct)
		wire.write_u64_le(&payload, at)
		wire.write_u64_le(&payload, mt)
		wire.write_u64_le(&payload, mt)
		wire.write_u32_le(&payload, rdpdr_file_attrs(fi))

	case FileStandardInformation:
		sz := u64(max(fi.size, 0)) if fi.type != .Directory else 0
		alloc_sz := (sz + 4095) & ~u64(4095)
		wire.write_u64_le(&payload, alloc_sz)
		wire.write_u64_le(&payload, sz)
		wire.write_u32_le(&payload, 1) // NumberOfLinks
		wire.write_u8(&payload, 1 if of.delete_on_close else 0)
		wire.write_u8(&payload, 1 if fi.type == .Directory else 0)

	case FileAttributeTagInformation:
		wire.write_u32_le(&payload, rdpdr_file_attrs(fi))
		wire.write_u32_le(&payload, 0) // ReparseTag

	case:
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_NOT_SUPPORTED, err_pad[:], allocator)
	}

	pbytes := wire.write_buf_bytes(&payload)
	body := wire.write_buf_init(4 + len(pbytes), context.temp_allocator)
	wire.write_u32_le(&body, u32(len(pbytes)))
	wire.write_bytes(&body, pbytes)
	return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_SUCCESS, wire.write_buf_bytes(&body), allocator)
}

@(private)
rdpdr_fs_set_info :: proc(
	st: ^Rdpdr_Stub,
	drv: Rdpdr_Drive,
	file_id, comp_id: u32,
	c: ^wire.Read_Cursor,
	allocator := context.temp_allocator,
) -> []u8 {
	info_class, e0 := wire.read_u32_le(c)
	buf_len, e1 := wire.read_u32_le(c)
	e2 := wire.skip(c, 24) // Padding
	if e0 != .None || e1 != .None || e2 != .None {
		return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_INVALID_PARAMETER, nil, allocator)
	}
	set_buf, e3 := wire.read_slice(c, int(buf_len))
	if e3 != .None {
		return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_INVALID_PARAMETER, nil, allocator)
	}
	of, ok := &st.open_files[file_id]
	if !ok {
		return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_INVALID_PARAMETER, nil, allocator)
	}

	status := STATUS_SUCCESS
	switch info_class {
	case FileBasicInformation:
		// Accept timestamp/attribute updates silently.

	case FileDispositionInformation:
		if len(set_buf) == 0 || set_buf[0] != 0 {
			of.delete_on_close = true
		} else {
			of.delete_on_close = false
		}

	case FileEndOfFileInformation, FileAllocationInformation:
		if len(set_buf) >= 8 && of.file != nil {
			sc := wire.read_cursor_init(set_buf)
			new_size, _ := wire.read_u64_le(&sc)
			if os.truncate(of.file, i64(new_size)) != nil {
				status = STATUS_ACCESS_DENIED
			}
		}

	case FileRenameInformation:
		if len(set_buf) >= 6 {
			sc := wire.read_cursor_init(set_buf)
			replace_if_exists, _ := wire.read_u8(&sc)
			_ = wire.skip(&sc, 1) // RootDir
			name_len, _ := wire.read_u32_le(&sc)
			name_raw, ne := wire.read_slice(&sc, int(name_len))
			if ne != .None {
				status = STATUS_INVALID_PARAMETER
			} else {
				new_rel := rdpdr_decode_utf16le(name_raw, context.temp_allocator)
				new_host, pok := rdpdr_resolve_path(drv.root_path, new_rel, context.temp_allocator)
				if !pok {
					status = STATUS_ACCESS_DENIED
				} else {
					if replace_if_exists == 0 {
						if _, exist_err := os.stat(new_host, context.temp_allocator); exist_err == nil {
							status = STATUS_OBJECT_NAME_COLLISION
						}
					}
					if status == STATUS_SUCCESS {
						if os.rename(of.host_path, new_host) != nil {
							status = STATUS_ACCESS_DENIED
						} else {
							delete(of.host_path)
							of.host_path = strings.clone(new_host)
						}
					}
				}
			}
		}

	case:
		status = STATUS_NOT_SUPPORTED
	}

	body := wire.write_buf_init(5, context.temp_allocator)
	wire.write_u32_le(&body, buf_len if status == STATUS_SUCCESS else 0)
	wire.write_u8(&body, 0) // Padding
	return rdpdr_encode_io_completion(drv.device_id, comp_id, status, wire.write_buf_bytes(&body), allocator)
}

@(private)
rdpdr_fs_query_volume_info :: proc(
	st: ^Rdpdr_Stub,
	drv: Rdpdr_Drive,
	comp_id: u32,
	c: ^wire.Read_Cursor,
	allocator := context.temp_allocator,
) -> []u8 {
	err_pad: [5]u8
	info_class, e0 := wire.read_u32_le(c)
	if e0 != .None {
		return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_INVALID_PARAMETER, err_pad[:], allocator)
	}

	payload := wire.write_buf_init(64, context.temp_allocator)
	switch info_class {
	case FileFsVolumeInformation:
		label_u16 := wire.encode_utf16_le(drv.name, false, context.temp_allocator)
		wire.write_u64_le(&payload, FILETIME_UNIX_EPOCH_OFFSET) // VolumeCreationTime
		wire.write_u32_le(&payload, 0x4F524450 + drv.device_id) // VolumeSerialNumber ("ORDP")
		wire.write_u32_le(&payload, u32(len(label_u16)))        // VolumeLabelLength (bytes, no null)
		wire.write_u8(&payload, 0)                              // SupportsObjects (MS-RDPEFS omits Reserved byte)
		wire.write_bytes(&payload, label_u16)

	case FileFsSizeInformation:
		// Report 100 GiB total / 50 GiB available in 4096-byte allocation units so Explorer never blocks copies.
		wire.write_u64_le(&payload, 26214400) // TotalAllocationUnits (~100 GiB)
		wire.write_u64_le(&payload, 13107200) // AvailableAllocationUnits (~50 GiB)
		wire.write_u32_le(&payload, 1)        // SectorsPerAllocationUnit
		wire.write_u32_le(&payload, 4096)     // BytesPerSector

	case FileFsFullSizeInformation:
		wire.write_u64_le(&payload, 26214400) // TotalAllocationUnits
		wire.write_u64_le(&payload, 13107200) // CallerAvailableAllocationUnits
		wire.write_u64_le(&payload, 13107200) // ActualAvailableAllocationUnits
		wire.write_u32_le(&payload, 1)        // SectorsPerAllocationUnit
		wire.write_u32_le(&payload, 4096)     // BytesPerSector

	case FileFsDeviceInformation:
		wire.write_u32_le(&payload, 7) // FILE_DEVICE_DISK
		wire.write_u32_le(&payload, 0) // Characteristics

	case FileFsAttributeInformation:
		fs_u16 := wire.encode_utf16_le("FAT32", false, context.temp_allocator)
		wire.write_u32_le(&payload, 0x00000007) // CASE_SENSITIVE_SEARCH | CASE_PRESERVED_NAMES | UNICODE_ON_DISK
		wire.write_u32_le(&payload, 255)        // MaximumComponentNameLength
		wire.write_u32_le(&payload, u32(len(fs_u16)))
		wire.write_bytes(&payload, fs_u16)

	case:
		return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_NOT_SUPPORTED, err_pad[:], allocator)
	}

	pbytes := wire.write_buf_bytes(&payload)
	body := wire.write_buf_init(4 + len(pbytes), context.temp_allocator)
	wire.write_u32_le(&body, u32(len(pbytes)))
	wire.write_bytes(&body, pbytes)
	return rdpdr_encode_io_completion(drv.device_id, comp_id, STATUS_SUCCESS, wire.write_buf_bytes(&body), allocator)
}

@(private)
rdpdr_fs_query_dir :: proc(
	st: ^Rdpdr_Stub,
	dev_id, file_id, comp_id: u32,
	c: ^wire.Read_Cursor,
	allocator := context.temp_allocator,
) -> []u8 {
	info_class, e0 := wire.read_u32_le(c)
	initial_query, e1 := wire.read_u8(c)
	path_len, e2 := wire.read_u32_le(c)
	e3 := wire.skip(c, 23) // Padding
	if e0 != .None || e1 != .None || e2 != .None || e3 != .None {
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_INVALID_PARAMETER, nil, allocator)
	}
	path_raw, e4 := wire.read_slice(c, int(path_len))
	if e4 != .None {
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_INVALID_PARAMETER, nil, allocator)
	}

	of, ok := &st.open_files[file_id]
	if !ok || !of.is_dir {
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_INVALID_PARAMETER, nil, allocator)
	}

	if initial_query != 0 {
		for e in of.dir_entries {
			delete(e.name)
			delete(e.full_path)
		}
		clear(&of.dir_entries)
		of.dir_cursor = 0

		// Extract wildcard pattern (last path component after '\' or '/').
		raw_pat := rdpdr_decode_utf16le(path_raw, context.temp_allocator)
		pat := raw_pat
		if idx := strings.last_index_any(raw_pat, "\\/"); idx >= 0 {
			pat = raw_pat[idx + 1:]
		}
		if len(pat) == 0 {
			pat = "*"
		}

		dir_f, derr := os.open(of.host_path, {.Read})
		if derr == nil {
			defer _ = os.close(dir_f)
			entries, rerr := os.read_dir(dir_f, -1, context.temp_allocator)
			if rerr == nil {
				for fi in entries {
					if rdpdr_glob_match(pat, fi.name) {
						append(&of.dir_entries, Rdpdr_Dir_Entry{
							name      = strings.clone(fi.name),
							full_path = strings.clone(fi.fullpath),
						})
					}
				}
			}
		}
		if len(of.dir_entries) == 0 {
			pad: [5]u8
			return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_NO_SUCH_FILE, pad[:], allocator)
		}
	}

	for of.dir_cursor < len(of.dir_entries) {
		ent := of.dir_entries[of.dir_cursor]
		of.dir_cursor += 1
		fi, serr := os.stat(ent.full_path, context.temp_allocator)
		if serr != nil {
			continue
		}

		name_u16 := wire.encode_utf16_le(ent.name, false, context.temp_allocator)
		ct := rdpdr_time_to_filetime(fi.creation_time)
		at := rdpdr_time_to_filetime(fi.access_time)
		mt := rdpdr_time_to_filetime(fi.modification_time)
		sz := u64(max(fi.size, 0)) if fi.type != .Directory else 0
		alloc_sz := (sz + 4095) & ~u64(4095)
		attrs := rdpdr_file_attrs(fi)

		payload := wire.write_buf_init(128 + len(name_u16), context.temp_allocator)
		switch info_class {
		case FileDirectoryInformation:
			wire.write_u32_le(&payload, 0) // NextEntryOffset
			wire.write_u32_le(&payload, 0) // FileIndex
			wire.write_u64_le(&payload, ct)
			wire.write_u64_le(&payload, at)
			wire.write_u64_le(&payload, mt)
			wire.write_u64_le(&payload, mt)
			wire.write_u64_le(&payload, sz)
			wire.write_u64_le(&payload, alloc_sz)
			wire.write_u32_le(&payload, attrs)
			wire.write_u32_le(&payload, u32(len(name_u16)))
			wire.write_bytes(&payload, name_u16)

		case FileFullDirectoryInformation:
			wire.write_u32_le(&payload, 0)
			wire.write_u32_le(&payload, 0)
			wire.write_u64_le(&payload, ct)
			wire.write_u64_le(&payload, at)
			wire.write_u64_le(&payload, mt)
			wire.write_u64_le(&payload, mt)
			wire.write_u64_le(&payload, sz)
			wire.write_u64_le(&payload, alloc_sz)
			wire.write_u32_le(&payload, attrs)
			wire.write_u32_le(&payload, u32(len(name_u16)))
			wire.write_u32_le(&payload, 0) // EaSize
			wire.write_bytes(&payload, name_u16)

		case FileBothDirectoryInformation:
			wire.write_u32_le(&payload, 0)
			wire.write_u32_le(&payload, 0)
			wire.write_u64_le(&payload, ct)
			wire.write_u64_le(&payload, at)
			wire.write_u64_le(&payload, mt)
			wire.write_u64_le(&payload, mt)
			wire.write_u64_le(&payload, sz)
			wire.write_u64_le(&payload, alloc_sz)
			wire.write_u32_le(&payload, attrs)
			wire.write_u32_le(&payload, u32(len(name_u16)))
			wire.write_u32_le(&payload, 0) // EaSize
			wire.write_u8(&payload, 0)     // ShortNameLength (MS-RDPEFS omits Reserved byte)
			wire.write_zeros(&payload, 24) // ShortName (12 UTF-16 chars)
			wire.write_bytes(&payload, name_u16)

		case FileNamesInformation:
			wire.write_u32_le(&payload, 0)
			wire.write_u32_le(&payload, 0)
			wire.write_u32_le(&payload, u32(len(name_u16)))
			wire.write_bytes(&payload, name_u16)

		case:
			return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_NOT_SUPPORTED, nil, allocator)
		}

		pbytes := wire.write_buf_bytes(&payload)
		body := wire.write_buf_init(4 + len(pbytes), context.temp_allocator)
		wire.write_u32_le(&body, u32(len(pbytes)))
		wire.write_bytes(&body, pbytes)
		return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_SUCCESS, wire.write_buf_bytes(&body), allocator)
	}

	pad: [5]u8
	return rdpdr_encode_io_completion(dev_id, comp_id, STATUS_NO_MORE_FILES, pad[:], allocator)
}
