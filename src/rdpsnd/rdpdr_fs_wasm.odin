#+build js
package rdpsnd

import "../wire"

// Minimal WASM stubs for MS-RDPEFS (zero-device handshake only on browser target).

RDPDR_DTYP_FILESYSTEM          :: u32(0x00000008)
RDPDR_CAP_DRIVE_TYPE           :: u16(0x0004)
RDPDR_CAP_DRIVE_VER2           :: u32(0x00000002)
PAKID_CORE_DEVICE_IOREQUEST    :: u16(0x4952)
PAKID_CORE_DEVICE_IOCOMPLETION :: u16(0x4943)

Rdpdr_Drive :: struct {
	device_id: u32,
	name:      string,
	root_path: string,
}

Rdpdr_Open_File :: struct {}

@(private)
rdpdr_open_file_destroy :: proc(of: ^Rdpdr_Open_File) {}

@(private)
rdpdr_handle_io_request :: proc(
	st: ^Rdpdr_Stub,
	c: ^wire.Read_Cursor,
	allocator := context.temp_allocator,
) -> []u8 {
	return nil
}
