package rdpsnd

import "core:mem"
import "core:slice"
import "../wire"

// MS-RDPEAI: Remote Desktop Protocol Audio Input Virtual Channel Extension.
// Runs over the dynamic virtual channel "AUDIO_INPUT" (DRDYNVC).

AUDIN_DVC_CHANNEL_NAME :: "AUDIO_INPUT"

// MS-RDPEAI MessageId values
MSG_SNDIN_VERSION       :: u8(0x01)
MSG_SNDIN_FORMATS       :: u8(0x02)
MSG_SNDIN_OPEN          :: u8(0x03)
MSG_SNDIN_OPEN_REPLY    :: u8(0x04)
MSG_SNDIN_DATA_INCOMING :: u8(0x05)
MSG_SNDIN_DATA          :: u8(0x06)
MSG_SNDIN_FORMATCHANGE  :: u8(0x07)

AUDIN_MAX_SUPPORTED_VERSION :: u32(1)

Audin_Process_Result :: struct {
	outgoing_pdus:   [dynamic][]u8,
	negotiated:      bool,
	opened:          bool,
	format_changed:  bool,
	server_version:  u32,
	format_count:    int,
	active_format:   Audio_Format,
	frames_per_pkt:  u32,
}

Audin_Client :: struct {
	version:         u32,
	client_formats:  [dynamic]Audio_Format,
	is_open:         bool,
	active_fmt_idx:  u32,
	active_format:   Audio_Format,
	frames_per_pkt:  u32,
	allocator:       mem.Allocator,
}

audin_client_init :: proc(allocator := context.allocator) -> Audin_Client {
	return Audin_Client {
		client_formats = make([dynamic]Audio_Format, 0, 8, allocator),
		allocator      = allocator,
	}
}

audin_client_clear_formats :: proc(cl: ^Audin_Client) {
	for f in cl.client_formats {
		if f.extra != nil {
			delete(f.extra, cl.allocator)
		}
	}
	clear(&cl.client_formats)
}

audin_client_reset :: proc(cl: ^Audin_Client) {
	audin_client_clear_formats(cl)
	cl.version = 0
	cl.is_open = false
	cl.active_fmt_idx = 0
	cl.active_format = {}
	cl.frames_per_pkt = 0
}

audin_client_destroy :: proc(cl: ^Audin_Client) {
	audin_client_clear_formats(cl)
	delete(cl.client_formats)
}

// ============================================================================
// Wire Encoders
// ============================================================================

audin_encode_version :: proc(version: u32, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(5, allocator)
	wire.write_u8(&b, MSG_SNDIN_VERSION)
	wire.write_u32_le(&b, version)
	return b.data[:]
}

audin_encode_formats :: proc(formats: []Audio_Format, allocator := context.allocator) -> []u8 {
	body := wire.write_buf_init(len(formats) * 18, context.temp_allocator)
	for f in formats {
		encode_audio_format(&body, f)
	}
	total_size := u32(1 + 4 + 4 + len(body.data))
	b := wire.write_buf_init(int(total_size), allocator)
	wire.write_u8(&b, MSG_SNDIN_FORMATS)
	wire.write_u32_le(&b, u32(len(formats)))
	wire.write_u32_le(&b, total_size)
	wire.write_bytes(&b, wire.write_buf_bytes(&body))
	return b.data[:]
}

audin_encode_open_reply :: proc(result_code: i32, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(5, allocator)
	wire.write_u8(&b, MSG_SNDIN_OPEN_REPLY)
	wire.write_u32_le(&b, transmute(u32)result_code)
	return b.data[:]
}

audin_encode_format_change :: proc(new_format: u32, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(5, allocator)
	wire.write_u8(&b, MSG_SNDIN_FORMATCHANGE)
	wire.write_u32_le(&b, new_format)
	return b.data[:]
}

audin_encode_data_incoming :: proc(allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(1, allocator)
	wire.write_u8(&b, MSG_SNDIN_DATA_INCOMING)
	return b.data[:]
}

audin_encode_data :: proc(pcm: []u8, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(1 + len(pcm), allocator)
	wire.write_u8(&b, MSG_SNDIN_DATA)
	wire.write_bytes(&b, pcm)
	return b.data[:]
}

// ============================================================================
// State Machine
// ============================================================================

@(private)
audin_packet_bytes :: proc(f: Audio_Format, frames_per_pkt: u32) -> int {
	block_align := int(f.block_align)
	if block_align == 0 {
		block_align = max(int(f.channels) * int(f.bits_per_sample / 8), 2)
	}
	frames := int(frames_per_pkt)
	if frames <= 0 {
		// Default to ~20ms of audio if server specified 0 frames per packet.
		frames = max(int(f.samples_per_sec) / 50, 256)
	}
	return frames * block_align
}

// Public helper: byte size of one MS-RDPEAI PCM packet for the active format.
audin_client_packet_bytes :: proc(cl: ^Audin_Client) -> int {
	if !cl.is_open {
		return 0
	}
	return audin_packet_bytes(cl.active_format, cl.frames_per_pkt)
}

audin_client_process_pdu :: proc(
	cl: ^Audin_Client,
	pdu_bytes: []u8,
	out_allocator := context.temp_allocator,
) -> (res: Audin_Process_Result, err: Error) {
	res.outgoing_pdus = make([dynamic][]u8, 0, 2, out_allocator)
	if len(pdu_bytes) < 1 {
		return res, .Wire_Error
	}

	c := wire.read_cursor_init(pdu_bytes)
	msg_id, e0 := wire.read_u8(&c)
	if e0 != .None {
		return res, .Wire_Error
	}

	switch msg_id {
	case MSG_SNDIN_VERSION:
		ver, e1 := wire.read_u32_le(&c)
		if e1 != .None {
			return res, .Wire_Error
		}
		cl.version = min(ver, AUDIN_MAX_SUPPORTED_VERSION)
		if cl.version == 0 {
			cl.version = 1
		}
		res.server_version = ver
		append(&res.outgoing_pdus, audin_encode_version(cl.version, out_allocator))

	case MSG_SNDIN_FORMATS:
		num_formats, e1 := wire.read_u32_le(&c)
		_, e2 := wire.read_u32_le(&c) // cbSizeFormatsPacket
		if e1 != .None || e2 != .None {
			return res, .Wire_Error
		}
		audin_client_clear_formats(cl)
		for _ in 0 ..< int(num_formats) {
			f, fe := decode_audio_format(&c)
			if fe != .None {
				break
			}
			if !is_supported_pcm(f) {
				continue
			}
			owned := f
			if len(f.extra) > 0 {
				owned.extra = slice.clone(f.extra, cl.allocator)
			} else {
				owned.extra = nil
			}
			append(&cl.client_formats, owned)
		}
		// Sort supported PCM formats by quality preference (highest first).
		slice.sort_by(cl.client_formats[:], proc(a, b: Audio_Format) -> bool {
			return pcm_preference_score(a) > pcm_preference_score(b)
		})
		append(&res.outgoing_pdus, audin_encode_formats(cl.client_formats[:], out_allocator))
		res.negotiated = true
		res.format_count = len(cl.client_formats)

	case MSG_SNDIN_OPEN:
		frames_per_pkt, e1 := wire.read_u32_le(&c)
		initial_fmt, e2 := wire.read_u32_le(&c)
		if e1 != .None || e2 != .None {
			return res, .Wire_Error
		}
		if int(initial_fmt) >= len(cl.client_formats) {
			if len(cl.client_formats) == 0 {
				append(&res.outgoing_pdus, audin_encode_open_reply(-2147467259, out_allocator)) // E_FAIL (0x80004005)
				return res, .None
			}
			initial_fmt = 0
		}
		cl.active_fmt_idx = initial_fmt
		cl.active_format = cl.client_formats[initial_fmt]
		cl.frames_per_pkt = frames_per_pkt
		cl.is_open = true

		// Per MS-RDPEAI 3.2.5.1.3: send FormatChange to confirm chosen format, then OpenReply (S_OK = 0).
		append(&res.outgoing_pdus, audin_encode_format_change(cl.active_fmt_idx, out_allocator))
		append(&res.outgoing_pdus, audin_encode_open_reply(0, out_allocator))
		res.opened = true
		res.active_format = cl.active_format
		res.frames_per_pkt = cl.frames_per_pkt

	case MSG_SNDIN_FORMATCHANGE:
		new_fmt, e1 := wire.read_u32_le(&c)
		if e1 != .None {
			return res, .Wire_Error
		}
		if int(new_fmt) < len(cl.client_formats) {
			cl.active_fmt_idx = new_fmt
			cl.active_format = cl.client_formats[new_fmt]
			append(&res.outgoing_pdus, audin_encode_format_change(cl.active_fmt_idx, out_allocator))
			res.format_changed = true
			res.active_format = cl.active_format
		}

	case:
		// Ignore unknown or optional messages (e.g. MSG_SNDIN_QOE_TIMESTAMP).
	}

	return res, .None
}
