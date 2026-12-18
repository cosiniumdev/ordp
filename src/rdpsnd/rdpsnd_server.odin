package rdpsnd

import "core:mem"
import "core:slice"
import "../wire"

// MS-RDPEA Server-Side Audio Output Encoders & State Machine.
// Advertises standard PCM formats (48 kHz / 44.1 kHz 16-bit stereo), negotiates best match
// with the client, runs Training handshake, and streams SNDC_WAVE2 (v8) or SNDC_WAVE (pre-v8)
// paced by SNDC_WAVECONFIRM.

DEFAULT_SERVER_FORMATS :: [2]Audio_Format{
	{
		format_tag        = WAVE_FORMAT_PCM,
		channels          = 2,
		samples_per_sec   = 48000,
		avg_bytes_per_sec = 48000 * 4,
		block_align       = 4,
		bits_per_sample   = 16,
	},
	{
		format_tag        = WAVE_FORMAT_PCM,
		channels          = 2,
		samples_per_sec   = 44100,
		avg_bytes_per_sec = 44100 * 4,
		block_align       = 4,
		bits_per_sample   = 16,
	},
}

Server_State :: enum {
	Start,
	Wait_Formats,
	Wait_Training,
	Ready,
}

Server :: struct {
	state:               Server_State,
	version:             u16,
	selected_format_no:  u16,
	selected_format:     Audio_Format,
	has_selected_format: bool,
	block_no:            u8,
	blocks_in_flight:    int,
	last_confirmed:      u8,
	allocator:           mem.Allocator,
}

server_init :: proc(allocator := context.allocator) -> Server {
	return Server{state = .Start, version = MAX_SUPPORTED_VERSION, allocator = allocator}
}

server_destroy :: proc(s: ^Server) {
	if s != nil {
		s^ = {}
	}
}

// Encode Server Audio Formats and Version PDU (MS-RDPEA 2.2.2.1).
encode_server_formats :: proc(version := MAX_SUPPORTED_VERSION, formats: []Audio_Format = {}, allocator := context.allocator) -> []u8 {
	def_fmts := DEFAULT_SERVER_FORMATS
	fmts := formats if len(formats) > 0 else def_fmts[:]
	body := wire.write_buf_init(20 + len(fmts) * 18, context.temp_allocator)
	wire.write_u32_le(&body, 0) // dwFlags
	wire.write_u32_le(&body, 0) // dwVolume
	wire.write_u32_le(&body, 0) // dwPitch
	wire.write_u16_le(&body, 0) // wDGramPort
	wire.write_u16_le(&body, u16(len(fmts)))
	wire.write_u8(&body, 0)     // cLastBlockConfirmed
	wire.write_u16_le(&body, version)
	wire.write_u8(&body, 0)     // bPad
	for f in fmts {
		encode_audio_format(&body, f)
	}
	b := wire.write_buf_init(4 + len(body.data), allocator)
	write_prolog(&b, SNDC_FORMATS, u16(len(body.data)))
	wire.write_bytes(&b, wire.write_buf_bytes(&body))
	return b.data[:]
}

// Encode Server Training PDU (MS-RDPEA 2.2.3.1).
encode_server_training :: proc(timestamp: u16, pack_size: u16 = 0, allocator := context.allocator) -> []u8 {
	body_len := 4 + int(pack_size)
	b := wire.write_buf_init(4 + body_len, allocator)
	write_prolog(&b, SNDC_TRAINING, u16(body_len))
	wire.write_u16_le(&b, timestamp)
	wire.write_u16_le(&b, pack_size)
	if pack_size > 0 {
		wire.write_zeros(&b, int(pack_size))
	}
	return b.data[:]
}

// Encode Server Close PDU (MS-RDPEA 2.2.3.5).
encode_server_close :: proc(allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(4, allocator)
	write_prolog(&b, SNDC_CLOSE, 0)
	return b.data[:]
}

// Encode Server Wave2 PDU (v8+, MS-RDPEA 2.2.3.8) — single self-contained PDU.
encode_wave2 :: proc(
	timestamp: u16,
	format_no: u16,
	block_no: u8,
	audio_timestamp: u32,
	pcm_data: []u8,
	allocator := context.allocator,
) -> []u8 {
	body_len := 12 + len(pcm_data)
	b := wire.write_buf_init(4 + body_len, allocator)
	write_prolog(&b, SNDC_WAVE2, u16(body_len))
	wire.write_u16_le(&b, timestamp)
	wire.write_u16_le(&b, format_no)
	wire.write_u8(&b, block_no)
	wire.write_zeros(&b, 3)
	wire.write_u32_le(&b, audio_timestamp)
	wire.write_bytes(&b, pcm_data)
	return b.data[:]
}

// Encode pre-v8 WaveInfo + WaveData pair (concatenated for simplicity when version < 8).
encode_wave_legacy :: proc(
	timestamp: u16,
	format_no: u16,
	block_no: u8,
	pcm_data: []u8,
	allocator := context.allocator,
) -> (wave_info: []u8, wave_data: []u8) {
	if len(pcm_data) < 4 {
		return nil, nil
	}
	// WaveInfo: BodySize = 8 + len(pcm_data) per MS-RDPEA 2.2.3.3
	wi := wire.write_buf_init(16, allocator)
	write_prolog(&wi, SNDC_WAVE, u16(8 + len(pcm_data)))
	wire.write_u16_le(&wi, timestamp)
	wire.write_u16_le(&wi, format_no)
	wire.write_u8(&wi, block_no)
	wire.write_zeros(&wi, 3)
	wire.write_bytes(&wi, pcm_data[:4])

	wd := wire.write_buf_init(len(pcm_data), allocator)
	wire.write_zeros(&wd, 4)
	wire.write_bytes(&wd, pcm_data[4:])
	return wi.data[:], wd.data[:]
}

server_start_pdu :: proc(s: ^Server, allocator := context.temp_allocator) -> []u8 {
	s.state = .Wait_Formats
	return encode_server_formats(MAX_SUPPORTED_VERSION, {}, allocator)
}

Server_Event :: struct {
	outgoing_pdus: [dynamic][]u8,
	ready_changed: bool,
}

// Process one complete reassembled client RDPSND PDU.
server_process_pdu :: proc(
	s: ^Server,
	payload: []u8,
	allocator := context.temp_allocator,
) -> (ev: Server_Event, err: Error) {
	ev.outgoing_pdus = make([dynamic][]u8, 0, 2, allocator)
	c := wire.read_cursor_init(payload)
	msg_type, e0 := wire.read_u8(&c)
	_ = wire.skip(&c, 1) // bPad
	_, e1 := wire.read_u16_le(&c) // BodySize
	if e0 != .None || e1 != .None {
		return ev, .Wire_Error
	}
	body := wire.remaining_slice(&c)

	switch msg_type {
	case SNDC_FORMATS:
		fc := wire.read_cursor_init(body)
		if wire.skip(&fc, 14) != .None {
			return ev, .Wire_Error
		}
		n_fmts, en := wire.read_u16_le(&fc)
		_ = wire.skip(&fc, 1) // cLastBlockConfirmed
		cli_ver, ev_err := wire.read_u16_le(&fc)
		_ = wire.skip(&fc, 1) // bPad
		if en != .None || ev_err != .None {
			return ev, .Wire_Error
		}
		s.version = min(cli_ver if cli_ver > 0 else u16(2), MAX_SUPPORTED_VERSION)
		s.has_selected_format = false

		best_score := -1
		for idx in 0 ..< int(n_fmts) {
			f, ferr := decode_audio_format(&fc)
			if ferr != .None {
				break
			}
			if is_supported_pcm(f) {
				sc := pcm_preference_score(f)
				if sc > best_score {
					best_score = sc
					s.selected_format_no = u16(idx)
					s.selected_format = f
					s.selected_format.extra = nil
					s.has_selected_format = true
				}
			}
		}

		if s.has_selected_format {
			s.state = .Wait_Training
			append(&ev.outgoing_pdus, encode_server_training(1000, 0, allocator))
		}

	case SNDC_TRAINING:
		if s.has_selected_format {
			s.state = .Ready
			s.blocks_in_flight = 0
			ev.ready_changed = true
		}

	case SNDC_WAVECONFIRM:
		if len(body) >= 4 {
			wc := wire.read_cursor_init(body)
			_, _ = wire.read_u16_le(&wc) // timestamp
			bno, _ := wire.read_u8(&wc)
			s.last_confirmed = bno
			if s.blocks_in_flight > 0 {
				s.blocks_in_flight -= 1
			}
		}

	case SNDC_QUALITYMODE:
		// Client quality hint; accepted.
	}

	return ev, .None
}

// Build next audio PDU(s) for a captured PCM chunk if the server is Ready and pacing allows.
server_encode_audio_chunk :: proc(
	s: ^Server,
	pcm: []u8,
	timestamp_ms: u32,
	allocator := context.temp_allocator,
) -> [dynamic][]u8 {
	out := make([dynamic][]u8, 0, 2, allocator)
	if s.state != .Ready || !s.has_selected_format || len(pcm) < 4 || s.blocks_in_flight >= 8 {
		return out
	}
	s.block_no += 1
	s.blocks_in_flight += 1
	ts16 := u16(timestamp_ms & 0xFFFF)

	if s.version >= 8 {
		append(&out, encode_wave2(ts16, s.selected_format_no, s.block_no, timestamp_ms, pcm, allocator))
	} else {
		wi, wd := encode_wave_legacy(ts16, s.selected_format_no, s.block_no, pcm, allocator)
		if len(wi) > 0 && len(wd) > 0 {
			append(&out, wi)
			append(&out, wd)
		}
	}
	return out
}
