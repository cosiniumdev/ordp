package rdpsnd

import "core:mem"
import "core:slice"
import "../wire"

// MS-RDPEA: Remote Desktop Protocol Audio Output Virtual Channel Extension.
// Works identically over both the dynamic channel "AUDIO_PLAYBACK_DVC" and static channel "rdpsnd".

SVC_CHANNEL_NAME       :: "rdpsnd"
DVC_CHANNEL_NAME       :: "AUDIO_PLAYBACK_DVC"
LOSSY_DVC_CHANNEL_NAME :: "AUDIO_PLAYBACK_LOSSY_DVC"

// SNDPROLOG.msgType
SNDC_CLOSE       :: u8(0x01)
SNDC_WAVE        :: u8(0x02)
SNDC_VOLUME      :: u8(0x03)
SNDC_PITCH       :: u8(0x04)
SNDC_WAVECONFIRM :: u8(0x05)
SNDC_TRAINING    :: u8(0x06)
SNDC_FORMATS     :: u8(0x07)
SNDC_CRYPTKEY    :: u8(0x08)
SNDC_WAVEENCRYPT :: u8(0x09)
SNDC_QUALITYMODE :: u8(0x0C)
SNDC_WAVE2       :: u8(0x0D)

// Client Audio Formats dwFlags
TSSNDCAPS_ALIVE  :: u32(0x00000001)
TSSNDCAPS_VOLUME :: u32(0x00000002)
TSSNDCAPS_PITCH  :: u32(0x00000004)

// Quality modes (wVersion >= 6)
QUALITY_DYNAMIC :: u16(0x0000)
QUALITY_MEDIUM  :: u16(0x0001)
QUALITY_HIGH    :: u16(0x0002)

// WAVEFORMATEX wFormatTag
WAVE_FORMAT_PCM :: u16(0x0001)

MAX_SUPPORTED_VERSION :: u16(8)

Error :: enum {
	None,
	Wire_Error,
}

Audio_Format :: struct {
	format_tag:        u16,
	channels:          u16,
	samples_per_sec:   u32,
	avg_bytes_per_sec: u32,
	block_align:       u16,
	bits_per_sample:   u16,
	extra:             []u8,
}

State :: enum {
	Start,
	Waiting_Training,
	Ready,
	Expecting_Wave_Data,
}

Pending_Wave :: struct {
	timestamp:    u16,
	format_no:    u16,
	block_no:     u8,
	data_prefix:  [4]u8,
	audio_length: u16,
}

Wave_Sample :: struct {
	format:          Audio_Format,
	timestamp:       u16,
	block_no:        u8,
	audio_timestamp: u32,
	data:            []u8,
	valid_audio:     bool, // false if payload was truncated (still needs WaveConfirm per MS-RDPEA)
}

Process_Result :: struct {
	outgoing_pdus:  [dynamic][]u8,
	has_wave:       bool,
	wave:           Wave_Sample,
	has_volume:     bool,
	volume_left:    u16,
	volume_right:   u16,
	closed:         bool,
	negotiated:     bool,
	server_version: u16,
	format_count:   int,
}

Client :: struct {
	state:          State,
	version:        u16,
	client_formats: [dynamic]Audio_Format,
	pending_wave:   Pending_Wave,
	allocator:      mem.Allocator,
}

client_init :: proc(allocator := context.allocator) -> Client {
	return Client {
		state          = .Start,
		client_formats = make([dynamic]Audio_Format, 0, 8, allocator),
		allocator      = allocator,
	}
}

client_clear_formats :: proc(cl: ^Client) {
	for f in cl.client_formats {
		if f.extra != nil {
			delete(f.extra, cl.allocator)
		}
	}
	clear(&cl.client_formats)
}

client_reset :: proc(cl: ^Client) {
	client_clear_formats(cl)
	cl.state = .Start
	cl.version = 0
}

client_destroy :: proc(cl: ^Client) {
	client_clear_formats(cl)
	delete(cl.client_formats)
}

// ============================================================================
// Wire Encoders / Decoders
// ============================================================================

@(private)
write_prolog :: proc(b: ^wire.Write_Buf, msg_type: u8, body_size: u16) {
	wire.write_u8(b, msg_type)
	wire.write_u8(b, 0)
	wire.write_u16_le(b, body_size)
}

@(private)
encode_audio_format :: proc(b: ^wire.Write_Buf, f: Audio_Format) {
	wire.write_u16_le(b, f.format_tag)
	wire.write_u16_le(b, f.channels)
	wire.write_u32_le(b, f.samples_per_sec)
	wire.write_u32_le(b, f.avg_bytes_per_sec)
	wire.write_u16_le(b, f.block_align)
	wire.write_u16_le(b, f.bits_per_sample)
	wire.write_u16_le(b, u16(len(f.extra)))
	if len(f.extra) > 0 {
		wire.write_bytes(b, f.extra)
	}
}

@(private)
decode_audio_format :: proc(c: ^wire.Read_Cursor) -> (f: Audio_Format, err: Error) {
	tag, e0 := wire.read_u16_le(c)
	ch, e1 := wire.read_u16_le(c)
	rate, e2 := wire.read_u32_le(c)
	avg, e3 := wire.read_u32_le(c)
	align, e4 := wire.read_u16_le(c)
	bits, e5 := wire.read_u16_le(c)
	cb_size, e6 := wire.read_u16_le(c)
	if e0 != .None || e1 != .None || e2 != .None || e3 != .None || e4 != .None || e5 != .None || e6 != .None {
		return f, .Wire_Error
	}
	extra, e7 := wire.read_slice(c, int(cb_size))
	if e7 != .None {
		return f, .Wire_Error
	}
	return Audio_Format {
		format_tag        = tag,
		channels          = ch,
		samples_per_sec   = rate,
		avg_bytes_per_sec = avg,
		block_align       = align,
		bits_per_sample   = bits,
		extra             = extra,
	}, .None
}

encode_client_formats :: proc(version: u16, formats: []Audio_Format, allocator := context.allocator) -> []u8 {
	body := wire.write_buf_init(20 + len(formats) * 18, context.temp_allocator)
	wire.write_u32_le(&body, TSSNDCAPS_ALIVE | TSSNDCAPS_VOLUME)
	wire.write_u32_le(&body, 0xFFFFFFFF) // dwVolume (left=0xFFFF, right=0xFFFF)
	wire.write_u32_le(&body, 0x00010000) // dwPitch (1.0)
	wire.write_u16_be(&body, 0)          // wDGramPort (TCP only)
	wire.write_u16_le(&body, u16(len(formats)))
	wire.write_u8(&body, 0)              // cLastBlockConfirmed
	wire.write_u16_le(&body, version)
	wire.write_u8(&body, 0)              // bPad
	for f in formats {
		encode_audio_format(&body, f)
	}
	b := wire.write_buf_init(4 + len(body.data), allocator)
	write_prolog(&b, SNDC_FORMATS, u16(len(body.data)))
	wire.write_bytes(&b, wire.write_buf_bytes(&body))
	return b.data[:]
}

encode_quality_mode :: proc(mode: u16, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8, allocator)
	write_prolog(&b, SNDC_QUALITYMODE, 4)
	wire.write_u16_le(&b, mode)
	wire.write_u16_le(&b, 0) // reserved
	return b.data[:]
}

encode_training_confirm :: proc(timestamp, pack_size: u16, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8, allocator)
	write_prolog(&b, SNDC_TRAINING, 4)
	wire.write_u16_le(&b, timestamp)
	wire.write_u16_le(&b, pack_size)
	return b.data[:]
}

encode_wave_confirm :: proc(timestamp: u16, block_no: u8, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8, allocator)
	write_prolog(&b, SNDC_WAVECONFIRM, 4)
	wire.write_u16_le(&b, timestamp)
	wire.write_u8(&b, block_no)
	wire.write_u8(&b, 0) // bPad
	return b.data[:]
}

// ============================================================================
// Format Filtering & Ranking (Native PCM Playback via SDL2)
// ============================================================================

@(private)
is_supported_pcm :: proc(f: Audio_Format) -> bool {
	if f.format_tag != WAVE_FORMAT_PCM {
		return false
	}
	if f.channels < 1 || f.channels > 2 {
		return false
	}
	if f.bits_per_sample != 8 && f.bits_per_sample != 16 {
		return false
	}
	if f.samples_per_sec < 8000 || f.samples_per_sec > 96000 {
		return false
	}
	return true
}

@(private)
pcm_preference_score :: proc(f: Audio_Format) -> int {
	score := 0
	if f.bits_per_sample == 16 {
		score += 1000
	}
	if f.channels == 2 {
		score += 500
	}
	switch f.samples_per_sec {
	case 48000:
		score += 400
	case 44100:
		score += 350
	case 32000:
		score += 200
	case 22050:
		score += 150
	case:
		score += int(f.samples_per_sec / 1000)
	}
	return score
}

// ============================================================================
// Client State Machine
// ============================================================================

@(private)
handle_server_formats :: proc(cl: ^Client, body: []u8, res: ^Process_Result, allocator: mem.Allocator) -> Error {
	c := wire.read_cursor_init(body)
	if wire.skip(&c, 14) != .None { // dwFlags(4) + dwVolume(4) + dwPitch(4) + wDGramPort(2)
		return .Wire_Error
	}
	n_formats, e0 := wire.read_u16_le(&c)
	e1 := wire.skip(&c, 1) // cLastBlockConfirmed
	srv_ver, e2 := wire.read_u16_le(&c)
	e3 := wire.skip(&c, 1) // bPad
	if e0 != .None || e1 != .None || e2 != .None || e3 != .None {
		return .Wire_Error
	}

	client_clear_formats(cl)
	cl.version = min(srv_ver, MAX_SUPPORTED_VERSION)
	if cl.version == 0 {
		cl.version = 2
	}

	candidates := make([dynamic]Audio_Format, 0, int(n_formats), context.temp_allocator)
	for _ in 0 ..< int(n_formats) {
		f, ferr := decode_audio_format(&c)
		if ferr != .None {
			break
		}
		if is_supported_pcm(f) {
			append(&candidates, f)
		}
	}

	// Sort supported PCM formats from highest preference to lowest so Windows selects the best format first.
	slice.sort_by(candidates[:], proc(a, b: Audio_Format) -> bool {
		return pcm_preference_score(a) > pcm_preference_score(b)
	})

	for f in candidates {
		owned := f
		if len(f.extra) > 0 {
			owned.extra = slice.clone(f.extra, cl.allocator)
		} else {
			owned.extra = nil
		}
		append(&cl.client_formats, owned)
	}

	cl.state = .Waiting_Training
	res.closed = true // Reset audio stream on (re)negotiation
	res.negotiated = true
	res.server_version = srv_ver
	res.format_count = len(cl.client_formats)

	append(&res.outgoing_pdus, encode_client_formats(cl.version, cl.client_formats[:], allocator))
	if cl.version >= 6 {
		append(&res.outgoing_pdus, encode_quality_mode(QUALITY_HIGH, allocator))
	}
	return .None
}

@(private)
finish_pending_wave :: proc(cl: ^Client, payload: []u8, res: ^Process_Result, allocator: mem.Allocator) {
	pw := cl.pending_wave
	cl.state = .Ready

	res.has_wave = true
	res.wave = Wave_Sample {
		timestamp       = pw.timestamp,
		block_no        = pw.block_no,
		audio_timestamp = u32(pw.timestamp),
	}
	if int(pw.format_no) < len(cl.client_formats) {
		res.wave.format = cl.client_formats[pw.format_no]
		expected := int(pw.audio_length)
		if expected >= 4 && len(payload) >= expected {
			buf := make([]u8, expected, allocator)
			copy(buf[0:4], pw.data_prefix[:])
			copy(buf[4:expected], payload[4:expected])
			res.wave.data = buf
			res.wave.valid_audio = true
		}
	}
}

// Feed one complete reassembled MS-RDPEA PDU (from either AUDIO_PLAYBACK_DVC or static rdpsnd SVC).
// Note: for SNDC_WAVE2 / SNDC_WAVE, caller plays res.wave and sends encode_wave_confirm(ts + latency_ms, block_no).
client_process_pdu :: proc(
	cl: ^Client,
	payload: []u8,
	allocator := context.temp_allocator,
) -> (res: Process_Result, err: Error) {
	res.outgoing_pdus = make([dynamic][]u8, 0, 2, allocator)

	// Pre-v8 Wave payload has NO SNDPROLOG header (MS-RDPEA 2.2.3.4).
	if cl.state == .Expecting_Wave_Data {
		finish_pending_wave(cl, payload, &res, allocator)
		return res, .None
	}

	c := wire.read_cursor_init(payload)
	msg_type, e0 := wire.read_u8(&c)
	e1 := wire.skip(&c, 1) // bPad
	body_size, e2 := wire.read_u16_le(&c)
	if e0 != .None || e1 != .None || e2 != .None {
		return res, .Wire_Error
	}
	body := wire.remaining_slice(&c)

	switch msg_type {
	case SNDC_FORMATS:
		// Assign err first: in `return res, f(&res)` the compiler can copy res
		// before the call fills it, and then the reply is lost.
		err = handle_server_formats(cl, body, &res, allocator)
		return res, err

	case SNDC_TRAINING:
		if len(body) < 4 {
			return res, .Wire_Error
		}
		tc := wire.read_cursor_init(body)
		ts, _ := wire.read_u16_le(&tc)
		pack_size, _ := wire.read_u16_le(&tc)
		cl.state = .Ready
		append(&res.outgoing_pdus, encode_training_confirm(ts, pack_size, allocator))

	case SNDC_WAVE2:
		if len(body) < 12 {
			return res, .Wire_Error
		}
		wc := wire.read_cursor_init(body)
		ts, _ := wire.read_u16_le(&wc)
		fmt_no, _ := wire.read_u16_le(&wc)
		block_no, _ := wire.read_u8(&wc)
		_ = wire.skip(&wc, 3)
		audio_ts, _ := wire.read_u32_le(&wc)
		data_len := len(body) - 12
		if int(body_size) >= 12 && int(body_size) - 12 < data_len {
			data_len = int(body_size) - 12
		}
		pcm := body[12:12 + data_len]

		res.has_wave = true
		res.wave = Wave_Sample {
			timestamp       = ts,
			block_no        = block_no,
			audio_timestamp = audio_ts,
		}
		if int(fmt_no) < len(cl.client_formats) {
			res.wave.format = cl.client_formats[fmt_no]
			res.wave.data = pcm
			res.wave.valid_audio = len(pcm) > 0
		}

	case SNDC_WAVE:
		// Pre-v8 WaveInfo (12 bytes): wTimeStamp(2) + wFormatNo(2) + cBlockNo(1) + bPad(3) + Data[4]
		if len(body) < 12 || body_size < 12 {
			return res, .Wire_Error
		}
		wc := wire.read_cursor_init(body)
		ts, _ := wire.read_u16_le(&wc)
		fmt_no, _ := wire.read_u16_le(&wc)
		block_no, _ := wire.read_u8(&wc)
		_ = wire.skip(&wc, 3)
		prefix, _ := wire.read_slice(&wc, 4)

		cl.pending_wave = Pending_Wave {
			timestamp    = ts,
			format_no    = fmt_no,
			block_no     = block_no,
			audio_length = body_size - 8,
		}
		copy(cl.pending_wave.data_prefix[:], prefix)
		cl.state = .Expecting_Wave_Data

		// Handle concatenated Wave payload if present in the same message.
		if len(body) > 12 {
			finish_pending_wave(cl, body[12:], &res, allocator)
		}

	case SNDC_VOLUME:
		if len(body) >= 4 {
			vc := wire.read_cursor_init(body)
			vl, _ := wire.read_u16_le(&vc)
			vr, _ := wire.read_u16_le(&vc)
			res.has_volume = true
			res.volume_left = vl
			res.volume_right = vr
		}

	case SNDC_CLOSE:
		res.closed = true

	case SNDC_CRYPTKEY, SNDC_PITCH, SNDC_WAVEENCRYPT:
		// Optional/unneeded PDUs; ignore safely.
	}

	return res, .None
}
