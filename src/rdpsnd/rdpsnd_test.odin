#+build !js
package rdpsnd

import "core:fmt"
import "core:os"
import "core:testing"
import "../wire"

@(test)
test_negotiation_training_and_wave2 :: proc(t: ^testing.T) {
	cl := client_init()
	defer client_destroy(&cl)

	// Build Server Audio Formats PDU offering AAC (unsupported) + PCM 44.1kHz + PCM 48kHz stereo 16-bit
	body := wire.write_buf_init(128, context.temp_allocator)
	wire.write_zeros(&body, 14) // flags, volume, pitch, dgramPort
	wire.write_u16_le(&body, 3) // 3 formats
	wire.write_u8(&body, 0)     // blockNo
	wire.write_u16_le(&body, 8) // wVersion = V8
	wire.write_u8(&body, 0)     // pad

	// Format 0: AAC (0xA106) with 4 bytes extra -> must be filtered out
	wire.write_u16_le(&body, 0xA106)
	wire.write_u16_le(&body, 2)
	wire.write_u32_le(&body, 44100)
	wire.write_u32_le(&body, 16000)
	wire.write_u16_le(&body, 4)
	wire.write_u16_le(&body, 16)
	wire.write_u16_le(&body, 4)
	wire.write_zeros(&body, 4)

	// Format 1: PCM 44100 Hz stereo 16-bit
	wire.write_u16_le(&body, WAVE_FORMAT_PCM)
	wire.write_u16_le(&body, 2)
	wire.write_u32_le(&body, 44100)
	wire.write_u32_le(&body, 176400)
	wire.write_u16_le(&body, 4)
	wire.write_u16_le(&body, 16)
	wire.write_u16_le(&body, 0)

	// Format 2: PCM 48000 Hz stereo 16-bit (should be ranked first)
	wire.write_u16_le(&body, WAVE_FORMAT_PCM)
	wire.write_u16_le(&body, 2)
	wire.write_u32_le(&body, 48000)
	wire.write_u32_le(&body, 192000)
	wire.write_u16_le(&body, 4)
	wire.write_u16_le(&body, 16)
	wire.write_u16_le(&body, 0)

	pkt := wire.write_buf_init(4 + len(body.data), context.temp_allocator)
	wire.write_u8(&pkt, SNDC_FORMATS)
	wire.write_u8(&pkt, 0)
	wire.write_u16_le(&pkt, u16(len(body.data)))
	wire.write_bytes(&pkt, wire.write_buf_bytes(&body))

	r0, e0 := client_process_pdu(&cl, wire.write_buf_bytes(&pkt), context.temp_allocator)
	testing.expect_value(t, e0, Error.None)
	testing.expect(t, r0.negotiated)
	testing.expect_value(t, r0.format_count, 2)
	testing.expect_value(t, len(r0.outgoing_pdus), 2) // SNDC_FORMATS + SNDC_QUALITYMODE (v8 >= 6)
	testing.expect_value(t, r0.outgoing_pdus[0][0], SNDC_FORMATS)
	testing.expect_value(t, r0.outgoing_pdus[1][0], SNDC_QUALITYMODE)
	testing.expect_value(t, cl.client_formats[0].samples_per_sec, u32(48000))
	testing.expect_value(t, cl.client_formats[1].samples_per_sec, u32(44100))

	// Training PDU -> Training Confirm
	train := wire.write_buf_init(12, context.temp_allocator)
	wire.write_u8(&train, SNDC_TRAINING)
	wire.write_u8(&train, 0)
	wire.write_u16_le(&train, 8)
	wire.write_u16_le(&train, 1234) // timestamp
	wire.write_u16_le(&train, 12)   // packSize
	wire.write_zeros(&train, 4)

	r1, e1 := client_process_pdu(&cl, wire.write_buf_bytes(&train), context.temp_allocator)
	testing.expect_value(t, e1, Error.None)
	testing.expect_value(t, cl.state, State.Ready)
	testing.expect_value(t, len(r1.outgoing_pdus), 1)
	testing.expect_value(t, r1.outgoing_pdus[0][0], SNDC_TRAINING)

	// Wave2 PDU -> Wave_Sample referencing format 0 (48kHz)
	pcm := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
	w2 := wire.write_buf_init(24, context.temp_allocator)
	wire.write_u8(&w2, SNDC_WAVE2)
	wire.write_u8(&w2, 0)
	wire.write_u16_le(&w2, u16(12 + len(pcm)))
	wire.write_u16_le(&w2, 5000) // wTimeStamp
	wire.write_u16_le(&w2, 0)    // wFormatNo = 0 (48kHz)
	wire.write_u8(&w2, 42)       // cBlockNo
	wire.write_zeros(&w2, 3)
	wire.write_u32_le(&w2, 99999) // dwAudioTimeStamp
	wire.write_bytes(&w2, pcm[:])

	r2, e2 := client_process_pdu(&cl, wire.write_buf_bytes(&w2), context.temp_allocator)
	testing.expect_value(t, e2, Error.None)
	testing.expect(t, r2.has_wave)
	testing.expect(t, r2.wave.valid_audio)
	testing.expect_value(t, r2.wave.format.samples_per_sec, u32(48000))
	testing.expect_value(t, r2.wave.block_no, u8(42))
	testing.expect_value(t, len(r2.wave.data), 8)
	testing.expect_value(t, r2.wave.data[7], u8(8))
}

@(test)
test_prev8_waveinfo_and_bare_wave :: proc(t: ^testing.T) {
	cl := client_init()
	defer client_destroy(&cl)

	append(&cl.client_formats, Audio_Format{
		format_tag = WAVE_FORMAT_PCM,
		channels = 2,
		samples_per_sec = 44100,
		avg_bytes_per_sec = 176400,
		block_align = 4,
		bits_per_sample = 16,
	})
	cl.state = .Ready

	// WaveInfo: BodySize = 8 + 8 = 16 (total audio length = 8 bytes, first 4 in Data prefix)
	wi := wire.write_buf_init(16, context.temp_allocator)
	wire.write_u8(&wi, SNDC_WAVE)
	wire.write_u8(&wi, 0)
	wire.write_u16_le(&wi, 16)
	wire.write_u16_le(&wi, 777) // timestamp
	wire.write_u16_le(&wi, 0)   // format_no
	wire.write_u8(&wi, 9)       // block_no
	wire.write_zeros(&wi, 3)
	wire.write_bytes(&wi, []u8{0xAA, 0xBB, 0xCC, 0xDD})

	r0, e0 := client_process_pdu(&cl, wire.write_buf_bytes(&wi), context.temp_allocator)
	testing.expect_value(t, e0, Error.None)
	testing.expect(t, !r0.has_wave)
	testing.expect_value(t, cl.state, State.Expecting_Wave_Data)

	// Bare Wave payload: 4 bytes bPad + 4 remaining audio bytes
	bare := [8]u8{0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44}
	r1, e1 := client_process_pdu(&cl, bare[:], context.temp_allocator)
	testing.expect_value(t, e1, Error.None)
	testing.expect(t, r1.has_wave)
	testing.expect(t, r1.wave.valid_audio)
	testing.expect_value(t, cl.state, State.Ready)
	testing.expect_value(t, len(r1.wave.data), 8)
	testing.expect_value(t, r1.wave.data[0], u8(0xAA))
	testing.expect_value(t, r1.wave.data[3], u8(0xDD))
	testing.expect_value(t, r1.wave.data[4], u8(0x11))
	testing.expect_value(t, r1.wave.data[7], u8(0x44))
}

@(test)
test_rdpdr_zero_device_handshake :: proc(t: ^testing.T) {
	st := rdpdr_stub_init("ordp")
	defer rdpdr_stub_destroy(&st)

	// 1. Server Announce Request
	ann := wire.write_buf_init(12, context.temp_allocator)
	wire.write_u16_le(&ann, RDPDR_CTYP_CORE)
	wire.write_u16_le(&ann, PAKID_CORE_SERVER_ANNOUNCE)
	wire.write_u16_le(&ann, 1)
	wire.write_u16_le(&ann, 13)
	wire.write_u32_le(&ann, 0x12345678)
	out1, ready1 := rdpdr_stub_process(&st, wire.write_buf_bytes(&ann), context.temp_allocator)
	testing.expect(t, !ready1)
	testing.expect_value(t, len(out1), 2)

	// 2. Server Capability Request
	caps := wire.write_buf_init(8, context.temp_allocator)
	wire.write_u16_le(&caps, RDPDR_CTYP_CORE)
	wire.write_u16_le(&caps, PAKID_CORE_SERVER_CAPABILITY)
	wire.write_u16_le(&caps, 0)
	wire.write_u16_le(&caps, 0)
	out2, ready2 := rdpdr_stub_process(&st, wire.write_buf_bytes(&caps), context.temp_allocator)
	testing.expect(t, !ready2)
	testing.expect_value(t, len(out2), 1)
	testing.expect_value(t, len(out2[0]), 52)

	// 3. Server Client ID Confirm -> empty Device List Announce (exact 8 bytes per MS-RDPEFS 2.2.2.9)
	conf := wire.write_buf_init(12, context.temp_allocator)
	wire.write_u16_le(&conf, RDPDR_CTYP_CORE)
	wire.write_u16_le(&conf, PAKID_CORE_CLIENTID_CONFIRM)
	wire.write_u16_le(&conf, 1)
	wire.write_u16_le(&conf, 13)
	wire.write_u32_le(&conf, 0x12345678)
	out3, ready3 := rdpdr_stub_process(&st, wire.write_buf_bytes(&conf), context.temp_allocator)
	testing.expect(t, ready3)
	testing.expect_value(t, len(out3), 1)
	expected := [8]u8{0x72, 0x44, 0x41, 0x44, 0, 0, 0, 0}
	testing.expect_value(t, len(out3[0]), 8)
	for i in 0 ..< 8 {
		testing.expect_value(t, out3[0][i], expected[i])
	}
}

@(test)
test_audin_handshake_open_and_data :: proc(t: ^testing.T) {
	cl := audin_client_init()
	defer audin_client_destroy(&cl)

	// 1. Server Version (v2) -> Client replies with v1
	ver_pkt := audin_encode_version(2, context.temp_allocator)
	r0, e0 := audin_client_process_pdu(&cl, ver_pkt, context.temp_allocator)
	testing.expect_value(t, e0, Error.None)
	testing.expect_value(t, r0.server_version, u32(2))
	testing.expect_value(t, len(r0.outgoing_pdus), 1)
	testing.expect_value(t, r0.outgoing_pdus[0][0], MSG_SNDIN_VERSION)
	testing.expect_value(t, cl.version, u32(1))

	// 2. Server Formats: AAC (unsupported) + PCM 44.1kHz mono 16-bit + PCM 48kHz stereo 16-bit
	fmts := wire.write_buf_init(96, context.temp_allocator)
	wire.write_u8(&fmts, MSG_SNDIN_FORMATS)
	wire.write_u32_le(&fmts, 3)
	wire.write_u32_le(&fmts, 0) // cbSizeFormatsPacket (ignored on decode)

	// Format 0: AAC (filtered out)
	wire.write_u16_le(&fmts, 0xA106)
	wire.write_u16_le(&fmts, 2)
	wire.write_u32_le(&fmts, 44100)
	wire.write_u32_le(&fmts, 16000)
	wire.write_u16_le(&fmts, 4)
	wire.write_u16_le(&fmts, 16)
	wire.write_u16_le(&fmts, 2)
	wire.write_zeros(&fmts, 2)

	// Format 1: PCM 44.1kHz mono 16-bit
	wire.write_u16_le(&fmts, WAVE_FORMAT_PCM)
	wire.write_u16_le(&fmts, 1)
	wire.write_u32_le(&fmts, 44100)
	wire.write_u32_le(&fmts, 88200)
	wire.write_u16_le(&fmts, 2)
	wire.write_u16_le(&fmts, 16)
	wire.write_u16_le(&fmts, 0)

	// Format 2: PCM 48kHz stereo 16-bit (ranked first)
	wire.write_u16_le(&fmts, WAVE_FORMAT_PCM)
	wire.write_u16_le(&fmts, 2)
	wire.write_u32_le(&fmts, 48000)
	wire.write_u32_le(&fmts, 192000)
	wire.write_u16_le(&fmts, 4)
	wire.write_u16_le(&fmts, 16)
	wire.write_u16_le(&fmts, 0)

	r1, e1 := audin_client_process_pdu(&cl, wire.write_buf_bytes(&fmts), context.temp_allocator)
	testing.expect_value(t, e1, Error.None)
	testing.expect(t, r1.negotiated)
	testing.expect_value(t, r1.format_count, 2)
	testing.expect_value(t, len(r1.outgoing_pdus), 1)
	testing.expect_value(t, r1.outgoing_pdus[0][0], MSG_SNDIN_FORMATS)
	testing.expect_value(t, cl.client_formats[0].samples_per_sec, u32(48000))
	testing.expect_value(t, cl.client_formats[1].samples_per_sec, u32(44100))

	// 3. Server Open (FramesPerPacket=960, initialFormat=0) -> FormatChange + OpenReply(S_OK)
	open_pkt := wire.write_buf_init(9, context.temp_allocator)
	wire.write_u8(&open_pkt, MSG_SNDIN_OPEN)
	wire.write_u32_le(&open_pkt, 960)
	wire.write_u32_le(&open_pkt, 0)

	r2, e2 := audin_client_process_pdu(&cl, wire.write_buf_bytes(&open_pkt), context.temp_allocator)
	testing.expect_value(t, e2, Error.None)
	testing.expect(t, r2.opened)
	testing.expect(t, cl.is_open)
	testing.expect_value(t, len(r2.outgoing_pdus), 2)
	testing.expect_value(t, r2.outgoing_pdus[0][0], MSG_SNDIN_FORMATCHANGE)
	testing.expect_value(t, r2.outgoing_pdus[1][0], MSG_SNDIN_OPEN_REPLY)
	testing.expect_value(t, audin_client_packet_bytes(&cl), 960 * 4)

	// 4. Server FormatChange -> index 1 (44.1kHz mono)
	fc_pkt := audin_encode_format_change(1, context.temp_allocator)
	r3, e3 := audin_client_process_pdu(&cl, fc_pkt, context.temp_allocator)
	testing.expect_value(t, e3, Error.None)
	testing.expect(t, r3.format_changed)
	testing.expect_value(t, cl.active_format.samples_per_sec, u32(44100))
	testing.expect_value(t, audin_client_packet_bytes(&cl), 960 * 2)

	// 5. Data Incoming & Data encoding
	inc := audin_encode_data_incoming(context.temp_allocator)
	testing.expect_value(t, len(inc), 1)
	testing.expect_value(t, inc[0], MSG_SNDIN_DATA_INCOMING)

	pcm := [4]u8{0x10, 0x20, 0x30, 0x40}
	dat := audin_encode_data(pcm[:], context.temp_allocator)
	testing.expect_value(t, len(dat), 5)
	testing.expect_value(t, dat[0], MSG_SNDIN_DATA)
	testing.expect_value(t, dat[4], u8(0x40))
}

@(test)
test_rdpdr_filesystem_drive_io :: proc(t: ^testing.T) {
	// Verify path sandboxing rejects ".." traversal
	_, bad_ok := rdpdr_resolve_path("/tmp/ordp_root", "\\..\\etc\\passwd", context.temp_allocator)
	testing.expect(t, !bad_ok)
	good_path, good_ok := rdpdr_resolve_path("/tmp/ordp_root", "\\sub\\hello.txt", context.temp_allocator)
	testing.expect(t, good_ok)
	testing.expect_value(t, good_path, "/tmp/ordp_root/sub/hello.txt")

	// Verify Windows wildcard matching (*.* matches extensionless files too)
	testing.expect(t, rdpdr_glob_match("*.*", "Makefile"))
	testing.expect(t, rdpdr_glob_match("*.TXT", "readme.txt"))
	testing.expect(t, !rdpdr_glob_match("*.png", "readme.txt"))

	// Create a temp directory for real filesystem I/O roundtrip
	root := fmt.tprintf("/tmp/ordp_rdpdr_test_%d", os.get_pid())
	_ = os.make_directory(root)
	defer _ = os.remove(root)

	st := rdpdr_stub_init("ordp")
	defer rdpdr_stub_destroy(&st)
	rdpdr_stub_add_drive(&st, "TestShare", root)

	// 1. Capabilities should advertise 2 caps (60 bytes) when drives are present
	caps := wire.write_buf_init(8, context.temp_allocator)
	wire.write_u16_le(&caps, RDPDR_CTYP_CORE)
	wire.write_u16_le(&caps, PAKID_CORE_SERVER_CAPABILITY)
	wire.write_u16_le(&caps, 0)
	wire.write_u16_le(&caps, 0)
	out_caps, _ := rdpdr_stub_process(&st, wire.write_buf_bytes(&caps), context.temp_allocator)
	testing.expect_value(t, len(out_caps), 1)
	testing.expect_value(t, len(out_caps[0]), 60)

	// 2. Client ID Confirm announces 1 filesystem drive
	conf := wire.write_buf_init(12, context.temp_allocator)
	wire.write_u16_le(&conf, RDPDR_CTYP_CORE)
	wire.write_u16_le(&conf, PAKID_CORE_CLIENTID_CONFIRM)
	wire.write_u16_le(&conf, 1)
	wire.write_u16_le(&conf, 13)
	wire.write_u32_le(&conf, 1)
	out_ann, ready := rdpdr_stub_process(&st, wire.write_buf_bytes(&conf), context.temp_allocator)
	testing.expect(t, ready)
	testing.expect_value(t, len(out_ann), 1)
	testing.expect(t, len(out_ann[0]) > 28)

	// 3. IRP_MJ_CREATE "\hello.txt" (FILE_OVERWRITE_IF)
	rel_u16 := wire.encode_utf16_le("\\hello.txt", true, context.temp_allocator)
	cr := wire.write_buf_init(64 + len(rel_u16), context.temp_allocator)
	wire.write_u16_le(&cr, RDPDR_CTYP_CORE)
	wire.write_u16_le(&cr, PAKID_CORE_DEVICE_IOREQUEST)
	wire.write_u32_le(&cr, 1) // DeviceId
	wire.write_u32_le(&cr, 0) // FileId
	wire.write_u32_le(&cr, 10) // CompletionId
	wire.write_u32_le(&cr, IRP_MJ_CREATE)
	wire.write_u32_le(&cr, 0)
	wire.write_u32_le(&cr, 0xC0000000) // GENERIC_READ | GENERIC_WRITE
	wire.write_u64_le(&cr, 0)
	wire.write_u32_le(&cr, FILE_ATTRIBUTE_NORMAL)
	wire.write_u32_le(&cr, 0)
	wire.write_u32_le(&cr, FILE_OVERWRITE_IF)
	wire.write_u32_le(&cr, FILE_NON_DIRECTORY_FILE)
	wire.write_u32_le(&cr, u32(len(rel_u16)))
	wire.write_bytes(&cr, rel_u16)

	out_cr, _ := rdpdr_stub_process(&st, wire.write_buf_bytes(&cr), context.temp_allocator)
	testing.expect_value(t, len(out_cr), 1)
	cc := wire.read_cursor_init(out_cr[0])
	_ = wire.skip(&cc, 12) // hdr + devId + compId
	io_st, _ := wire.read_u32_le(&cc)
	fid, _ := wire.read_u32_le(&cc)
	testing.expect_value(t, io_st, STATUS_SUCCESS)
	testing.expect(t, fid > 0)

	// 4. IRP_MJ_WRITE "hello ordp"
	msg := transmute([]u8)string("hello ordp")
	wr := wire.write_buf_init(64 + len(msg), context.temp_allocator)
	wire.write_u16_le(&wr, RDPDR_CTYP_CORE)
	wire.write_u16_le(&wr, PAKID_CORE_DEVICE_IOREQUEST)
	wire.write_u32_le(&wr, 1)
	wire.write_u32_le(&wr, fid)
	wire.write_u32_le(&wr, 11)
	wire.write_u32_le(&wr, IRP_MJ_WRITE)
	wire.write_u32_le(&wr, 0)
	wire.write_u32_le(&wr, u32(len(msg)))
	wire.write_u64_le(&wr, 0)
	wire.write_zeros(&wr, 20)
	wire.write_bytes(&wr, msg)
	out_wr, _ := rdpdr_stub_process(&st, wire.write_buf_bytes(&wr), context.temp_allocator)
	testing.expect_value(t, len(out_wr), 1)

	// 5. IRP_MJ_READ back and verify bytes
	rd := wire.write_buf_init(64, context.temp_allocator)
	wire.write_u16_le(&rd, RDPDR_CTYP_CORE)
	wire.write_u16_le(&rd, PAKID_CORE_DEVICE_IOREQUEST)
	wire.write_u32_le(&rd, 1)
	wire.write_u32_le(&rd, fid)
	wire.write_u32_le(&rd, 12)
	wire.write_u32_le(&rd, IRP_MJ_READ)
	wire.write_u32_le(&rd, 0)
	wire.write_u32_le(&rd, 32)
	wire.write_u64_le(&rd, 0)
	wire.write_zeros(&rd, 20)
	out_rd, _ := rdpdr_stub_process(&st, wire.write_buf_bytes(&rd), context.temp_allocator)
	testing.expect_value(t, len(out_rd), 1)
	rc := wire.read_cursor_init(out_rd[0])
	_ = wire.skip(&rc, 12)
	rd_st, _ := wire.read_u32_le(&rc)
	rd_len, _ := wire.read_u32_le(&rc)
	rd_bytes, _ := wire.read_slice(&rc, int(rd_len))
	testing.expect_value(t, rd_st, STATUS_SUCCESS)
	testing.expect_value(t, string(rd_bytes), "hello ordp")

	// 6. IRP_MJ_SET_INFORMATION (FileDispositionInformation -> delete on close) + IRP_MJ_CLOSE
	si := wire.write_buf_init(64, context.temp_allocator)
	wire.write_u16_le(&si, RDPDR_CTYP_CORE)
	wire.write_u16_le(&si, PAKID_CORE_DEVICE_IOREQUEST)
	wire.write_u32_le(&si, 1)
	wire.write_u32_le(&si, fid)
	wire.write_u32_le(&si, 13)
	wire.write_u32_le(&si, IRP_MJ_SET_INFORMATION)
	wire.write_u32_le(&si, 0)
	wire.write_u32_le(&si, FileDispositionInformation)
	wire.write_u32_le(&si, 1)
	wire.write_zeros(&si, 24)
	wire.write_u8(&si, 1)
	_, _ = rdpdr_stub_process(&st, wire.write_buf_bytes(&si), context.temp_allocator)

	cl_pkt := wire.write_buf_init(32, context.temp_allocator)
	wire.write_u16_le(&cl_pkt, RDPDR_CTYP_CORE)
	wire.write_u16_le(&cl_pkt, PAKID_CORE_DEVICE_IOREQUEST)
	wire.write_u32_le(&cl_pkt, 1)
	wire.write_u32_le(&cl_pkt, fid)
	wire.write_u32_le(&cl_pkt, 14)
	wire.write_u32_le(&cl_pkt, IRP_MJ_CLOSE)
	wire.write_u32_le(&cl_pkt, 0)
	_, _ = rdpdr_stub_process(&st, wire.write_buf_bytes(&cl_pkt), context.temp_allocator)

	// File should have been deleted on close!
	_, exist_err := os.stat(fmt.tprintf("%s/hello.txt", root), context.temp_allocator)
	testing.expect(t, exist_err != nil)
}

@(test)
test_rdpsnd_server_client_roundtrip :: proc(t: ^testing.T) {
	srv := server_init()
	defer server_destroy(&srv)
	cl := client_init()
	defer client_destroy(&cl)

	// 1. Server Formats -> Client Formats + Quality -> Server Training -> Client TrainingConfirm
	sf := server_start_pdu(&srv, context.temp_allocator)
	cr1, e1 := client_process_pdu(&cl, sf, context.temp_allocator)
	testing.expect_value(t, e1, Error.None)
	testing.expect(t, cr1.negotiated)
	testing.expect(t, len(cr1.outgoing_pdus) >= 1)

	for cp in cr1.outgoing_pdus {
		sr1, se1 := server_process_pdu(&srv, cp, context.temp_allocator)
		testing.expect_value(t, se1, Error.None)
		for sp in sr1.outgoing_pdus {
			cr2, e2 := client_process_pdu(&cl, sp, context.temp_allocator)
			testing.expect_value(t, e2, Error.None)
			for cp2 in cr2.outgoing_pdus {
				sr2, se2 := server_process_pdu(&srv, cp2, context.temp_allocator)
				testing.expect_value(t, se2, Error.None)
				testing.expect(t, sr2.ready_changed)
			}
		}
	}
	testing.expect_value(t, srv.state, Server_State.Ready)
	testing.expect_value(t, cl.state, State.Ready)

	// 2. Server streams PCM chunk via SNDC_WAVE2 -> Client receives valid audio -> WaveConfirm decrements pacing
	pcm := [16]u8{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	out_pdus := server_encode_audio_chunk(&srv, pcm[:], 500, context.temp_allocator)
	testing.expect_value(t, len(out_pdus), 1)
	testing.expect_value(t, srv.blocks_in_flight, 1)

	cr3, e3 := client_process_pdu(&cl, out_pdus[0], context.temp_allocator)
	testing.expect_value(t, e3, Error.None)
	testing.expect(t, cr3.has_wave)
	testing.expect(t, cr3.wave.valid_audio)
	testing.expect_value(t, len(cr3.wave.data), 16)
	testing.expect_value(t, cr3.wave.format.samples_per_sec, u32(48000))

	conf := encode_wave_confirm(cr3.wave.timestamp, cr3.wave.block_no, context.temp_allocator)
	_, se3 := server_process_pdu(&srv, conf, context.temp_allocator)
	testing.expect_value(t, se3, Error.None)
	testing.expect_value(t, srv.blocks_in_flight, 0)
}
