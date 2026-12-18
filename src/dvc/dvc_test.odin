#+build !js
package dvc

import "core:testing"
import "../wire"

@(test)
test_display_control_layout_and_caps :: proc(t: ^testing.T) {
	// Odd width should be rounded down to even per MS-RDPEDISP
	pkt := encode_display_monitor_layout(1921, 1080)
	defer delete(pkt)
	testing.expect_value(t, len(pkt), 56)

	c := wire.read_cursor_init(pkt)
	pdu_type, _ := wire.read_u32_le(&c)
	pdu_len, _ := wire.read_u32_le(&c)
	entry_sz, _ := wire.read_u32_le(&c)
	num_mon, _ := wire.read_u32_le(&c)
	flags, _ := wire.read_u32_le(&c)
	_ = wire.skip(&c, 8) // left, top
	w, _ := wire.read_u32_le(&c)
	h, _ := wire.read_u32_le(&c)

	testing.expect_value(t, pdu_type, DISP_PDU_TYPE_MONITOR_LAYOUT)
	testing.expect_value(t, pdu_len, u32(56))
	testing.expect_value(t, entry_sz, DISP_MONITOR_ENTRY_SIZE)
	testing.expect_value(t, num_mon, u32(1))
	testing.expect_value(t, flags, DISP_MONITOR_PRIMARY)
	testing.expect_value(t, w, u32(1920))
	testing.expect_value(t, h, u32(1080))

	// HiDPI 200% layout must encode desktopScaleFactor=200 and deviceScaleFactor=180 per MS-RDPEDISP.
	hidpi_pkt := encode_display_monitor_layout(2560, 1440, 200)
	defer delete(hidpi_pkt)
	hc := wire.read_cursor_init(hidpi_pkt)
	_ = wire.skip(&hc, 8 + 8 + 12) // header + pdu header + flags/left/top
	hw, _ := wire.read_u32_le(&hc)
	hh, _ := wire.read_u32_le(&hc)
	pw, _ := wire.read_u32_le(&hc)
	ph, _ := wire.read_u32_le(&hc)
	_ = wire.skip(&hc, 4) // orientation
	dsf, _ := wire.read_u32_le(&hc)
	dev_sf, _ := wire.read_u32_le(&hc)
	testing.expect_value(t, hw, u32(2560))
	testing.expect_value(t, hh, u32(1440))
	testing.expect(t, pw >= 10 && ph >= 10)
	testing.expect_value(t, dsf, u32(200))
	testing.expect_value(t, dev_sf, u32(180))

	// Decode DISPLAYCONTROL_CAPS_PDU
	cb := wire.write_buf_init(20)
	defer wire.write_buf_destroy(&cb)
	wire.write_u32_le(&cb, DISP_PDU_TYPE_CAPS)
	wire.write_u32_le(&cb, 20)
	wire.write_u32_le(&cb, 16)
	wire.write_u32_le(&cb, 8192)
	wire.write_u32_le(&cb, 8192)
	caps, ok := decode_display_control_caps(wire.write_buf_bytes(&cb))
	testing.expect(t, ok)
	testing.expect_value(t, caps.max_num_monitors, u32(16))
}

@(test)
test_drdynvc_data_fragmentation :: proc(t: ^testing.T) {
	mgr := manager_init()
	defer manager_destroy(&mgr)

	// 4000-byte payload (> 1600B CHANNEL_CHUNK_LEN, like AUDIO_INPUT 441-frame PCM packet)
	payload := make([]u8, 4000, context.temp_allocator)
	for i in 0 ..< len(payload) {
		payload[i] = u8((i * 37 + 11) & 0xFF)
	}

	chunks := encode_data_messages(13, payload, context.temp_allocator)
	testing.expect(t, len(chunks) == 3)
	for ch in chunks {
		// 8-byte SVC header + <= 1600-byte DVC chunk
		testing.expect(t, len(ch) <= 8 + CHANNEL_CHUNK_LEN)
	}

	got_data := false
	for ch in chunks {
		ev, err := manager_process_svc(&mgr, ch)
		testing.expect_value(t, err, Error.None)
		if ev.kind == .Channel_Data {
			got_data = true
			testing.expect_value(t, ev.channel_id, u32(13))
			testing.expect_value(t, len(ev.data), len(payload))
			for i in 0 ..< len(payload) {
				testing.expect_value(t, ev.data[i], payload[i])
			}
		}
	}
	testing.expect(t, got_data)
}

@(test)
test_drdynvc_server_client_roundtrip :: proc(t: ^testing.T) {
	cli := manager_init()
	defer manager_destroy(&cli)
	srv := server_manager_init()
	defer server_manager_destroy(&srv)

	// CapsRequest -> client -> CapsResponse -> server
	caps_req := encode_caps_request(2)
	defer delete(caps_req)
	cev, cerr := manager_process_svc(&cli, caps_req)
	testing.expect_value(t, cerr, Error.None)
	testing.expect_value(t, cev.kind, Event_Kind.Caps_Request)
	testing.expect_value(t, cev.version, u16(2))

	caps_resp := encode_caps_response(cev.version)
	defer delete(caps_resp)
	sev, serr := server_manager_process_svc(&srv, caps_resp)
	testing.expect_value(t, serr, Error.None)
	testing.expect_value(t, sev.kind, Server_Event_Kind.Caps_Response)
	testing.expect_value(t, sev.version, u16(2))

	// CreateRequest -> client -> CreateResponse -> server
	creq := encode_create_request(7, EGFX_CHANNEL_NAME)
	defer delete(creq)
	cev2, cerr2 := manager_process_svc(&cli, creq)
	testing.expect_value(t, cerr2, Error.None)
	testing.expect_value(t, cev2.kind, Event_Kind.Channel_Created)
	testing.expect_value(t, cev2.channel_id, u32(7))
	testing.expect_value(t, cev2.channel_name, EGFX_CHANNEL_NAME)

	cresp := encode_create_response(7, 0)
	defer delete(cresp)
	sev2, serr2 := server_manager_process_svc(&srv, cresp)
	testing.expect_value(t, serr2, Error.None)
	testing.expect_value(t, sev2.kind, Server_Event_Kind.Create_Response)
	testing.expect_value(t, sev2.channel_id, u32(7))
	testing.expect_value(t, sev2.creation_status, u32(0))

	// DisplayControl server caps + monitor layout round-trip
	dcaps := encode_display_control_caps(1, 8192, 8192)
	defer delete(dcaps)
	parsed_caps, ok_c := decode_display_control_caps(dcaps)
	testing.expect(t, ok_c)
	testing.expect_value(t, parsed_caps.max_num_monitors, u32(1))

	layout_pkt := encode_display_monitor_layout(1600, 900, 150)
	defer delete(layout_pkt)
	layout, ok_l := decode_display_monitor_layout(layout_pkt)
	testing.expect(t, ok_l)
	testing.expect_value(t, layout.width, u32(1600))
	testing.expect_value(t, layout.height, u32(900))
	testing.expect_value(t, layout.desktop_scale, u32(150))
}
