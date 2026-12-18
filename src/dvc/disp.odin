package dvc

import "../wire"

// MS-RDPEDISP (Display Update Virtual Channel Extension)
// Enables dynamic remote desktop resizing when the local SDL2 window is resized.

DISP_CHANNEL_NAME :: "Microsoft::Windows::RDS::DisplayControl"

DISP_PDU_TYPE_MONITOR_LAYOUT :: u32(0x00000002)
DISP_PDU_TYPE_CAPS           :: u32(0x00000005)
DISP_MONITOR_PRIMARY         :: u32(0x00000001)
DISP_MONITOR_ENTRY_SIZE      :: u32(40)

Display_Control_Caps :: struct {
	max_num_monitors:     u32,
	max_area_factor_a:    u32,
	max_area_factor_b:    u32,
}

decode_display_control_caps :: proc(payload: []u8) -> (caps: Display_Control_Caps, ok: bool) {
	c := wire.read_cursor_init(payload)
	pdu_type, e0 := wire.read_u32_le(&c)
	pdu_len, e1 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None || pdu_type != DISP_PDU_TYPE_CAPS || pdu_len < 20 {
		return caps, false
	}
	n, e2 := wire.read_u32_le(&c)
	a, e3 := wire.read_u32_le(&c)
	b, e4 := wire.read_u32_le(&c)
	if e2 != .None || e3 != .None || e4 != .None {
		return caps, false
	}
	return Display_Control_Caps{max_num_monitors = n, max_area_factor_a = a, max_area_factor_b = b}, true
}

// Encode a single-monitor DISPLAYCONTROL_MONITOR_LAYOUT_PDU.
// MS-RDPEDISP requires even width in [200, 8192], height in [200, 8192],
// desktopScaleFactor in [100, 500], and deviceScaleFactor in {100, 140, 180}.
encode_display_monitor_layout :: proc(
	width, height: int,
	desktop_scale: u32 = 100,
	device_scale: u32 = 0,
	allocator := context.allocator,
) -> []u8 {
	w := u32(clamp(width, 200, 8192)) & ~u32(1)
	h := u32(clamp(height, 200, 8192))
	dsf := clamp(desktop_scale if desktop_scale >= 100 else 100, 100, 500)
	dev_sf := device_scale
	if dev_sf != 100 && dev_sf != 140 && dev_sf != 180 {
		if dsf >= 176 {
			dev_sf = 180
		} else if dsf >= 126 {
			dev_sf = 140
		} else {
			dev_sf = 100
		}
	}
	phys_w: u32 = 0
	phys_h: u32 = 0
	if dsf > 100 {
		phys_w = clamp(u32(u64(w) * 2540 / (96 * u64(dsf))), 10, 10000)
		phys_h = clamp(u32(u64(h) * 2540 / (96 * u64(dsf))), 10, 10000)
	}

	total_len := u32(8 + 8 + DISP_MONITOR_ENTRY_SIZE)
	b := wire.write_buf_init(int(total_len), allocator)

	// DISPLAYCONTROL_HEADER (8 bytes)
	wire.write_u32_le(&b, DISP_PDU_TYPE_MONITOR_LAYOUT)
	wire.write_u32_le(&b, total_len)

	// DISPLAYCONTROL_MONITOR_LAYOUT_PDU header (8 bytes)
	wire.write_u32_le(&b, DISP_MONITOR_ENTRY_SIZE)
	wire.write_u32_le(&b, 1) // numMonitors = 1

	// DISPLAYCONTROL_MONITOR_LAYOUT entry (40 bytes)
	wire.write_u32_le(&b, DISP_MONITOR_PRIMARY)
	wire.write_u32_le(&b, 0) // left
	wire.write_u32_le(&b, 0) // top
	wire.write_u32_le(&b, w) // width
	wire.write_u32_le(&b, h) // height
	wire.write_u32_le(&b, phys_w) // physicalWidth (mm)
	wire.write_u32_le(&b, phys_h) // physicalHeight (mm)
	wire.write_u32_le(&b, 0) // orientation (landscape)
	wire.write_u32_le(&b, dsf) // desktopScaleFactor (100..500)
	wire.write_u32_le(&b, dev_sf) // deviceScaleFactor (100|140|180)

	return b.data[:]
}
