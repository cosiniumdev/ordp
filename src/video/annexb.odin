package video

// Pure-Odin H.264 Annex-B NAL unit scanner & AVCC (4-byte length-prefixed) packager.
// Used by native hardware decoders (Apple VideoToolbox on macOS) to extract SPS/PPS
// parameter sets and convert Annex-B byte streams from MS-RDPEGFX AVC420/AVC444 into AVCC.

NAL_TYPE_SLICE :: u8(1)
NAL_TYPE_IDR   :: u8(5)
NAL_TYPE_SEI   :: u8(6)
NAL_TYPE_SPS   :: u8(7)
NAL_TYPE_PPS   :: u8(8)
NAL_TYPE_AUD   :: u8(9)

AnnexB_Packet :: struct {
	sps:        []u8, // View into input Annex-B slice (without start code), if present
	pps:        []u8, // View into input Annex-B slice (without start code), if present
	avcc:       []u8, // Slice of caller's avcc_buf containing 4-byte BE length-prefixed slice NALUs
	has_slices: bool,
	is_idr:     bool,
}

@(private)
find_start_code :: proc(data: []u8, from: int) -> (pos: int, sc_len: int, found: bool) {
	n := len(data)
	i := from
	for i + 2 < n {
		if data[i] == 0 && data[i + 1] == 0 {
			if data[i + 2] == 1 {
				return i, 3, true
			}
			if i + 3 < n && data[i + 2] == 0 && data[i + 3] == 1 {
				return i, 4, true
			}
		}
		i += 1
	}
	return n, 0, false
}

// Parse an Annex-B H.264 access unit into SPS/PPS views and an AVCC slice payload in `avcc_buf`.
parse_annexb_to_avcc :: proc(annexb: []u8, avcc_buf: ^[dynamic]u8) -> (pkt: AnnexB_Packet) {
	clear(avcc_buf)
	if len(annexb) < 4 {
		return pkt
	}

	pos, sc_len, found := find_start_code(annexb, 0)
	if !found {
		return pkt
	}

	for found {
		nal_start := pos + sc_len
		next_pos, next_sc_len, next_found := find_start_code(annexb, nal_start)
		nal_end := next_pos if next_found else len(annexb)

		// Trim trailing zero padding bytes that may belong to a 4-byte start code or filler.
		for nal_end > nal_start && annexb[nal_end - 1] == 0 {
			nal_end -= 1
		}

		if nal_end > nal_start {
			nal := annexb[nal_start:nal_end]
			nal_type := nal[0] & 0x1F
			switch nal_type {
			case NAL_TYPE_SPS:
				pkt.sps = nal
			case NAL_TYPE_PPS:
				pkt.pps = nal
			case NAL_TYPE_SLICE ..= NAL_TYPE_IDR:
				if nal_type == NAL_TYPE_IDR {
					pkt.is_idr = true
				}
				nlen := u32(len(nal))
				hdr := [4]u8 {
					u8((nlen >> 24) & 0xFF),
					u8((nlen >> 16) & 0xFF),
					u8((nlen >> 8) & 0xFF),
					u8(nlen & 0xFF),
				}
				append(avcc_buf, ..hdr[:])
				append(avcc_buf, ..nal)
				pkt.has_slices = true
			}
		}

		pos = next_pos
		sc_len = next_sc_len
		found = next_found
	}

	pkt.avcc = avcc_buf[:]
	return pkt
}
