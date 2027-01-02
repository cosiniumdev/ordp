package ordp_wasm

import "base:runtime"
import "core:fmt"
import "core:mem"
import "core:slice"
import "core:strings"
import "../auth"
import "../cliprdr"
import "../dvc"
import "../egfx"
import "../pdu"
import "../rdpsnd"
import "../wire"

// Pure-Odin js_wasm32 RDP session engine for ordp-wasm.
// Driven asynchronously from JavaScript over a WebSocket-to-RDP TLS proxy.

foreign import ordp_env "ordp_env"

@(default_calling_convention = "contextless")
foreign ordp_env {
	js_send_bytes      :: proc(ptr: rawptr, n: i32) ---
	js_on_status       :: proc(code: i32, ptr: rawptr, n: i32) ---
	js_on_reset_gfx    :: proc(w: i32, h: i32) ---
	js_on_h264_nalu    :: proc(surface_id: i32, is_aux: i32, ptr: rawptr, n: i32, x: i32, y: i32, w: i32, h: i32) ---
	js_on_rgba_rect    :: proc(x: i32, y: i32, w: i32, h: i32, ptr: rawptr, n: i32) ---
	js_on_audio_pcm    :: proc(rate: i32, channels: i32, bits: i32, ptr: rawptr, n: i32) ---
	js_on_clip_text    :: proc(ptr: rawptr, n: i32) ---
	js_log             :: proc(ptr: rawptr, n: i32) ---
}

STATUS_CONNECTING   :: i32(0)
STATUS_CONNECTED    :: i32(1)
STATUS_DISCONNECTED :: i32(2)
STATUS_ERROR        :: i32(3)

Phase :: enum {
	Idle,
	CredSSP,
	MCS_Connect_Response,
	MCS_Attach_User,
	MCS_Channel_Join,
	Wait_Demand_Active,
	Active,
	Closed,
}

Surface_Info :: struct {
	width:    int,
	height:   int,
	origin_x: int,
	origin_y: int,
	mapped:   bool,
	pixels:   []u8, // Lazily allocated BGRA32 shadow buffer for RFX Progressive
}

Wasm_Session :: struct {
	phase:            Phase,
	rx_buf:           [dynamic]u8,
	username:         string,
	password:         []u8,
	domain:           string,
	width:            int,
	height:           int,
	scale_pct:        u32,
	selected_proto:   u32,

	// CredSSP handshake state
	provider:         auth.Provider,
	has_provider:     bool,
	cssp:             auth.CredSSP_Client,
	has_cssp:         bool,

	// MCS / Channel IDs
	user_id:          u16,
	io_channel_id:    u16,
	drdynvc_chan_id:  u16,
	cliprdr_chan_id:  u16,
	rdpsnd_chan_id:   u16,
	rdpdr_chan_id:    u16,
	join_channels:    [dynamic]u16,
	join_idx:         int,
	share_id:         u32,
	finalized:        bool,

	// DVC & Sub-channels
	dvc_mgr:          dvc.Manager,
	zgfx:             egfx.ZGFX_Decompressor,
	rfx_prog:         egfx.RFX_Progressive_Decoder,
	clip:             cliprdr.Client,
	audio_client:     rdpsnd.Client,
	audio_svc:        dvc.SVC_Reassembler,
	rdpdr_stub:       rdpsnd.Rdpdr_Stub,
	rdpdr_svc:        dvc.SVC_Reassembler,
	egfx_dvc_id:      u32,
	has_egfx_dvc:     bool,
	disp_dvc_id:      u32,
	has_disp_dvc:     bool,
	disp_caps_ready:  bool,
	audio_dvc_id:     u32,
	has_audio_dvc:    bool,
	frames_decoded:   u32,
	surfaces:         map[u16]Surface_Info,
}

@(private)
g_sess: ^Wasm_Session = nil

@(private)
wlog :: proc(msg: string) {
	if len(msg) > 0 {
		js_log(raw_data(msg), i32(len(msg)))
	}
}

@(private)
wstatus :: proc(code: i32, msg: string) {
	js_on_status(code, raw_data(msg) if len(msg) > 0 else nil, i32(len(msg)))
}

@(private)
wsend :: proc(data: []u8) {
	if len(data) > 0 {
		js_send_bytes(raw_data(data), i32(len(data)))
	}
}

@(private)
send_dvc :: proc(s: ^Wasm_Session, dvc_id: u32, payload: []u8) {
	if s.drdynvc_chan_id == 0 {
		return
	}
	chunks := dvc.encode_data_messages(dvc_id, payload, context.temp_allocator)
	for ch in chunks {
		wsend(pdu.encode_mcs_send_data_request(s.user_id, s.drdynvc_chan_id, ch, context.temp_allocator))
	}
}

@(private)
send_svc :: proc(s: ^Wasm_Session, chan_id: u16, payload: []u8, flags: u32) {
	if chan_id == 0 {
		return
	}
	chunks := dvc.encode_svc_chunks(payload, flags, context.temp_allocator)
	for ch in chunks {
		wsend(pdu.encode_mcs_send_data_request(s.user_id, chan_id, ch, context.temp_allocator))
	}
}

@(private)
session_cleanup :: proc(s: ^Wasm_Session) {
	if s == nil {
		return
	}
	if s.has_provider {
		auth.provider_destroy(&s.provider)
		s.has_provider = false
	}
	s.has_cssp = false
	if len(s.password) > 0 {
		mem.zero_slice(s.password)
		delete(s.password)
	}
	delete(s.username)
	delete(s.domain)
	delete(s.rx_buf)
	delete(s.join_channels)
	dvc.manager_destroy(&s.dvc_mgr)
	egfx.zgfx_destroy(&s.zgfx)
	egfx.rfx_progressive_destroy(&s.rfx_prog)
	cliprdr.client_destroy(&s.clip)
	rdpsnd.client_destroy(&s.audio_client)
	dvc.svc_reassembler_destroy(&s.audio_svc)
	rdpsnd.rdpdr_stub_destroy(&s.rdpdr_stub)
	dvc.svc_reassembler_destroy(&s.rdpdr_svc)
	for _, surf in s.surfaces {
		delete(surf.pixels)
	}
	delete(s.surfaces)
	free(s)
}

// ============================================================================
// Exported WASM API for JavaScript
// ============================================================================

@(export)
ordp_wasm_alloc :: proc "c" (n: i32) -> rawptr {
	context = runtime.default_context()
	if n <= 0 {
		return nil
	}
	data, err := mem.alloc(int(n))
	if err != nil {
		return nil
	}
	return data
}

@(export)
ordp_wasm_free :: proc "c" (ptr: rawptr) {
	context = runtime.default_context()
	if ptr != nil {
		mem.free(ptr)
	}
}

@(export)
ordp_session_destroy :: proc "c" () {
	context = runtime.default_context()
	if g_sess != nil {
		session_cleanup(g_sess)
		g_sess = nil
	}
}

@(export)
ordp_session_start :: proc "c" (
	user_ptr: rawptr, user_len: i32,
	pass_ptr: rawptr, pass_len: i32,
	dom_ptr: rawptr, dom_len: i32,
	width, height, scale_pct: i32,
	selected_proto: u32,
	pubkey_ptr: rawptr, pubkey_len: i32,
	cert_sha256_ptr: rawptr, cert_sha256_len: i32,
) -> i32 {
	context = runtime.default_context()
	free_all(context.temp_allocator)

	if g_sess != nil {
		session_cleanup(g_sess)
		g_sess = nil
	}

	user_s := string(([^]u8)(user_ptr)[:max(int(user_len), 0)]) if user_ptr != nil else ""
	pass_s := ([^]u8)(pass_ptr)[:max(int(pass_len), 0)] if pass_ptr != nil else nil
	dom_s := string(([^]u8)(dom_ptr)[:max(int(dom_len), 0)]) if dom_ptr != nil else ""
	pubkey := ([^]u8)(pubkey_ptr)[:max(int(pubkey_len), 0)] if pubkey_ptr != nil else nil
	sha256_slice := ([^]u8)(cert_sha256_ptr)[:max(int(cert_sha256_len), 0)] if cert_sha256_ptr != nil else nil

	s := new(Wasm_Session)
	s.rx_buf = make([dynamic]u8, 0, 65536)
	s.username = strings.clone(user_s)
	if len(pass_s) > 0 {
		s.password = slice.clone(pass_s)
	}
	s.domain = strings.clone(dom_s)
	s.width = max(int(width) & ~int(1), 320)
	s.height = max(int(height) & ~int(1), 200)
	s.scale_pct = u32(clamp(int(scale_pct), 100, 300))
	s.selected_proto = selected_proto
	s.join_channels = make([dynamic]u16, 0, 8)
	s.dvc_mgr = dvc.manager_init()
	s.zgfx = egfx.zgfx_init()
	s.rfx_prog = egfx.rfx_progressive_init()
	s.clip = cliprdr.client_init()
	s.audio_client = rdpsnd.client_init()
	s.audio_svc = dvc.svc_reassembler_init()
	s.rdpdr_stub = rdpsnd.rdpdr_stub_init("ordp-web")
	s.rdpdr_svc = dvc.svc_reassembler_init()
	s.surfaces = make(map[u16]Surface_Info, 8)
	g_sess = s

	if (selected_proto & pdu.SEC_PROTOCOL_HYBRID) != 0 {
		sha_arr: [32]u8
		has_cert := len(sha256_slice) == 32
		if has_cert {
			copy(sha_arr[:], sha256_slice)
		}
		creds := auth.Credentials {
			username    = s.username,
			password    = string(s.password),
			domain      = s.domain,
			workstation = "ORDP-WEB",
		}
		s.provider = auth.ntlm_provider_create(creds, sha_arr, has_cert, false)
		s.has_provider = true
		s.cssp = auth.credssp_init(s.provider, creds, slice.clone(pubkey), false)
		s.has_cssp = true
		s.phase = .CredSSP

		out_pdu, done, cerr := auth.credssp_step(&s.cssp, nil, context.temp_allocator)
		if cerr != .None {
			wstatus(STATUS_ERROR, "CredSSP init failed")
			return -1
		}
		if len(out_pdu) > 0 {
			wsend(out_pdu)
		}
		if done {
			begin_mcs_connect(s)
		}
		wstatus(STATUS_CONNECTING, "Authenticating (CredSSP)...")
	} else {
		begin_mcs_connect(s)
		wstatus(STATUS_CONNECTING, "Negotiating MCS/GCC...")
	}
	return 0
}

@(private)
begin_mcs_connect :: proc(s: ^Wasm_Session) {
	if s.has_provider {
		auth.provider_destroy(&s.provider)
		s.has_provider = false
	}
	s.has_cssp = false

	chans := [4]string{"drdynvc", cliprdr.CHANNEL_NAME, rdpsnd.SVC_CHANNEL_NAME, rdpsnd.RDPDR_CHANNEL_NAME}
	ci := pdu.encode_mcs_connect_initial(
		pdu.Client_GCC_Config {
			desktop_width        = u16(s.width),
			desktop_height       = u16(s.height),
			desktop_scale_factor = s.scale_pct,
			client_name          = "ordp-web",
			selected_protocol    = s.selected_proto,
			channels             = chans[:],
		},
		context.temp_allocator,
	)
	wsend(ci)
	s.phase = .MCS_Connect_Response
}

@(export)
ordp_on_recv :: proc "c" (ptr: rawptr, n: i32) {
	context = runtime.default_context()
	free_all(context.temp_allocator)

	s := g_sess
	if s == nil || ptr == nil || n <= 0 || s.phase == .Closed || s.phase == .Idle {
		return
	}
	incoming := ([^]u8)(ptr)[:int(n)]
	append(&s.rx_buf, ..incoming)

	for len(s.rx_buf) > 0 {
		if s.phase == .CredSSP {
			der_len, ready, bad := peek_der_len(s.rx_buf[:])
			if bad {
				wstatus(STATUS_ERROR, "Invalid CredSSP DER frame")
				s.phase = .Closed
				return
			}
			if !ready {
				return
			}
			der_pdu := slice.clone(s.rx_buf[:der_len], context.temp_allocator)
			consume_rx(s, der_len)

			out_pdu, done, cerr := auth.credssp_step(&s.cssp, der_pdu, context.temp_allocator)
			if cerr != .None {
				wstatus(STATUS_ERROR, "Authentication failed (check username/password)")
				s.phase = .Closed
				return
			}
			if len(out_pdu) > 0 {
				wsend(out_pdu)
			}
			if done {
				wlog("[ordp-wasm] CredSSP authentication complete")
				begin_mcs_connect(s)
			}
			continue
		}

		// TPKT or Fast-Path frame extraction
		if len(s.rx_buf) < 2 {
			return
		}
		b0 := s.rx_buf[0]
		if b0 == pdu.TPKT_VERSION {
			if len(s.rx_buf) < 4 {
				return
			}
			frame_len := (int(s.rx_buf[2]) << 8) | int(s.rx_buf[3])
			if frame_len < 4 {
				s.phase = .Closed
				return
			}
			if len(s.rx_buf) < frame_len {
				return
			}
			body := slice.clone(s.rx_buf[4:frame_len], context.temp_allocator)
			consume_rx(s, frame_len)
			handle_tpkt_frame(s, body)
		} else if (b0 & 0x03) == 0 {
			b1 := s.rx_buf[1]
			hdr_len := 2
			frame_len := int(b1)
			if (b1 & 0x80) != 0 {
				if len(s.rx_buf) < 3 {
					return
				}
				hdr_len = 3
				frame_len = ((int(b1) & 0x7F) << 8) | int(s.rx_buf[2])
			}
			if frame_len < hdr_len {
				s.phase = .Closed
				return
			}
			if len(s.rx_buf) < frame_len {
				return
			}
			payload := slice.clone(s.rx_buf[hdr_len:frame_len], context.temp_allocator)
			consume_rx(s, frame_len)
			if s.phase == .Active {
				handle_fast_path(s, payload)
			}
		} else {
			wstatus(STATUS_ERROR, "Unexpected RDP framing byte")
			s.phase = .Closed
			return
		}
	}
}

@(private)
consume_rx :: proc(s: ^Wasm_Session, n: int) {
	if n >= len(s.rx_buf) {
		clear(&s.rx_buf)
		return
	}
	rem := len(s.rx_buf) - n
	copy(s.rx_buf[:rem], s.rx_buf[n:])
	resize(&s.rx_buf, rem)
}

@(private)
peek_der_len :: proc(buf: []u8) -> (total_len: int, ready: bool, bad: bool) {
	if len(buf) < 2 {
		return 0, false, false
	}
	if buf[0] != 0x30 {
		return 0, false, true
	}
	b1 := buf[1]
	hdr := 2
	body_len := 0
	if (b1 & 0x80) == 0 {
		body_len = int(b1)
	} else {
		nbytes := int(b1 & 0x7F)
		if nbytes == 0 || nbytes > 4 {
			return 0, false, true
		}
		if len(buf) < 2 + nbytes {
			return 0, false, false
		}
		hdr = 2 + nbytes
		for i in 0 ..< nbytes {
			body_len = (body_len << 8) | int(buf[2 + i])
		}
	}
	total := hdr + body_len
	if len(buf) < total {
		return total, false, false
	}
	return total, true, false
}

@(private)
handle_tpkt_frame :: proc(s: ^Wasm_Session, tpkt_body: []u8) {
	x224_body, e0 := pdu.x224_unwrap_data(tpkt_body)
	if e0 != .None {
		return
	}

	switch s.phase {
	case .MCS_Connect_Response:
		gcc_info, gcc_err := pdu.decode_mcs_connect_response(x224_body)
		if gcc_err != .None {
			wstatus(STATUS_ERROR, "MCS/GCC Connect-Response failed")
			s.phase = .Closed
			return
		}
		defer pdu.server_gcc_info_destroy(&gcc_info)
		s.io_channel_id = gcc_info.io_channel_id
		if len(gcc_info.channel_ids) > 0 { s.drdynvc_chan_id = gcc_info.channel_ids[0] }
		if len(gcc_info.channel_ids) > 1 { s.cliprdr_chan_id = gcc_info.channel_ids[1] }
		if len(gcc_info.channel_ids) > 2 { s.rdpsnd_chan_id = gcc_info.channel_ids[2] }
		if len(gcc_info.channel_ids) > 3 { s.rdpdr_chan_id = gcc_info.channel_ids[3] }
		wsend(pdu.encode_mcs_erect_domain(context.temp_allocator))
		wsend(pdu.encode_mcs_attach_user_request(context.temp_allocator))
		s.phase = .MCS_Attach_User

	case .MCS_Attach_User:
		uid, err := pdu.decode_mcs_attach_user_confirm(x224_body)
		if err != .None {
			wstatus(STATUS_ERROR, "MCS AttachUserConfirm failed")
			s.phase = .Closed
			return
		}
		s.user_id = uid
		clear(&s.join_channels)
		append(&s.join_channels, s.user_id)
		append(&s.join_channels, s.io_channel_id)
		if s.drdynvc_chan_id != 0 { append(&s.join_channels, s.drdynvc_chan_id) }
		if s.cliprdr_chan_id != 0 { append(&s.join_channels, s.cliprdr_chan_id) }
		if s.rdpsnd_chan_id != 0  { append(&s.join_channels, s.rdpsnd_chan_id) }
		if s.rdpdr_chan_id != 0   { append(&s.join_channels, s.rdpdr_chan_id) }
		s.join_idx = 0
		wsend(pdu.encode_mcs_channel_join_request(s.user_id, s.join_channels[0], context.temp_allocator))
		s.phase = .MCS_Channel_Join

	case .MCS_Channel_Join:
		if _, err := pdu.decode_mcs_channel_join_confirm(x224_body); err != .None {
			wstatus(STATUS_ERROR, "MCS ChannelJoinConfirm rejected")
			s.phase = .Closed
			return
		}
		s.join_idx += 1
		if s.join_idx < len(s.join_channels) {
			wsend(pdu.encode_mcs_channel_join_request(s.user_id, s.join_channels[s.join_idx], context.temp_allocator))
			return
		}
		info_pkt := pdu.encode_client_info_pdu(
			s.user_id,
			s.io_channel_id,
			s.domain,
			s.username,
			string(s.password),
			(s.selected_proto & pdu.SEC_PROTOCOL_HYBRID) != 0,
			false,
			false,
			nil,
			context.temp_allocator,
		)
		wsend(info_pkt)
		mem.zero_slice(info_pkt)
		if len(s.password) > 0 {
			mem.zero_slice(s.password)
			delete(s.password)
			s.password = nil
		}
		s.phase = .Wait_Demand_Active

	case .Wait_Demand_Active:
		ind, e1 := pdu.decode_mcs_send_data_indication(x224_body)
		if e1 != .None || ind.is_disconnect {
			wstatus(STATUS_DISCONNECTED, "Disconnected before Demand Active")
			s.phase = .Closed
			return
		}
		if pdu.is_license_pdu(ind.user_data) {
			return
		}
		if sc, e2 := pdu.decode_share_control(ind.user_data); e2 == .None && sc.pdu_type == pdu.PDUTYPE_DEMANDACTIVEPDU {
			if da, e3 := pdu.decode_demand_active(sc.payload); e3 == .None {
				s.share_id = da.share_id
				wsend(pdu.encode_confirm_active_pdu(s.user_id, s.io_channel_id, s.share_id, u16(s.width), u16(s.height), context.temp_allocator))
				wsend(pdu.encode_synchronize_pdu(s.user_id, s.io_channel_id, s.share_id, context.temp_allocator))
				wsend(pdu.encode_control_pdu(s.user_id, s.io_channel_id, s.share_id, pdu.CTRLACTION_COOPERATE, context.temp_allocator))
				wsend(pdu.encode_control_pdu(s.user_id, s.io_channel_id, s.share_id, pdu.CTRLACTION_REQUEST_CONTROL, context.temp_allocator))
				wsend(pdu.encode_font_list_pdu(s.user_id, s.io_channel_id, s.share_id, context.temp_allocator))
				s.phase = .Active
				js_on_reset_gfx(i32(s.width), i32(s.height))
				wstatus(STATUS_CONNECTED, "Connected")
			}
		}

	case .Active:
		ind, e1 := pdu.decode_mcs_send_data_indication(x224_body)
		if e1 != .None {
			return
		}
		if ind.is_disconnect {
			wstatus(STATUS_DISCONNECTED, "Server disconnected")
			s.phase = .Closed
			return
		}
		if ind.channel_id == s.drdynvc_chan_id && s.drdynvc_chan_id != 0 {
			ev, derr := dvc.manager_process_svc(&s.dvc_mgr, ind.user_data)
			if derr == .None {
				handle_dvc_event(s, ev)
			}
		} else if ind.channel_id == s.cliprdr_chan_id && s.cliprdr_chan_id != 0 {
			res, cerr := cliprdr.client_process_svc(&s.clip, ind.user_data, "", context.temp_allocator)
			if cerr == .None {
				for op in res.outgoing_pdus {
					send_svc(s, s.cliprdr_chan_id, op, dvc.CHANNEL_FLAG_SHOW_PROTOCOL)
				}
				if res.has_remote_text && len(res.remote_text) > 0 {
					js_on_clip_text(raw_data(res.remote_text), i32(len(res.remote_text)))
				}
			}
		} else if ind.channel_id == s.rdpsnd_chan_id && s.rdpsnd_chan_id != 0 {
			if payload, ready, rerr := dvc.svc_reassembler_feed(&s.audio_svc, ind.user_data); rerr == .None && ready && len(payload) > 0 {
				handle_audio_pdu(s, payload, false)
			}
		} else if ind.channel_id == s.rdpdr_chan_id && s.rdpdr_chan_id != 0 {
			if payload, ready, rerr := dvc.svc_reassembler_feed(&s.rdpdr_svc, ind.user_data); rerr == .None && ready && len(payload) > 0 {
				out_pdus, _ := rdpsnd.rdpdr_stub_process(&s.rdpdr_stub, payload, context.temp_allocator)
				for op in out_pdus {
					send_svc(s, s.rdpdr_chan_id, op, 0)
				}
			}
		} else if ind.channel_id == s.io_channel_id {
			if sc, e2 := pdu.decode_share_control(ind.user_data); e2 == .None {
				switch sc.pdu_type {
				case pdu.PDUTYPE_DEMANDACTIVEPDU:
					if da, e3 := pdu.decode_demand_active(sc.payload); e3 == .None {
						s.share_id = da.share_id
						s.finalized = false
						wsend(pdu.encode_confirm_active_pdu(s.user_id, s.io_channel_id, s.share_id, u16(s.width), u16(s.height), context.temp_allocator))
						wsend(pdu.encode_synchronize_pdu(s.user_id, s.io_channel_id, s.share_id, context.temp_allocator))
						wsend(pdu.encode_control_pdu(s.user_id, s.io_channel_id, s.share_id, pdu.CTRLACTION_COOPERATE, context.temp_allocator))
						wsend(pdu.encode_control_pdu(s.user_id, s.io_channel_id, s.share_id, pdu.CTRLACTION_REQUEST_CONTROL, context.temp_allocator))
						wsend(pdu.encode_font_list_pdu(s.user_id, s.io_channel_id, s.share_id, context.temp_allocator))
					}
				case pdu.PDUTYPE_DEACTIVATEALLPDU:
					s.finalized = false
				case pdu.PDUTYPE_DATAPDU:
					if sd, e3 := pdu.decode_share_data(sc.payload); e3 == .None {
						if sd.pdu_type2 == pdu.PDUTYPE2_FONTMAP {
							s.finalized = true
						} else if sd.pdu_type2 == pdu.PDUTYPE2_SET_ERROR_INFO_PDU && len(sd.payload) >= 4 {
							ec := wire.read_cursor_init(sd.payload)
							code, _ := wire.read_u32_le(&ec)
							if code != 0 {
								wstatus(STATUS_DISCONNECTED, pdu.error_info_description(code))
								s.phase = .Closed
							}
						}
					}
				}
			}
		}

	case .Idle, .CredSSP, .Closed:
	}
}

@(private)
handle_dvc_event :: proc(s: ^Wasm_Session, ev: dvc.Event) {
	switch ev.kind {
	case .Caps_Request:
		rsp := dvc.encode_caps_response(ev.version, context.temp_allocator)
		wsend(pdu.encode_mcs_send_data_request(s.user_id, s.drdynvc_chan_id, rsp, context.temp_allocator))

	case .Channel_Created:
		if ev.channel_name == dvc.EGFX_CHANNEL_NAME {
			s.egfx_dvc_id = ev.channel_id
			s.has_egfx_dvc = true
			rsp := dvc.encode_create_response(ev.channel_id, 0, context.temp_allocator)
			wsend(pdu.encode_mcs_send_data_request(s.user_id, s.drdynvc_chan_id, rsp, context.temp_allocator))
			// Advertise AVC420/AVC444 (browser WebCodecs decodes H.264 in hardware!)
			caps := egfx.encode_caps_advertise(true, context.temp_allocator)
			send_dvc(s, s.egfx_dvc_id, caps)
			wlog("[ordp-wasm] opened EGFX channel (WebCodecs H.264)")
		} else if ev.channel_name == dvc.DISP_CHANNEL_NAME {
			s.disp_dvc_id = ev.channel_id
			s.has_disp_dvc = true
			rsp := dvc.encode_create_response(ev.channel_id, 0, context.temp_allocator)
			wsend(pdu.encode_mcs_send_data_request(s.user_id, s.drdynvc_chan_id, rsp, context.temp_allocator))
		} else if ev.channel_name == rdpsnd.DVC_CHANNEL_NAME {
			s.audio_dvc_id = ev.channel_id
			s.has_audio_dvc = true
			rdpsnd.client_reset(&s.audio_client)
			rsp := dvc.encode_create_response(ev.channel_id, 0, context.temp_allocator)
			wsend(pdu.encode_mcs_send_data_request(s.user_id, s.drdynvc_chan_id, rsp, context.temp_allocator))
		} else {
			rsp := dvc.encode_create_response(ev.channel_id, 0xC0000001, context.temp_allocator)
			wsend(pdu.encode_mcs_send_data_request(s.user_id, s.drdynvc_chan_id, rsp, context.temp_allocator))
		}

	case .Channel_Data:
		if s.has_egfx_dvc && ev.channel_id == s.egfx_dvc_id {
			handle_egfx(s, ev.data)
		} else if s.has_disp_dvc && ev.channel_id == s.disp_dvc_id {
			if _, ok := dvc.decode_display_control_caps(ev.data); ok {
				s.disp_caps_ready = true
			}
		} else if s.has_audio_dvc && ev.channel_id == s.audio_dvc_id {
			handle_audio_pdu(s, ev.data, true)
		}

	case .Channel_Closed:
		if s.has_egfx_dvc && ev.channel_id == s.egfx_dvc_id { s.has_egfx_dvc = false }
		if s.has_disp_dvc && ev.channel_id == s.disp_dvc_id { s.has_disp_dvc = false; s.disp_caps_ready = false }
		if s.has_audio_dvc && ev.channel_id == s.audio_dvc_id { s.has_audio_dvc = false }

	case .None:
	}
}

@(private)
handle_audio_pdu :: proc(s: ^Wasm_Session, payload: []u8, via_dvc: bool) {
	res, err := rdpsnd.client_process_pdu(&s.audio_client, payload, context.temp_allocator)
	if err != .None {
		return
	}
	for op in res.outgoing_pdus {
		if via_dvc && s.has_audio_dvc {
			send_dvc(s, s.audio_dvc_id, op)
		} else {
			send_svc(s, s.rdpsnd_chan_id, op, 0)
		}
	}
	if res.has_wave {
		if res.wave.valid_audio && len(res.wave.data) > 0 {
			js_on_audio_pcm(
				i32(res.wave.format.samples_per_sec),
				i32(res.wave.format.channels),
				i32(res.wave.format.bits_per_sample),
				raw_data(res.wave.data),
				i32(len(res.wave.data)),
			)
		}
		confirm := rdpsnd.encode_wave_confirm(res.wave.timestamp, res.wave.block_no, context.temp_allocator)
		if via_dvc && s.has_audio_dvc {
			send_dvc(s, s.audio_dvc_id, confirm)
		} else {
			send_svc(s, s.rdpsnd_chan_id, confirm, 0)
		}
	}
}

@(private)
handle_egfx :: proc(s: ^Wasm_Session, raw_dvc: []u8) {
	decompressed := make([dynamic]u8, 0, len(raw_dvc) * 2, context.temp_allocator)
	if egfx.zgfx_decompress(&s.zgfx, raw_dvc, &decompressed) != .None {
		return
	}
	c := wire.read_cursor_init(decompressed[:])
	for wire.remaining(&c) >= 8 {
		pdu_item, perr := egfx.read_next_pdu(&c)
		if perr != .None {
			break
		}
		switch pdu_item.cmd_id {
		case egfx.CMD_RESETGRAPHICS:
			if rg, e := egfx.decode_reset_graphics(pdu_item.payload); e == .None {
				s.width = int(rg.width)
				s.height = int(rg.height)
				for _, surf in s.surfaces {
					delete(surf.pixels)
				}
				clear(&s.surfaces)
				egfx.rfx_progressive_reset(&s.rfx_prog)
				js_on_reset_gfx(i32(s.width), i32(s.height))
			}

		case egfx.CMD_CREATESURFACE:
			if cs, e := egfx.decode_create_surface(pdu_item.payload); e == .None {
				if old, exists := s.surfaces[cs.surface_id]; exists {
					delete(old.pixels)
				}
				egfx.rfx_progressive_delete_surface(&s.rfx_prog, cs.surface_id)
				s.surfaces[cs.surface_id] = Surface_Info{width = int(cs.width), height = int(cs.height)}
			}

		case egfx.CMD_DELETESURFACE:
			if len(pdu_item.payload) >= 2 {
				dc := wire.read_cursor_init(pdu_item.payload)
				sid, _ := wire.read_u16_le(&dc)
				if old, exists := s.surfaces[sid]; exists {
					delete(old.pixels)
				}
				delete_key(&s.surfaces, sid)
				egfx.rfx_progressive_delete_surface(&s.rfx_prog, sid)
			}

		case egfx.CMD_MAPSURFACETOOUTPUT:
			if m, e := egfx.decode_map_surface_to_output(pdu_item.payload); e == .None {
				if surf, exists := &s.surfaces[m.surface_id]; exists {
					surf.origin_x = int(m.origin_x)
					surf.origin_y = int(m.origin_y)
					surf.mapped = true
				}
			}

		case egfx.CMD_MAPSURFACETOSCALEDOUTPUT:
			if m, e := egfx.decode_map_surface_to_scaled_output(pdu_item.payload); e == .None {
				if surf, exists := &s.surfaces[m.surface_id]; exists {
					surf.origin_x = int(m.origin_x)
					surf.origin_y = int(m.origin_y)
					surf.mapped = true
				}
			}

		case egfx.CMD_WIRETOSURFACE_1:
			if w1, e := egfx.decode_wire_to_surface_1(pdu_item.payload); e == .None {
				ox, oy := 0, 0
				if surf, exists := s.surfaces[w1.surface_id]; exists {
					ox = surf.origin_x
					oy = surf.origin_y
				}
				rx := ox + int(w1.dest_rect.left)
				ry := oy + int(w1.dest_rect.top)
				rw := int(w1.dest_rect.right) - int(w1.dest_rect.left)
				rh := int(w1.dest_rect.bottom) - int(w1.dest_rect.top)

				switch w1.codec_id {
				case egfx.CODEC_UNCOMPRESSED:
					if rw > 0 && rh > 0 && len(w1.bitmap_data) >= rw * rh * 4 {
						// Convert BGRA/BGRX -> RGBA for HTML5 Canvas ImageData
						rgba := make([]u8, rw * rh * 4, context.temp_allocator)
						for i := 0; i + 3 < len(rgba); i += 4 {
							rgba[i + 0] = w1.bitmap_data[i + 2]
							rgba[i + 1] = w1.bitmap_data[i + 1]
							rgba[i + 2] = w1.bitmap_data[i + 0]
							rgba[i + 3] = 255
						}
						js_on_rgba_rect(i32(rx), i32(ry), i32(rw), i32(rh), raw_data(rgba), i32(len(rgba)))
					}
				case egfx.CODEC_AVC420:
					if avc, aerr := egfx.decode_avc420_stream(w1.bitmap_data, context.temp_allocator); aerr == .None && len(avc.h264_annexb) > 0 {
						js_on_h264_nalu(i32(w1.surface_id), 0, raw_data(avc.h264_annexb), i32(len(avc.h264_annexb)), i32(rx), i32(ry), i32(rw), i32(rh))
					}
				case egfx.CODEC_AVC444, egfx.CODEC_AVC444V2:
					if avc4, aerr := egfx.decode_avc444_stream(w1.bitmap_data, context.temp_allocator); aerr == .None {
						if avc4.has_main && len(avc4.main_stream.h264_annexb) > 0 {
							js_on_h264_nalu(i32(w1.surface_id), 0, raw_data(avc4.main_stream.h264_annexb), i32(len(avc4.main_stream.h264_annexb)), i32(rx), i32(ry), i32(rw), i32(rh))
						}
					}
				}
			}

		case egfx.CMD_WIRETOSURFACE_2:
			if w2, e := egfx.decode_wire_to_surface_2(pdu_item.payload); e == .None && w2.codec_id == egfx.CODEC_CAPROGRESSIVE {
				if surf, exists := &s.surfaces[w2.surface_id]; exists && surf.width > 0 && surf.height > 0 {
					if surf.pixels == nil {
						surf.pixels = make([]u8, surf.width * surf.height * 4)
					}
					if dr, has_dirty, ok := egfx.rfx_progressive_decode(&s.rfx_prog, w2.surface_id, w2.codec_context_id, w2.bitmap_data, surf.pixels, surf.width, surf.height, surf.width * 4); ok && has_dirty {
						x0 := int(dr.left)
						y0 := int(dr.top)
						rw := int(dr.right) - x0
						rh := int(dr.bottom) - y0
						if rw > 0 && rh > 0 {
							rgba := make([]u8, rw * rh * 4, context.temp_allocator)
							for row in 0 ..< rh {
								src_off := ((y0 + row) * surf.width + x0) * 4
								dst_off := row * rw * 4
								for col in 0 ..< rw {
									si := src_off + col * 4
									di := dst_off + col * 4
									rgba[di + 0] = surf.pixels[si + 2]
									rgba[di + 1] = surf.pixels[si + 1]
									rgba[di + 2] = surf.pixels[si + 0]
									rgba[di + 3] = 255
								}
							}
							js_on_rgba_rect(i32(surf.origin_x + x0), i32(surf.origin_y + y0), i32(rw), i32(rh), raw_data(rgba), i32(len(rgba)))
						}
					}
				}
			}

		case egfx.CMD_DELETEENCODINGCONTEXT:
			if dec, e := egfx.decode_delete_encoding_context(pdu_item.payload); e == .None {
				egfx.rfx_progressive_delete_context(&s.rfx_prog, dec.surface_id, dec.codec_context_id)
			}

		case egfx.CMD_ENDFRAME:
			if frame_id, e := egfx.decode_end_frame(pdu_item.payload); e == .None {
				s.frames_decoded += 1
				ack := egfx.encode_frame_acknowledge(0, frame_id, s.frames_decoded, context.temp_allocator)
				send_dvc(s, s.egfx_dvc_id, ack)
			}
		}
	}
}

@(private)
handle_fast_path :: proc(s: ^Wasm_Session, payload: []u8) {
	s.finalized = true
	c := wire.read_cursor_init(payload)
	for wire.remaining(&c) > 0 {
		upd, err := pdu.decode_fast_path_update(&c)
		if err != .None {
			break
		}
		_ = upd
	}
}

@(export)
ordp_send_key :: proc "c" (scancode: u32, extended: u32, pressed: u32) {
	context = runtime.default_context()
	free_all(context.temp_allocator)
	s := g_sess
	if s == nil || s.phase != .Active {
		return
	}
	flags: u8 = 0
	if pressed == 0 {
		flags |= pdu.FASTPATH_INPUT_KBDFLAGS_RELEASE
	}
	if extended != 0 {
		flags |= pdu.FASTPATH_INPUT_KBDFLAGS_EXTENDED
	}
	wsend(pdu.encode_fast_path_key_event(u8(scancode & 0xFF), flags, context.temp_allocator))
}

@(export)
ordp_send_mouse :: proc "c" (flags: u32, x: u32, y: u32) {
	context = runtime.default_context()
	free_all(context.temp_allocator)
	s := g_sess
	if s == nil || s.phase != .Active {
		return
	}
	wsend(pdu.encode_fast_path_mouse_event(u16(flags & 0xFFFF), u16(x), u16(y), context.temp_allocator))
}

@(export)
ordp_send_resize :: proc "c" (w: u32, h: u32, scale_pct: u32) {
	context = runtime.default_context()
	free_all(context.temp_allocator)
	s := g_sess
	if s == nil || s.phase != .Active || !s.has_disp_dvc || !s.disp_caps_ready {
		return
	}
	rw := clamp(int(w) & ~int(3), 320, 3840)
	rh := clamp(int(h) & ~int(3), 200, 2160)
	pkt := dvc.encode_display_monitor_layout(rw, rh, scale_pct, 0, context.temp_allocator)
	send_dvc(s, s.disp_dvc_id, pkt)
}

@(export)
ordp_set_clipboard_text :: proc "c" (ptr: rawptr, n: i32) {
	context = runtime.default_context()
	free_all(context.temp_allocator)
	s := g_sess
	if s == nil || s.phase != .Active || ptr == nil || n <= 0 {
		return
	}
	text := string(([^]u8)(ptr)[:int(n)])
	if fl, ok := cliprdr.client_notify_local_text(&s.clip, text, context.temp_allocator); ok {
		send_svc(s, s.cliprdr_chan_id, fl, dvc.CHANNEL_FLAG_SHOW_PROTOCOL)
	}
}

main :: proc() {}
