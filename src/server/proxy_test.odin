#+build !js
package server

import "core:fmt"
import "core:strings"
import "core:testing"
import "core:thread"
import "../auth"
import "../pdu"
import "../tls"

@(test)
test_macos_keymap_coverage :: proc(t: ^testing.T) {
	Case :: struct {
		sc:  u8,
		ext: bool,
		vk:  u16,
	}
	cases := [?]Case{
		{0x01, false, 0x35}, // Escape
		{0x1E, false, 0x00}, // A
		{0x2C, false, 0x06}, // Z
		{0x1C, false, 0x24}, // Return
		{0x39, false, 0x31}, // Space
		{0x0E, false, 0x33}, // Backspace
		{0x2A, false, 0x38}, // Left Shift
		{0x36, false, 0x3C}, // Right Shift
		{0x1D, false, 0x3B}, // Left Control
		{0x1D, true,  0x3E}, // Right Control
		{0x38, false, 0x3A}, // Left Option/Alt
		{0x38, true,  0x3D}, // Right Option/Alt
		{0x5B, true,  0x37}, // Left Command/Super
		{0x5C, true,  0x36}, // Right Command/Super
		{0x3B, false, 0x7A}, // F1
		{0x58, false, 0x6F}, // F12
		{0x48, true,  0x7E}, // Up
		{0x50, true,  0x7D}, // Down
		{0x4B, true,  0x7B}, // Left
		{0x4D, true,  0x7C}, // Right
		{0x47, true,  0x73}, // Home
		{0x4F, true,  0x77}, // End
		{0x53, true,  0x75}, // Forward Delete
	}
	for tc in cases {
		vk, ok := rdp_scancode_to_macos_keycode(tc.sc, tc.ext)
		testing.expect(t, ok)
		testing.expect_value(t, vk, tc.vk)
	}
	_, bad := rdp_scancode_to_macos_keycode(0xFF, true)
	testing.expect(t, !bad)
}

@(test)
test_parse_host_port :: proc(t: ^testing.T) {
	h, p, hp, ok := parse_host_port("0.0.0.0:3399", "0.0.0.0", 3389)
	testing.expect(t, ok && hp)
	testing.expect_value(t, h, "0.0.0.0")
	testing.expect_value(t, p, u16(3399))

	h2, p2, hp2, ok2 := parse_host_port(":3399", "0.0.0.0", 3389)
	testing.expect(t, ok2 && hp2)
	testing.expect_value(t, h2, "0.0.0.0")
	testing.expect_value(t, p2, u16(3399))

	h3, p3, hp3, ok3 := parse_host_port("127.0.0.1", "0.0.0.0", 3389)
	testing.expect(t, ok3 && !hp3)
	testing.expect_value(t, h3, "127.0.0.1")
	testing.expect_value(t, p3, u16(3389))

	_, _, _, ok4 := parse_host_port("0.0.0.0:99999", "0.0.0.0", 3389)
	testing.expect(t, !ok4)
}

when ODIN_OS != .Windows {
	@(test)
	test_pq_tls_proxy_and_client_tunnel_end_to_end :: proc(t: ^testing.T) {
		// 1. Inner RDP server (simulates local Windows RDS on 127.0.0.1:<inner_port> with RSA cert + CredSSP/NLA).
		inner_tls, ierr := tls.server_tls_init("", "", "win-rds-inner", false, "rsa")
		testing.expect_value(t, ierr, tls.Error.None)
		defer tls.server_tls_destroy(&inner_tls)

		store := auth.ntlm_store_init()
		defer auth.ntlm_store_destroy(&store)
		auth.ntlm_store_set_password(&store, "alice", "WORKGROUP", "TunnelSecret99!")

		inner_ln, iberr := tls.listener_bind("127.0.0.1", 0)
		testing.expect_value(t, iberr, tls.Error.None)
		defer tls.listener_close(&inner_ln)

		inner_cfg := Server_Config {
			auth_mode    = .CredSSP,
			use_pam      = false,
			backend      = .Test,
			encoder_mode = .None,
			no_clipboard = true,
			no_audio     = true,
		}

		Inner_Args :: struct {
			ln:      ^tls.Listener,
			cfg:     ^Server_Config,
			srv_tls: ^tls.Server_TLS,
			store:   ^auth.NTLM_User_Store,
		}
		iargs := Inner_Args{ln = &inner_ln, cfg = &inner_cfg, srv_tls = &inner_tls, store = &store}
		inner_th := thread.create(proc(th: ^thread.Thread) {
			a := cast(^Inner_Args)th.data
			tr, peer, aerr := tls.listener_accept(a.ln, false)
			if aerr != .None {
				return
			}
			handle_client_connection(tr, peer, a.cfg, a.srv_tls, a.store, nil)
		})
		inner_th.data = &iargs
		inner_th.init_context = context
		thread.start(inner_th)
		defer {
			thread.join(inner_th)
			thread.destroy(inner_th)
		}

		// 2. Outer PQ-TLS proxy server (uses ML-DSA-65 if OpenSSL 3.5+ supports it, else RSA).
		outer_cert_type := "mldsa65"
		outer_tls, oerr := tls.server_tls_init("", "", "ordpd-pq-proxy", false, outer_cert_type)
		if oerr != .None {
			outer_cert_type = "rsa"
			outer_tls, oerr = tls.server_tls_init("", "", "ordpd-pq-proxy", false, outer_cert_type)
		}
		testing.expect_value(t, oerr, tls.Error.None)
		defer tls.server_tls_destroy(&outer_tls)

		proxy_ln, pberr := tls.listener_bind("127.0.0.1", 0)
		testing.expect_value(t, pberr, tls.Error.None)
		defer tls.listener_close(&proxy_ln)

		proxy_stop := false
		Proxy_Args :: struct {
			ln:          ^tls.Listener,
			target_port: u16,
			srv_tls:     ^tls.Server_TLS,
			stop:        ^bool,
		}
		pargs := Proxy_Args{ln = &proxy_ln, target_port = inner_ln.port, srv_tls = &outer_tls, stop = &proxy_stop}
		proxy_th := thread.create(proc(th: ^thread.Thread) {
			a := cast(^Proxy_Args)th.data
			tr, peer, aerr := tls.listener_accept(a.ln, false)
			if aerr != .None {
				return
			}
			handle_proxy_connection(tr, peer, "127.0.0.1", a.target_port, a.srv_tls, a.stop, false)
		})
		proxy_th.data = &pargs
		proxy_th.init_context = context
		thread.start(proxy_th)
		defer {
			proxy_stop = true
			thread.join(proxy_th)
			thread.destroy(proxy_th)
		}

		// 3. Client opens outer PQ-TLS tunnel (`--pq-tunnel`).
		tun, terr := tls.pq_tunnel_connect("127.0.0.1", proxy_ln.port, false)
		testing.expect_value(t, terr, tls.Error.None)
		defer tls.pq_tunnel_stop(tun)

		testing.expect_value(t, tun.tls_version, "TLSv1.3")
		if outer_cert_type == "mldsa65" {
			testing.expect_value(t, tun.cert_key_type, "ML-DSA-65")
			testing.expect(t, strings.contains(tun.tls_group, "MLKEM"))
		}

		local_port, rerr := tls.pq_tunnel_begin_relay(tun)
		testing.expect_value(t, rerr, tls.Error.None)
		testing.expect(t, local_port > 0)

		// 4. Inner RDP client connects over local loopback tunnel and completes full inner TLS + CredSSP/NLA + MCS!
		tr, cerr := tls.transport_connect("127.0.0.1", local_port, false)
		testing.expect_value(t, cerr, tls.Error.None)
		defer tls.transport_close(&tr)

		req := pdu.encode_x224_connection_request(pdu.SEC_PROTOCOL_HYBRID, "alice", context.temp_allocator)
		testing.expect_value(t, tls.transport_write_all(&tr, req), tls.Error.None)

		pkt := make([dynamic]u8, 0, 4096)
		defer delete(pkt)
		testing.expect_value(t, read_tpkt_blocking(&tr, &pkt), tls.Error.None)
		conf, nerr := pdu.decode_x224_connection_confirm(pkt[:])
		testing.expect_value(t, nerr, pdu.Error.None)
		testing.expect_value(t, conf.selected_protocol, pdu.SEC_PROTOCOL_HYBRID)

		// Inner TLS handshake (must receive inner RSA cert, NOT outer ML-DSA cert, proving zero MITM!)
		testing.expect_value(t, tls.transport_upgrade_tls(&tr), tls.Error.None)
		testing.expect_value(t, tr.cert_key_type, "RSA")

		// Full CredSSP/NTLMv2 handshake bound to inner TLS cert pubkey + Channel Bindings!
		creds := auth.Credentials{username = "alice", password = "TunnelSecret99!", domain = "WORKGROUP", workstation = "TEST"}
		prov := auth.ntlm_provider_create(creds, tr.peer_cert_sha256, tr.has_peer_cert, false)
		defer auth.provider_destroy(&prov)
		cssp := auth.credssp_init(prov, creds, tr.peer_pubkey, false)

		var_in: []u8 = nil
		for {
			out_pdu, done, cred_err := auth.credssp_step(&cssp, var_in, context.temp_allocator)
			testing.expect_value(t, cred_err, auth.Error.None)
			if len(out_pdu) > 0 {
				testing.expect_value(t, tls.transport_write_all(&tr, out_pdu), tls.Error.None)
			}
			if done {
				break
			}
			testing.expect_value(t, read_der_pdu_blocking(&tr, &pkt), tls.Error.None)
			var_in = pkt[:]
		}

		// Cleanly send MCS Disconnect to tear down inner session
		_ = tls.transport_write_all(&tr, pdu.encode_mcs_disconnect_provider(context.temp_allocator))
		fmt.printf("[pq-proxy-test] outer=%s/%s/%s wrapped inner=%s+CredSSP cleanly\n",
			tun.tls_version, tun.tls_group, tun.cert_key_type, tr.cert_key_type)
	}
}
