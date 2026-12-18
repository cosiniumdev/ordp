#+build !js
package auth

import "core:crypto"
import "core:fmt"
import "core:mem"
import "core:slice"
import "../wire"

// MS-CSSP (CredSSP v2..v6) server state machine.

NTSTATUS_LOGON_FAILURE :: u32(0xC000006D)

wipe_string :: proc(s: string) {
	if len(s) > 0 {
		b := transmute([]u8)s
		mem.zero_explicit(raw_data(b), len(b))
	}
}

// Decode TSCredentials { [0] credType=1, [1] TSPasswordCreds { [0] domain, [1] username, [2] password } }.
decode_ts_password_creds :: proc(raw: []u8, allocator := context.allocator) -> (creds: Credentials, err: Error) {
	c := wire.read_cursor_init(raw)
	seq_len, e0 := wire.ber_read_sequence_tag(&c)
	if e0 != .None || wire.remaining(&c) < seq_len {
		return creds, .Wire_Error
	}
	sub, _ := wire.read_slice(&c, seq_len)
	sc := wire.read_cursor_init(sub)

	// [0] credType INTEGER
	if _, e := wire.ber_read_context_tag(&sc, 0); e != .None {
		return creds, .Wire_Error
	}
	cred_type, e_ct := wire.ber_read_integer(&sc)
	if e_ct != .None || cred_type != 1 {
		return creds, .Invalid_Token
	}

	// [1] credentials OCTET STRING containing TSPasswordCreds SEQUENCE
	if _, e := wire.ber_read_context_tag(&sc, 1); e != .None {
		return creds, .Wire_Error
	}
	pw_bytes, e_pw := wire.ber_read_octet_string(&sc)
	if e_pw != .None {
		return creds, .Wire_Error
	}

	pc := wire.read_cursor_init(pw_bytes)
	pw_seq_len, e_ps := wire.ber_read_sequence_tag(&pc)
	if e_ps != .None || wire.remaining(&pc) < pw_seq_len {
		return creds, .Wire_Error
	}
	pw_sub, _ := wire.read_slice(&pc, pw_seq_len)
	fc := wire.read_cursor_init(pw_sub)

	read_utf16_field :: proc(rc: ^wire.Read_Cursor, tag: u8, alloc: mem.Allocator) -> (string, Error) {
		if _, e := wire.ber_read_context_tag(rc, tag); e != .None {
			return "", .Wire_Error
		}
		oct, e_oct := wire.ber_read_octet_string(rc)
		if e_oct != .None {
			return "", .Wire_Error
		}
		return wire.decode_utf16_le(oct, alloc), .None
	}

	dom, e_d := read_utf16_field(&fc, 0, allocator)
	if e_d != .None {
		return creds, e_d
	}
	usr, e_u := read_utf16_field(&fc, 1, allocator)
	if e_u != .None {
		delete(dom, allocator)
		return creds, e_u
	}
	pwd, e_p := read_utf16_field(&fc, 2, allocator)
	if e_p != .None {
		delete(dom, allocator)
		delete(usr, allocator)
		return creds, e_p
	}

	creds.domain = dom
	creds.username = usr
	creds.password = pwd
	return creds, .None
}

CredSSP_Server_State :: enum {
	Wait_Negotiate,
	Wait_Authenticate,
	Wait_Auth_Info,
	Done,
}

CredSSP_Server :: struct {
	state:          CredSSP_Server_State,
	ntlm:           NTLM_Server,
	store:          ^NTLM_User_Store,
	server_pubkey:  []u8,
	client_version: u32,
	verbose:        bool,
	creds:          Credentials,
	allocator:      mem.Allocator,
}

credssp_server_init :: proc(
	store: ^NTLM_User_Store,
	server_pubkey: []u8,
	cert_sha256: [32]u8 = {},
	target_name := "ORDPD",
	verbose := false,
	allocator := context.allocator,
) -> CredSSP_Server {
	return CredSSP_Server {
		state          = .Wait_Negotiate,
		ntlm           = ntlm_server_init(target_name, cert_sha256, check_cbt = true, verbose = verbose, allocator = allocator),
		store          = store,
		server_pubkey  = server_pubkey,
		client_version = CREDSSP_CLIENT_VERSION,
		verbose        = verbose,
		allocator      = allocator,
	}
}

credssp_server_destroy :: proc(s: ^CredSSP_Server) {
	if s == nil {
		return
	}
	ntlm_server_destroy(&s.ntlm)
	wipe_string(s.creds.password)
	delete(s.creds.password, s.allocator)
	delete(s.creds.username, s.allocator)
	delete(s.creds.domain, s.allocator)
	s.creds = {}
}

// Advance CredSSP server state machine on each incoming client TSRequest DER PDU.
// When authentication fails, returns a non-empty error TSRequest in `out_pdu` alongside `.Server_Rejected`
// so the caller can transmit the NTSTATUS before closing the connection.
credssp_server_step :: proc(
	s: ^CredSSP_Server,
	in_pdu: []u8,
	allocator := context.allocator,
) -> (out_pdu: []u8, done: bool, err: Error) {
	req, dec_err := decode_ts_request(in_pdu)
	if dec_err != .None {
		return nil, false, dec_err
	}

	switch s.state {
	case .Wait_Negotiate:
		s.client_version = min(CREDSSP_CLIENT_VERSION, req.version)
		if s.verbose {
			fmt.printf("[credssp-srv] <- TSRequest(v=%d, negoToken=%dB)\n", req.version, len(req.nego_token))
		}
		if len(req.nego_token) == 0 {
			return nil, false, .Invalid_Token
		}
		challenge, nerr := ntlm_server_process_negotiate(&s.ntlm, req.nego_token, context.temp_allocator)
		if nerr != .None {
			return nil, false, nerr
		}
		resp := TS_Request {
			version    = CREDSSP_CLIENT_VERSION,
			nego_token = challenge,
		}
		s.state = .Wait_Authenticate
		if s.verbose {
			fmt.printf("[credssp-srv] -> TSRequest(v=%d, negoToken=%dB)\n", resp.version, len(resp.nego_token))
		}
		return encode_ts_request(resp, allocator), false, .None

	case .Wait_Authenticate:
		if s.verbose {
			fmt.printf(
				"[credssp-srv] <- TSRequest(v=%d, negoToken=%dB, pubKeyAuth=%dB, clientNonce=%dB)\n",
				req.version,
				len(req.nego_token),
				len(req.pub_key_auth),
				len(req.client_nonce),
			)
		}
		if len(req.nego_token) == 0 || len(req.pub_key_auth) == 0 {
			return nil, false, .Invalid_Token
		}
		nerr := ntlm_server_process_authenticate(&s.ntlm, req.nego_token, s.store)
		if nerr != .None {
			err_resp := encode_ts_request(
				TS_Request{version = CREDSSP_CLIENT_VERSION, has_error = true, error_code = NTSTATUS_LOGON_FAILURE},
				allocator,
			)
			return err_resp, false, .Server_Rejected
		}

		// Decrypt and verify client pubKeyAuth
		client_pk, dec_pk_err := ntlm_server_decrypt(&s.ntlm, req.pub_key_auth, context.temp_allocator)
		if dec_pk_err != .None {
			return nil, false, dec_pk_err
		}

		use_v5 := s.client_version >= 5 && len(req.client_nonce) > 0
		reply_plain: []u8
		server_hash: [32]u8
		if use_v5 {
			CLIENT_MAGIC :: "CredSSP Client-To-Server Binding Hash\x00"
			SERVER_MAGIC :: "CredSSP Server-To-Client Binding Hash\x00"
			expected := credssp_pubkey_hash(CLIENT_MAGIC, req.client_nonce, s.server_pubkey)
			if crypto.compare_constant_time(client_pk, expected[:]) != 1 {
				if s.verbose {
					fmt.eprintln("[credssp-srv] client pubKeyAuth binding hash mismatch")
				}
				return nil, false, .PubKey_Mismatch
			}
			server_hash = credssp_pubkey_hash(SERVER_MAGIC, req.client_nonce, s.server_pubkey)
			reply_plain = server_hash[:]
		} else {
			if len(client_pk) != len(s.server_pubkey) || len(client_pk) == 0 ||
			   crypto.compare_constant_time(client_pk, s.server_pubkey) != 1 {
				if s.verbose {
					fmt.eprintln("[credssp-srv] client pubKeyAuth raw pubkey mismatch")
				}
				return nil, false, .PubKey_Mismatch
			}
			mod_pk := slice.clone(s.server_pubkey, context.temp_allocator)
			mod_pk[0] += 1
			reply_plain = mod_pk
		}

		sealed_reply, seal_err := ntlm_server_encrypt(&s.ntlm, reply_plain, context.temp_allocator)
		if seal_err != .None {
			return nil, false, seal_err
		}
		resp := TS_Request {
			version      = CREDSSP_CLIENT_VERSION,
			pub_key_auth = sealed_reply,
		}
		s.state = .Wait_Auth_Info
		if s.verbose {
			fmt.printf("[credssp-srv] -> TSRequest(v=%d, pubKeyAuth=%dB)\n", resp.version, len(resp.pub_key_auth))
		}
		return encode_ts_request(resp, allocator), false, .None

	case .Wait_Auth_Info:
		if s.verbose {
			fmt.printf("[credssp-srv] <- TSRequest(v=%d, authInfo=%dB)\n", req.version, len(req.auth_info))
		}
		if len(req.auth_info) == 0 {
			return nil, false, .Invalid_Token
		}
		plain_creds, dec_ci_err := ntlm_server_decrypt(&s.ntlm, req.auth_info, context.temp_allocator)
		if dec_ci_err != .None {
			return nil, false, dec_ci_err
		}
		defer if len(plain_creds) > 0 {
			mem.zero_explicit(raw_data(plain_creds), len(plain_creds))
		}

		creds, cred_err := decode_ts_password_creds(plain_creds, s.allocator)
		if cred_err != .None {
			return nil, false, cred_err
		}
		s.creds = creds
		s.state = .Done
		if s.verbose {
			fmt.printf("[credssp-srv] CredSSP complete (user='%s', domain='%s')\n", s.creds.username, s.creds.domain)
		}
		return nil, true, .None

	case .Done:
		return nil, true, .None
	}
	return nil, false, .Invalid_State
}
