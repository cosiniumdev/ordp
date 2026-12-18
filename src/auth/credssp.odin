package auth

import "core:crypto"
import "core:crypto/hash"
import "core:fmt"
import "core:slice"
import "../wire"

// MS-CSSP (CredSSP v2..v6) ASN.1 DER framing & client state machine.

CREDSSP_CLIENT_VERSION :: u32(6)

TS_Request :: struct {
	version:       u32,
	nego_token:    []u8,
	auth_info:     []u8,
	pub_key_auth:  []u8,
	error_code:    u32,
	has_error:     bool,
	client_nonce:  []u8,
}

encode_ts_request :: proc(req: TS_Request, allocator := context.allocator) -> []u8 {
	inner := wire.write_buf_init(256, context.temp_allocator)

	// [0] version INTEGER
	{
		v := wire.write_buf_init(8, context.temp_allocator)
		wire.ber_write_integer(&v, req.version)
		wire.der_wrap_context(&inner, 0, wire.write_buf_bytes(&v))
	}

	// [1] negoTokens SEQUENCE OF SEQUENCE { [0] negoToken OCTET STRING }
	if len(req.nego_token) > 0 {
		oct := wire.write_buf_init(len(req.nego_token) + 8, context.temp_allocator)
		wire.ber_write_octet_string(&oct, req.nego_token)

		ctx0 := wire.write_buf_init(len(oct.data) + 8, context.temp_allocator)
		wire.der_wrap_context(&ctx0, 0, wire.write_buf_bytes(&oct))

		item_seq := wire.write_buf_init(len(ctx0.data) + 8, context.temp_allocator)
		wire.der_wrap_sequence(&item_seq, wire.write_buf_bytes(&ctx0))

		list_seq := wire.write_buf_init(len(item_seq.data) + 8, context.temp_allocator)
		wire.der_wrap_sequence(&list_seq, wire.write_buf_bytes(&item_seq))

		wire.der_wrap_context(&inner, 1, wire.write_buf_bytes(&list_seq))
	}

	// [2] authInfo OCTET STRING
	if len(req.auth_info) > 0 {
		oct := wire.write_buf_init(len(req.auth_info) + 8, context.temp_allocator)
		wire.ber_write_octet_string(&oct, req.auth_info)
		wire.der_wrap_context(&inner, 2, wire.write_buf_bytes(&oct))
	}

	// [3] pubKeyAuth OCTET STRING
	if len(req.pub_key_auth) > 0 {
		oct := wire.write_buf_init(len(req.pub_key_auth) + 8, context.temp_allocator)
		wire.ber_write_octet_string(&oct, req.pub_key_auth)
		wire.der_wrap_context(&inner, 3, wire.write_buf_bytes(&oct))
	}

	// [4] errorCode INTEGER (signed 32-bit NTSTATUS)
	if req.has_error {
		ev := wire.write_buf_init(8, context.temp_allocator)
		if req.error_code >= 0x8000_0000 {
			wire.write_u8(&ev, wire.BER_CLASS_UNIVERSAL | wire.BER_PC_PRIMITIVE | wire.BER_TAG_INTEGER)
			wire.ber_write_length(&ev, 4)
			wire.write_u32_be(&ev, req.error_code)
		} else {
			wire.ber_write_integer(&ev, req.error_code)
		}
		wire.der_wrap_context(&inner, 4, wire.write_buf_bytes(&ev))
	}

	// [5] clientNonce OCTET STRING
	if len(req.client_nonce) > 0 {
		oct := wire.write_buf_init(len(req.client_nonce) + 8, context.temp_allocator)
		wire.ber_write_octet_string(&oct, req.client_nonce)
		wire.der_wrap_context(&inner, 5, wire.write_buf_bytes(&oct))
	}

	out := wire.write_buf_init(len(inner.data) + 8, allocator)
	wire.der_wrap_sequence(&out, wire.write_buf_bytes(&inner))
	return out.data[:]
}

decode_ts_request :: proc(data: []u8) -> (req: TS_Request, err: Error) {
	c := wire.read_cursor_init(data)
	seq_len, e0 := wire.ber_read_sequence_tag(&c)
	if e0 != .None || wire.remaining(&c) < seq_len {
		return req, .Wire_Error
	}
	sub_data, _ := wire.read_slice(&c, seq_len)
	sc := wire.read_cursor_init(sub_data)

	// [0] version
	if _, e := wire.ber_read_context_tag(&sc, 0); e != .None {
		return req, .Wire_Error
	}
	ver, e_ver := wire.ber_read_integer(&sc)
	if e_ver != .None {
		return req, .Wire_Error
	}
	req.version = u32(ver)

	// Optional fields [1]..[5]
	for wire.remaining(&sc) > 0 {
		if wire.ber_peek_context_tag(&sc, 1) {
			field_len, e := wire.ber_read_context_tag(&sc, 1)
			if e != .None {
				return req, .Wire_Error
			}
			fbytes, _ := wire.read_slice(&sc, field_len)
			fc := wire.read_cursor_init(fbytes)
			// SEQUENCE OF SEQUENCE { [0] OCTET STRING }
			if _, e1 := wire.ber_read_sequence_tag(&fc); e1 != .None {
				return req, .Wire_Error
			}
			if _, e2 := wire.ber_read_sequence_tag(&fc); e2 != .None {
				return req, .Wire_Error
			}
			if _, e3 := wire.ber_read_context_tag(&fc, 0); e3 != .None {
				return req, .Wire_Error
			}
			tok, e4 := wire.ber_read_octet_string(&fc)
			if e4 != .None {
				return req, .Wire_Error
			}
			req.nego_token = tok
		} else if wire.ber_peek_context_tag(&sc, 2) {
			if _, e := wire.ber_read_context_tag(&sc, 2); e != .None {
				return req, .Wire_Error
			}
			val, e := wire.ber_read_octet_string(&sc)
			if e != .None {
				return req, .Wire_Error
			}
			req.auth_info = val
		} else if wire.ber_peek_context_tag(&sc, 3) {
			if _, e := wire.ber_read_context_tag(&sc, 3); e != .None {
				return req, .Wire_Error
			}
			val, e := wire.ber_read_octet_string(&sc)
			if e != .None {
				return req, .Wire_Error
			}
			req.pub_key_auth = val
		} else if wire.ber_peek_context_tag(&sc, 4) {
			if _, e := wire.ber_read_context_tag(&sc, 4); e != .None {
				return req, .Wire_Error
			}
			code, e := wire.ber_read_integer(&sc)
			if e != .None {
				return req, .Wire_Error
			}
			req.error_code = u32(code)
			req.has_error = true
		} else if wire.ber_peek_context_tag(&sc, 5) {
			if _, e := wire.ber_read_context_tag(&sc, 5); e != .None {
				return req, .Wire_Error
			}
			val, e := wire.ber_read_octet_string(&sc)
			if e != .None {
				return req, .Wire_Error
			}
			req.client_nonce = val
		} else {
			return req, .Wire_Error
		}
	}

	return req, .None
}

// Encode TSCredentials { [0] credType=1, [1] TSPasswordCreds }
encode_ts_password_creds :: proc(creds: Credentials, allocator := context.allocator) -> []u8 {
	pw_inner := wire.write_buf_init(128, context.temp_allocator)

	write_utf16_field :: proc(dst: ^wire.Write_Buf, tag: u8, s: string) {
		raw := wire.encode_utf16_le(s, false, context.temp_allocator)
		oct := wire.write_buf_init(len(raw) + 8, context.temp_allocator)
		wire.ber_write_octet_string(&oct, raw)
		wire.der_wrap_context(dst, tag, wire.write_buf_bytes(&oct))
	}

	write_utf16_field(&pw_inner, 0, creds.domain)
	write_utf16_field(&pw_inner, 1, creds.username)
	write_utf16_field(&pw_inner, 2, creds.password)

	pw_seq := wire.write_buf_init(len(pw_inner.data) + 8, context.temp_allocator)
	wire.der_wrap_sequence(&pw_seq, wire.write_buf_bytes(&pw_inner))

	// Wrap in TSCredentials
	ts_inner := wire.write_buf_init(len(pw_seq.data) + 32, context.temp_allocator)
	{
		ct := wire.write_buf_init(8, context.temp_allocator)
		wire.ber_write_integer(&ct, 1) // credType = 1 (TSPasswordCreds)
		wire.der_wrap_context(&ts_inner, 0, wire.write_buf_bytes(&ct))
	}
	{
		oct := wire.write_buf_init(len(pw_seq.data) + 8, context.temp_allocator)
		wire.ber_write_octet_string(&oct, wire.write_buf_bytes(&pw_seq))
		wire.der_wrap_context(&ts_inner, 1, wire.write_buf_bytes(&oct))
	}

	out := wire.write_buf_init(len(ts_inner.data) + 8, allocator)
	wire.der_wrap_sequence(&out, wire.write_buf_bytes(&ts_inner))
	return out.data[:]
}

CredSSP_State :: enum {
	Start,
	Auth_Exchange,
	Wait_Server_PubKey_Auth,
	Done,
}

CredSSP_Client :: struct {
	provider:        Provider,
	creds:           Credentials,
	peer_pubkey:     []u8,
	client_nonce:    [32]u8,
	server_version:  u32,
	last_error_code: u32,
	verbose:         bool,
	state:           CredSSP_State,
}

ntstatus_name :: proc(code: u32) -> string {
	switch code {
	case 0xC0000064: return "STATUS_NO_SUCH_USER"
	case 0xC000006A: return "STATUS_WRONG_PASSWORD"
	case 0xC000006D: return "STATUS_LOGON_FAILURE"
	case 0xC000006E: return "STATUS_ACCOUNT_RESTRICTION"
	case 0xC000006F: return "STATUS_INVALID_LOGON_HOURS"
	case 0xC0000070: return "STATUS_INVALID_WORKSTATION"
	case 0xC0000071: return "STATUS_PASSWORD_EXPIRED"
	case 0xC0000072: return "STATUS_ACCOUNT_DISABLED"
	case 0xC0000193: return "STATUS_ACCOUNT_EXPIRED"
	case 0xC0000224: return "STATUS_PASSWORD_MUST_CHANGE"
	case 0xC0000234: return "STATUS_ACCOUNT_LOCKED_OUT"
	case 0xC0000388: return "STATUS_DOWNGRADE_DETECTED"
	}
	return "UNKNOWN_NTSTATUS"
}

credssp_init :: proc(provider: Provider, creds: Credentials, peer_pubkey: []u8, verbose := false) -> CredSSP_Client {
	c := CredSSP_Client {
		provider       = provider,
		creds          = creds,
		peer_pubkey    = peer_pubkey,
		server_version = CREDSSP_CLIENT_VERSION,
		verbose        = verbose,
		state          = .Start,
	}
	crypto.rand_bytes(c.client_nonce[:])
	return c
}

// Compute CredSSP v5/v6 SHA-256 hash of magic || clientNonce || peerPubKey.
@(private)
credssp_pubkey_hash :: proc(magic: string, nonce: []u8, pubkey: []u8) -> [32]u8 {
	h: hash.Context
	hash.init(&h, .SHA256)
	hash.update(&h, transmute([]u8)magic)
	hash.update(&h, nonce)
	hash.update(&h, pubkey)
	out: [32]u8
	hash.final(&h, out[:])
	return out
}

// Advance CredSSP client state machine. Pass empty `in_pdu` on the first call.
credssp_step :: proc(c: ^CredSSP_Client, in_pdu: []u8, allocator := context.allocator) -> (out_pdu: []u8, done: bool, err: Error) {
	switch c.state {
	case .Start:
		res, step_err := provider_step(&c.provider, nil, context.temp_allocator)
		if step_err != .None {
			return nil, false, step_err
		}
		req := TS_Request {
			version    = CREDSSP_CLIENT_VERSION,
			nego_token = res.out_token,
		}
		c.state = .Auth_Exchange
		if c.verbose {
			fmt.printf("[credssp] -> TSRequest(v=%d, negoToken=%dB)\n", req.version, len(req.nego_token))
		}
		return encode_ts_request(req, allocator), false, .None

	case .Auth_Exchange:
		srv_req, dec_err := decode_ts_request(in_pdu)
		if dec_err != .None {
			if c.verbose {
				fmt.eprintf("[credssp] failed to decode server TSRequest (%d bytes)\n", len(in_pdu))
			}
			return nil, false, dec_err
		}
		if c.verbose {
			fmt.printf(
				"[credssp] <- TSRequest(v=%d, negoToken=%dB, pubKeyAuth=%dB, hasError=%v, errorCode=0x%08x)\n",
				srv_req.version,
				len(srv_req.nego_token),
				len(srv_req.pub_key_auth),
				srv_req.has_error,
				srv_req.error_code,
			)
		}
		if srv_req.has_error {
			c.last_error_code = srv_req.error_code
			fmt.eprintf(
				"[credssp] server returned errorCode=0x%08x (%s)\n",
				srv_req.error_code,
				ntstatus_name(srv_req.error_code),
			)
			return nil, false, .Server_Rejected
		}
		c.server_version = min(CREDSSP_CLIENT_VERSION, srv_req.version)

		res, step_err := provider_step(&c.provider, srv_req.nego_token, context.temp_allocator)
		if step_err != .None {
			return nil, false, step_err
		}

		req := TS_Request {
			version    = CREDSSP_CLIENT_VERSION,
			nego_token = res.out_token,
		}

		if res.complete {
			// Compute and seal pubKeyAuth
			pubkey_plain: []u8
			hash_buf: [32]u8
			if c.server_version >= 5 {
				CLIENT_MAGIC :: "CredSSP Client-To-Server Binding Hash\x00"
				hash_buf = credssp_pubkey_hash(CLIENT_MAGIC, c.client_nonce[:], c.peer_pubkey)
				pubkey_plain = hash_buf[:]
				req.client_nonce = c.client_nonce[:]
			} else {
				pubkey_plain = c.peer_pubkey
			}

			sealed_pk, enc_err := provider_encrypt(&c.provider, pubkey_plain, context.temp_allocator)
			if enc_err != .None {
				return nil, false, enc_err
			}
			req.pub_key_auth = sealed_pk
			c.state = .Wait_Server_PubKey_Auth
		}

		if c.verbose {
			fmt.printf(
				"[credssp] -> TSRequest(v=%d, negoToken=%dB, pubKeyAuth=%dB, clientNonce=%dB)\n",
				req.version,
				len(req.nego_token),
				len(req.pub_key_auth),
				len(req.client_nonce),
			)
		}
		return encode_ts_request(req, allocator), false, .None

	case .Wait_Server_PubKey_Auth:
		srv_req, dec_err := decode_ts_request(in_pdu)
		if dec_err != .None {
			if c.verbose {
				fmt.eprintf("[credssp] failed to decode server pubKeyAuth TSRequest (%d bytes)\n", len(in_pdu))
			}
			return nil, false, dec_err
		}
		if c.verbose {
			fmt.printf(
				"[credssp] <- TSRequest(v=%d, pubKeyAuth=%dB, hasError=%v, errorCode=0x%08x)\n",
				srv_req.version,
				len(srv_req.pub_key_auth),
				srv_req.has_error,
				srv_req.error_code,
			)
		}
		if srv_req.has_error {
			c.last_error_code = srv_req.error_code
			fmt.eprintf(
				"[credssp] server rejected auth: errorCode=0x%08x (%s)\n",
				srv_req.error_code,
				ntstatus_name(srv_req.error_code),
			)
			return nil, false, .Server_Rejected
		}
		if len(srv_req.pub_key_auth) == 0 {
			if c.verbose {
				fmt.eprintln("[credssp] server TSRequest contained empty pubKeyAuth")
			}
			return nil, false, .PubKey_Mismatch
		}

		server_pk, dec_pk_err := provider_decrypt(&c.provider, srv_req.pub_key_auth, context.temp_allocator)
		if dec_pk_err != .None {
			if c.verbose {
				fmt.eprintf("[credssp] failed to decrypt server pubKeyAuth: %v\n", dec_pk_err)
			}
			return nil, false, dec_pk_err
		}

		if c.server_version >= 5 {
			SERVER_MAGIC :: "CredSSP Server-To-Client Binding Hash\x00"
			expected := credssp_pubkey_hash(SERVER_MAGIC, c.client_nonce[:], c.peer_pubkey)
			if !slice.equal(server_pk, expected[:]) {
				if c.verbose {
					fmt.eprintln("[credssp] server pubKeyAuth binding hash mismatch")
				}
				return nil, false, .PubKey_Mismatch
			}
		} else {
			if len(server_pk) != len(c.peer_pubkey) || len(server_pk) == 0 {
				return nil, false, .PubKey_Mismatch
			}
			if server_pk[0] != c.peer_pubkey[0] + 1 || !slice.equal(server_pk[1:], c.peer_pubkey[1:]) {
				return nil, false, .PubKey_Mismatch
			}
		}
		if c.verbose {
			fmt.println("[credssp] server pubKeyAuth verified OK")
		}

		// Encrypt and send TSCredentials
		ts_creds := encode_ts_password_creds(c.creds, context.temp_allocator)
		sealed_creds, seal_err := provider_encrypt(&c.provider, ts_creds, context.temp_allocator)
		if seal_err != .None {
			return nil, false, seal_err
		}

		req := TS_Request {
			version   = CREDSSP_CLIENT_VERSION,
			auth_info = sealed_creds,
		}
		c.state = .Done
		if c.verbose {
			fmt.printf("[credssp] -> TSRequest(v=%d, authInfo=%dB)\n", req.version, len(req.auth_info))
		}
		return encode_ts_request(req, allocator), true, .None

	case .Done:
		return nil, true, .None
	}
	return nil, false, .Invalid_State
}
