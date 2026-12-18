#+build !js
package auth

import "core:crypto"
import "core:crypto/hmac"
import "core:encoding/endian"
import "core:encoding/hex"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:path/filepath"
import "core:slice"
import "core:strings"
import "../wire"

// ============================================================================
// NTLMv2 Server & ResponseKeyNT Credential Store (MS-NLMP)
// ============================================================================

// Per-user salted NTLMv2 key: ResponseKeyNT = HMAC_MD5(MD4(UTF16LE(pw)), UTF16LE(UPPER(user) + domain)).
// Storing ResponseKeyNT instead of raw NT hash prevents cross-user/cross-domain reuse while
// still supporting full NTLMv2 challenge-response verification.
ntlm_compute_response_key_nt :: proc(username, domain, password: string) -> [16]u8 {
	pw_utf16 := wire.encode_utf16_le(password, false, context.temp_allocator)
	nt_hash := md4_sum(pw_utf16)
	defer mem.zero_explicit(&nt_hash, size_of(nt_hash))
	defer if len(pw_utf16) > 0 {
		mem.zero_explicit(raw_data(pw_utf16), len(pw_utf16))
	}

	upper_user := strings.to_upper(username, context.temp_allocator)
	user_dom_str := strings.concatenate({upper_user, domain}, context.temp_allocator)
	user_dom_utf16 := wire.encode_utf16_le(user_dom_str, false, context.temp_allocator)
	return hmac_md5(nt_hash[:], user_dom_utf16)
}

NTLM_User_Entry :: struct {
	username_upper:  string,
	domain:          string,
	response_key_nt: [16]u8,
}

NTLM_User_Store :: struct {
	entries:   [dynamic]NTLM_User_Entry,
	allocator: mem.Allocator,
}

ntlm_store_init :: proc(allocator := context.allocator) -> NTLM_User_Store {
	return NTLM_User_Store {
		entries   = make([dynamic]NTLM_User_Entry, 0, 8, allocator),
		allocator = allocator,
	}
}

ntlm_store_destroy :: proc(s: ^NTLM_User_Store) {
	if s == nil {
		return
	}
	for &e in s.entries {
		mem.zero_explicit(&e.response_key_nt, size_of(e.response_key_nt))
		delete(e.username_upper, s.allocator)
		delete(e.domain, s.allocator)
	}
	delete(s.entries)
	s.entries = nil
}

ntlm_store_set_key :: proc(s: ^NTLM_User_Store, username, domain: string, key: [16]u8) {
	upper_u := strings.to_upper(username, s.allocator)
	for &e in s.entries {
		if e.username_upper == upper_u && strings.equal_fold(e.domain, domain) {
			delete(upper_u, s.allocator)
			e.response_key_nt = key
			return
		}
	}
	append(
		&s.entries,
		NTLM_User_Entry{
			username_upper  = upper_u,
			domain          = strings.clone(domain, s.allocator),
			response_key_nt = key,
		},
	)
}

ntlm_store_set_password :: proc(s: ^NTLM_User_Store, username, domain, password: string) {
	key := ntlm_compute_response_key_nt(username, domain, password)
	defer mem.zero_explicit(&key, size_of(key))
	ntlm_store_set_key(s, username, domain, key)
}

// Look up ResponseKeyNT for (username, domain). If an exact domain match is not found,
// falls back to an entry stored with an empty domain.
ntlm_store_lookup :: proc(s: ^NTLM_User_Store, username, domain: string) -> (key: [16]u8, ok: bool) {
	if s == nil || len(username) == 0 {
		return {}, false
	}
	upper_u := strings.to_upper(username, context.temp_allocator)
	// First pass: exact (user, domain) match
	for e in s.entries {
		if e.username_upper == upper_u && strings.equal_fold(e.domain, domain) {
			return e.response_key_nt, true
		}
	}
	// Second pass: domain-agnostic entry (empty domain stored in DB)
	if len(domain) > 0 {
		for e in s.entries {
			if e.username_upper == upper_u && len(e.domain) == 0 {
				return e.response_key_nt, true
			}
		}
	}
	return {}, false
}

// Verify plaintext password against stored ResponseKeyNT (used as fallback when PAM is disabled).
ntlm_store_verify_password :: proc(s: ^NTLM_User_Store, username, domain, password: string) -> bool {
	if s == nil || len(username) == 0 {
		return false
	}
	upper_u := strings.to_upper(username, context.temp_allocator)
	for &e in s.entries {
		if e.username_upper != upper_u {
			continue
		}
		if len(e.domain) > 0 && !strings.equal_fold(e.domain, domain) {
			continue
		}
		computed := ntlm_compute_response_key_nt(username, e.domain, password)
		defer mem.zero_explicit(&computed, size_of(computed))
		if crypto.compare_constant_time(computed[:], e.response_key_nt[:]) == 1 {
			return true
		}
	}
	return false
}

// Load credential store from line-oriented `user:domain:response_key_nt_hex` file.
ntlm_store_load :: proc(path: string, allocator := context.allocator) -> (store: NTLM_User_Store, ok: bool) {
	store = ntlm_store_init(allocator)
	data, err := os.read_entire_file(path, context.temp_allocator)
	if err != nil {
		return store, false
	}
	text := string(data)
	for line_raw in strings.split_lines_iterator(&text) {
		line := strings.trim_space(line_raw)
		if len(line) == 0 || strings.has_prefix(line, "#") {
			continue
		}
		parts := strings.split(line, ":", context.temp_allocator)
		if len(parts) != 3 {
			continue
		}
		user := strings.trim_space(parts[0])
		dom := strings.trim_space(parts[1])
		hex_str := strings.trim_space(parts[2])
		if len(user) == 0 || len(hex_str) != 32 {
			continue
		}
		decoded, dec_err := hex.decode(transmute([]u8)hex_str, context.temp_allocator)
		if dec_err != nil || len(decoded) != 16 {
			continue
		}
		key: [16]u8
		copy(key[:], decoded)
		ntlm_store_set_key(&store, user, dom, key)
		mem.zero_explicit(&key, size_of(key))
	}
	return store, true
}

// Save credential store to disk with owner-only permissions (0600).
ntlm_store_save :: proc(s: ^NTLM_User_Store, path: string) -> bool {
	if s == nil || len(path) == 0 {
		return false
	}
	dir := filepath.dir(path)
	if len(dir) > 0 && dir != "." {
		_ = os.make_directory_all(dir)
	}

	b := strings.builder_make(0, 256, context.temp_allocator)
	strings.write_string(&b, "# ordpd NTLMv2 ResponseKeyNT store (user:domain:response_key_nt_hex)\n")
	for &e in s.entries {
		hex_bytes := hex.encode(e.response_key_nt[:], context.temp_allocator)
		fmt.sbprintf(&b, "%s:%s:%s\n", e.username_upper, e.domain, string(hex_bytes))
	}

	f, err := os.open(path, {.Write, .Create, .Trunc}, {.Read_User, .Write_User})
	if err != nil {
		return false
	}
	_, werr := os.write_string(f, strings.to_string(b))
	_ = os.close(f)
	return werr == nil
}

// ============================================================================
// NTLMv2 Server Handshake State Machine
// ============================================================================

AV_NB_COMPUTER_NAME :: u16(0x0001)
AV_NB_DOMAIN_NAME   :: u16(0x0002)
AV_DNS_COMPUTER     :: u16(0x0003)
AV_DNS_DOMAIN       :: u16(0x0004)

NTLM_Server_State :: enum {
	Wait_Negotiate,
	Wait_Authenticate,
	Complete,
}

NTLM_Server :: struct {
	state:            NTLM_Server_State,
	target_name:      string,
	verbose:          bool,
	check_cbt:        bool,
	cert_sha256:      [32]u8,
	server_challenge: [8]u8,
	negotiate_msg:    []u8,
	challenge_msg:    []u8,
	client_sign_key:  [16]u8,
	server_sign_key:  [16]u8,
	client_seal_rc4:  RC4_State,
	server_seal_rc4:  RC4_State,
	client_seq_num:   u32,
	server_seq_num:   u32,
	username:         string,
	domain:           string,
	workstation:      string,
	allocator:        mem.Allocator,
}

ntlm_server_init :: proc(
	target_name := "ORDPD",
	cert_sha256: [32]u8 = {},
	check_cbt := false,
	verbose := false,
	allocator := context.allocator,
) -> NTLM_Server {
	return NTLM_Server {
		state       = .Wait_Negotiate,
		target_name = strings.clone(target_name, allocator),
		verbose     = verbose,
		check_cbt   = check_cbt,
		cert_sha256 = cert_sha256,
		allocator   = allocator,
	}
}

ntlm_server_destroy :: proc(s: ^NTLM_Server) {
	if s == nil {
		return
	}
	mem.zero_explicit(&s.client_sign_key, size_of(s.client_sign_key))
	mem.zero_explicit(&s.server_sign_key, size_of(s.server_sign_key))
	mem.zero_explicit(&s.client_seal_rc4, size_of(s.client_seal_rc4))
	mem.zero_explicit(&s.server_seal_rc4, size_of(s.server_seal_rc4))
	delete(s.target_name, s.allocator)
	delete(s.negotiate_msg, s.allocator)
	delete(s.challenge_msg, s.allocator)
	delete(s.username, s.allocator)
	delete(s.domain, s.allocator)
	delete(s.workstation, s.allocator)
	s^ = {}
}

ntlm_server_process_negotiate :: proc(
	s: ^NTLM_Server,
	negotiate_msg: []u8,
	allocator := context.allocator,
) -> ([]u8, Error) {
	if s.state != .Wait_Negotiate {
		return nil, .Invalid_State
	}
	if len(negotiate_msg) < 16 {
		return nil, .Invalid_Token
	}
	sig := NTLMSSP_SIGNATURE
	if !slice.equal(negotiate_msg[0:8], sig[:]) {
		return nil, .Invalid_Token
	}
	c := wire.read_cursor_init(negotiate_msg[8:])
	msg_type, e0 := wire.read_u32_le(&c)
	client_flags, e1 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None || msg_type != 1 {
		return nil, .Invalid_Token
	}

	delete(s.negotiate_msg, s.allocator)
	s.negotiate_msg = slice.clone(negotiate_msg, s.allocator)
	crypto.rand_bytes(s.server_challenge[:])

	// Build TargetName (UTF-16LE) and TargetInfo AV_PAIR list
	target_utf16 := wire.encode_utf16_le(s.target_name, false, context.temp_allocator)
	ti := wire.write_buf_init(128, context.temp_allocator)
	write_av := proc(b: ^wire.Write_Buf, id: u16, data: []u8) {
		wire.write_u16_le(b, id)
		wire.write_u16_le(b, u16(len(data)))
		wire.write_bytes(b, data)
	}
	write_av(&ti, AV_NB_DOMAIN_NAME, target_utf16)
	write_av(&ti, AV_NB_COMPUTER_NAME, target_utf16)
	write_av(&ti, AV_DNS_DOMAIN, target_utf16)
	write_av(&ti, AV_DNS_COMPUTER, target_utf16)
	ts := ntlm_filetime_now()
	ts_bytes: [8]u8
	endian.put_u64(ts_bytes[:], .Little, ts)
	write_av(&ti, AV_TIMESTAMP, ts_bytes[:])
	// AV_EOL
	wire.write_u16_le(&ti, AV_EOL)
	wire.write_u16_le(&ti, 0)
	target_info := wire.write_buf_bytes(&ti)

	server_flags :=
		NTLMSSP_NEGOTIATE_UNICODE |
		NTLMSSP_REQUEST_TARGET |
		NTLMSSP_NEGOTIATE_SIGN |
		NTLMSSP_NEGOTIATE_SEAL |
		NTLMSSP_NEGOTIATE_NTLM |
		NTLMSSP_NEGOTIATE_ALWAYS_SIGN |
		NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY |
		NTLMSSP_NEGOTIATE_TARGET_INFO |
		NTLMSSP_NEGOTIATE_VERSION |
		NTLMSSP_NEGOTIATE_128 |
		NTLMSSP_NEGOTIATE_KEY_EXCH |
		NTLMSSP_NEGOTIATE_56
	// Respect client's KEY_EXCH capability
	if (client_flags & NTLMSSP_NEGOTIATE_KEY_EXCH) == 0 {
		server_flags &= ~NTLMSSP_NEGOTIATE_KEY_EXCH
	}

	// CHALLENGE_MESSAGE header = 56 bytes (with 8-byte Version)
	off_target := 56
	off_ti := off_target + len(target_utf16)
	out := wire.write_buf_init(off_ti + len(target_info), allocator)
	wire.write_bytes(&out, sig[:])
	wire.write_u32_le(&out, 2) // MessageType = NtLmChallenge
	// TargetNameFields
	wire.write_u16_le(&out, u16(len(target_utf16)))
	wire.write_u16_le(&out, u16(len(target_utf16)))
	wire.write_u32_le(&out, u32(off_target))
	wire.write_u32_le(&out, server_flags)
	wire.write_bytes(&out, s.server_challenge[:])
	wire.write_zeros(&out, 8) // Reserved
	// TargetInfoFields
	wire.write_u16_le(&out, u16(len(target_info)))
	wire.write_u16_le(&out, u16(len(target_info)))
	wire.write_u32_le(&out, u32(off_ti))
	// Version (8 bytes)
	wire.write_u8(&out, 10)
	wire.write_u8(&out, 0)
	wire.write_u16_le(&out, 19041)
	wire.write_zeros(&out, 3)
	wire.write_u8(&out, 15)
	// Payload
	wire.write_bytes(&out, target_utf16)
	wire.write_bytes(&out, target_info)

	delete(s.challenge_msg, s.allocator)
	s.challenge_msg = slice.clone(out.data[:], s.allocator)
	s.state = .Wait_Authenticate
	if s.verbose {
		fmt.printf("[ntlm-srv] <- NEGOTIATE (%dB, flags=0x%08x) -> CHALLENGE (%dB)\n", len(negotiate_msg), client_flags, len(out.data))
	}
	return out.data[:], .None
}

@(private)
read_ntlm_sec_buf :: proc(c: ^wire.Read_Cursor, msg: []u8) -> ([]u8, Error) {
	length, e0 := wire.read_u16_le(c)
	_ = wire.skip(c, 2) // MaxLen
	offset, e1 := wire.read_u32_le(c)
	if e0 != .None || e1 != .None {
		return nil, .Invalid_Token
	}
	if length == 0 {
		return nil, .None
	}
	end := int(offset) + int(length)
	if int(offset) > len(msg) || end > len(msg) {
		return nil, .Invalid_Token
	}
	return msg[int(offset):end], .None
}

@(private)
decode_ntlm_str :: proc(raw: []u8, unicode: bool, allocator := context.allocator) -> string {
	if len(raw) == 0 {
		return ""
	}
	if unicode {
		return wire.decode_utf16_le(raw, allocator)
	}
	return strings.clone(string(raw), allocator)
}

ntlm_server_process_authenticate :: proc(
	s: ^NTLM_Server,
	auth_msg: []u8,
	store: ^NTLM_User_Store,
) -> Error {
	if s.state != .Wait_Authenticate {
		return .Invalid_State
	}
	if len(auth_msg) < 64 {
		return .Invalid_Token
	}
	sig := NTLMSSP_SIGNATURE
	if !slice.equal(auth_msg[0:8], sig[:]) {
		return .Invalid_Token
	}
	c := wire.read_cursor_init(auth_msg[8:])
	msg_type, e0 := wire.read_u32_le(&c)
	if e0 != .None || msg_type != 3 {
		return .Invalid_Token
	}

	_, err_lm := read_ntlm_sec_buf(&c, auth_msg)
	nt_resp, err_nt := read_ntlm_sec_buf(&c, auth_msg)
	dom_raw, err_dom := read_ntlm_sec_buf(&c, auth_msg)
	user_raw, err_usr := read_ntlm_sec_buf(&c, auth_msg)
	ws_raw, err_ws := read_ntlm_sec_buf(&c, auth_msg)
	ekey_raw, err_ek := read_ntlm_sec_buf(&c, auth_msg)
	flags, err_fl := wire.read_u32_le(&c)
	if err_lm != .None || err_nt != .None || err_dom != .None || err_usr != .None || err_ws != .None || err_ek != .None || err_fl != .None {
		return .Invalid_Token
	}

	// NTLMv2 NtChallengeResponse must contain at least 16-byte NTProofStr + 28-byte NTLMv2_CLIENT_CHALLENGE header.
	if len(nt_resp) < 44 {
		if s.verbose {
			fmt.eprintf("[ntlm-srv] NtChallengeResponse too short (%dB) — NTLMv1 rejected\n", len(nt_resp))
		}
		return .Server_Rejected
	}

	unicode := (flags & NTLMSSP_NEGOTIATE_UNICODE) != 0
	delete(s.username, s.allocator)
	delete(s.domain, s.allocator)
	delete(s.workstation, s.allocator)
	s.username = decode_ntlm_str(user_raw, unicode, s.allocator)
	s.domain = decode_ntlm_str(dom_raw, unicode, s.allocator)
	s.workstation = decode_ntlm_str(ws_raw, unicode, s.allocator)

	if s.verbose {
		fmt.printf("[ntlm-srv] <- AUTHENTICATE user='%s' domain='%s' ws='%s' flags=0x%08x nt_resp=%dB\n", s.username, s.domain, s.workstation, flags, len(nt_resp))
	}

	// Parse client blob AV_PAIRs for MIC flag (AV_FLAGS & 0x02) and optional Channel Bindings.
	nt_proof := nt_resp[:16]
	client_blob := nt_resp[16:]
	if client_blob[0] != 1 || client_blob[1] != 1 {
		return .Invalid_Token
	}

	has_mic := false
	has_cbt := false
	cbt_val: [16]u8
	if len(client_blob) > 28 {
		av_cursor := wire.read_cursor_init(client_blob[28:])
		for wire.remaining(&av_cursor) >= 4 {
			av_id, e_id := wire.read_u16_le(&av_cursor)
			av_len, e_len := wire.read_u16_le(&av_cursor)
			if e_id != .None || e_len != .None || av_id == AV_EOL {
				break
			}
			av_val, e_val := wire.read_slice(&av_cursor, int(av_len))
			if e_val != .None {
				break
			}
			if av_id == AV_FLAGS && len(av_val) == 4 {
				av_flags, _ := endian.get_u32(av_val, .Little)
				if (av_flags & 0x00000002) != 0 {
					has_mic = true
				}
			} else if av_id == AV_CHANNEL_BINDINGS && len(av_val) == 16 {
				has_cbt = true
				copy(cbt_val[:], av_val)
			}
		}
	}

	// Verify RFC 5929 channel bindings if configured and client provided non-zero CBT.
	if s.check_cbt && has_cbt {
		all_zero := true
		for b in cbt_val {
			if b != 0 {
				all_zero = false
				break
			}
		}
		if !all_zero {
			cb := wire.write_buf_init(20 + 21 + 32, context.temp_allocator)
			wire.write_u32_le(&cb, 0)
			wire.write_u32_le(&cb, 0)
			wire.write_u32_le(&cb, 0)
			wire.write_u32_le(&cb, 0)
			prefix := "tls-server-end-point:"
			wire.write_u32_le(&cb, u32(len(prefix) + 32))
			wire.write_bytes(&cb, transmute([]u8)prefix)
			wire.write_bytes(&cb, s.cert_sha256[:])
			expected_cbt := md5_concat(wire.write_buf_bytes(&cb), nil)
			if crypto.compare_constant_time(cbt_val[:], expected_cbt[:]) != 1 {
				if s.verbose {
					fmt.eprintln("[ntlm-srv] channel bindings hash mismatch")
				}
				return .Server_Rejected
			}
		}
	}

	// Look up stored ResponseKeyNT
	response_key_nt, found := ntlm_store_lookup(store, s.username, s.domain)
	defer mem.zero_explicit(&response_key_nt, size_of(response_key_nt))
	if !found {
		if s.verbose {
			fmt.eprintf("[ntlm-srv] user '%s' (domain='%s') not found in NTLM store\n", s.username, s.domain)
		}
		return .Server_Rejected
	}

	// Verify NTProofStr = HMAC_MD5(ResponseKeyNT, ServerChallenge || client_blob)
	proof_in := wire.write_buf_init(8 + len(client_blob), context.temp_allocator)
	wire.write_bytes(&proof_in, s.server_challenge[:])
	wire.write_bytes(&proof_in, client_blob)
	expected_proof := hmac_md5(response_key_nt[:], wire.write_buf_bytes(&proof_in))
	if crypto.compare_constant_time(nt_proof, expected_proof[:]) != 1 {
		if s.verbose {
			fmt.eprintf("[ntlm-srv] NTProofStr mismatch for user '%s'\n", s.username)
		}
		return .Server_Rejected
	}

	// SessionBaseKey = HMAC_MD5(ResponseKeyNT, NTProofStr)
	session_base_key := hmac_md5(response_key_nt[:], nt_proof)
	defer mem.zero_explicit(&session_base_key, size_of(session_base_key))

	exported_session_key: [16]u8
	defer mem.zero_explicit(&exported_session_key, size_of(exported_session_key))
	if (flags & NTLMSSP_NEGOTIATE_KEY_EXCH) != 0 {
		if len(ekey_raw) != 16 {
			return .Invalid_Token
		}
		rc4: RC4_State
		rc4_init(&rc4, session_base_key[:])
		rc4_xor(&rc4, exported_session_key[:], ekey_raw)
		mem.zero_explicit(&rc4, size_of(rc4))
	} else {
		exported_session_key = session_base_key
	}

	// Verify MIC when AV_FLAGS bit 0x02 is set
	if has_mic {
		mic_offset := 72 if (flags & NTLMSSP_NEGOTIATE_VERSION) != 0 else 64
		if len(auth_msg) < mic_offset + 16 {
			return .Invalid_Token
		}
		received_mic := auth_msg[mic_offset:mic_offset + 16]
		auth_zeroed := slice.clone(auth_msg, context.temp_allocator)
		mem.zero_slice(auth_zeroed[mic_offset:mic_offset + 16])

		hctx: hmac.Context
		hmac.init(&hctx, .Insecure_MD5, exported_session_key[:])
		hmac.update(&hctx, s.negotiate_msg)
		hmac.update(&hctx, s.challenge_msg)
		hmac.update(&hctx, auth_zeroed)
		expected_mic: [16]u8
		hmac.final(&hctx, expected_mic[:])
		if crypto.compare_constant_time(received_mic, expected_mic[:]) != 1 {
			if s.verbose {
				fmt.eprintln("[ntlm-srv] MIC verification failed")
			}
			return .Server_Rejected
		}
	}

	// Derive signing & sealing keys (MS-NLMP 3.4.5.2 & 3.4.5.3)
	CLIENT_SIGN_MAGIC :: "session key to client-to-server signing key magic constant\x00"
	SERVER_SIGN_MAGIC :: "session key to server-to-client signing key magic constant\x00"
	CLIENT_SEAL_MAGIC :: "session key to client-to-server sealing key magic constant\x00"
	SERVER_SEAL_MAGIC :: "session key to server-to-client sealing key magic constant\x00"

	s.client_sign_key = md5_concat(exported_session_key[:], transmute([]u8)string(CLIENT_SIGN_MAGIC))
	s.server_sign_key = md5_concat(exported_session_key[:], transmute([]u8)string(SERVER_SIGN_MAGIC))
	client_seal_key := md5_concat(exported_session_key[:], transmute([]u8)string(CLIENT_SEAL_MAGIC))
	server_seal_key := md5_concat(exported_session_key[:], transmute([]u8)string(SERVER_SEAL_MAGIC))
	rc4_init(&s.client_seal_rc4, client_seal_key[:])
	rc4_init(&s.server_seal_rc4, server_seal_key[:])
	mem.zero_explicit(&client_seal_key, size_of(client_seal_key))
	mem.zero_explicit(&server_seal_key, size_of(server_seal_key))
	s.client_seq_num = 0
	s.server_seq_num = 0
	s.state = .Complete

	if s.verbose {
		fmt.printf("[ntlm-srv] NTLMv2 authentication succeeded for '%s' (mic=%v)\n", s.username, has_mic)
	}
	return .None
}

// Server seal: encrypt + sign with server-to-client keys.
ntlm_server_encrypt :: proc(s: ^NTLM_Server, plaintext: []u8, allocator := context.allocator) -> ([]u8, Error) {
	if s.state != .Complete {
		return nil, .Invalid_State
	}
	out := make([]u8, 16 + len(plaintext), allocator)
	seq := s.server_seq_num
	s.server_seq_num += 1

	seq_bytes: [4]u8
	endian.put_u32(seq_bytes[:], .Little, seq)
	hctx: hmac.Context
	hmac.init(&hctx, .Insecure_MD5, s.server_sign_key[:])
	hmac.update(&hctx, seq_bytes[:])
	hmac.update(&hctx, plaintext)
	mac: [16]u8
	hmac.final(&hctx, mac[:])

	rc4_xor(&s.server_seal_rc4, out[16:], plaintext)
	enc_checksum: [8]u8
	rc4_xor(&s.server_seal_rc4, enc_checksum[:], mac[:8])

	endian.put_u32(out[0:4], .Little, 1)
	copy(out[4:12], enc_checksum[:])
	copy(out[12:16], seq_bytes[:])
	return out, .None
}

// Server unseal: decrypt + verify with client-to-server keys.
ntlm_server_decrypt :: proc(s: ^NTLM_Server, ciphertext: []u8, allocator := context.allocator) -> ([]u8, Error) {
	if s.state != .Complete {
		return nil, .Invalid_State
	}
	if len(ciphertext) < 16 {
		return nil, .Invalid_Token
	}

	sig := ciphertext[:16]
	body := ciphertext[16:]
	out := make([]u8, len(body), allocator)

	rc4_xor(&s.client_seal_rc4, out, body)
	dec_checksum: [8]u8
	rc4_xor(&s.client_seal_rc4, dec_checksum[:], sig[4:12])

	seq := s.client_seq_num
	s.client_seq_num += 1
	seq_bytes: [4]u8
	endian.put_u32(seq_bytes[:], .Little, seq)

	hctx: hmac.Context
	hmac.init(&hctx, .Insecure_MD5, s.client_sign_key[:])
	hmac.update(&hctx, seq_bytes[:])
	hmac.update(&hctx, out)
	expected_mac: [16]u8
	hmac.final(&hctx, expected_mac[:])

	if crypto.compare_constant_time(dec_checksum[:], expected_mac[:8]) != 1 {
		mem.zero_slice(out)
		delete(out, allocator)
		return nil, .Crypto_Failed
	}
	return out, .None
}
