package auth

import "core:crypto"
import "core:crypto/hash"
import "core:crypto/hmac"
import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:slice"
import "core:strings"
import "core:time"
import "../wire"

// ============================================================================
// Pure-Odin MD4 (RFC 1320) & RC4 — avoids OpenSSL 3 legacy-provider dependency
// ============================================================================

@(private)
rotl32 :: #force_inline proc(x: u32, n: uint) -> u32 {
	return (x << n) | (x >> (32 - n))
}

md4_sum :: proc(data: []u8) -> [16]u8 {
	a: u32 = 0x67452301
	b: u32 = 0xEFCDAB89
	c: u32 = 0x98BADCFE
	d: u32 = 0x10325476

	bit_len := u64(len(data)) * 8
	pad_len := (56 - (len(data) + 1) % 64 + 64) % 64
	total := len(data) + 1 + pad_len + 8
	buf := make([]u8, total, context.temp_allocator)
	copy(buf, data)
	buf[len(data)] = 0x80
	endian.put_u64(buf[total - 8:total], .Little, bit_len)

	x: [16]u32
	for off := 0; off < total; off += 64 {
		for i in 0 ..< 16 {
			v, _ := endian.get_u32(buf[off + i * 4:off + i * 4 + 4], .Little)
			x[i] = v
		}
		aa, bb, cc, dd := a, b, c, d

		// Round 1
		r1 := [4]uint{3, 7, 11, 19}
		for i in 0 ..< 16 {
			f := (b & c) | ((~b) & d)
			t := rotl32(a + f + x[i], r1[i % 4])
			a, b, c, d = d, t, b, c
		}

		// Round 2
		r2 := [4]uint{3, 5, 9, 13}
		k2 := [16]int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
		for i in 0 ..< 16 {
			g := (b & c) | (b & d) | (c & d)
			t := rotl32(a + g + x[k2[i]] + 0x5A827999, r2[i % 4])
			a, b, c, d = d, t, b, c
		}

		// Round 3
		r3 := [4]uint{3, 9, 11, 15}
		k3 := [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
		for i in 0 ..< 16 {
			h := b ~ c ~ d
			t := rotl32(a + h + x[k3[i]] + 0x6ED9EBA1, r3[i % 4])
			a, b, c, d = d, t, b, c
		}

		a += aa
		b += bb
		c += cc
		d += dd
	}

	out: [16]u8
	endian.put_u32(out[0:4], .Little, a)
	endian.put_u32(out[4:8], .Little, b)
	endian.put_u32(out[8:12], .Little, c)
	endian.put_u32(out[12:16], .Little, d)
	return out
}

RC4_State :: struct {
	s: [256]u8,
	i: u8,
	j: u8,
}

rc4_init :: proc(st: ^RC4_State, key: []u8) {
	for k in 0 ..< 256 {
		st.s[k] = u8(k)
	}
	st.i = 0
	st.j = 0
	j: u8 = 0
	for k in 0 ..< 256 {
		j = j + st.s[k] + key[k % len(key)]
		st.s[k], st.s[j] = st.s[j], st.s[k]
	}
}

rc4_xor :: proc(st: ^RC4_State, dst, src: []u8) {
	for idx in 0 ..< len(src) {
		st.i += 1
		st.j += st.s[st.i]
		st.s[st.i], st.s[st.j] = st.s[st.j], st.s[st.i]
		k := st.s[u8(st.s[st.i] + st.s[st.j])]
		dst[idx] = src[idx] ~ k
	}
}

// ============================================================================
// NTLMv2 Client (MS-NLMP)
// ============================================================================

NTLMSSP_SIGNATURE :: [8]u8{'N', 'T', 'L', 'M', 'S', 'S', 'P', 0}

NTLMSSP_NEGOTIATE_UNICODE                  :: u32(0x00000001)
NTLMSSP_REQUEST_TARGET                     :: u32(0x00000004)
NTLMSSP_NEGOTIATE_SIGN                     :: u32(0x00000010)
NTLMSSP_NEGOTIATE_SEAL                     :: u32(0x00000020)
NTLMSSP_NEGOTIATE_NTLM                     :: u32(0x00000200)
NTLMSSP_NEGOTIATE_ALWAYS_SIGN              :: u32(0x00008000)
NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY :: u32(0x00080000)
NTLMSSP_NEGOTIATE_TARGET_INFO              :: u32(0x00800000)
NTLMSSP_NEGOTIATE_VERSION                  :: u32(0x02000000)
NTLMSSP_NEGOTIATE_128                      :: u32(0x20000000)
NTLMSSP_NEGOTIATE_KEY_EXCH                 :: u32(0x40000000)
NTLMSSP_NEGOTIATE_56                       :: u32(0x80000000)

AV_EOL              :: u16(0x0000)
AV_FLAGS            :: u16(0x0006)
AV_TIMESTAMP        :: u16(0x0007)
AV_CHANNEL_BINDINGS :: u16(0x000A)

NTLM_State :: enum {
	Initial,
	Sent_Negotiate,
	Complete,
}

NTLM_Context :: struct {
	creds:             Credentials,
	state:             NTLM_State,
	verbose:           bool,
	has_channel_bind:  bool,
	cert_sha256:       [32]u8,
	negotiate_msg:     []u8,
	client_sign_key:   [16]u8,
	server_sign_key:   [16]u8,
	client_seal_rc4:   RC4_State,
	server_seal_rc4:   RC4_State,
	client_seq_num:    u32,
	server_seq_num:    u32,
	allocator:         mem.Allocator,
}

@(rodata)
ntlm_vtable := Provider_VTable {
	step    = ntlm_step,
	encrypt = ntlm_encrypt,
	decrypt = ntlm_decrypt,
	destroy = ntlm_destroy,
}

ntlm_provider_create :: proc(
	creds: Credentials,
	cert_sha256: [32]u8 = {},
	has_channel_bind := false,
	verbose := false,
	allocator := context.allocator,
) -> Provider {
	ctx := new(NTLM_Context, allocator)
	ctx.creds = creds
	ctx.state = .Initial
	ctx.verbose = verbose
	ctx.has_channel_bind = has_channel_bind
	ctx.cert_sha256 = cert_sha256
	ctx.allocator = allocator
	return Provider{ctx = ctx, vtable = &ntlm_vtable}
}

@(private)
ntlm_destroy :: proc(raw_ctx: rawptr) {
	if raw_ctx == nil {
		return
	}
	ctx := cast(^NTLM_Context)raw_ctx
	alloc := ctx.allocator
	if ctx.negotiate_msg != nil {
		delete(ctx.negotiate_msg, alloc)
	}
	free(ctx, alloc)
}

hmac_md5 :: proc(key, msg: []u8) -> [16]u8 {
	out: [16]u8
	hmac.sum(.Insecure_MD5, out[:], msg, key)
	return out
}

@(private)
md5_concat :: proc(a, b: []u8) -> [16]u8 {
	h: hash.Context
	hash.init(&h, .Insecure_MD5)
	hash.update(&h, a)
	hash.update(&h, b)
	out: [16]u8
	hash.final(&h, out[:])
	return out
}

@(private)
ntlm_build_negotiate :: proc(allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(40, allocator)
	sig := NTLMSSP_SIGNATURE
	wire.write_bytes(&b, sig[:])
	wire.write_u32_le(&b, 1) // MessageType = NtLmNegotiate

	flags :=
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
	wire.write_u32_le(&b, flags)

	// DomainNameFields (8 bytes zeros), WorkstationFields (8 bytes zeros)
	wire.write_zeros(&b, 16)
	// Version (8 bytes): Windows 10.0 build 19041, NTLM revision 15
	wire.write_u8(&b, 10)
	wire.write_u8(&b, 0)
	wire.write_u16_le(&b, 19041)
	wire.write_zeros(&b, 3)
	wire.write_u8(&b, 15)
	return b.data[:]
}

@(private)
ntlm_filetime_now :: proc() -> u64 {
	// Windows FILETIME: 100-ns intervals since 1601-01-01.
	EPOCH_DIFF :: u64(11644473600)
	ns := time.to_unix_nanoseconds(time.now())
	return (u64(ns) / 100) + EPOCH_DIFF * 10_000_000
}

@(private)
ntlm_step :: proc(raw_ctx: rawptr, in_token: []u8, allocator := context.allocator) -> (Step_Result, Error) {
	ctx := cast(^NTLM_Context)raw_ctx
	switch ctx.state {
	case .Initial:
		msg := ntlm_build_negotiate(allocator)
		ctx.negotiate_msg = slice.clone(msg, ctx.allocator)
		ctx.state = .Sent_Negotiate
		if ctx.verbose {
			fmt.printf("[ntlm] -> NEGOTIATE_MESSAGE (%d bytes)\n", len(msg))
		}
		return Step_Result{out_token = msg, complete = false}, .None

	case .Sent_Negotiate:
		if ctx.verbose {
			fmt.printf("[ntlm] <- CHALLENGE_MESSAGE (%d bytes)\n", len(in_token))
		}
		auth_msg, err := ntlm_process_challenge(ctx, in_token, allocator)
		if err != .None {
			if ctx.verbose {
				fmt.eprintf("[ntlm] failed to process CHALLENGE_MESSAGE: %v\n", err)
			}
			return {}, err
		}
		ctx.state = .Complete
		if ctx.verbose {
			fmt.printf("[ntlm] -> AUTHENTICATE_MESSAGE (%d bytes)\n", len(auth_msg))
		}
		return Step_Result{out_token = auth_msg, complete = true}, .None

	case .Complete:
		return {}, .Invalid_State
	}
	return {}, .Invalid_State
}

@(private)
ntlm_process_challenge :: proc(ctx: ^NTLM_Context, challenge: []u8, allocator := context.allocator) -> ([]u8, Error) {
	if len(challenge) < 56 {
		return nil, .Invalid_Token
	}
	sig := NTLMSSP_SIGNATURE
	if !slice.equal(challenge[0:8], sig[:]) {
		return nil, .Invalid_Token
	}
	c := wire.read_cursor_init(challenge[8:])
	msg_type, e0 := wire.read_u32_le(&c)
	if e0 != .None || msg_type != 2 {
		return nil, .Invalid_Token
	}

	// TargetNameFields (8 bytes)
	_ = wire.skip(&c, 8)
	server_flags, e1 := wire.read_u32_le(&c)
	if e1 != .None {
		return nil, .Invalid_Token
	}
	server_challenge_slice, e2 := wire.read_slice(&c, 8)
	if e2 != .None {
		return nil, .Invalid_Token
	}
	server_challenge: [8]u8
	copy(server_challenge[:], server_challenge_slice)

	// Reserved (8 bytes)
	_ = wire.skip(&c, 8)
	ti_len, _ := wire.read_u16_le(&c)
	_ = wire.skip(&c, 2) // ti_max_len
	ti_off, e3 := wire.read_u32_le(&c)
	if e3 != .None {
		return nil, .Invalid_Token
	}

	var_target_info: []u8
	if ti_len > 0 && int(ti_off) + int(ti_len) <= len(challenge) {
		var_target_info = challenge[int(ti_off):int(ti_off) + int(ti_len)]
	}

	// Extract server timestamp from AV_TIMESTAMP if present; otherwise use local time.
	timestamp := ntlm_filetime_now()
	has_mic := false
	target_info_buf := wire.write_buf_init(len(var_target_info) + 16, context.temp_allocator)
	if len(var_target_info) > 0 {
		tc := wire.read_cursor_init(var_target_info)
		for wire.remaining(&tc) >= 4 {
			av_id, err_id := wire.read_u16_le(&tc)
			av_len, err_len := wire.read_u16_le(&tc)
			if err_id != .None || err_len != .None {
				break
			}
			if av_id == AV_EOL {
				break
			}
			av_val, err_val := wire.read_slice(&tc, int(av_len))
			if err_val != .None {
				break
			}
			if av_id == AV_TIMESTAMP && len(av_val) == 8 {
				ts, _ := endian.get_u64(av_val, .Little)
				timestamp = ts
				has_mic = true
			}
			wire.write_u16_le(&target_info_buf, av_id)
			wire.write_u16_le(&target_info_buf, av_len)
			wire.write_bytes(&target_info_buf, av_val)
		}
		if has_mic {
			// MsvAvFlags = 0x00000002 (MIC present)
			wire.write_u16_le(&target_info_buf, AV_FLAGS)
			wire.write_u16_le(&target_info_buf, 4)
			wire.write_u32_le(&target_info_buf, 0x00000002)
		}
		if ctx.has_channel_bind {
			// RFC 5929 tls-server-end-point channel bindings hash (MS-NLMP 3.1.5.1.2)
			cb := wire.write_buf_init(20 + 21 + 32, context.temp_allocator)
			wire.write_u32_le(&cb, 0) // initiator_addrtype
			wire.write_u32_le(&cb, 0) // initiator_address length
			wire.write_u32_le(&cb, 0) // acceptor_addrtype
			wire.write_u32_le(&cb, 0) // acceptor_address length
			prefix := "tls-server-end-point:"
			wire.write_u32_le(&cb, u32(len(prefix) + 32))
			wire.write_bytes(&cb, transmute([]u8)prefix)
			wire.write_bytes(&cb, ctx.cert_sha256[:])
			cb_hash := md5_concat(wire.write_buf_bytes(&cb), nil)
			wire.write_u16_le(&target_info_buf, AV_CHANNEL_BINDINGS)
			wire.write_u16_le(&target_info_buf, 16)
			wire.write_bytes(&target_info_buf, cb_hash[:])
		}
		// AV_EOL
		wire.write_u16_le(&target_info_buf, AV_EOL)
		wire.write_u16_le(&target_info_buf, 0)
	}
	target_info := wire.write_buf_bytes(&target_info_buf)
	if ctx.verbose {
		fmt.printf(
			"[ntlm] challenge: flags=0x%08x target_info=%dB mic=%v cbt=%v user='%s' domain='%s'\n",
			server_flags,
			len(var_target_info),
			has_mic,
			ctx.has_channel_bind,
			ctx.creds.username,
			ctx.creds.domain,
		)
	}

	// Compute NTOWFv2 = HMAC_MD5(MD4(UTF16LE(password)), UTF16LE(UPPER(user) + domain))
	pw_utf16 := wire.encode_utf16_le(ctx.creds.password, false, context.temp_allocator)
	nt_hash := md4_sum(pw_utf16)

	upper_user := strings.to_upper(ctx.creds.username, context.temp_allocator)
	user_dom_str := strings.concatenate({upper_user, ctx.creds.domain}, context.temp_allocator)
	user_dom_utf16 := wire.encode_utf16_le(user_dom_str, false, context.temp_allocator)
	response_key_nt := hmac_md5(nt_hash[:], user_dom_utf16)

	client_challenge: [8]u8
	crypto.rand_bytes(client_challenge[:])

	// Build NTLMv2 client blob (temp)
	blob := wire.write_buf_init(28 + len(target_info) + 4, context.temp_allocator)
	wire.write_u8(&blob, 1) // RespType
	wire.write_u8(&blob, 1) // HiRespType
	wire.write_u16_le(&blob, 0) // Reserved1
	wire.write_u32_le(&blob, 0) // Reserved2
	wire.write_u64_le(&blob, timestamp)
	wire.write_bytes(&blob, client_challenge[:])
	wire.write_u32_le(&blob, 0) // Reserved3
	wire.write_bytes(&blob, target_info)
	wire.write_u32_le(&blob, 0) // Reserved4

	// NTProofStr = HMAC_MD5(ResponseKeyNT, ServerChallenge || blob)
	proof_input := wire.write_buf_init(8 + len(blob.data), context.temp_allocator)
	wire.write_bytes(&proof_input, server_challenge[:])
	wire.write_bytes(&proof_input, wire.write_buf_bytes(&blob))
	nt_proof_str := hmac_md5(response_key_nt[:], wire.write_buf_bytes(&proof_input))

	nt_response := wire.write_buf_init(16 + len(blob.data), context.temp_allocator)
	wire.write_bytes(&nt_response, nt_proof_str[:])
	wire.write_bytes(&nt_response, wire.write_buf_bytes(&blob))

	// SessionBaseKey = HMAC_MD5(ResponseKeyNT, NTProofStr)
	session_base_key := hmac_md5(response_key_nt[:], nt_proof_str[:])

	// ExportedSessionKey & EncryptedRandomSessionKey
	negotiated_flags :=
		(server_flags & (NTLMSSP_NEGOTIATE_UNICODE |
			NTLMSSP_NEGOTIATE_SIGN |
			NTLMSSP_NEGOTIATE_SEAL |
			NTLMSSP_NEGOTIATE_NTLM |
			NTLMSSP_NEGOTIATE_ALWAYS_SIGN |
			NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY |
			NTLMSSP_NEGOTIATE_TARGET_INFO |
			NTLMSSP_NEGOTIATE_VERSION |
			NTLMSSP_NEGOTIATE_128 |
			NTLMSSP_NEGOTIATE_KEY_EXCH |
			NTLMSSP_NEGOTIATE_56)) |
		NTLMSSP_NEGOTIATE_UNICODE |
		NTLMSSP_NEGOTIATE_NTLM |
		NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY |
		NTLMSSP_NEGOTIATE_VERSION

	exported_session_key: [16]u8
	encrypted_random_key: []u8
	if (negotiated_flags & NTLMSSP_NEGOTIATE_KEY_EXCH) != 0 {
		crypto.rand_bytes(exported_session_key[:])
		enc_buf := make([]u8, 16, context.temp_allocator)
		rc4: RC4_State
		rc4_init(&rc4, session_base_key[:])
		rc4_xor(&rc4, enc_buf, exported_session_key[:])
		encrypted_random_key = enc_buf
	} else {
		exported_session_key = session_base_key
	}

	// Derive signing & sealing keys (MS-NLMP 3.4.5.2 & 3.4.5.3)
	CLIENT_SIGN_MAGIC :: "session key to client-to-server signing key magic constant\x00"
	SERVER_SIGN_MAGIC :: "session key to server-to-client signing key magic constant\x00"
	CLIENT_SEAL_MAGIC :: "session key to client-to-server sealing key magic constant\x00"
	SERVER_SEAL_MAGIC :: "session key to server-to-client sealing key magic constant\x00"

	ctx.client_sign_key = md5_concat(exported_session_key[:], transmute([]u8)string(CLIENT_SIGN_MAGIC))
	ctx.server_sign_key = md5_concat(exported_session_key[:], transmute([]u8)string(SERVER_SIGN_MAGIC))
	client_seal_key := md5_concat(exported_session_key[:], transmute([]u8)string(CLIENT_SEAL_MAGIC))
	server_seal_key := md5_concat(exported_session_key[:], transmute([]u8)string(SERVER_SEAL_MAGIC))
	rc4_init(&ctx.client_seal_rc4, client_seal_key[:])
	rc4_init(&ctx.server_seal_rc4, server_seal_key[:])
	ctx.client_seq_num = 0
	ctx.server_seq_num = 0

	// Encode UTF-16LE fields
	domain_bytes := wire.encode_utf16_le(ctx.creds.domain, false, context.temp_allocator)
	user_bytes := wire.encode_utf16_le(ctx.creds.username, false, context.temp_allocator)
	ws_name := ctx.creds.workstation if len(ctx.creds.workstation) > 0 else "ORDP"
	ws_bytes := wire.encode_utf16_le(ws_name, false, context.temp_allocator)
	lm_resp: [24]u8 // Zeros when MsvAvTimestamp is present

	// Header size: 64 bytes base + 8 bytes Version + 16 bytes MIC = 88 bytes
	header_size := 88
	off_lm := header_size
	off_nt := off_lm + len(lm_resp)
	off_dom := off_nt + len(nt_response.data)
	off_user := off_dom + len(domain_bytes)
	off_ws := off_user + len(user_bytes)
	off_ekey := off_ws + len(ws_bytes)

	out := wire.write_buf_init(off_ekey + len(encrypted_random_key), allocator)
	wire.write_bytes(&out, sig[:])
	wire.write_u32_le(&out, 3) // MessageType = NtLmAuthenticate

	write_sec_buf :: proc(b: ^wire.Write_Buf, length: int, offset: int) {
		wire.write_u16_le(b, u16(length))
		wire.write_u16_le(b, u16(length))
		wire.write_u32_le(b, u32(offset))
	}

	write_sec_buf(&out, len(lm_resp), off_lm)
	write_sec_buf(&out, len(nt_response.data), off_nt)
	write_sec_buf(&out, len(domain_bytes), off_dom)
	write_sec_buf(&out, len(user_bytes), off_user)
	write_sec_buf(&out, len(ws_bytes), off_ws)
	write_sec_buf(&out, len(encrypted_random_key), off_ekey)
	wire.write_u32_le(&out, negotiated_flags)

	// Version (8 bytes)
	wire.write_u8(&out, 10)
	wire.write_u8(&out, 0)
	wire.write_u16_le(&out, 19041)
	wire.write_zeros(&out, 3)
	wire.write_u8(&out, 15)

	// MIC placeholder (16 bytes at offset 72)
	mic_offset := len(out.data)
	wire.write_zeros(&out, 16)

	// Payload
	wire.write_bytes(&out, lm_resp[:])
	wire.write_bytes(&out, wire.write_buf_bytes(&nt_response))
	wire.write_bytes(&out, domain_bytes)
	wire.write_bytes(&out, user_bytes)
	wire.write_bytes(&out, ws_bytes)
	wire.write_bytes(&out, encrypted_random_key)

	if has_mic {
		// MIC = HMAC_MD5(ExportedSessionKey, NegotiateMessage || ChallengeMessage || AuthenticateMessage)
		hctx: hmac.Context
		hmac.init(&hctx, .Insecure_MD5, exported_session_key[:])
		hmac.update(&hctx, ctx.negotiate_msg)
		hmac.update(&hctx, challenge)
		hmac.update(&hctx, out.data[:])
		mic: [16]u8
		hmac.final(&hctx, mic[:])
		copy(out.data[mic_offset:mic_offset + 16], mic[:])
	}

	return out.data[:], .None
}

// NTLM Extended Session Security seal: 16-byte signature || RC4(plaintext)
@(private)
ntlm_encrypt :: proc(raw_ctx: rawptr, plaintext: []u8, allocator := context.allocator) -> ([]u8, Error) {
	ctx := cast(^NTLM_Context)raw_ctx
	if ctx.state != .Complete {
		return nil, .Invalid_State
	}

	out := make([]u8, 16 + len(plaintext), allocator)
	seq := ctx.client_seq_num
	ctx.client_seq_num += 1

	// Compute HMAC_MD5(ClientSigningKey, SeqNum || plaintext)[0..8]
	seq_bytes: [4]u8
	endian.put_u32(seq_bytes[:], .Little, seq)
	hctx: hmac.Context
	hmac.init(&hctx, .Insecure_MD5, ctx.client_sign_key[:])
	hmac.update(&hctx, seq_bytes[:])
	hmac.update(&hctx, plaintext)
	mac: [16]u8
	hmac.final(&hctx, mac[:])

	// Encrypt plaintext first, then encrypt the 8-byte checksum with the same RC4 stream (MS-NLMP 3.4.4.2)
	rc4_xor(&ctx.client_seal_rc4, out[16:], plaintext)
	enc_checksum: [8]u8
	rc4_xor(&ctx.client_seal_rc4, enc_checksum[:], mac[:8])

	// Signature: Version(1) || Checksum(8) || SeqNum(4)
	endian.put_u32(out[0:4], .Little, 1)
	copy(out[4:12], enc_checksum[:])
	copy(out[12:16], seq_bytes[:])
	return out, .None
}

// NTLM Extended Session Security unseal: 16-byte signature || RC4(ciphertext)
@(private)
ntlm_decrypt :: proc(raw_ctx: rawptr, ciphertext: []u8, allocator := context.allocator) -> ([]u8, Error) {
	ctx := cast(^NTLM_Context)raw_ctx
	if ctx.state != .Complete {
		return nil, .Invalid_State
	}
	if len(ciphertext) < 16 {
		return nil, .Invalid_Token
	}

	sig := ciphertext[:16]
	body := ciphertext[16:]
	out := make([]u8, len(body), allocator)

	// Decrypt body first, then decrypt 8-byte checksum (MS-NLMP 3.4.4.2)
	rc4_xor(&ctx.server_seal_rc4, out, body)
	dec_checksum: [8]u8
	rc4_xor(&ctx.server_seal_rc4, dec_checksum[:], sig[4:12])

	seq := ctx.server_seq_num
	ctx.server_seq_num += 1
	seq_bytes: [4]u8
	endian.put_u32(seq_bytes[:], .Little, seq)

	hctx: hmac.Context
	hmac.init(&hctx, .Insecure_MD5, ctx.server_sign_key[:])
	hmac.update(&hctx, seq_bytes[:])
	hmac.update(&hctx, out)
	expected_mac: [16]u8
	hmac.final(&hctx, expected_mac[:])

	if crypto.compare_constant_time(dec_checksum[:], expected_mac[:8]) != 1 {
		if ctx.verbose {
			fmt.eprintf("[ntlm] decrypt checksum mismatch (seq=%d, body=%dB)\n", seq, len(body))
		}
		delete(out, allocator)
		return nil, .Crypto_Failed
	}
	if ctx.verbose {
		fmt.printf("[ntlm] decrypted & verified %d bytes (seq=%d)\n", len(out), seq)
	}
	return out, .None
}
