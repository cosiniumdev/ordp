#+build !js
package auth

import "core:slice"
import "core:testing"

@(test)
test_md4_rfc1320 :: proc(t: ^testing.T) {
	// RFC 1320 test vector: MD4("abc") = a448017aaf21d8525fc10ae87aa6729d
	d := md4_sum(transmute([]u8)string("abc"))
	expected := [16]u8{
		0xa4, 0x48, 0x01, 0x7a, 0xaf, 0x21, 0xd8, 0x52,
		0x5f, 0xc1, 0x0a, 0xe8, 0x7a, 0xa6, 0x72, 0x9d,
	}
	testing.expect(t, d == expected)

	// MD4("") = 31d6cfe0d16ae931b73c59d7e0c089c0
	d0 := md4_sum(nil)
	expected0 := [16]u8{
		0x31, 0xd6, 0xcf, 0xe0, 0xd1, 0x6a, 0xe9, 0x31,
		0xb7, 0x3c, 0x59, 0xd7, 0xe0, 0xc0, 0x89, 0xc0,
	}
	testing.expect(t, d0 == expected0)
}

@(test)
test_rc4_rfc6229 :: proc(t: ^testing.T) {
	// Key = "Key", Plaintext = "Plaintext" -> BBF316E8D940AF0AD3
	st: RC4_State
	rc4_init(&st, transmute([]u8)string("Key"))
	plain := transmute([]u8)string("Plaintext")
	out: [9]u8
	rc4_xor(&st, out[:], plain)
	expected := [9]u8{0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3}
	testing.expect(t, out == expected)
}

@(test)
test_credssp_ts_request_roundtrip :: proc(t: ^testing.T) {
	tok := []u8{1, 2, 3, 4, 5}
	nonce := []u8{9, 8, 7, 6}
	encoded := encode_ts_request(
		TS_Request{version = 6, nego_token = tok, client_nonce = nonce},
	)
	defer delete(encoded)

	decoded, err := decode_ts_request(encoded)
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, decoded.version, u32(6))
	testing.expect(t, slice.equal(decoded.nego_token, tok))
	testing.expect(t, slice.equal(decoded.client_nonce, nonce))
}

@(test)
test_ntlm_provider_initial_step :: proc(t: ^testing.T) {
	p := ntlm_provider_create(Credentials{username = "alice", password = "secret"})
	defer provider_destroy(&p)

	res, err := provider_step(&p, nil)
	defer delete(res.out_token)
	testing.expect_value(t, err, Error.None)
	testing.expect(t, !res.complete)
	testing.expect(t, len(res.out_token) == 40)
	sig := NTLMSSP_SIGNATURE
	testing.expect(t, slice.equal(res.out_token[0:8], sig[:]))
}

@(test)
test_credssp_client_server_roundtrip :: proc(t: ^testing.T) {
	store := ntlm_store_init()
	defer ntlm_store_destroy(&store)
	ntlm_store_set_password(&store, "alice", "LAB", "s3cr3t!pass")

	fake_pubkey := [32]u8{
		0x30, 0x82, 0x01, 0x0A, 0x02, 0x82, 0x01, 0x01,
		0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44,
		0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xAB, 0xCD,
		0xEF, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
	}
	fake_cert_hash := [32]u8{
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
		17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
	}

	// 1. Valid credentials
	{
		creds := Credentials{username = "alice", domain = "LAB", password = "s3cr3t!pass"}
		prov := ntlm_provider_create(creds, fake_cert_hash, has_channel_bind = true)
		defer provider_destroy(&prov)
		cli := credssp_init(prov, creds, fake_pubkey[:])
		srv := credssp_server_init(&store, fake_pubkey[:], fake_cert_hash, "TESTSRV")
		defer credssp_server_destroy(&srv)

		// Step 1: client -> NEGOTIATE
		c1, c1_done, c1_err := credssp_step(&cli, nil)
		defer delete(c1)
		testing.expect_value(t, c1_err, Error.None)
		testing.expect(t, !c1_done)

		// Step 2: server -> CHALLENGE
		s1, s1_done, s1_err := credssp_server_step(&srv, c1)
		defer delete(s1)
		testing.expect_value(t, s1_err, Error.None)
		testing.expect(t, !s1_done)

		// Step 3: client -> AUTHENTICATE + pubKeyAuth
		c2, c2_done, c2_err := credssp_step(&cli, s1)
		defer delete(c2)
		testing.expect_value(t, c2_err, Error.None)
		testing.expect(t, !c2_done)

		// Step 4: server verifies NTLM + pubKeyAuth -> server pubKeyAuth
		s2, s2_done, s2_err := credssp_server_step(&srv, c2)
		defer delete(s2)
		testing.expect_value(t, s2_err, Error.None)
		testing.expect(t, !s2_done)

		// Step 5: client verifies server pubKeyAuth -> authInfo
		c3, c3_done, c3_err := credssp_step(&cli, s2)
		defer delete(c3)
		testing.expect_value(t, c3_err, Error.None)
		testing.expect(t, c3_done)

		// Step 6: server decrypts authInfo -> done
		s3, s3_done, s3_err := credssp_server_step(&srv, c3)
		defer delete(s3)
		testing.expect_value(t, s3_err, Error.None)
		testing.expect(t, s3_done)
		testing.expect_value(t, srv.creds.username, "alice")
		testing.expect_value(t, srv.creds.domain, "LAB")
		testing.expect_value(t, srv.creds.password, "s3cr3t!pass")
	}

	// 2. Wrong password must fail cleanly with NTSTATUS_LOGON_FAILURE
	{
		bad_creds := Credentials{username = "alice", domain = "LAB", password = "wrong"}
		prov := ntlm_provider_create(bad_creds, fake_cert_hash, has_channel_bind = true)
		defer provider_destroy(&prov)
		cli := credssp_init(prov, bad_creds, fake_pubkey[:])
		srv := credssp_server_init(&store, fake_pubkey[:], fake_cert_hash, "TESTSRV")
		defer credssp_server_destroy(&srv)

		c1, _, _ := credssp_step(&cli, nil)
		defer delete(c1)
		s1, _, _ := credssp_server_step(&srv, c1)
		defer delete(s1)
		c2, _, _ := credssp_step(&cli, s1)
		defer delete(c2)

		s2, s2_done, s2_err := credssp_server_step(&srv, c2)
		defer delete(s2)
		testing.expect_value(t, s2_err, Error.Server_Rejected)
		testing.expect(t, !s2_done)
		testing.expect(t, len(s2) > 0)

		// Client should decode the NTSTATUS error cleanly
		_, _, c3_err := credssp_step(&cli, s2)
		testing.expect_value(t, c3_err, Error.Server_Rejected)
		testing.expect_value(t, cli.last_error_code, NTSTATUS_LOGON_FAILURE)
	}
}

@(test)
test_ntlm_store_verify_password :: proc(t: ^testing.T) {
	store := ntlm_store_init()
	defer ntlm_store_destroy(&store)
	ntlm_store_set_password(&store, "Bob", "", "hunter2")

	testing.expect(t, ntlm_store_verify_password(&store, "bob", "", "hunter2"))
	testing.expect(t, ntlm_store_verify_password(&store, "BOB", "ANYDOM", "hunter2"))
	testing.expect(t, !ntlm_store_verify_password(&store, "bob", "", "wrong"))
	testing.expect(t, !ntlm_store_verify_password(&store, "alice", "", "hunter2"))
}
