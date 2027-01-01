package tls

import "core:c"
import "core:crypto"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:slice"
import "core:strings"

// Server-side OpenSSL 3 TLS acceptor and self-signed certificate generator (RSA/ECDSA/Ed25519/ML-DSA).

when ODIN_OS == .Windows {
	foreign import libssl "system:libssl"
	foreign import libcrypto "system:libcrypto"
} else {
	foreign import libssl "system:ssl"
	foreign import libcrypto "system:crypto"
}

EVP_PKEY :: struct {}
BIO :: struct {}
ASN1_INTEGER :: struct {}
ASN1_TIME :: struct {}

SSL_FILETYPE_PEM :: c.int(1)
MBSTRING_ASC     :: c.int(0x1001)

@(default_calling_convention = "c")
foreign libssl {
	TLS_server_method :: proc() -> ^SSL_METHOD ---
	SSL_accept :: proc(ssl: ^SSL) -> c.int ---
	SSL_CTX_use_certificate :: proc(ctx: ^SSL_CTX, x: ^X509) -> c.int ---
	SSL_CTX_use_PrivateKey :: proc(ctx: ^SSL_CTX, pkey: ^EVP_PKEY) -> c.int ---
	SSL_CTX_use_certificate_chain_file :: proc(ctx: ^SSL_CTX, file: cstring) -> c.int ---
	SSL_CTX_use_PrivateKey_file :: proc(ctx: ^SSL_CTX, file: cstring, type: c.int) -> c.int ---
}

@(default_calling_convention = "c")
foreign libcrypto {
	EVP_PKEY_Q_keygen :: proc(libctx: rawptr, propq: cstring, type: cstring, #c_vararg args: ..any) -> ^EVP_PKEY ---
	EVP_PKEY_free :: proc(pkey: ^EVP_PKEY) ---
	X509_new :: proc() -> ^X509 ---
	X509_set_version :: proc(x: ^X509, version: c.long) -> c.int ---
	X509_get_serialNumber :: proc(x: ^X509) -> ^ASN1_INTEGER ---
	ASN1_INTEGER_set :: proc(a: ^ASN1_INTEGER, v: c.long) -> c.int ---
	X509_getm_notBefore :: proc(x: ^X509) -> ^ASN1_TIME ---
	X509_getm_notAfter :: proc(x: ^X509) -> ^ASN1_TIME ---
	X509_gmtime_adj :: proc(s: ^ASN1_TIME, adj: c.long) -> ^ASN1_TIME ---
	X509_set_issuer_name :: proc(x: ^X509, name: ^X509_NAME) -> c.int ---
	X509_set_pubkey :: proc(x: ^X509, pkey: ^EVP_PKEY) -> c.int ---
	X509_sign :: proc(x: ^X509, pkey: ^EVP_PKEY, md: ^EVP_MD) -> c.int ---
	X509_NAME_add_entry_by_txt :: proc(
		name: ^X509_NAME,
		field: cstring,
		type: c.int,
		bytes: [^]u8,
		len: c.int,
		loc: c.int,
		set: c.int,
	) -> c.int ---
	BIO_new_file :: proc(filename: cstring, mode: cstring) -> ^BIO ---
	BIO_free :: proc(a: ^BIO) -> c.int ---
	PEM_read_bio_X509 :: proc(bp: ^BIO, x: ^^X509, cb: rawptr, u: rawptr) -> ^X509 ---
	PEM_write_bio_X509 :: proc(bp: ^BIO, x: ^X509) -> c.int ---
	PEM_write_bio_PrivateKey :: proc(
		bp: ^BIO,
		x: ^EVP_PKEY,
		enc: rawptr,
		kstr: rawptr,
		klen: c.int,
		cb: rawptr,
		u: rawptr,
	) -> c.int ---
}

Server_TLS :: struct {
	ctx:           ^SSL_CTX,
	pubkey:        []u8,   // Server leaf SubjectPublicKeyInfo BIT STRING (for CredSSP pubKeyAuth)
	cert_sha256:   [32]u8, // Server leaf SHA-256 digest (for NTLMv2 Channel Bindings / logging)
	cert_key_type: string, // Loaded/generated leaf public-key algorithm (e.g. RSA, ED25519, ML-DSA-65)
	verbose:       bool,
	allocator:     mem.Allocator,
}

@(private)
extract_x509_metadata :: proc(
	cert: ^X509,
	pubkey_out: ^[]u8,
	sha256_out: ^[32]u8,
	key_type_out: ^string,
	allocator: mem.Allocator,
) -> bool {
	md_len: c.uint = 0
	if X509_digest(cert, EVP_sha256(), raw_data(sha256_out[:]), &md_len) != 1 || md_len != 32 {
		return false
	}
	pubkey := X509_get_X509_PUBKEY(cert)
	if pubkey == nil {
		return false
	}
	pk_ptr: [^]u8 = nil
	pk_len: c.int = 0
	if X509_PUBKEY_get0_param(nil, &pk_ptr, &pk_len, nil, pubkey) != 1 || pk_ptr == nil || pk_len <= 0 {
		return false
	}
	pubkey_out^ = slice.clone(pk_ptr[:int(pk_len)], allocator)
	if pk := X509_get0_pubkey(cert); pk != nil {
		if tname := EVP_PKEY_get0_type_name(pk); tname != nil {
			key_type_out^ = strings.clone(string(tname), allocator)
		}
	}
	return true
}

@(private)
canonical_cert_type :: proc(spec: string) -> (alg: string, ok: bool) {
	lower := strings.to_lower(strings.trim_space(spec), context.temp_allocator)
	switch lower {
	case "", "rsa", "rsa2048":
		return "RSA", true
	case "ecdsa", "ec", "p256", "prime256v1":
		return "EC", true
	case "ed25519":
		return "ED25519", true
	case "mldsa44", "ml-dsa-44":
		return "ML-DSA-44", true
	case "mldsa65", "ml-dsa-65":
		return "ML-DSA-65", true
	case "mldsa87", "ml-dsa-87":
		return "ML-DSA-87", true
	}
	return "", false
}

@(private)
generate_self_signed_cert :: proc(cn, cert_type, cert_path, key_path: string) -> (cert: ^X509, pkey: ^EVP_PKEY, ok: bool) {
	alg, alg_ok := canonical_cert_type(cert_type)
	if !alg_ok {
		fmt.eprintf("[tls] unsupported cert-type '%s' (expected rsa|ecdsa|ed25519|mldsa44|mldsa65|mldsa87)\n", cert_type)
		return nil, nil, false
	}

	sign_md: ^EVP_MD = EVP_sha256()
	switch alg {
	case "RSA":
		pkey = EVP_PKEY_Q_keygen(nil, nil, "RSA", c.size_t(2048))
	case "EC":
		pkey = EVP_PKEY_Q_keygen(nil, nil, "EC", cstring("P-256"))
	case "ED25519":
		pkey = EVP_PKEY_Q_keygen(nil, nil, "ED25519")
		sign_md = nil
	case "ML-DSA-44":
		pkey = EVP_PKEY_Q_keygen(nil, nil, "ML-DSA-44")
		sign_md = nil
	case "ML-DSA-65":
		pkey = EVP_PKEY_Q_keygen(nil, nil, "ML-DSA-65")
		sign_md = nil
	case "ML-DSA-87":
		pkey = EVP_PKEY_Q_keygen(nil, nil, "ML-DSA-87")
		sign_md = nil
	}
	if pkey == nil {
		fmt.eprintf("[tls] failed to generate %s key (ML-DSA requires OpenSSL 3.5+)\n", alg)
		log_openssl_errors("[tls] EVP_PKEY_Q_keygen")
		return nil, nil, false
	}
	cert = X509_new()
	if cert == nil {
		EVP_PKEY_free(pkey)
		return nil, nil, false
	}

	_ = X509_set_version(cert, 2) // X.509 v3
	serial_bytes: [4]u8
	crypto.rand_bytes(serial_bytes[:])
	serial_val := (c.long(serial_bytes[0] & 0x7F) << 24) | (c.long(serial_bytes[1]) << 16) | (c.long(serial_bytes[2]) << 8) | c.long(serial_bytes[3])
	if serial_val <= 0 {
		serial_val = 1
	}
	_ = ASN1_INTEGER_set(X509_get_serialNumber(cert), serial_val)
	_ = X509_gmtime_adj(X509_getm_notBefore(cert), -3600)
	_ = X509_gmtime_adj(X509_getm_notAfter(cert), 365 * 24 * 3600)
	_ = X509_set_pubkey(cert, pkey)

	subj := X509_get_subject_name(cert)
	if subj != nil {
		cn_str := cn if len(cn) > 0 else "ordpd"
		_ = X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC, raw_data(cn_str), c.int(len(cn_str)), -1, 0)
		_ = X509_set_issuer_name(cert, subj)
	}

	if X509_sign(cert, pkey, sign_md) == 0 {
		log_openssl_errors("[tls] X509_sign")
		X509_free(cert)
		EVP_PKEY_free(pkey)
		return nil, nil, false
	}

	// Persist generated cert/key if paths were specified so clients keep a stable pinned cert across restarts.
	if len(cert_path) > 0 && len(key_path) > 0 {
		if slash := strings.last_index_byte(cert_path, '/'); slash > 0 {
			_ = os.make_directory_all(cert_path[:slash])
		}
		if slash := strings.last_index_byte(key_path, '/'); slash > 0 {
			_ = os.make_directory_all(key_path[:slash])
		}
		c_cert := strings.clone_to_cstring(cert_path, context.temp_allocator)
		if bio := BIO_new_file(c_cert, "w"); bio != nil {
			_ = PEM_write_bio_X509(bio, cert)
			_ = BIO_free(bio)
		}
		c_key := strings.clone_to_cstring(key_path, context.temp_allocator)
		if bio := BIO_new_file(c_key, "w"); bio != nil {
			_ = PEM_write_bio_PrivateKey(bio, pkey, nil, nil, 0, nil, nil)
			_ = BIO_free(bio)
			restrict_key_file_perms(key_path)
		}
	}

	return cert, pkey, true
}

// Initialize a server TLS context from PEM cert/key files, or auto-generate a self-signed cert
// of `cert_type` (`rsa`, `ecdsa`, `ed25519`, `mldsa44`, `mldsa65`, `mldsa87`) if missing.
server_tls_init :: proc(
	cert_path := "",
	key_path := "",
	common_name := "ordpd",
	verbose := false,
	cert_type := "",
	allocator := context.allocator,
) -> (st: Server_TLS, err: Error) {
	if len(cert_type) > 0 {
		if _, ok := canonical_cert_type(cert_type); !ok {
			fmt.eprintf("[tls] unsupported cert-type '%s' (expected rsa|ecdsa|ed25519|mldsa44|mldsa65|mldsa87)\n", cert_type)
			return st, .TLS_Init_Failed
		}
	}
	method := TLS_server_method()
	if method == nil {
		log_openssl_errors("[tls] TLS_server_method")
		return st, .TLS_Init_Failed
	}
	ctx := SSL_CTX_new(method)
	if ctx == nil {
		log_openssl_errors("[tls] SSL_CTX_new")
		return st, .TLS_Init_Failed
	}
	ok_cleanup := false
	defer if !ok_cleanup {
		SSL_CTX_free(ctx)
	}

	loaded_existing := false
	if len(cert_path) > 0 && len(key_path) > 0 && os.exists(cert_path) && os.exists(key_path) {
		c_cert := strings.clone_to_cstring(cert_path, context.temp_allocator)
		c_key := strings.clone_to_cstring(key_path, context.temp_allocator)
		if SSL_CTX_use_certificate_chain_file(ctx, c_cert) == 1 &&
		   SSL_CTX_use_PrivateKey_file(ctx, c_key, SSL_FILETYPE_PEM) == 1 {
			if bio := BIO_new_file(c_cert, "r"); bio != nil {
				defer _ = BIO_free(bio)
				if x := PEM_read_bio_X509(bio, nil, nil, nil); x != nil {
					defer X509_free(x)
					if extract_x509_metadata(x, &st.pubkey, &st.cert_sha256, &st.cert_key_type, allocator) {
						loaded_existing = true
					}
				}
			}
		} else {
			log_openssl_errors("[tls] load PEM cert/key")
		}
	}

	if !loaded_existing {
		cert, pkey, gen_ok := generate_self_signed_cert(common_name, cert_type, cert_path, key_path)
		if !gen_ok {
			return st, .TLS_Init_Failed
		}
		defer X509_free(cert)
		defer EVP_PKEY_free(pkey)

		if SSL_CTX_use_certificate(ctx, cert) != 1 || SSL_CTX_use_PrivateKey(ctx, pkey) != 1 {
			log_openssl_errors("[tls] SSL_CTX_use_certificate/PrivateKey")
			return st, .TLS_Init_Failed
		}
		if !extract_x509_metadata(cert, &st.pubkey, &st.cert_sha256, &st.cert_key_type, allocator) {
			return st, .TLS_Init_Failed
		}
		if verbose {
			fmt.printf("[tls] generated self-signed %s certificate (CN=%s)\n", st.cert_key_type, common_name)
		}
	} else {
		if len(cert_type) > 0 {
			if want, ok := canonical_cert_type(cert_type); ok && !strings.equal_fold(want, st.cert_key_type) {
				fmt.eprintf("[tls] note: loaded existing %s cert from %s (--cert-type %s applies when generating a new cert; pass --cert/--key or remove the old files)\n",
					st.cert_key_type, cert_path, cert_type)
			}
		}
		if verbose {
			fmt.printf("[tls] loaded %s TLS certificate from %s\n", st.cert_key_type, cert_path)
		}
	}

	st.ctx = ctx
	st.verbose = verbose
	st.allocator = allocator
	ok_cleanup = true
	return st, .None
}

server_tls_destroy :: proc(st: ^Server_TLS) {
	if st.ctx != nil {
		SSL_CTX_free(st.ctx)
		st.ctx = nil
	}
	if st.pubkey != nil {
		delete(st.pubkey, st.allocator)
		st.pubkey = nil
	}
	if len(st.cert_key_type) > 0 {
		delete(st.cert_key_type, st.allocator)
		st.cert_key_type = ""
	}
}

// Upgrade an accepted server TCP connection to TLS using a shared Server_TLS context.
transport_accept_tls :: proc(t: ^Transport, srv: ^Server_TLS) -> Error {
	if !t.connected || srv == nil || srv.ctx == nil {
		return .TLS_Init_Failed
	}
	ssl := SSL_new(srv.ctx)
	if ssl == nil {
		log_openssl_errors("[tls] SSL_new")
		return .TLS_Init_Failed
	}
	if SSL_set_fd(ssl, c.int(t.sock)) != 1 {
		log_openssl_errors("[tls] SSL_set_fd")
		SSL_free(ssl)
		return .TLS_Init_Failed
	}
	ERR_clear_error()
	ret := SSL_accept(ssl)
	if ret != 1 {
		ssl_err := SSL_get_error(ssl, ret)
		if t.verbose {
			fmt.eprintf("[tls] SSL_accept failed (ret=%d, ssl_err=%d)\n", ret, ssl_err)
			log_openssl_errors("[tls] SSL_accept")
		} else {
			ERR_clear_error()
		}
		SSL_free(ssl)
		return .TLS_Handshake_Failed
	}

	t.ctx = srv.ctx
	t.owns_ctx = false
	t.ssl = ssl
	t.tls_active = true
	if ver := SSL_get_version(ssl); ver != nil {
		t.tls_version = strings.clone(string(ver))
	}
	if cipher := SSL_get_current_cipher(ssl); cipher != nil {
		if cname := SSL_CIPHER_get_name(cipher); cname != nil {
			t.tls_cipher = strings.clone(string(cname))
		}
	}
	if gid := SSL_ctrl(ssl, SSL_CTRL_GET_NEGOTIATED_GROUP, 0, nil); gid > 0 {
		if gname := SSL_group_to_name(ssl, c.int(gid)); gname != nil {
			t.tls_group = strings.clone(string(gname))
		}
	}
	if len(srv.cert_key_type) > 0 {
		t.cert_key_type = strings.clone(srv.cert_key_type)
	}
	return .None
}
