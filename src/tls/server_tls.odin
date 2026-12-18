package tls

import "core:c"
import "core:crypto"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:slice"
import "core:strings"
import "core:sys/posix"

// Server-side TCP listener, OpenSSL 3 TLS acceptor, and self-signed RSA-2048 certificate generator.

foreign import libssl "system:ssl"
foreign import libcrypto "system:crypto"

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
	ctx:         ^SSL_CTX,
	pubkey:      []u8,   // Server leaf SubjectPublicKeyInfo BIT STRING (for CredSSP pubKeyAuth)
	cert_sha256: [32]u8, // Server leaf SHA-256 digest (for NTLMv2 Channel Bindings / logging)
	verbose:     bool,
	allocator:   mem.Allocator,
}

@(private)
extract_x509_metadata :: proc(cert: ^X509, pubkey_out: ^[]u8, sha256_out: ^[32]u8, allocator: mem.Allocator) -> bool {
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
	return true
}

@(private)
generate_self_signed_cert :: proc(cn: string, cert_path, key_path: string) -> (cert: ^X509, pkey: ^EVP_PKEY, ok: bool) {
	pkey = EVP_PKEY_Q_keygen(nil, nil, "RSA", c.size_t(2048))
	if pkey == nil {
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

	if X509_sign(cert, pkey, EVP_sha256()) == 0 {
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
			_ = posix.chmod(c_key, {.IRUSR, .IWUSR}) // 0600 private key
		}
	}

	return cert, pkey, true
}

// Initialize a server TLS context from PEM cert/key files, or auto-generate a self-signed RSA-2048 cert if missing.
server_tls_init :: proc(
	cert_path := "",
	key_path := "",
	common_name := "ordpd",
	verbose := false,
	allocator := context.allocator,
) -> (st: Server_TLS, err: Error) {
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
					if extract_x509_metadata(x, &st.pubkey, &st.cert_sha256, allocator) {
						loaded_existing = true
					}
				}
			}
		} else {
			log_openssl_errors("[tls] load PEM cert/key")
		}
	}

	if !loaded_existing {
		cert, pkey, gen_ok := generate_self_signed_cert(common_name, cert_path, key_path)
		if !gen_ok {
			return st, .TLS_Init_Failed
		}
		defer X509_free(cert)
		defer EVP_PKEY_free(pkey)

		if SSL_CTX_use_certificate(ctx, cert) != 1 || SSL_CTX_use_PrivateKey(ctx, pkey) != 1 {
			log_openssl_errors("[tls] SSL_CTX_use_certificate/PrivateKey")
			return st, .TLS_Init_Failed
		}
		if !extract_x509_metadata(cert, &st.pubkey, &st.cert_sha256, allocator) {
			return st, .TLS_Init_Failed
		}
		if verbose {
			fmt.printf("[tls] generated self-signed RSA-2048 certificate (CN=%s)\n", common_name)
		}
	} else if verbose {
		fmt.printf("[tls] loaded TLS certificate from %s\n", cert_path)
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
}

// ============================================================================
// POSIX TCP Listener & Server TLS Handshake
// ============================================================================

Listener :: struct {
	fd:    posix.FD,
	port:  u16,
	bound: bool,
}

listener_bind :: proc(bind_addr: string, port: u16) -> (ln: Listener, err: Error) {
	host_cstr: cstring = nil
	if len(bind_addr) > 0 && bind_addr != "0.0.0.0" && bind_addr != "*" {
		host_cstr = strings.clone_to_cstring(bind_addr, context.temp_allocator)
	}
	port_cstr := strings.clone_to_cstring(fmt.tprintf("%d", port), context.temp_allocator)

	hints: posix.addrinfo
	hints.ai_family = .INET
	hints.ai_socktype = .STREAM
	hints.ai_flags = {.PASSIVE}

	res: ^posix.addrinfo = nil
	if posix.getaddrinfo(host_cstr, port_cstr, &hints, &res) != nil || res == nil {
		return ln, .Resolve_Failed
	}
	defer posix.freeaddrinfo(res)

	fd := posix.socket(res.ai_family, res.ai_socktype, res.ai_protocol)
	if fd < 0 {
		return ln, .IO_Error
	}

	reuse: c.int = 1
	_ = posix.setsockopt(fd, posix.SOL_SOCKET, .REUSEADDR, &reuse, size_of(reuse))

	if posix.bind(fd, res.ai_addr, res.ai_addrlen) != .OK {
		fmt.eprintf("[tls] bind(%s:%d) failed: %s\n", bind_addr, port, posix.strerror(posix.errno()))
		posix.close(fd)
		return ln, .IO_Error
	}
	if posix.listen(fd, 16) != .OK {
		fmt.eprintf("[tls] listen(%s:%d) failed: %s\n", bind_addr, port, posix.strerror(posix.errno()))
		posix.close(fd)
		return ln, .IO_Error
	}

	// Resolve actual bound port (supports port=0 ephemeral port binding for tests).
	bound_port := port
	if port == 0 {
		sa: posix.sockaddr_in
		salen := posix.socklen_t(size_of(sa))
		if posix.getsockname(fd, cast(^posix.sockaddr)&sa, &salen) == .OK {
			bound_port = u16(sa.sin_port)
		}
	}

	return Listener{fd = fd, port = bound_port, bound = true}, .None
}

listener_close :: proc(ln: ^Listener) {
	if ln.bound {
		posix.close(ln.fd)
		ln.bound = false
	}
}

listener_accept :: proc(ln: ^Listener, verbose := false) -> (t: Transport, peer_ip: string, err: Error) {
	if !ln.bound {
		return t, "", .IO_Error
	}
	sa: posix.sockaddr_storage
	salen := posix.socklen_t(size_of(sa))
	cfd := posix.accept(ln.fd, cast(^posix.sockaddr)&sa, &salen)
	if cfd < 0 {
		return t, "", .IO_Error
	}

	addr_buf: [64]u8
	peer := "unknown"
	if sa.ss_family == .INET {
		sin := cast(^posix.sockaddr_in)&sa
		if s := posix.inet_ntop(.INET, &sin.sin_addr, raw_data(addr_buf[:]), len(addr_buf)); s != nil {
			peer = strings.clone(string(s), context.temp_allocator)
		}
	} else if sa.ss_family == .INET6 {
		sin6 := cast(^posix.sockaddr_in6)&sa
		if s := posix.inet_ntop(.INET6, &sin6.sin6_addr, raw_data(addr_buf[:]), len(addr_buf)); s != nil {
			peer = strings.clone(string(s), context.temp_allocator)
		}
	}

	t.sock = net.TCP_Socket(cfd)
	t.connected = true
	t.verbose = verbose
	_ = net.set_option(t.sock, .TCP_Nodelay, true)
	return t, peer, .None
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
	ret := SSL_accept(ssl)
	if ret != 1 {
		ssl_err := SSL_get_error(ssl, ret)
		if t.verbose {
			fmt.eprintf("[tls] SSL_accept failed (ret=%d, ssl_err=%d)\n", ret, ssl_err)
			log_openssl_errors("[tls] SSL_accept")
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
	return .None
}
