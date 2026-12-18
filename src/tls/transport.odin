package tls

import "core:c"
import "core:fmt"
import "core:net"
import "core:slice"
import "core:strings"
import "core:sys/posix"

foreign import libssl "system:ssl"
foreign import libcrypto "system:crypto"

SSL_CTX :: struct {}
SSL :: struct {}
SSL_METHOD :: struct {}
SSL_CIPHER :: struct {}
X509 :: struct {}
X509_NAME :: struct {}
X509_PUBKEY :: struct {}
X509_VERIFY_PARAM :: struct {}
ASN1_OBJECT :: struct {}
EVP_MD :: struct {}

SSL_ERROR_NONE        :: 0
SSL_ERROR_SSL         :: 1
SSL_ERROR_WANT_READ   :: 2
SSL_ERROR_WANT_WRITE  :: 3
SSL_ERROR_SYSCALL     :: 5
SSL_ERROR_ZERO_RETURN :: 6

SSL_CTRL_SET_TLSEXT_HOSTNAME :: 55
TLSEXT_NAMETYPE_host_name    :: 0

@(default_calling_convention = "c")
foreign libssl {
	TLS_client_method :: proc() -> ^SSL_METHOD ---
	SSL_CTX_new :: proc(meth: ^SSL_METHOD) -> ^SSL_CTX ---
	SSL_CTX_free :: proc(ctx: ^SSL_CTX) ---
	SSL_CTX_set_verify :: proc(ctx: ^SSL_CTX, mode: c.int, callback: rawptr) ---
	SSL_CTX_set_default_verify_paths :: proc(ctx: ^SSL_CTX) -> c.int ---
	SSL_new :: proc(ctx: ^SSL_CTX) -> ^SSL ---
	SSL_free :: proc(ssl: ^SSL) ---
	SSL_set_fd :: proc(ssl: ^SSL, fd: c.int) -> c.int ---
	SSL_set1_host :: proc(ssl: ^SSL, hostname: cstring) -> c.int ---
	SSL_get0_param :: proc(ssl: ^SSL) -> ^X509_VERIFY_PARAM ---
	SSL_ctrl :: proc(ssl: ^SSL, cmd: c.int, larg: c.long, parg: rawptr) -> c.long ---
	SSL_connect :: proc(ssl: ^SSL) -> c.int ---
	SSL_get_verify_result :: proc(ssl: ^SSL) -> c.long ---
	SSL_read :: proc(ssl: ^SSL, buf: rawptr, num: c.int) -> c.int ---
	SSL_write :: proc(ssl: ^SSL, buf: rawptr, num: c.int) -> c.int ---
	SSL_get_error :: proc(ssl: ^SSL, ret: c.int) -> c.int ---
	SSL_pending :: proc(ssl: ^SSL) -> c.int ---
	SSL_shutdown :: proc(ssl: ^SSL) -> c.int ---
	SSL_get1_peer_certificate :: proc(ssl: ^SSL) -> ^X509 ---
	SSL_get_version :: proc(ssl: ^SSL) -> cstring ---
	SSL_get_current_cipher :: proc(ssl: ^SSL) -> ^SSL_CIPHER ---
	SSL_CIPHER_get_name :: proc(cipher: ^SSL_CIPHER) -> cstring ---
}

@(default_calling_convention = "c")
foreign libcrypto {
	X509_free :: proc(a: ^X509) ---
	X509_get_X509_PUBKEY :: proc(x: ^X509) -> ^X509_PUBKEY ---
	X509_PUBKEY_get0_param :: proc(
		ppkalg: ^^ASN1_OBJECT,
		pk: ^[^]u8,
		ppklen: ^c.int,
		pa: ^rawptr,
		pub: ^X509_PUBKEY,
	) -> c.int ---
	X509_digest :: proc(data: ^X509, type: ^EVP_MD, md: [^]u8, len: ^c.uint) -> c.int ---
	X509_get_subject_name :: proc(a: ^X509) -> ^X509_NAME ---
	X509_get_issuer_name :: proc(a: ^X509) -> ^X509_NAME ---
	X509_NAME_oneline :: proc(a: ^X509_NAME, buf: [^]u8, size: c.int) -> cstring ---
	X509_verify_cert_error_string :: proc(n: c.long) -> cstring ---
	X509_VERIFY_PARAM_set1_ip_asc :: proc(param: ^X509_VERIFY_PARAM, ipasc: cstring) -> c.int ---
	EVP_sha256 :: proc() -> ^EVP_MD ---
	ERR_get_error :: proc() -> c.ulong ---
	ERR_error_string_n :: proc(e: c.ulong, buf: [^]u8, len: c.size_t) ---
}

Error :: enum {
	None,
	Resolve_Failed,
	Connect_Failed,
	TLS_Init_Failed,
	TLS_Handshake_Failed,
	No_Peer_Cert,
	Would_Block,
	EOF,
	IO_Error,
}

Transport :: struct {
	sock:              net.TCP_Socket,
	host:              string,
	connected:         bool,
	tls_active:        bool,
	verbose:           bool,
	ctx:               ^SSL_CTX,
	owns_ctx:          bool,
	ssl:               ^SSL,
	peer_pubkey:       []u8, // BIT STRING contents of server's SubjectPublicKeyInfo (for CredSSP pubKeyAuth)
	peer_cert_sha256:  [32]u8,
	has_peer_cert:     bool,
	cert_ca_verified:  bool,   // True only if OpenSSL verified full CA chain + hostname/IP match
	cert_verify_error: string, // OpenSSL human-readable reason when !cert_ca_verified
	cert_subject:      string,
	cert_issuer:       string,
	tls_version:       string,
	tls_cipher:        string,
}

@(private)
log_openssl_errors :: proc(prefix: string) {
	buf: [256]u8
	for {
		e := ERR_get_error()
		if e == 0 {
			break
		}
		ERR_error_string_n(e, raw_data(buf[:]), len(buf))
		fmt.eprintf("%s: OpenSSL: %s\n", prefix, cstring(raw_data(buf[:])))
	}
}

transport_connect :: proc(host: string, port: u16, verbose := false) -> (t: Transport, err: Error) {
	t.verbose = verbose

	// Use OS getaddrinfo so /etc/hosts, nsswitch.conf (libvirt, mDNS, systemd-resolved),
	// DNS search domains, and both IPv4/IPv6 work identically to native C clients.
	c_host := strings.clone_to_cstring(host, context.temp_allocator)
	c_port := strings.clone_to_cstring(fmt.tprintf("%d", port), context.temp_allocator)

	hints: posix.addrinfo
	hints.ai_family = .UNSPEC
	hints.ai_socktype = .STREAM
	hints.ai_protocol = .TCP

	res: ^posix.addrinfo = nil
	gai_err := posix.getaddrinfo(c_host, c_port, &hints, &res)
	if gai_err != nil || res == nil {
		fmt.eprintf("[tls] getaddrinfo(%s:%d) failed: %s\n", host, port, posix.gai_strerror(gai_err))
		return t, .Resolve_Failed
	}
	defer posix.freeaddrinfo(res)

	last_errno: posix.Errno = .NONE
	for ai := res; ai != nil; ai = ai.ai_next {
		addr_buf: [64]u8
		addr_str := "<unknown>"
		if ai.ai_family == .INET {
			sin := cast(^posix.sockaddr_in)ai.ai_addr
			if s := posix.inet_ntop(.INET, &sin.sin_addr, raw_data(addr_buf[:]), len(addr_buf)); s != nil {
				addr_str = string(s)
			}
		} else if ai.ai_family == .INET6 {
			sin6 := cast(^posix.sockaddr_in6)ai.ai_addr
			if s := posix.inet_ntop(.INET6, &sin6.sin6_addr, raw_data(addr_buf[:]), len(addr_buf)); s != nil {
				addr_str = string(s)
			}
		}

		if verbose {
			fmt.printf("[tls] trying %s:%d (family=%v)...\n", addr_str, port, ai.ai_family)
		}

		fd := posix.socket(ai.ai_family, ai.ai_socktype, ai.ai_protocol)
		if fd < 0 {
			last_errno = posix.errno()
			continue
		}

		if posix.connect(fd, ai.ai_addr, ai.ai_addrlen) == .OK {
			t.sock = net.TCP_Socket(fd)
			t.host = strings.clone(host)
			_ = net.set_option(t.sock, .TCP_Nodelay, true)
			t.connected = true
			if verbose {
				fmt.printf("[tls] TCP connected to %s:%d (fd=%d)\n", addr_str, port, int(fd))
			}
			return t, .None
		}

		last_errno = posix.errno()
		if verbose {
			fmt.printf("[tls] connect(%s:%d) failed: %s (%v)\n", addr_str, port, posix.strerror(last_errno), last_errno)
		}
		posix.close(fd)
	}

	fmt.eprintf("[tls] could not connect to %s:%d: %s (%v)\n", host, port, posix.strerror(last_errno), last_errno)
	return t, .Connect_Failed
}

// Upgrade an existing plaintext TCP connection to TLS (required after X.224 Negotiation Confirm).
transport_upgrade_tls :: proc(t: ^Transport, allocator := context.allocator) -> Error {
	if !t.connected {
		return .IO_Error
	}
	method := TLS_client_method()
	if method == nil {
		log_openssl_errors("[tls] TLS_client_method")
		return .TLS_Init_Failed
	}
	ctx := SSL_CTX_new(method)
	if ctx == nil {
		log_openssl_errors("[tls] SSL_CTX_new")
		return .TLS_Init_Failed
	}
	// Load system CA trust store so OpenSSL evaluates the full certificate chain.
	// Keep SSL_VERIFY_NONE during SSL_connect so we can inspect the peer cert and prompt the user
	// to trust & pin when CA verification fails, BEFORE sending any CredSSP credentials.
	_ = SSL_CTX_set_default_verify_paths(ctx)
	SSL_CTX_set_verify(ctx, 0, nil)

	ssl := SSL_new(ctx)
	if ssl == nil {
		log_openssl_errors("[tls] SSL_new")
		SSL_CTX_free(ctx)
		return .TLS_Init_Failed
	}

	// Configure hostname or IP SAN verification (and SNI for DNS hostnames).
	if len(t.host) > 0 {
		c_host := strings.clone_to_cstring(t.host, context.temp_allocator)
		param := SSL_get0_param(ssl)
		if param != nil && X509_VERIFY_PARAM_set1_ip_asc(param, c_host) == 1 {
			// IP literal verified against IP SAN; RFC 6066 forbids IP literals in SNI.
		} else {
			_ = SSL_set1_host(ssl, c_host)
			_ = SSL_ctrl(ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name, rawptr(c_host))
		}
	}

	fd := c.int(t.sock)
	if SSL_set_fd(ssl, fd) != 1 {
		log_openssl_errors("[tls] SSL_set_fd")
		SSL_free(ssl)
		SSL_CTX_free(ctx)
		return .TLS_Init_Failed
	}

	ret := SSL_connect(ssl)
	if ret != 1 {
		ssl_err := SSL_get_error(ssl, ret)
		fmt.eprintf("[tls] SSL_connect failed (ret=%d, ssl_err=%d, errno=%v)\n", ret, ssl_err, posix.errno())
		log_openssl_errors("[tls] SSL_connect")
		SSL_free(ssl)
		SSL_CTX_free(ctx)
		return .TLS_Handshake_Failed
	}

	t.ctx = ctx
	t.owns_ctx = true
	t.ssl = ssl
	t.tls_active = true

	if ver := SSL_get_version(ssl); ver != nil {
		t.tls_version = strings.clone(string(ver), allocator)
	}
	if cipher := SSL_get_current_cipher(ssl); cipher != nil {
		if cname := SSL_CIPHER_get_name(cipher); cname != nil {
			t.tls_cipher = strings.clone(string(cname), allocator)
		}
	}
	if t.verbose {
		fmt.printf("[tls] TLS established: %s cipher=%s\n", t.tls_version, t.tls_cipher)
	}

	// Extract server leaf certificate public key bytes, SHA-256 digest, subject/issuer, and CA verification status.
	cert := SSL_get1_peer_certificate(ssl)
	if cert == nil {
		fmt.eprintln("[tls] server presented no peer certificate")
		return .No_Peer_Cert
	}
	defer X509_free(cert)

	verify_res := SSL_get_verify_result(ssl)
	t.cert_ca_verified = (verify_res == 0)
	if !t.cert_ca_verified {
		if err_cstr := X509_verify_cert_error_string(verify_res); err_cstr != nil {
			t.cert_verify_error = strings.clone(string(err_cstr), allocator)
		} else {
			t.cert_verify_error = fmt.aprintf("certificate verification error %d", verify_res, allocator = allocator)
		}
	}

	name_buf: [512]u8
	if subj := X509_get_subject_name(cert); subj != nil {
		if s := X509_NAME_oneline(subj, raw_data(name_buf[:]), c.int(len(name_buf))); s != nil {
			t.cert_subject = strings.clone(string(s), allocator)
		}
	}
	if iss := X509_get_issuer_name(cert); iss != nil {
		if s := X509_NAME_oneline(iss, raw_data(name_buf[:]), c.int(len(name_buf))); s != nil {
			t.cert_issuer = strings.clone(string(s), allocator)
		}
	}

	if t.verbose {
		fmt.printf("[tls] cert ca_verified=%v reason='%s' subject='%s'\n",
			t.cert_ca_verified, t.cert_verify_error, t.cert_subject)
	}

	md_len: c.uint = 0
	if X509_digest(cert, EVP_sha256(), raw_data(t.peer_cert_sha256[:]), &md_len) == 1 && md_len == 32 {
		t.has_peer_cert = true
		if t.verbose {
			fmt.printf("[tls] peer cert SHA-256: ")
			for i in 0 ..< 8 {
				fmt.printf("%02x", t.peer_cert_sha256[i])
			}
			fmt.println("...")
		}
	}

	pubkey := X509_get_X509_PUBKEY(cert)
	if pubkey != nil {
		pk_ptr: [^]u8 = nil
		pk_len: c.int = 0
		if X509_PUBKEY_get0_param(nil, &pk_ptr, &pk_len, nil, pubkey) == 1 && pk_ptr != nil && pk_len > 0 {
			t.peer_pubkey = slice.clone(pk_ptr[:int(pk_len)], allocator)
			if t.verbose {
				fmt.printf("[tls] extracted peer public key (%d bytes)\n", len(t.peer_pubkey))
			}
		}
	}

	return .None
}

transport_set_blocking :: proc(t: ^Transport, blocking: bool) {
	if t.connected {
		_ = net.set_blocking(t.sock, blocking)
	}
}

transport_has_buffered_data :: proc(t: ^Transport) -> bool {
	if t.tls_active && t.ssl != nil {
		return SSL_pending(t.ssl) > 0
	}
	return false
}

transport_read :: proc(t: ^Transport, buf: []u8) -> (n: int, err: Error) {
	if len(buf) == 0 {
		return 0, .None
	}
	if t.tls_active {
		ret := SSL_read(t.ssl, raw_data(buf), c.int(len(buf)))
		if ret > 0 {
			return int(ret), .None
		}
		ssl_err := SSL_get_error(t.ssl, ret)
		switch ssl_err {
		case SSL_ERROR_WANT_READ, SSL_ERROR_WANT_WRITE:
			return 0, .Would_Block
		case SSL_ERROR_ZERO_RETURN:
			return 0, .EOF
		case:
			if t.verbose {
				fmt.eprintf("[tls] SSL_read error (ret=%d, ssl_err=%d, errno=%v)\n", ret, ssl_err, posix.errno())
				log_openssl_errors("[tls] SSL_read")
			}
			return 0, .IO_Error
		}
	} else {
		received, net_err := net.recv_tcp(t.sock, buf)
		if net_err != nil {
			if net_err == net.TCP_Recv_Error.Would_Block {
				return 0, .Would_Block
			}
			if t.verbose {
				fmt.eprintf("[tls] recv_tcp error: %v\n", net_err)
			}
			return 0, .IO_Error
		}
		if received == 0 {
			return 0, .EOF
		}
		return received, .None
	}
}

transport_read_exact :: proc(t: ^Transport, buf: []u8) -> Error {
	total := 0
	for total < len(buf) {
		n, err := transport_read(t, buf[total:])
		if err != .None {
			return err
		}
		total += n
	}
	return .None
}

transport_write_all :: proc(t: ^Transport, data: []u8) -> Error {
	total := 0
	retries := 0
	for total < len(data) {
		if t.tls_active {
			ret := SSL_write(t.ssl, raw_data(data[total:]), c.int(len(data) - total))
			if ret > 0 {
				total += int(ret)
				retries = 0
				continue
			}
			ssl_err := SSL_get_error(t.ssl, ret)
			if ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE {
				retries += 1
				if t.verbose && retries == 1000 {
					fmt.eprintf("[tls] SSL_write spinning on ssl_err=%d (total=%d/%d)\n", ssl_err, total, len(data))
				}
				continue
			}
			if t.verbose {
				fmt.eprintf("[tls] SSL_write error (ret=%d, ssl_err=%d, errno=%v)\n", ret, ssl_err, posix.errno())
				log_openssl_errors("[tls] SSL_write")
			}
			return .IO_Error
		} else {
			sent, net_err := net.send_tcp(t.sock, data[total:])
			if net_err != nil {
				if net_err == net.TCP_Send_Error.Would_Block {
					continue
				}
				if t.verbose {
					fmt.eprintf("[tls] send_tcp error: %v\n", net_err)
				}
				return .IO_Error
			}
			total += sent
		}
	}
	return .None
}

transport_close :: proc(t: ^Transport) {
	if t.ssl != nil {
		SSL_shutdown(t.ssl)
		SSL_free(t.ssl)
		t.ssl = nil
	}
	if t.ctx != nil {
		if t.owns_ctx {
			SSL_CTX_free(t.ctx)
		}
		t.ctx = nil
		t.owns_ctx = false
	}
	if t.connected {
		net.close(t.sock)
		t.connected = false
	}
	if t.peer_pubkey != nil {
		delete(t.peer_pubkey)
		t.peer_pubkey = nil
	}
	if len(t.host) > 0 {
		delete(t.host)
		t.host = ""
	}
	if len(t.cert_verify_error) > 0 {
		delete(t.cert_verify_error)
		t.cert_verify_error = ""
	}
	if len(t.cert_subject) > 0 {
		delete(t.cert_subject)
		t.cert_subject = ""
	}
	if len(t.cert_issuer) > 0 {
		delete(t.cert_issuer)
		t.cert_issuer = ""
	}
	if len(t.tls_version) > 0 {
		delete(t.tls_version)
		t.tls_version = ""
	}
	if len(t.tls_cipher) > 0 {
		delete(t.tls_cipher)
		t.tls_cipher = ""
	}
	t.tls_active = false
	t.has_peer_cert = false
	t.cert_ca_verified = false
}
