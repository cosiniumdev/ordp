#+build !windows
package tls

import "core:c"
import "core:fmt"
import "core:net"
import "core:strings"
import "core:sync"
import "core:sys/posix"

@(private)
restrict_key_file_perms :: proc(path: string) {
	c_key := strings.clone_to_cstring(path, context.temp_allocator)
	_ = posix.chmod(c_key, {.IRUSR, .IWUSR}) // 0600 private key
}

@(private)
last_socket_errno :: proc() -> int {
	return int(posix.errno())
}

@(private)
socket_clear_timeouts :: proc(sock: net.TCP_Socket) {
	tv := posix.timeval{tv_sec = 0, tv_usec = 0}
	_ = posix.setsockopt(posix.FD(sock), posix.SOL_SOCKET, .RCVTIMEO, &tv, size_of(tv))
	_ = posix.setsockopt(posix.FD(sock), posix.SOL_SOCKET, .SNDTIMEO, &tv, size_of(tv))
}

transport_connect :: proc(host: string, port: u16, verbose := false, cancel_flag: ^bool = nil) -> (t: Transport, err: Error) {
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

		// Non-blocking connect with a 5s timeout so unreachable hosts don't hang for macOS's 75s SYN timeout.
		_ = net.set_blocking(net.TCP_Socket(fd), false)
		conn_ok := false
		if posix.connect(fd, ai.ai_addr, ai.ai_addrlen) == .OK {
			conn_ok = true
		} else {
			e := posix.errno()
			if e == .EINPROGRESS {
				pfd := posix.pollfd{fd = fd, events = {.OUT}}
				waited := 0
				for waited < 5000 {
					if cancel_flag != nil && sync.atomic_load(cancel_flag) {
						last_errno = .ECANCELED
						break
					}
					pr := posix.poll(&pfd, 1, 100)
					if pr > 0 {
						so_err: c.int = 0
						so_len := posix.socklen_t(size_of(so_err))
						if posix.getsockopt(fd, posix.SOL_SOCKET, .ERROR, &so_err, &so_len) == .OK && so_err == 0 {
							conn_ok = true
						} else {
							last_errno = posix.Errno(so_err) if so_err != 0 else posix.errno()
						}
						break
					} else if pr < 0 {
						pe := posix.errno()
						if pe == .EINTR {
							continue
						}
						last_errno = pe
						break
					}
					waited += 100
					if waited >= 5000 {
						last_errno = .ETIMEDOUT
					}
				}
			} else {
				last_errno = e
			}
		}

		if conn_ok {
			_ = net.set_blocking(net.TCP_Socket(fd), true)
			// Apply a 10s handshake I/O timeout while blocking; non-blocking mode ignores it once connected.
			tv := posix.timeval{tv_sec = 10, tv_usec = 0}
			_ = posix.setsockopt(fd, posix.SOL_SOCKET, .RCVTIMEO, &tv, size_of(tv))
			_ = posix.setsockopt(fd, posix.SOL_SOCKET, .SNDTIMEO, &tv, size_of(tv))
			t.sock = net.TCP_Socket(fd)
			t.host = strings.clone(host)
			_ = net.set_option(t.sock, .TCP_Nodelay, true)
			t.connected = true
			if verbose {
				fmt.printf("[tls] TCP connected to %s:%d (fd=%d)\n", addr_str, port, int(fd))
			}
			return t, .None
		}

		if verbose {
			fmt.printf("[tls] connect(%s:%d) failed: %s (%v)\n", addr_str, port, posix.strerror(last_errno), last_errno)
		}
		posix.close(fd)
	}

	fmt.eprintf("[tls] could not connect to %s:%d: %s (%v)\n", host, port, posix.strerror(last_errno), last_errno)
	return t, .Connect_Failed
}

// ============================================================================
// POSIX TCP Listener & Cross-Platform Poll Helpers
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

listener_poll_accept :: proc(ln: ^Listener, timeout_ms: int) -> bool {
	if !ln.bound {
		return false
	}
	pfd := posix.pollfd{fd = ln.fd, events = {.IN}}
	return posix.poll(&pfd, 1, c.int(timeout_ms)) > 0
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

// Wait until either transport `a` or `b` has readable data (including OpenSSL buffered data) or timeout expires.
transport_poll_pair :: proc(a, b: ^Transport, timeout_ms: int) -> (a_ready, b_ready: bool) {
	if transport_has_buffered_data(a) {
		a_ready = true
	}
	if transport_has_buffered_data(b) {
		b_ready = true
	}
	if a_ready || b_ready {
		return a_ready, b_ready
	}
	pfds := [2]posix.pollfd{
		{fd = posix.FD(a.sock), events = {.IN}},
		{fd = posix.FD(b.sock), events = {.IN}},
	}
	if posix.poll(&pfds[0], 2, c.int(timeout_ms)) > 0 {
		a_ready = (.IN in pfds[0].revents) || (.HUP in pfds[0].revents) || (.ERR in pfds[0].revents)
		b_ready = (.IN in pfds[1].revents) || (.HUP in pfds[1].revents) || (.ERR in pfds[1].revents)
	}
	return a_ready, b_ready
}

// Wait until either `t` has readable network/TLS data or `wake_fd` is signaled (or timeout expires).
transport_poll_with_wake :: proc(t: ^Transport, wake_fd: int, timeout_ms: int) -> (net_ready, wake_ready: bool) {
	if t != nil && t.connected && transport_has_buffered_data(t) {
		return true, false
	}
	pfds: [2]posix.pollfd
	nfds: posix.nfds_t = 0
	net_idx := -1
	wake_idx := -1
	if t != nil && t.connected {
		net_idx = int(nfds)
		pfds[nfds] = posix.pollfd{fd = posix.FD(t.sock), events = {.IN}}
		nfds += 1
	}
	if wake_fd >= 0 {
		wake_idx = int(nfds)
		pfds[nfds] = posix.pollfd{fd = posix.FD(wake_fd), events = {.IN}}
		nfds += 1
	}
	if nfds == 0 {
		return false, false
	}
	if posix.poll(&pfds[0], nfds, c.int(timeout_ms)) > 0 {
		if net_idx >= 0 {
			ev := pfds[net_idx].revents
			net_ready = (.IN in ev) || (.HUP in ev) || (.ERR in ev) || (.NVAL in ev)
		}
		if wake_idx >= 0 {
			ev := pfds[wake_idx].revents
			wake_ready = (.IN in ev) || (.HUP in ev) || (.ERR in ev)
		}
	}
	return net_ready, wake_ready
}
