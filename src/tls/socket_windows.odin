#+build windows
package tls

import "core:c"
import "core:fmt"
import "core:net"
import "core:strings"
import "core:sys/windows"

@(private)
restrict_key_file_perms :: proc(path: string) {
	_ = path
}

@(private)
last_socket_errno :: proc() -> int {
	return int(windows.WSAGetLastError())
}

@(private)
socket_clear_timeouts :: proc(sock: net.TCP_Socket) {
	_ = sock
}

transport_connect :: proc(host: string, port: u16, verbose := false, cancel_flag: ^bool = nil) -> (t: Transport, err: Error) {
	_ = cancel_flag
	t.verbose = verbose
	sock, dial_err := net.dial_tcp(host, int(port))
	if dial_err != nil {
		fmt.eprintf("[tls] dial_tcp(%s:%d) failed: %v\n", host, port, dial_err)
		return t, .Connect_Failed
	}
	t.sock = sock
	t.host = strings.clone(host)
	_ = net.set_option(t.sock, .TCP_Nodelay, true)
	t.connected = true
	if verbose {
		fmt.printf("[tls] TCP connected to %s:%d\n", host, port)
	}
	return t, .None
}

// ============================================================================
// Windows Winsock2 TCP Listener & WSAPoll Helpers
// ============================================================================

Listener :: struct {
	sock:  net.TCP_Socket,
	port:  u16,
	bound: bool,
}

listener_bind :: proc(bind_addr: string, port: u16) -> (ln: Listener, err: Error) {
	addr_str := bind_addr if (len(bind_addr) > 0 && bind_addr != "*") else "0.0.0.0"
	ip, ok_ip := net.parse_ip4_address(addr_str)
	if !ok_ip {
		return ln, .Resolve_Failed
	}
	ep := net.Endpoint{address = ip, port = int(port)}
	sock, lerr := net.listen_tcp(ep, 16)
	if lerr != nil {
		fmt.eprintf("[tls] listen_tcp(%s:%d) failed: %v\n", addr_str, port, lerr)
		return ln, .IO_Error
	}

	bound_port := port
	if port == 0 {
		if bound_ep, berr := net.bound_endpoint(sock); berr == nil {
			bound_port = u16(bound_ep.port)
		}
	}
	return Listener{sock = sock, port = bound_port, bound = true}, .None
}

listener_poll_accept :: proc(ln: ^Listener, timeout_ms: int) -> bool {
	if !ln.bound {
		return false
	}
	pfd := windows.WSA_POLLFD{fd = windows.SOCKET(ln.sock), events = windows.POLLRDNORM}
	return windows.WSAPoll(&pfd, 1, c.int(timeout_ms)) > 0
}

listener_close :: proc(ln: ^Listener) {
	if ln.bound {
		net.close(ln.sock)
		ln.bound = false
	}
}

listener_accept :: proc(ln: ^Listener, verbose := false) -> (t: Transport, peer_ip: string, err: Error) {
	if !ln.bound {
		return t, "", .IO_Error
	}
	csock, src_ep, aerr := net.accept_tcp(ln.sock)
	if aerr != nil {
		return t, "", .IO_Error
	}
	t.sock = csock
	t.connected = true
	t.verbose = verbose
	_ = net.set_option(t.sock, .TCP_Nodelay, true)
	peer := net.address_to_string(src_ep.address, context.temp_allocator)
	return t, peer, .None
}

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
	pfds := [2]windows.WSA_POLLFD{
		{fd = windows.SOCKET(a.sock), events = windows.POLLRDNORM},
		{fd = windows.SOCKET(b.sock), events = windows.POLLRDNORM},
	}
	if windows.WSAPoll(&pfds[0], 2, c.int(timeout_ms)) > 0 {
		mask := i16(windows.POLLRDNORM | windows.POLLHUP | windows.POLLERR)
		a_ready = (pfds[0].revents & mask) != 0
		b_ready = (pfds[1].revents & mask) != 0
	}
	return a_ready, b_ready
}

transport_poll_with_wake :: proc(t: ^Transport, wake_fd: int, timeout_ms: int) -> (net_ready, wake_ready: bool) {
	_ = wake_fd
	if t == nil || !t.connected {
		return false, false
	}
	if transport_has_buffered_data(t) {
		return true, false
	}
	pfd := windows.WSA_POLLFD{fd = windows.SOCKET(t.sock), events = windows.POLLRDNORM}
	if windows.WSAPoll(&pfd, 1, c.int(min(timeout_ms, 10))) > 0 {
		mask := i16(windows.POLLRDNORM | windows.POLLHUP | windows.POLLERR)
		net_ready = (pfd.revents & mask) != 0
	}
	return net_ready, false
}
