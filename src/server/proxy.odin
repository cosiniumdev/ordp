package server

import "core:fmt"
import "core:strconv"
import "core:strings"
import "core:sync"
import "../tls"

// Transparent post-quantum TLS 1.3 TCP proxy for ordpd.
// Terminates an outer OpenSSL 3.5 PQ-TLS connection (e.g. X25519MLKEM768 + ML-DSA-65)
// and relays raw TCP bytes bidirectionally to a target RDP server (such as local Windows
// TermService on 127.0.0.1:3389). Because inner RDP TLS/CredSSP is never MITMed, Windows
// NLA pubKeyAuth and RFC 5929 Channel Bindings remain intact end-to-end.

parse_host_port :: proc(spec: string, default_host: string, default_port: u16) -> (host: string, port: u16, has_port: bool, ok: bool) {
	if len(spec) == 0 {
		return "", 0, false, false
	}
	if idx := strings.last_index_byte(spec, ':'); idx >= 0 {
		h := spec[:idx]
		p_str := spec[idx + 1:]
		p_val, pok := strconv.parse_uint(p_str)
		if !pok || p_val > 65535 {
			return "", 0, false, false
		}
		return h if len(h) > 0 else default_host, u16(p_val), true, true
	}
	return spec, default_port, false, true
}

// Relay all bytes bidirectionally between two non-blocking transports until either side
// closes, errors, or `stop_flag` (if non-nil) becomes true.
relay_transports :: proc(a, b: ^tls.Transport, stop_flag: ^bool = nil) {
	tls.transport_set_blocking(a, false)
	tls.transport_set_blocking(b, false)

	buf: [32768]u8
	for {
		if stop_flag != nil && sync.atomic_load(stop_flag) {
			break
		}
		a_ready, b_ready := tls.transport_poll_pair(a, b, 50)
		if !a_ready && !b_ready {
			continue
		}

		if a_ready {
			for {
				n, rerr := tls.transport_read(a, buf[:])
				if n > 0 {
					if werr := tls.transport_write_all(b, buf[:n]); werr != .None {
						return
					}
				}
				if rerr == .Would_Block {
					break
				}
				if rerr != .None {
					return
				}
			}
		}

		if b_ready {
			for {
				n, rerr := tls.transport_read(b, buf[:])
				if n > 0 {
					if werr := tls.transport_write_all(a, buf[:n]); werr != .None {
						return
					}
				}
				if rerr == .Would_Block {
					break
				}
				if rerr != .None {
					return
				}
			}
		}
	}
}

handle_proxy_connection :: proc(
	client_tr_in: tls.Transport,
	peer_ip: string,
	target_host: string,
	target_port: u16,
	srv_tls: ^tls.Server_TLS,
	stop_flag: ^bool = nil,
	verbose := false,
) {
	client_tr := client_tr_in
	defer {
		tls.transport_close(&client_tr)
		free_all(context.temp_allocator)
	}

	if err := tls.transport_accept_tls(&client_tr, srv_tls); err != .None {
		fmt.eprintf("[ordpd-proxy] %s: outer PQ-TLS handshake failed (%v)\n", peer_ip, err)
		return
	}

	grp := client_tr.tls_group if len(client_tr.tls_group) > 0 else "-"
	ckt := client_tr.cert_key_type if len(client_tr.cert_key_type) > 0 else "-"
	fmt.printf("[ordpd-proxy] %s: PQ-TLS established (%s / %s / group=%s / cert=%s) -> %s:%d\n",
		peer_ip, client_tr.tls_version, client_tr.tls_cipher, grp, ckt, target_host, target_port)

	backend_tr, cerr := tls.transport_connect(target_host, target_port, verbose)
	if cerr != .None {
		fmt.eprintf("[ordpd-proxy] %s: failed connecting to backend %s:%d (%v)\n", peer_ip, target_host, target_port, cerr)
		return
	}
	defer tls.transport_close(&backend_tr)

	relay_transports(&client_tr, &backend_tr, stop_flag)

	if verbose {
		fmt.printf("[ordpd-proxy] %s: tunnel closed\n", peer_ip)
	}
}
