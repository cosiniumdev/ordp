#+build windows
package server

import "core:fmt"
import "core:os"
import "core:strings"
import "core:sync"
import "core:sys/windows"
import "core:thread"
import "../tls"

// ordpd (Windows) — Post-Quantum TLS 1.3 RDP Proxy Server.
// Detects whether local Windows Remote Desktop (TermService) is enabled and running,
// requires a non-conflicting listening port, and wraps local RDP sessions in an outer
// OpenSSL 3.5 PQ-TLS 1.3 tunnel (X25519MLKEM768 + optional ML-DSA-65).

@(private)
g_shutdown: bool

@(private)
console_ctrl_handler :: proc "system" (ctrl_type: windows.DWORD) -> windows.BOOL {
	_ = ctrl_type
	sync.atomic_store(&g_shutdown, true)
	return true
}

@(private)
print_usage :: proc() {
	fmt.println("ordpd (Windows) — Post-Quantum TLS 1.3 RDP Proxy")
	fmt.println("")
	fmt.println("Usage:")
	fmt.println("  ordpd -l <addr:port> [options]")
	fmt.println("")
	fmt.println("Options:")
	fmt.println("  -l, --listen <addr:port>   Non-conflicting bind address and port (required, e.g. 0.0.0.0:3399)")
	fmt.println("  --cert <path>              TLS certificate PEM (default: %APPDATA%\\ordpd\\server.crt)")
	fmt.println("  --key <path>               TLS private key PEM (default: %APPDATA%\\ordpd\\server.key)")
	fmt.println("  --cert-type <type>         Auto-generated cert type: rsa|ecdsa|ed25519|mldsa44|mldsa65|mldsa87 (default: rsa)")
	fmt.println("  --once                     Serve a single client connection then exit")
	fmt.println("  -v, --verbose              Enable verbose proxy logging")
	fmt.println("  -h, --help                 Show this help")
}

@(private)
default_windows_config_path :: proc(filename: string, allocator := context.allocator) -> string {
	appdata := os.get_env("APPDATA", context.temp_allocator)
	if len(appdata) == 0 {
		return strings.clone(filename, allocator)
	}
	return fmt.aprintf("%s\\ordpd\\%s", appdata, filename, allocator = allocator)
}

@(private)
Proxy_Thread_Args :: struct {
	tr:          tls.Transport,
	peer_ip:     string,
	target_port: u16,
	srv_tls:     ^tls.Server_TLS,
	verbose:     bool,
}

@(private)
proxy_thread_proc :: proc(t: ^thread.Thread) {
	args := cast(^Proxy_Thread_Args)t.data
	defer {
		delete(args.peer_ip)
		free(args)
	}
	handle_proxy_connection(args.tr, args.peer_ip, "127.0.0.1", args.target_port, args.srv_tls, &g_shutdown, args.verbose)
}

main :: proc() {
	listen_addr := "0.0.0.0"
	listen_port := u16(0)
	listen_specified := false
	cert_path := default_windows_config_path("server.crt")
	key_path := default_windows_config_path("server.key")
	cert_type := ""
	once := false
	verbose := false
	defer {
		delete(cert_path)
		delete(key_path)
	}

	args := os.args[1:]
	for i := 0; i < len(args); i += 1 {
		arg := args[i]
		switch arg {
		case "-h", "--help":
			print_usage()
			return
		case "-v", "--verbose":
			verbose = true
		case "--once":
			once = true
		case "-l", "--listen":
			if i + 1 >= len(args) {
				fmt.eprintln("[ordpd] --listen requires <addr:port>")
				os.exit(1)
			}
			i += 1
			addr, port, has_port, ok := parse_host_port(args[i], "0.0.0.0", 0)
			if !ok || !has_port || port == 0 {
				fmt.eprintf("[ordpd] invalid listen address: %s (must include an explicit non-zero port, e.g. 0.0.0.0:3399)\n", args[i])
				os.exit(1)
			}
			listen_addr = addr
			listen_port = port
			listen_specified = true
		case "--cert":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			delete(cert_path)
			cert_path = strings.clone(args[i])
		case "--key":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			delete(key_path)
			key_path = strings.clone(args[i])
		case "--cert-type":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			cert_type = args[i]
		case:
			fmt.eprintf("[ordpd] unknown option: %s\n", arg)
			print_usage()
			os.exit(1)
		}
	}

	// 1. Verify Windows Remote Desktop is enabled and TermService is running.
	rdp := windows_detect_rdp()
	if !rdp.enabled || !rdp.service_running {
		fmt.eprintf("[ordpd] error: %s.\n", rdp.reason)
		fmt.eprintln("[ordpd] Enable Remote Desktop in Windows Settings and ensure the 'TermService' service is running before starting ordpd.")
		os.exit(1)
	}

	// 2. Require an explicit, non-conflicting listening port so we never collide with local RDP.
	if !listen_specified {
		fmt.eprintf("[ordpd] error: Windows Remote Desktop is running on localhost:%d.\n", rdp.port)
		fmt.eprintf("[ordpd] Specify a non-conflicting listening port with -l <addr:port> (for example: ordpd -l 0.0.0.0:%d).\n", rdp.port + 10)
		os.exit(1)
	}
	if listen_port == rdp.port {
		fmt.eprintf("[ordpd] error: listen port %d conflicts with the local Windows Remote Desktop service on port %d.\n", listen_port, rdp.port)
		fmt.eprintf("[ordpd] Choose a different port (for example: ordpd -l %s:%d).\n", listen_addr, rdp.port + 10)
		os.exit(1)
	}

	_ = windows.SetConsoleCtrlHandler(console_ctrl_handler, true)

	srv_tls, tls_err := tls.server_tls_init(cert_path, key_path, "ordpd", verbose, cert_type)
	if tls_err != .None {
		fmt.eprintf("[ordpd] TLS initialization failed (%v)\n", tls_err)
		os.exit(1)
	}
	defer tls.server_tls_destroy(&srv_tls)

	fmt.printf("[ordpd] cert (%s) SHA-256: ", srv_tls.cert_key_type if len(srv_tls.cert_key_type) > 0 else "unknown")
	for i in 0 ..< 8 {
		fmt.printf("%02x", srv_tls.cert_sha256[i])
	}
	fmt.println("...")

	ln, bind_err := tls.listener_bind(listen_addr, listen_port)
	if bind_err != .None {
		fmt.eprintf("[ordpd] failed to bind %s:%d (%v)\n", listen_addr, listen_port, bind_err)
		os.exit(1)
	}
	defer tls.listener_close(&ln)

	fmt.printf("[ordpd] Windows RDP detected on 127.0.0.1:%d; PQ-TLS proxy listening on %s:%d\n",
		rdp.port, listen_addr, ln.port)
	fmt.printf("[ordpd] connect with: ordp <host>:%d <user> --pq-tunnel\n", ln.port)

	for !sync.atomic_load(&g_shutdown) {
		if !tls.listener_poll_accept(&ln, 200) {
			continue
		}
		tr, peer_ip, aerr := tls.listener_accept(&ln, verbose)
		if aerr != .None {
			continue
		}
		if once {
			handle_proxy_connection(tr, peer_ip, "127.0.0.1", rdp.port, &srv_tls, &g_shutdown, verbose)
			break
		}
		targs := new(Proxy_Thread_Args)
		targs.tr = tr
		targs.peer_ip = strings.clone(peer_ip)
		targs.target_port = rdp.port
		targs.srv_tls = &srv_tls
		targs.verbose = verbose
		th := thread.create(proxy_thread_proc)
		if th != nil {
			th.data = targs
			th.flags += {.Self_Cleanup}
			thread.start(th)
		} else {
			tls.transport_close(&targs.tr)
			delete(targs.peer_ip)
			free(targs)
		}
	}

	fmt.println("[ordpd] shutting down cleanly...")
}
