#+build !windows
package server

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:thread"
import "../auth"
import "../cliprdr"
import "../tls"

// ordpd — Cleanroom Odin RDP Server (Linux & FreeBSD).

@(private)
g_shutdown: bool

@(private)
handle_shutdown_signal :: proc "c" (sig: posix.Signal) {
	_ = sig
	sync.atomic_store(&g_shutdown, true)
}

@(private)
print_usage :: proc() {
	fmt.println("ordpd — Odin RDP Server")
	fmt.println("")
	fmt.println("Usage:")
	fmt.println("  ordpd [options]")
	fmt.println("  ordpd --set-password <user> [domain] [--ntlm-db <path>]")
	fmt.println("  ordpd --list-sessions [--runtime-dir <dir>]")
	fmt.println("  ordpd --destroy-session <id|user|all> [--runtime-dir <dir>]")
	fmt.println("")
	fmt.println("Options:")
	fmt.println("  -l, --listen <addr:port>       Bind address and port (default: 0.0.0.0:3389)")
	fmt.println("  --backend <auto|xorg|xvfb|wayland|test> Display backend (default: auto)")
	fmt.println("  --wayland-compositor <cmd>     Headless Wayland compositor (default: auto labwc/sway/wayfire)")
	fmt.println("  --encoder <auto|vaapi|nvenc|x264|none> Video encoder for EGFX AVC420 (default: auto)")
	fmt.println("  --vaapi-device <path>          DRM render node for VA-API (default: /dev/dri/renderD128)")
	fmt.println("  --crf <16..40>                 H.264 quality / QP factor (default: 24)")
	fmt.println("  --no-clipboard                 Disable CLIPRDR clipboard redirection")
	fmt.println("  --no-audio                     Disable RDPSND audio redirection")
	fmt.println("  --audio-device <source>        Override PulseAudio/PipeWire capture source")
	fmt.println("  --session-cmd <cmd>            Desktop/WM/startup command for new sessions (or 'none')")
	fmt.println("  --runtime-dir <dir>            Runtime dir for .Xauthority & control socket")
	fmt.println("  --cert <path>                  TLS certificate PEM (default: ~/.config/ordp/server.crt)")
	fmt.println("  --key <path>                   TLS private key PEM (default: ~/.config/ordp/server.key)")
	fmt.println("  --cert-type <type>             Auto-generated cert type: rsa|ecdsa|ed25519|mldsa44|mldsa65|mldsa87 (default: rsa)")
	fmt.println("  --ntlm-db <path>               NTLMv2 ResponseKeyNT DB (default: ~/.config/ordp/server.ntlm)")
	fmt.println("  --set-password <user> [dom]    Store salted ResponseKeyNT in NTLM DB")
	fmt.println("  --list-sessions                List active persistent sessions on running ordpd")
	fmt.println("  --destroy-session <id|user|all> Tear down persistent session(s) cleanly")
	fmt.println("  --auth <both|credssp|ssl>      Allowed security protocols (default: both)")
	fmt.println("  --pam-service <name>           PAM service name (default: login)")
	fmt.println("  --no-pam                       Disable PAM check (authenticate via NTLM DB only)")
	fmt.println("  --allow-root-login             Allow root RDP logins when running as system daemon")
	fmt.println("  --proxy <host:port>            Run in PQ-TLS proxy mode forwarding to <host:port>")
	fmt.println("  --virtual-display [WxH]        Create a macOS virtual HiDPI display (default: 3840x2160)")
	fmt.println("  --clipboard-ttl <dur>          Auto-clear transferred clipboard after TTL (default: 10m; 0 disables)")
	fmt.println("  --once                         Serve a single client connection then exit")
	fmt.println("  -v, --verbose                  Enable verbose protocol logging")
	fmt.println("  -h, --help                     Show this help")
}

@(private)
default_config_path :: proc(filename: string, allocator := context.allocator) -> string {
	if posix.getuid() == 0 {
		return fmt.aprintf("/etc/ordpd/%s", filename, allocator = allocator)
	}
	home := os.get_env("HOME", context.temp_allocator)
	if len(home) == 0 {
		return strings.clone(filename, allocator)
	}
	return fmt.aprintf("%s/.config/ordp/%s", home, filename, allocator = allocator)
}

@(private)
parse_listen_addr :: proc(spec: string) -> (addr: string, port: u16, ok: bool) {
	if idx := strings.last_index_byte(spec, ':'); idx >= 0 {
		a := spec[:idx]
		p_str := spec[idx + 1:]
		p_val, pok := strconv.parse_uint(p_str)
		if !pok || p_val > 65535 {
			return "", 0, false
		}
		return a if len(a) > 0 else "0.0.0.0", u16(p_val), true
	}
	return spec, 3389, true
}

@(private)
read_password_no_echo :: proc(prompt: string, allocator := context.allocator) -> (string, bool) {
	fmt.print(prompt)
	fd := posix.FD(0)
	orig: posix.termios
	is_tty := posix.tcgetattr(fd, &orig) == .OK
	if is_tty {
		noecho := orig
		noecho.c_lflag -= {.ECHO}
		_ = posix.tcsetattr(fd, .TCSANOW, &noecho)
	}
	defer if is_tty {
		_ = posix.tcsetattr(fd, .TCSANOW, &orig)
		fmt.println("")
	}

	buf: [256]u8
	n := 0
	for n < len(buf) {
		ch: u8
		rc := posix.read(fd, &ch, 1)
		if rc <= 0 {
			break
		}
		if ch == '\n' || ch == '\r' {
			break
		}
		buf[n] = ch
		n += 1
	}
	if n == 0 {
		return "", false
	}
	res := strings.clone(string(buf[:n]), allocator)
	auth.wipe_string(string(buf[:n]))
	return res, true
}

@(private)
Client_Thread_Args :: struct {
	tr:          tls.Transport,
	peer_ip:     string,
	cfg:         ^Server_Config,
	srv_tls:     ^tls.Server_TLS,
	ntlm_store:  ^auth.NTLM_User_Store,
	session_mgr: ^Session_Manager_Arg,
}

@(private)
client_thread_proc :: proc(t: ^thread.Thread) {
	args := cast(^Client_Thread_Args)t.data
	defer {
		delete(args.peer_ip)
		free(args)
	}
	handle_client_connection(args.tr, args.peer_ip, args.cfg, args.srv_tls, args.ntlm_store, args.session_mgr)
}

main :: proc() {
	// Ignore SIGPIPE so a client dropping the socket mid-write never kills the server.
	_ = posix.signal(.SIGPIPE, cast(proc "c" (posix.Signal))posix.SIG_IGN)

	when ODIN_OS == .Darwin {
		init_runtime_dir := strings.clone("/tmp")
	} else {
		init_runtime_dir := default_runtime_dir()
	}

	cfg := Server_Config {
		listen_addr  = "0.0.0.0",
		listen_port  = 3389,
		cert_path    = default_config_path("server.crt"),
		key_path     = default_config_path("server.key"),
		ntlm_db_path = default_config_path("server.ntlm"),
		pam_service  = "login",
		use_pam      = true,
		auth_mode    = .Both,
		backend      = .Auto,
		encoder_mode = .Auto,
		crf           = 24,
		clipboard_ttl = cliprdr.DEFAULT_CLIPBOARD_TTL,
		runtime_dir   = init_runtime_dir,
	}
	defer {
		delete(cfg.cert_path)
		delete(cfg.key_path)
		delete(cfg.ntlm_db_path)
		delete(cfg.runtime_dir)
	}

	set_pw_mode := false
	set_pw_user := ""
	set_pw_domain := ""
	list_sessions_mode := false
	destroy_session_target := ""
	explicit_runtime_dir := false
	allow_root_login := false
	proxy_target_host := ""
	proxy_target_port := u16(0)
	proxy_mode := false

	args := os.args[1:]
	for i := 0; i < len(args); i += 1 {
		arg := args[i]
		switch arg {
		case "-h", "--help":
			print_usage()
			return
		case "-v", "--verbose":
			cfg.verbose = true
		case "--no-pam":
			cfg.use_pam = false
		case "--allow-root-login":
			allow_root_login = true
		case "--proxy":
			if i + 1 >= len(args) {
				fmt.eprintln("[ordpd] --proxy requires <host:port>")
				os.exit(1)
			}
			i += 1
			ph, pp, _, pok := parse_host_port(args[i], "127.0.0.1", 3389)
			if !pok || pp == 0 {
				fmt.eprintf("[ordpd] invalid --proxy target: %s\n", args[i])
				os.exit(1)
			}
			proxy_target_host = ph
			proxy_target_port = pp
			proxy_mode = true
		case "--no-clipboard":
			cfg.no_clipboard = true
		case "--clipboard-ttl":
			if i + 1 >= len(args) {
				fmt.eprintln("[ordpd] --clipboard-ttl requires a duration (e.g. 10m, 300s, 0)")
				os.exit(1)
			}
			i += 1
			ttl, tok := cliprdr.parse_ttl_duration(args[i])
			if !tok {
				fmt.eprintf("[ordpd] invalid --clipboard-ttl: %s (expected e.g. 10m, 300s, 0)\n", args[i])
				os.exit(1)
			}
			cfg.clipboard_ttl = ttl
		case "--no-audio":
			cfg.no_audio = true
		case "--audio-device":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			cfg.audio_device = args[i]
		case "--virtual-display":
			cfg.virtual_display = true
			if i + 1 < len(args) && !strings.has_prefix(args[i + 1], "-") {
				spec := strings.to_lower(args[i + 1], context.temp_allocator)
				if xidx := strings.index_byte(spec, 'x'); xidx > 0 && xidx + 1 < len(spec) {
					vw, wok := strconv.parse_int(spec[:xidx])
					vh, hok := strconv.parse_int(spec[xidx + 1:])
					if wok && hok && vw >= 1280 && vh >= 720 {
						cfg.virtual_w = vw
						cfg.virtual_h = vh
						i += 1
					}
				}
			}
		case "--once":
			cfg.once = true
		case "--list-sessions":
			list_sessions_mode = true
		case "--destroy-session":
			if i + 1 >= len(args) {
				fmt.eprintln("[ordpd] --destroy-session requires <id|user|all>")
				os.exit(1)
			}
			i += 1
			destroy_session_target = args[i]
		case "--runtime-dir":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			delete(cfg.runtime_dir)
			cfg.runtime_dir = strings.clone(args[i])
			explicit_runtime_dir = true
		case "--session-cmd":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			cfg.session_cmd = args[i]
		case "--wayland-compositor":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			cfg.wayland_compositor = args[i]
		case "--backend":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			switch strings.to_lower(args[i], context.temp_allocator) {
			case "auto":
				cfg.backend = .Auto
			case "xorg":
				cfg.backend = .Xorg
			case "xvfb":
				cfg.backend = .Xvfb
			case "wayland", "wlroots", "wl":
				cfg.backend = .Wayland
			case "macos", "sck":
				cfg.backend = .MacOS
			case "test":
				cfg.backend = .Test
			case:
				fmt.eprintf("[ordpd] invalid --backend: %s (expected auto|xorg|xvfb|wayland|macos|test)\n", args[i])
				os.exit(1)
			}
		case "--encoder":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			switch strings.to_lower(args[i], context.temp_allocator) {
			case "auto":
				cfg.encoder_mode = .Auto
			case "vaapi":
				cfg.encoder_mode = .VAAPI
			case "nvenc":
				cfg.encoder_mode = .NVENC
			case "videotoolbox", "vt":
				cfg.encoder_mode = .VideoToolbox
			case "x264", "libx264":
				cfg.encoder_mode = .X264
			case "none", "zgfx", "off":
				cfg.encoder_mode = .None
			case:
				fmt.eprintf("[ordpd] invalid --encoder: %s (expected auto|vaapi|nvenc|videotoolbox|x264|none)\n", args[i])
				os.exit(1)
			}
		case "--vaapi-device":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			cfg.vaapi_device = args[i]
		case "--crf":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			v, vok := strconv.parse_int(args[i])
			if !vok || v < 16 || v > 40 {
				fmt.eprintf("[ordpd] invalid --crf: %s (expected 16..40)\n", args[i])
				os.exit(1)
			}
			cfg.crf = v
		case "-l", "--listen":
			if i + 1 >= len(args) {
				fmt.eprintln("[ordpd] --listen requires <addr:port>")
				os.exit(1)
			}
			i += 1
			addr, port, ok := parse_listen_addr(args[i])
			if !ok {
				fmt.eprintf("[ordpd] invalid listen address: %s\n", args[i])
				os.exit(1)
			}
			cfg.listen_addr = addr
			cfg.listen_port = port
		case "--cert":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			delete(cfg.cert_path)
			cfg.cert_path = strings.clone(args[i])
		case "--key":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			delete(cfg.key_path)
			cfg.key_path = strings.clone(args[i])
		case "--cert-type":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			cfg.cert_type = args[i]
		case "--ntlm-db":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			delete(cfg.ntlm_db_path)
			cfg.ntlm_db_path = strings.clone(args[i])
		case "--pam-service":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			cfg.pam_service = args[i]
		case "--auth":
			if i + 1 >= len(args) {
				os.exit(1)
			}
			i += 1
			switch strings.to_lower(args[i], context.temp_allocator) {
			case "both":
				cfg.auth_mode = .Both
			case "credssp", "nla":
				cfg.auth_mode = .CredSSP
			case "ssl", "tls":
				cfg.auth_mode = .SSL
			case:
				fmt.eprintf("[ordpd] invalid --auth mode: %s (expected both|credssp|ssl)\n", args[i])
				os.exit(1)
			}
		case "--set-password":
			if i + 1 >= len(args) {
				fmt.eprintln("[ordpd] --set-password requires <user> [domain]")
				os.exit(1)
			}
			set_pw_mode = true
			i += 1
			set_pw_user = args[i]
			if i + 1 < len(args) && !strings.has_prefix(args[i + 1], "-") {
				i += 1
				set_pw_domain = args[i]
			}
		case:
			fmt.eprintf("[ordpd] unknown option: %s\n", arg)
			print_usage()
			os.exit(1)
		}
	}

	// Control-client subcommands (talk to running ordpd via Unix socket on Linux/FreeBSD)
	when ODIN_OS == .Darwin {
		if list_sessions_mode || len(destroy_session_target) > 0 {
			fmt.println("[ordpd] macOS runs in single-user current-session mode (no persistent headless sessions to list/destroy).")
			return
		}
	} else {
		if list_sessions_mode {
			reply, ok := control_send_command_auto(cfg.runtime_dir, explicit_runtime_dir, "LIST")
			if !ok {
				fmt.eprintf("[ordpd] could not connect to control socket in %s (is ordpd running?)\n", cfg.runtime_dir)
				os.exit(1)
			}
			defer delete(reply)
			fmt.print(reply)
			return
		}
		if len(destroy_session_target) > 0 {
			cmd := fmt.tprintf("DESTROY %s", destroy_session_target)
			reply, ok := control_send_command_auto(cfg.runtime_dir, explicit_runtime_dir, cmd)
			if !ok {
				fmt.eprintf("[ordpd] could not connect to control socket in %s (is ordpd running?)\n", cfg.runtime_dir)
				os.exit(1)
			}
			defer delete(reply)
			fmt.print(reply)
			return
		}
	}

	if set_pw_mode {
		pw := os.get_env("ORDP_PASSWD", context.temp_allocator)
		from_env := len(pw) > 0
		if !from_env {
			var_pw, ok := read_password_no_echo(fmt.tprintf("Password for %s: ", set_pw_user))
			if !ok {
				fmt.eprintln("[ordpd] empty password; aborted")
				os.exit(1)
			}
			pw = var_pw
		}
		defer if !from_env {
			auth.wipe_string(pw)
			delete(pw)
		}

		store, _ := auth.ntlm_store_load(cfg.ntlm_db_path)
		defer auth.ntlm_store_destroy(&store)
		auth.ntlm_store_set_password(&store, set_pw_user, set_pw_domain, pw)
		if !auth.ntlm_store_save(&store, cfg.ntlm_db_path) {
			fmt.eprintf("[ordpd] failed to write NTLM store to %s\n", cfg.ntlm_db_path)
			os.exit(1)
		}
		fmt.printf("[ordpd] stored salted ResponseKeyNT for '%s' (domain='%s') in %s (0600)\n", set_pw_user, set_pw_domain, cfg.ntlm_db_path)
		return
	}

	// Clean daemon shutdown on SIGINT / SIGTERM
	_ = posix.signal(.SIGINT, handle_shutdown_signal)
	_ = posix.signal(.SIGTERM, handle_shutdown_signal)

	ntlm_store, loaded_db := auth.ntlm_store_load(cfg.ntlm_db_path)
	defer auth.ntlm_store_destroy(&ntlm_store)
	if loaded_db {
		fmt.printf("[ordpd] loaded %d user(s) from %s\n", len(ntlm_store.entries), cfg.ntlm_db_path)
	} else if cfg.auth_mode == .CredSSP {
		fmt.eprintf("[ordpd] error: --auth credssp requires users in %s (run `ordpd --set-password <user>`)\n", cfg.ntlm_db_path)
		os.exit(1)
	} else if cfg.verbose {
		fmt.printf("[ordpd] no NTLM DB at %s (CredSSP disabled until populated; TLS+PAM active)\n", cfg.ntlm_db_path)
	}

	srv_tls, tls_err := tls.server_tls_init(cfg.cert_path, cfg.key_path, "ordpd", cfg.verbose, cfg.cert_type)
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

	if proxy_mode {
		ln, bind_err := tls.listener_bind(cfg.listen_addr, cfg.listen_port)
		if bind_err != .None {
			fmt.eprintf("[ordpd] failed to bind %s:%d (%v)\n", cfg.listen_addr, cfg.listen_port, bind_err)
			os.exit(1)
		}
		defer tls.listener_close(&ln)

		fmt.printf("[ordpd] PQ-TLS proxy listening on %s:%d -> %s:%d\n",
			cfg.listen_addr, ln.port, proxy_target_host, proxy_target_port)

		Unix_Proxy_Args :: struct {
			tr:          tls.Transport,
			peer_ip:     string,
			target_host: string,
			target_port: u16,
			srv_tls:     ^tls.Server_TLS,
			verbose:     bool,
		}
		for !sync.atomic_load(&g_shutdown) {
			free_all(context.temp_allocator)
			if !tls.listener_poll_accept(&ln, 200) {
				continue
			}
			tr, peer_ip, aerr := tls.listener_accept(&ln, cfg.verbose)
			if aerr != .None {
				continue
			}
			if cfg.once {
				handle_proxy_connection(tr, peer_ip, proxy_target_host, proxy_target_port, &srv_tls, &g_shutdown, cfg.verbose)
				break
			}
			pargs := new(Unix_Proxy_Args)
			pargs.tr = tr
			pargs.peer_ip = strings.clone(peer_ip)
			pargs.target_host = proxy_target_host
			pargs.target_port = proxy_target_port
			pargs.srv_tls = &srv_tls
			pargs.verbose = cfg.verbose
			th := thread.create(proc(t: ^thread.Thread) {
				a := cast(^Unix_Proxy_Args)t.data
				defer {
					delete(a.peer_ip)
					free(a)
				}
				handle_proxy_connection(a.tr, a.peer_ip, a.target_host, a.target_port, a.srv_tls, &g_shutdown, a.verbose)
			})
			if th != nil {
				th.data = pargs
				// Leave init_context unset so core:thread creates & destroys a per-thread
				// temp_allocator automatically, and Self_Cleanup detaches + frees ^Thread.
				th.flags += {.Self_Cleanup}
				thread.start(th)
			} else {
				tls.transport_close(&pargs.tr)
				delete(pargs.peer_ip)
				free(pargs)
			}
		}
		fmt.println("[ordpd] shutting down cleanly...")
		return
	}

	session_mgr_ptr: ^Session_Manager_Arg = nil
	when ODIN_OS != .Darwin {
		session_mgr := session_mgr_init(cfg.runtime_dir, cfg.backend, cfg.session_cmd, cfg.verbose, allow_root_login, cfg.wayland_compositor)
		defer session_mgr_destroy(&session_mgr)
		session_mgr_ptr = &session_mgr

		ctrl: Control_Server
		ctrl.fd = -1
		ctrl_started := control_server_start(&ctrl, &session_mgr)
		defer if ctrl_started {
			control_server_stop(&ctrl)
		}
		if ctrl_started && cfg.verbose {
			fmt.printf("[ordpd] control socket ready at %s\n", ctrl.sock_path)
		}
	}

	ln, bind_err := tls.listener_bind(cfg.listen_addr, cfg.listen_port)
	if bind_err != .None {
		fmt.eprintf("[ordpd] failed to bind %s:%d (%v)\n", cfg.listen_addr, cfg.listen_port, bind_err)
		os.exit(1)
	}
	defer tls.listener_close(&ln)

	when ODIN_OS == .Darwin {
		fmt.printf("[ordpd] listening on %s:%d (macOS single-user, auth=%v, pam=%v, backend=%v, encoder=%v)\n",
			cfg.listen_addr, ln.port, cfg.auth_mode, cfg.use_pam, cfg.backend, cfg.encoder_mode)
		server_pm_id: IOPMAssertionID
		has_server_pm := false
		if cfg.backend != .Test {
			_ = macos_check_screen_recording_permission()
			_ = macos_check_accessibility_permission()
			if cfg.virtual_display {
				vw := cfg.virtual_w if cfg.virtual_w >= 1280 else 3840
				vh := cfg.virtual_h if cfg.virtual_h >= 720 else 2160
				macos_virtual_display_arm(vw, vh)
			}
			if aid, aok := macos_sleep_assertion_acquire(); aok {
				server_pm_id = aid
				has_server_pm = true
				fmt.println("[ordpd] macOS display sleep prevention active (PreventUserIdleDisplaySleep)")
			}
		}
		defer {
			macos_virtual_display_shutdown()
			if has_server_pm {
				macos_sleep_assertion_release(server_pm_id)
			}
		}
	} else {
		fmt.printf("[ordpd] listening on %s:%d (auth=%v, pam=%v, backend=%v, encoder=%v)\n",
			cfg.listen_addr, ln.port, cfg.auth_mode, cfg.use_pam, cfg.backend, cfg.encoder_mode)
	}

	for !sync.atomic_load(&g_shutdown) {
		free_all(context.temp_allocator)
		when ODIN_OS == .Darwin {
			macos_pump_runloop()
		}
		if !tls.listener_poll_accept(&ln, 200) {
			continue
		}
		tr, peer_ip, aerr := tls.listener_accept(&ln, cfg.verbose)
		if aerr != .None {
			continue
		}
		if cfg.once {
			handle_client_connection(tr, peer_ip, &cfg, &srv_tls, &ntlm_store, session_mgr_ptr)
			break
		}
		targs := new(Client_Thread_Args)
		targs.tr = tr
		targs.peer_ip = strings.clone(peer_ip)
		targs.cfg = &cfg
		targs.srv_tls = &srv_tls
		targs.ntlm_store = &ntlm_store
		targs.session_mgr = session_mgr_ptr
		th := thread.create(client_thread_proc)
		if th != nil {
			th.data = targs
			// Leave init_context unset so each client thread gets an isolated temp_allocator
			// that core:thread destroys on exit, and Self_Cleanup detaches + frees ^Thread.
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
