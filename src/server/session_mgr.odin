package server

import "core:c"
import "core:crypto"
import "core:encoding/endian"
import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:time"
import "../wire"

// Persistent Headless X Session Manager (Linux & FreeBSD, zero systemd dependency).
// Launches rootless Xorg (xf86-video-dummy) or Xvfb via `-displayfd`, manages private 0600
// MIT-MAGIC-COOKIE-1 `.Xauthority` files, spawns desktop/WM sessions, persists across RDP
// disconnects, auto-reaps on WM logout, and tears down cleanly via control socket commands.

Backend_Kind :: enum {
	Auto,
	Xorg,
	Xvfb,
	Test,
}

Managed_Session :: struct {
	id:              u32,
	username:        string,
	owner_uid:       posix.uid_t,
	owner_gid:       posix.gid_t,
	display_num:     int,
	display_str:     string,
	backend_name:    string,
	xauth_path:      string,
	xorg_conf_path:  string,
	x_pid:           posix.pid_t,
	wm_pid:          posix.pid_t,
	width:           int,
	height:          int,
	created_at:      time.Time,
	attach_gen:      u64,
	attached_client: bool,
	destroyed:       bool,
}

Session_Manager :: struct {
	mu:               sync.Mutex,
	runtime_dir:      string,
	backend:          Backend_Kind,
	session_cmd:      string,
	allow_root_login: bool,
	verbose:          bool,
	next_id:          u32,
	sessions:         [dynamic]^Managed_Session,
}

SYSTEM_RUNTIME_DIR :: "/var/run/ordpd"

default_runtime_dir :: proc(allocator := context.allocator) -> string {
	if posix.getuid() == 0 {
		return strings.clone(SYSTEM_RUNTIME_DIR, allocator)
	}
	xdg := os.get_env("XDG_RUNTIME_DIR", context.temp_allocator)
	if len(xdg) > 0 {
		c_xdg := strings.clone_to_cstring(xdg, context.temp_allocator)
		if posix.access(c_xdg, {.W_OK, .X_OK}) == .OK {
			return fmt.aprintf("%s/ordpd", xdg, allocator = allocator)
		}
	}
	return fmt.aprintf("/tmp/ordpd-%d", u32(posix.getuid()), allocator = allocator)
}

session_mgr_init :: proc(
	runtime_dir: string,
	backend := Backend_Kind.Auto,
	session_cmd := "",
	verbose := false,
	allow_root_login := false,
	allocator := context.allocator,
) -> Session_Manager {
	dir := strings.clone(runtime_dir, allocator) if len(runtime_dir) > 0 else default_runtime_dir(allocator)
	_ = os.make_directory_all(dir)
	c_dir := strings.clone_to_cstring(dir, context.temp_allocator)
	if posix.getuid() == 0 {
		// System daemon mode: 0755 so local users can reach ordpd.sock; per-session xauth files stay 0600 per-user.
		_ = posix.chmod(c_dir, {.IRUSR, .IWUSR, .IXUSR, .IRGRP, .IXGRP, .IROTH, .IXOTH})
	} else {
		_ = posix.chmod(c_dir, {.IRUSR, .IWUSR, .IXUSR}) // 0700 private runtime dir
	}

	return Session_Manager {
		runtime_dir      = dir,
		backend          = backend,
		session_cmd      = strings.clone(session_cmd, allocator),
		allow_root_login = allow_root_login,
		verbose          = verbose,
		next_id          = 1,
		sessions         = make([dynamic]^Managed_Session, 0, 8, allocator),
	}
}

session_mgr_destroy :: proc(m: ^Session_Manager) {
	if m == nil {
		return
	}
	_ = session_mgr_destroy_target(m, "all")
	sync.mutex_lock(&m.mu)
	delete(m.sessions)
	delete(m.runtime_dir)
	delete(m.session_cmd)
	sync.mutex_unlock(&m.mu)
}

// ============================================================================
// Pure-Odin Binary MIT-MAGIC-COOKIE-1 `.Xauthority` Encoder
// ============================================================================

@(private)
XAUTH_FAMILY_LOCAL :: u16(0x0100)
@(private)
XAUTH_FAMILY_WILD  :: u16(0xFFFF)

@(private)
write_xauth_record :: proc(b: ^wire.Write_Buf, family: u16, addr: string, number: string, cookie: []u8) {
	name := "MIT-MAGIC-COOKIE-1"
	wire.write_u16_be(b, family)
	wire.write_u16_be(b, u16(len(addr)))
	wire.write_bytes(b, transmute([]u8)addr)
	wire.write_u16_be(b, u16(len(number)))
	wire.write_bytes(b, transmute([]u8)number)
	wire.write_u16_be(b, u16(len(name)))
	wire.write_bytes(b, transmute([]u8)name)
	wire.write_u16_be(b, u16(len(cookie)))
	wire.write_bytes(b, cookie)
}

// Encode binary Xauthority data containing FamilyWild (plus FamilyLocal if display_num >= 0).
encode_xauthority_bytes :: proc(cookie: [16]u8, hostname: string, display_num: int, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(256, allocator)
	c := cookie
	// Wildcard entry matches local Unix socket connections regardless of display number or hostname.
	write_xauth_record(&b, XAUTH_FAMILY_WILD, "", "", c[:])
	if display_num >= 0 {
		num_str := fmt.tprintf("%d", display_num)
		write_xauth_record(&b, XAUTH_FAMILY_WILD, "", num_str, c[:])
		if len(hostname) > 0 {
			write_xauth_record(&b, XAUTH_FAMILY_LOCAL, hostname, num_str, c[:])
		}
	}
	return b.data[:]
}

@(private)
write_xauthority_file :: proc(path: string, cookie: [16]u8, display_num: int, owner_uid := posix.uid_t(0), owner_gid := posix.gid_t(0)) -> bool {
	hbuf: [256]u8
	hostname := ""
	if posix.gethostname(raw_data(hbuf[:]), len(hbuf) - 1) == .OK {
		hostname = string(cstring(raw_data(hbuf[:])))
	}
	raw := encode_xauthority_bytes(cookie, hostname, display_num, context.temp_allocator)
	f, err := os.open(path, {.Write, .Create, .Trunc}, {.Read_User, .Write_User})
	if err != nil {
		return false
	}
	_, werr := os.write(f, raw)
	_ = os.close(f)
	c_path := strings.clone_to_cstring(path, context.temp_allocator)
	if posix.getuid() == 0 && owner_uid != 0 {
		_ = posix.chown(c_path, owner_uid, owner_gid)
	}
	_ = posix.chmod(c_path, {.IRUSR, .IWUSR}) // 0600
	return werr == nil
}

// ============================================================================
// Executable / Driver Probing & Xorg Dummy Config
// ============================================================================

@(private)
find_executable :: proc(name: string) -> (path: string, ok: bool) {
	if strings.contains_rune(name, '/') {
		c_p := strings.clone_to_cstring(name, context.temp_allocator)
		if posix.access(c_p, {.X_OK}) == .OK {
			return name, true
		}
		return "", false
	}
	path_env := os.get_env("PATH", context.temp_allocator)
	if len(path_env) == 0 {
		path_env = "/usr/local/bin:/usr/bin:/bin"
	}
	for dir in strings.split_iterator(&path_env, ":") {
		if len(dir) == 0 {
			continue
		}
		cand := fmt.tprintf("%s/%s", dir, name)
		c_p := strings.clone_to_cstring(cand, context.temp_allocator)
		if posix.access(c_p, {.X_OK}) == .OK {
			return cand, true
		}
	}
	return "", false
}

@(private)
has_xorg_dummy_driver :: proc() -> bool {
	if _, ok := find_executable("Xorg"); !ok {
		return false
	}
	candidates := [?]string{
		"/usr/lib/xorg/modules/drivers/dummy_drv.so",
		"/usr/lib64/xorg/modules/drivers/dummy_drv.so",
		"/usr/local/lib/xorg/modules/drivers/dummy_drv.so",
	}
	for p in candidates {
		if os.exists(p) {
			return true
		}
	}
	return false
}

@(private)
write_xorg_dummy_conf :: proc(path: string, w, h: int) -> bool {
	content := fmt.tprintf(
`Section "ServerFlags"
    Option "DontVTSwitch" "true"
    Option "AllowMouseOpenFail" "true"
    Option "AutoAddDevices" "false"
    Option "AutoEnableDevices" "false"
EndSection

Section "Device"
    Identifier "DummyDevice"
    Driver "dummy"
    VideoRam 192000
EndSection

Section "Monitor"
    Identifier "DummyMonitor"
    HorizSync 5.0 - 1000.0
    VertRefresh 5.0 - 200.0
EndSection

Section "Screen"
    Identifier "DummyScreen"
    Device "DummyDevice"
    Monitor "DummyMonitor"
    DefaultDepth 24
    SubSection "Display"
        Depth 24
        Modes "%dx%d"
        Virtual 8192 8192
    EndSubSection
EndSection
`, w, h)
	f, err := os.open(path, {.Write, .Create, .Trunc}, {.Read_User, .Write_User})
	if err != nil {
		return false
	}
	_, werr := os.write_string(f, content)
	_ = os.close(f)
	return werr == nil
}

// ============================================================================
// Process Spawning & Teardown
// ============================================================================

@(private)
kill_and_reap :: proc(pid: posix.pid_t, pgid: bool) {
	if pid <= 0 {
		return
	}
	target := -pid if pgid else pid
	_ = posix.kill(target, .SIGTERM)

	deadline := time.time_add(time.now(), 1500 * time.Millisecond)
	for time.now()._nsec < deadline._nsec {
		status: c.int
		r := posix.waitpid(pid, &status, {.NOHANG})
		if r == pid || r < 0 {
			return
		}
		time.sleep(25 * time.Millisecond)
	}
	_ = posix.kill(target, .SIGKILL)
	status: c.int
	_ = posix.waitpid(pid, &status, {})
}

@(private)
pid_is_alive :: proc(pid: posix.pid_t) -> bool {
	if pid <= 0 {
		return false
	}
	status: c.int
	r := posix.waitpid(pid, &status, {.NOHANG})
	if r == pid {
		return false
	}
	if r < 0 && posix.errno() == .ECHILD {
		return posix.kill(pid, posix.Signal(0)) == .OK
	}
	return true
}

// Spawn an X server (Xorg or Xvfb) using `-displayfd` and read the allocated display number.
// Any element matching `"__DISPLAYFD__"` in `argv_strs` is replaced with the pipe write FD.
@(private)
spawn_x_server :: proc(
	argv_strs: []string,
	priv: Child_Priv_Spec,
	timeout_ms: c.int,
	verbose: bool,
) -> (pid: posix.pid_t, display_num: int, ok: bool) {
	pipe_fds: [2]posix.FD
	if posix.pipe(&pipe_fds) != .OK {
		return 0, -1, false
	}
	rfd := pipe_fds[0]
	wfd := pipe_fds[1]
	// Mark read end CLOEXEC so the child doesn't hold it open.
	_ = posix.fcntl(rfd, .SETFD, posix.FD_CLOEXEC)

	// Build cstring argv array BEFORE fork() so child executes strictly async-signal-safe calls.
	argv := make([]cstring, len(argv_strs) + 1, context.temp_allocator)
	for s, i in argv_strs {
		if s == "__DISPLAYFD__" {
			argv[i] = strings.clone_to_cstring(fmt.tprintf("%d", int(wfd)), context.temp_allocator)
		} else {
			argv[i] = strings.clone_to_cstring(s, context.temp_allocator)
		}
	}
	argv[len(argv_strs)] = nil

	cpid := posix.fork()
	if cpid < 0 {
		posix.close(rfd)
		posix.close(wfd)
		return 0, -1, false
	}
	if cpid == 0 {
		// Child process: async-signal-safe calls only.
		posix.close(rfd)
		_ = posix.setsid()
		if !apply_child_priv_drop(priv) {
			posix._exit(126)
		}
		devnull := posix.open("/dev/null", {.RDWR})
		if devnull >= 0 {
			_ = posix.dup2(devnull, posix.FD(0))
			_ = posix.dup2(devnull, posix.FD(1))
			_ = posix.dup2(devnull, posix.FD(2))
			if devnull > 2 {
				posix.close(devnull)
			}
		}
		_ = posix.execvp(argv[0], raw_data(argv))
		posix._exit(127)
	}

	// Parent: close write end and wait for `<display_num>\n` on read end.
	posix.close(wfd)
	defer posix.close(rfd)

	buf: [32]u8
	got := 0
	pfd := posix.pollfd{fd = rfd, events = {.IN}}
	pr := posix.poll(&pfd, 1, timeout_ms)
	if pr > 0 {
		for got < len(buf) - 1 {
			n := posix.read(rfd, &buf[got], 1)
			if n <= 0 {
				break
			}
			if buf[got] == '\n' {
				break
			}
			got += 1
		}
	}

	if got == 0 {
		if verbose {
			fmt.eprintf("[session-mgr] %s failed to report display number on -displayfd\n", argv_strs[0])
		}
		kill_and_reap(cpid, true)
		return 0, -1, false
	}

	dnum, pok := strconv.parse_int(strings.trim_space(string(buf[:got])))
	if !pok || dnum < 0 {
		kill_and_reap(cpid, true)
		return 0, -1, false
	}
	return cpid, dnum, true
}

@(private)
resolve_session_command :: proc(configured: string, user_home := "") -> string {
	if len(configured) > 0 {
		if strings.equal_fold(configured, "none") {
			return ""
		}
		return configured
	}
	home := user_home if len(user_home) > 0 else os.get_env("HOME", context.temp_allocator)
	if len(home) > 0 {
		custom := fmt.tprintf("%s/.ordpd-session", home)
		if posix.access(strings.clone_to_cstring(custom, context.temp_allocator), {.X_OK}) == .OK {
			return custom
		}
		xinitrc := fmt.tprintf("%s/.xinitrc", home)
		if posix.access(strings.clone_to_cstring(xinitrc, context.temp_allocator), {.X_OK}) == .OK {
			return xinitrc
		}
	}
	candidates := [?]string{
		"startxfce4",
		"openbox-session",
		"fluxbox",
		"icewm-session",
		"twm",
		"xterm",
	}
	for c_name in candidates {
		if _, ok := find_executable(c_name); ok {
			return c_name
		}
	}
	return ""
}

@(private)
spawn_wm_session :: proc(display_str, xauth_path, cmd_str: string, priv: Child_Priv_Spec, verbose: bool) -> posix.pid_t {
	if len(cmd_str) == 0 {
		return 0
	}
	full_cmd := cmd_str
	if _, has_dbus := find_executable("dbus-run-session"); has_dbus && !strings.contains(cmd_str, "dbus-run-session") {
		full_cmd = fmt.tprintf("dbus-run-session -- %s", cmd_str)
	}

	c_disp := strings.clone_to_cstring(display_str, context.temp_allocator)
	c_xauth := strings.clone_to_cstring(xauth_path, context.temp_allocator)
	c_cmd := strings.clone_to_cstring(full_cmd, context.temp_allocator)
	argv := [4]cstring{"/bin/sh", "-c", c_cmd, nil}

	cpid := posix.fork()
	if cpid < 0 {
		return 0
	}
	if cpid == 0 {
		_ = posix.setsid()
		if !apply_child_priv_drop(priv) {
			posix._exit(126)
		}
		_ = posix.setenv("DISPLAY", c_disp, true)
		_ = posix.setenv("XAUTHORITY", c_xauth, true)
		_ = posix.unsetenv("WAYLAND_DISPLAY")
		devnull := posix.open("/dev/null", {.RDWR})
		if devnull >= 0 {
			_ = posix.dup2(devnull, posix.FD(0))
			_ = posix.dup2(devnull, posix.FD(1))
			_ = posix.dup2(devnull, posix.FD(2))
			if devnull > 2 {
				posix.close(devnull)
			}
		}
		_ = posix.execvp(argv[0], raw_data(argv[:]))
		posix._exit(127)
	}

	if verbose {
		fmt.printf("[session-mgr] launched WM pid=%d (uid=%d) on %s: %s\n", int(cpid), int(priv.uid), display_str, full_cmd)
	}
	return cpid
}

@(private)
teardown_session_locked :: proc(ms: ^Managed_Session) {
	ms.destroyed = true
	ms.attach_gen += 1
	if ms.wm_pid > 0 {
		kill_and_reap(ms.wm_pid, true)
		ms.wm_pid = 0
	}
	if ms.x_pid > 0 {
		kill_and_reap(ms.x_pid, true)
		ms.x_pid = 0
	}
	if len(ms.xauth_path) > 0 {
		_ = os.remove(ms.xauth_path)
	}
	if len(ms.xorg_conf_path) > 0 {
		_ = os.remove(ms.xorg_conf_path)
	}
}

@(private)
free_managed_session :: proc(ms: ^Managed_Session) {
	delete(ms.username)
	delete(ms.display_str)
	delete(ms.backend_name)
	delete(ms.xauth_path)
	delete(ms.xorg_conf_path)
	free(ms)
}

@(private)
reap_dead_sessions_locked :: proc(m: ^Session_Manager) {
	for i := len(m.sessions) - 1; i >= 0; i -= 1 {
		ms := m.sessions[i]
		x_alive := pid_is_alive(ms.x_pid)
		wm_alive := ms.wm_pid == 0 || pid_is_alive(ms.wm_pid)
		if !x_alive || !wm_alive || ms.destroyed {
			if m.verbose {
				fmt.printf("[session-mgr] reaping session #%d (%s on %s, x_alive=%v, wm_alive=%v)\n", ms.id, ms.username, ms.display_str, x_alive, wm_alive)
			}
			teardown_session_locked(ms)
			ordered_remove(&m.sessions, i)
			if !ms.attached_client {
				free_managed_session(ms)
			}
		}
	}
}

// Acquire an existing persistent session for `username` or spawn a new headless X session.
session_mgr_acquire :: proc(
	m: ^Session_Manager,
	username: string,
	width, height: int,
) -> (ms: ^Managed_Session, gen: u64, ok: bool) {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)

	reap_dead_sessions_locked(m)

	// Reattach to existing live persistent session for this user
	for existing in m.sessions {
		if strings.equal_fold(existing.username, username) && !existing.destroyed {
			existing.attach_gen += 1
			existing.attached_client = true
			if m.verbose {
				fmt.printf("[session-mgr] reattaching '%s' to persistent session #%d (%s, gen=%d)\n", username, existing.id, existing.display_str, existing.attach_gen)
			}
			return existing, existing.attach_gen, true
		}
	}

	// Resolve target OS identity: when running as root, require a valid /etc/passwd account and drop privileges.
	ident: User_Identity
	if posix.getuid() == 0 {
		u_id, u_ok := lookup_user_identity(username, context.temp_allocator)
		if !u_ok {
			fmt.eprintf("[session-mgr] refusing session for unknown OS user '%s'\n", username)
			return nil, 0, false
		}
		if u_id.uid == 0 && !m.allow_root_login {
			fmt.eprintln("[session-mgr] refusing root RDP session (pass --allow-root-login to permit)")
			return nil, 0, false
		}
		ident = u_id
	} else {
		ident = current_user_identity(username, context.temp_allocator)
	}
	priv := prepare_child_priv_spec(&ident, context.temp_allocator)

	w := clamp(width, 200, 8192) & ~int(1)
	h := clamp(height, 200, 8192)
	id := m.next_id
	m.next_id += 1

	xauth_path := fmt.aprintf("%s/xauth-%d", m.runtime_dir, id)
	cookie: [16]u8
	crypto.rand_bytes(cookie[:])
	if !write_xauthority_file(xauth_path, cookie, -1, ident.uid, ident.gid) {
		delete(xauth_path)
		return nil, 0, false
	}

	x_pid: posix.pid_t = 0
	display_num := -1
	backend_name := ""
	xorg_conf_path := ""

	// Try Xorg + xf86-video-dummy first when backend is Auto or Xorg
	if (m.backend == .Auto || m.backend == .Xorg) && has_xorg_dummy_driver() {
		conf_path := fmt.aprintf("%s/xorg-%d.conf", m.runtime_dir, id)
		log_path := fmt.tprintf("%s/xorg-%d.log", m.runtime_dir, id)
		if write_xorg_dummy_conf(conf_path, w, h) {
			if posix.getuid() == 0 && ident.uid != 0 {
				c_conf := strings.clone_to_cstring(conf_path, context.temp_allocator)
				_ = posix.chown(c_conf, ident.uid, ident.gid)
			}
			argv := [?]string{
				"Xorg",
				"-noreset",
				"-nolisten", "tcp",
				"-logfile", log_path,
				"-config", conf_path,
				"-auth", xauth_path,
				"-displayfd", "__DISPLAYFD__",
			}
			pid, dnum, spawned := spawn_x_server(argv[:], priv, 3000, m.verbose)
			if spawned {
				x_pid = pid
				display_num = dnum
				backend_name = "xorg"
				xorg_conf_path = conf_path
			} else {
				_ = os.remove(conf_path)
				delete(conf_path)
			}
		} else {
			delete(conf_path)
		}
	}

	// Fallback to Xvfb when backend is Auto (and Xorg dummy couldn't start) or explicit Xvfb
	if x_pid == 0 && (m.backend == .Auto || m.backend == .Xvfb) {
		if _, has_xvfb := find_executable("Xvfb"); has_xvfb {
			screen_spec := fmt.tprintf("%dx%dx24", w, h)
			argv := [?]string{
				"Xvfb",
				"-noreset",
				"-nolisten", "tcp",
				"-auth", xauth_path,
				"-displayfd", "__DISPLAYFD__",
				"-screen", "0", screen_spec,
				"+extension", "RANDR",
			}
			pid, dnum, spawned := spawn_x_server(argv[:], priv, 4000, m.verbose)
			if spawned {
				x_pid = pid
				display_num = dnum
				backend_name = "xvfb"
			}
		}
	}

	if x_pid == 0 || display_num < 0 {
		_ = os.remove(xauth_path)
		delete(xauth_path)
		if len(xorg_conf_path) > 0 {
			_ = os.remove(xorg_conf_path)
			delete(xorg_conf_path)
		}
		return nil, 0, false
	}

	// Update .Xauthority with the exact allocated display number + hostname.
	_ = write_xauthority_file(xauth_path, cookie, display_num, ident.uid, ident.gid)

	display_str := fmt.aprintf(":%d", display_num)
	wm_cmd := resolve_session_command(m.session_cmd, ident.home)
	wm_pid := spawn_wm_session(display_str, xauth_path, wm_cmd, priv, m.verbose)

	ms = new(Managed_Session)
	ms.id = id
	ms.username = strings.clone(username)
	ms.owner_uid = ident.uid
	ms.owner_gid = ident.gid
	ms.display_num = display_num
	ms.display_str = display_str
	ms.backend_name = strings.clone(backend_name)
	ms.xauth_path = xauth_path
	ms.xorg_conf_path = xorg_conf_path
	ms.x_pid = x_pid
	ms.wm_pid = wm_pid
	ms.width = w
	ms.height = h
	ms.created_at = time.now()
	ms.attach_gen = 1
	ms.attached_client = true

	append(&m.sessions, ms)
	fmt.printf("[session-mgr] started persistent session #%d for '%s' (uid=%d) on %s (%s, %dx%d, x_pid=%d, wm_pid=%d)\n",
		ms.id, ms.username, int(ms.owner_uid), ms.display_str, ms.backend_name, w, h, int(ms.x_pid), int(ms.wm_pid))
	return ms, ms.attach_gen, true
}

// Check if the session is still alive and still owned by this client attachment generation.
session_mgr_is_attached_and_alive :: proc(m: ^Session_Manager, ms: ^Managed_Session, gen: u64) -> bool {
	if m == nil || ms == nil {
		return false
	}
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)

	if ms.destroyed || ms.attach_gen != gen {
		return false
	}
	x_alive := pid_is_alive(ms.x_pid)
	wm_alive := ms.wm_pid == 0 || pid_is_alive(ms.wm_pid)
	if !x_alive || !wm_alive {
		if m.verbose {
			fmt.printf("[session-mgr] session #%d exited (x_alive=%v, wm_alive=%v) — tearing down\n", ms.id, x_alive, wm_alive)
		}
		teardown_session_locked(ms)
		for s, i in m.sessions {
			if s == ms {
				ordered_remove(&m.sessions, i)
				break
			}
		}
		return false
	}
	return true
}

// Detach the current RDP client cleanly while keeping the persistent X session alive.
session_mgr_detach :: proc(m: ^Session_Manager, ms: ^Managed_Session, gen: u64) {
	if m == nil || ms == nil {
		return
	}
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)

	if ms.attach_gen == gen {
		ms.attached_client = false
	}
	// If the session was already destroyed while this client was attached, free it now.
	if ms.destroyed && !ms.attached_client {
		in_list := false
		for s in m.sessions {
			if s == ms {
				in_list = true
				break
			}
		}
		if !in_list {
			free_managed_session(ms)
		}
	}
}

// Destroy matching session(s) authorized for `peer_uid` (root/daemon owner may destroy any;
// regular users may only destroy sessions owned by their own UID).
session_mgr_destroy_target_for_uid :: proc(m: ^Session_Manager, target: string, peer_uid: posix.uid_t) -> int {
	if m == nil || len(target) == 0 {
		return 0
	}
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)

	reap_dead_sessions_locked(m)

	is_admin := (peer_uid == 0) || (peer_uid == posix.getuid())
	is_all := strings.equal_fold(target, "all")
	target_id, is_num := strconv.parse_uint(target)
	destroyed := 0

	for i := len(m.sessions) - 1; i >= 0; i -= 1 {
		ms := m.sessions[i]
		if !is_admin && ms.owner_uid != peer_uid {
			continue
		}
		match := is_all || (is_num && u32(target_id) == ms.id) || strings.equal_fold(ms.username, target)
		if !match {
			continue
		}
		fmt.printf("[session-mgr] destroying session #%d (%s on %s)\n", ms.id, ms.username, ms.display_str)
		teardown_session_locked(ms)
		ordered_remove(&m.sessions, i)
		if !ms.attached_client {
			free_managed_session(ms)
		}
		destroyed += 1
	}
	return destroyed
}

session_mgr_destroy_target :: proc(m: ^Session_Manager, target: string) -> int {
	return session_mgr_destroy_target_for_uid(m, target, 0)
}

// Format active sessions table visible to `peer_uid` (root/daemon owner sees all; regular users see only their own).
session_mgr_format_list_for_uid :: proc(m: ^Session_Manager, peer_uid: posix.uid_t, allocator := context.allocator) -> string {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)

	reap_dead_sessions_locked(m)

	is_admin := (peer_uid == 0) || (peer_uid == posix.getuid())
	b := strings.builder_make(0, 256, allocator)
	visible := 0
	for ms in m.sessions {
		if is_admin || ms.owner_uid == peer_uid {
			visible += 1
		}
	}
	if visible == 0 {
		strings.write_string(&b, "No active sessions.\n")
		return strings.to_string(b)
	}
	strings.write_string(&b, "ID\tUSER\tUID\tDISPLAY\tBACKEND\tGEOMETRY\tATTACHED\tXPID\tUPTIME\n")
	now := time.now()
	for ms in m.sessions {
		if !is_admin && ms.owner_uid != peer_uid {
			continue
		}
		up_sec := int(time.duration_seconds(time.diff(ms.created_at, now)))
		fmt.sbprintf(
			&b,
			"%d\t%s\t%d\t%s\t%s\t%dx%d\t%s\t%d\t%ds\n",
			ms.id,
			ms.username,
			int(ms.owner_uid),
			ms.display_str,
			ms.backend_name,
			ms.width,
			ms.height,
			"yes" if ms.attached_client else "no",
			int(ms.x_pid),
			max(up_sec, 0),
		)
	}
	return strings.to_string(b)
}

session_mgr_format_list :: proc(m: ^Session_Manager, allocator := context.allocator) -> string {
	return session_mgr_format_list_for_uid(m, 0, allocator)
}
