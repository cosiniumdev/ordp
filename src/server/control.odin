#+build linux, freebsd
package server

import "core:fmt"
import "core:os"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:thread"

// Owner-only (0600) Unix domain control socket for user session management:
//   ordpd --list-sessions
//   ordpd --destroy-session <id|user|all>

Control_Server :: struct {
	fd:        posix.FD,
	sock_path: string,
	mgr:       ^Session_Manager,
	stop_flag: bool,
	th:        ^thread.Thread,
}

control_socket_path :: proc(runtime_dir: string, allocator := context.allocator) -> string {
	return fmt.aprintf("%s/ordpd.sock", runtime_dir, allocator = allocator)
}

@(private)
make_unix_addr :: proc(path: string) -> (addr: posix.sockaddr_un, addr_len: posix.socklen_t, ok: bool) {
	if len(path) == 0 || len(path) >= len(addr.sun_path) {
		return addr, 0, false
	}
	addr.sun_family = .UNIX
	copy(addr.sun_path[:len(path)], transmute([]u8)path)
	addr.sun_path[len(path)] = 0
	nlen := int(offset_of(posix.sockaddr_un, sun_path)) + len(path) + 1
	when ODIN_OS == .Darwin || ODIN_OS == .FreeBSD || ODIN_OS == .NetBSD || ODIN_OS == .OpenBSD {
		addr.sun_len = u8(nlen)
	}
	return addr, posix.socklen_t(nlen), true
}

@(private)
handle_control_client :: proc(cfd: posix.FD, mgr: ^Session_Manager) {
	defer posix.close(cfd)
	defer free_all(context.temp_allocator)

	peer_uid, uid_ok := get_unix_peer_uid(cfd)
	if !uid_ok {
		return
	}

	buf: [256]u8
	got := 0
	pfd := posix.pollfd{fd = cfd, events = {.IN}}
	if posix.poll(&pfd, 1, 1000) <= 0 {
		return
	}
	for got < len(buf) - 1 {
		n := posix.read(cfd, &buf[got], 1)
		if n <= 0 || buf[got] == '\n' {
			break
		}
		got += 1
	}

	line := strings.trim_space(string(buf[:got]))
	reply: string
	if line == "LIST" {
		reply = session_mgr_format_list_for_uid(mgr, peer_uid, context.temp_allocator)
	} else if strings.has_prefix(line, "DESTROY ") {
		target := strings.trim_space(line[len("DESTROY "):])
		n := session_mgr_destroy_target_for_uid(mgr, target, peer_uid)
		if n == 0 {
			reply = fmt.tprintf("No matching session for '%s'.\n", target)
		} else {
			reply = fmt.tprintf("Destroyed %d session(s).\n", n)
		}
	} else {
		reply = "ERROR unknown command\n"
	}

	rem := transmute([]u8)reply
	for len(rem) > 0 {
		w := posix.write(cfd, raw_data(rem), len(rem))
		if w <= 0 {
			break
		}
		rem = rem[int(w):]
	}
}

@(private)
control_thread_proc :: proc(t: ^thread.Thread) {
	cs := cast(^Control_Server)t.data
	for !sync.atomic_load(&cs.stop_flag) {
		pfd := posix.pollfd{fd = cs.fd, events = {.IN}}
		if posix.poll(&pfd, 1, 200) <= 0 {
			continue
		}
		cfd := posix.accept(cs.fd, nil, nil)
		if cfd >= 0 {
			handle_control_client(cfd, cs.mgr)
		}
	}
}

control_server_start :: proc(cs: ^Control_Server, mgr: ^Session_Manager) -> bool {
	if cs == nil || mgr == nil {
		return false
	}
	path := control_socket_path(mgr.runtime_dir)
	addr, addr_len, aok := make_unix_addr(path)
	if !aok {
		fmt.eprintf("[ordpd] control socket path too long: %s\n", path)
		delete(path)
		return false
	}

	_ = os.remove(path)
	fd := posix.socket(.UNIX, .STREAM)
	if fd < 0 {
		fmt.eprintf("[ordpd] control socket() failed: %s\n", posix.strerror(posix.errno()))
		delete(path)
		return false
	}
	if posix.bind(fd, cast(^posix.sockaddr)&addr, addr_len) != .OK {
		fmt.eprintf("[ordpd] control bind(%s) failed: %s\n", path, posix.strerror(posix.errno()))
		posix.close(fd)
		delete(path)
		return false
	}
	c_path := strings.clone_to_cstring(path, context.temp_allocator)
	if posix.getuid() == 0 {
		// System daemon mode: 0666 so local users can connect; every command is authenticated via kernel peer UID.
		_ = posix.chmod(c_path, {.IRUSR, .IWUSR, .IRGRP, .IWGRP, .IROTH, .IWOTH})
	} else {
		_ = posix.chmod(c_path, {.IRUSR, .IWUSR}) // 0600 owner-only control socket
	}
	if posix.listen(fd, 8) != .OK {
		fmt.eprintf("[ordpd] control listen(%s) failed: %s\n", path, posix.strerror(posix.errno()))
		posix.close(fd)
		_ = os.remove(path)
		delete(path)
		return false
	}

	cs.fd = fd
	cs.sock_path = path
	cs.mgr = mgr
	sync.atomic_store(&cs.stop_flag, false)
	th := thread.create(control_thread_proc)
	if th == nil {
		posix.close(fd)
		_ = os.remove(path)
		delete(path)
		return false
	}
	th.data = cs
	th.init_context = context
	cs.th = th
	thread.start(th)
	return true
}

control_server_stop :: proc(cs: ^Control_Server) {
	if cs == nil {
		return
	}
	sync.atomic_store(&cs.stop_flag, true)
	if cs.th != nil {
		thread.join(cs.th)
		thread.destroy(cs.th)
		cs.th = nil
	}
	if cs.fd >= 0 {
		posix.close(cs.fd)
		cs.fd = -1
	}
	if len(cs.sock_path) > 0 {
		_ = os.remove(cs.sock_path)
		delete(cs.sock_path)
		cs.sock_path = ""
	}
}

// Send a control command (`LIST` or `DESTROY <target>`) to a running ordpd instance.
control_send_command :: proc(runtime_dir: string, cmd: string, allocator := context.allocator) -> (reply: string, ok: bool) {
	path := control_socket_path(runtime_dir, context.temp_allocator)
	addr, addr_len, aok := make_unix_addr(path)
	if !aok {
		return "", false
	}
	fd := posix.socket(.UNIX, .STREAM)
	if fd < 0 {
		return "", false
	}
	defer posix.close(fd)

	if posix.connect(fd, cast(^posix.sockaddr)&addr, addr_len) != .OK {
		return "", false
	}

	msg := fmt.tprintf("%s\n", cmd)
	rem := transmute([]u8)msg
	for len(rem) > 0 {
		w := posix.write(fd, raw_data(rem), len(rem))
		if w <= 0 {
			return "", false
		}
		rem = rem[int(w):]
	}

	b := strings.builder_make(0, 256, allocator)
	chunk: [512]u8
	for {
		n := posix.read(fd, raw_data(chunk[:]), len(chunk))
		if n <= 0 {
			break
		}
		strings.write_bytes(&b, chunk[:int(n)])
	}
	return strings.to_string(b), true
}

// Send a control command trying the user's runtime_dir first, then falling back to system `/var/run/ordpd`
// unless `--runtime-dir` was explicitly specified.
control_send_command_auto :: proc(
	runtime_dir: string,
	explicit_dir: bool,
	cmd: string,
	allocator := context.allocator,
) -> (reply: string, ok: bool) {
	if r, ok1 := control_send_command(runtime_dir, cmd, allocator); ok1 {
		return r, true
	}
	if !explicit_dir && runtime_dir != SYSTEM_RUNTIME_DIR {
		if r, ok2 := control_send_command(SYSTEM_RUNTIME_DIR, cmd, allocator); ok2 {
			return r, true
		}
	}
	return "", false
}
