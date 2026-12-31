#+build linux, freebsd
package server

import "core:c"
import "core:strings"
import "core:sys/posix"

// Multi-user OS account lookup, per-session privilege drop, and kernel-verified
// Unix socket peer UID authentication (Linux SO_PEERCRED & FreeBSD getpeereid).

foreign import libc_priv "system:c"

@(default_calling_convention = "c")
foreign libc_priv {
	initgroups :: proc(user: cstring, group: posix.gid_t) -> c.int ---
}

when ODIN_OS == .FreeBSD || ODIN_OS == .Darwin || ODIN_OS == .NetBSD || ODIN_OS == .OpenBSD {
	@(default_calling_convention = "c")
	foreign libc_priv {
		getpeereid :: proc(s: posix.FD, euid: ^posix.uid_t, egid: ^posix.gid_t) -> c.int ---
	}
}

when ODIN_OS == .Linux {
	// Linux SOL_SOCKET SO_PEERCRED (value 17 across x86_64/arm64/riscv64)
	@(private)
	LINUX_SO_PEERCRED :: c.int(17)

	@(private)
	Linux_Ucred :: struct {
		pid: posix.pid_t,
		uid: posix.uid_t,
		gid: posix.gid_t,
	}
}

User_Identity :: struct {
	username: string,
	home:     string,
	shell:    string,
	uid:      posix.uid_t,
	gid:      posix.gid_t,
	drop:     bool, // True when running as root and spawning a session for a different UID
}

user_identity_destroy :: proc(id: ^User_Identity) {
	if id == nil {
		return
	}
	delete(id.username)
	delete(id.home)
	delete(id.shell)
	id^ = {}
}

// Thread-safe POSIX user lookup via getpwnam_r.
lookup_user_identity :: proc(username: string, allocator := context.allocator) -> (id: User_Identity, ok: bool) {
	if len(username) == 0 {
		return id, false
	}
	c_user := strings.clone_to_cstring(username, context.temp_allocator)
	pw: posix.passwd
	res: ^posix.passwd = nil
	buf: [4096]byte
	if posix.getpwnam_r(c_user, &pw, raw_data(buf[:]), len(buf), &res) != nil || res == nil {
		return id, false
	}

	id.username = strings.clone(string(pw.pw_name) if pw.pw_name != nil else username, allocator)
	id.home = strings.clone(string(pw.pw_dir) if pw.pw_dir != nil else "/", allocator)
	id.shell = strings.clone(string(pw.pw_shell) if pw.pw_shell != nil else "/bin/sh", allocator)
	id.uid = pw.pw_uid
	id.gid = pw.pw_gid
	id.drop = (posix.getuid() == 0) && (pw.pw_uid != 0)
	return id, true
}

// Lookup current process user identity (used when running ordpd as a non-root user).
current_user_identity :: proc(fallback_name: string, allocator := context.allocator) -> User_Identity {
	uid := posix.getuid()
	gid := posix.getgid()
	pw: posix.passwd
	res: ^posix.passwd = nil
	buf: [4096]byte
	if posix.getpwuid_r(uid, &pw, raw_data(buf[:]), len(buf), &res) == nil && res != nil {
		return User_Identity {
			username = strings.clone(string(pw.pw_name) if pw.pw_name != nil else fallback_name, allocator),
			home     = strings.clone(string(pw.pw_dir) if pw.pw_dir != nil else "/", allocator),
			shell    = strings.clone(string(pw.pw_shell) if pw.pw_shell != nil else "/bin/sh", allocator),
			uid      = pw.pw_uid,
			gid      = pw.pw_gid,
			drop     = false,
		}
	}
	return User_Identity {
		username = strings.clone(fallback_name, allocator),
		home     = strings.clone("/", allocator),
		shell    = strings.clone("/bin/sh", allocator),
		uid      = uid,
		gid      = gid,
		drop     = false,
	}
}

// Prepared cstrings for async-signal-safe privilege drop inside a forked child before execvp.
Child_Priv_Spec :: struct {
	drop:    bool,
	uid:     posix.uid_t,
	gid:     posix.gid_t,
	c_user:  cstring,
	c_home:  cstring,
	c_shell: cstring,
}

prepare_child_priv_spec :: proc(id: ^User_Identity, allocator := context.temp_allocator) -> Child_Priv_Spec {
	if id == nil || !id.drop {
		return Child_Priv_Spec{drop = false}
	}
	return Child_Priv_Spec {
		drop    = true,
		uid     = id.uid,
		gid     = id.gid,
		c_user  = strings.clone_to_cstring(id.username, allocator),
		c_home  = strings.clone_to_cstring(id.home, allocator),
		c_shell = strings.clone_to_cstring(id.shell, allocator),
	}
}

// Execute inside a forked child immediately before execvp (async-signal-safe calls only).
// Returns false if any privilege drop call fails (caller must _exit immediately).
apply_child_priv_drop :: proc(spec: Child_Priv_Spec) -> bool {
	if !spec.drop {
		return true
	}
	if initgroups(spec.c_user, spec.gid) != 0 {
		return false
	}
	if posix.setgid(spec.gid) != .OK {
		return false
	}
	if posix.setuid(spec.uid) != .OK {
		return false
	}
	// Verify privilege drop cannot be undone
	if posix.getuid() != spec.uid || posix.geteuid() != spec.uid {
		return false
	}
	if spec.c_home != nil {
		_ = posix.chdir(spec.c_home)
		_ = posix.setenv("HOME", spec.c_home, true)
	}
	if spec.c_user != nil {
		_ = posix.setenv("USER", spec.c_user, true)
		_ = posix.setenv("LOGNAME", spec.c_user, true)
	}
	if spec.c_shell != nil {
		_ = posix.setenv("SHELL", spec.c_shell, true)
	}
	return true
}

// Query the kernel-verified effective UID of the local peer connected on an AF_UNIX socket.
get_unix_peer_uid :: proc(fd: posix.FD) -> (uid: posix.uid_t, ok: bool) {
	when ODIN_OS == .Linux {
		cred: Linux_Ucred
		clen := posix.socklen_t(size_of(cred))
		if posix.getsockopt(fd, posix.SOL_SOCKET, transmute(posix.Sock_Option)LINUX_SO_PEERCRED, &cred, &clen) != .OK {
			return 0, false
		}
		return cred.uid, true
	} else when ODIN_OS == .FreeBSD || ODIN_OS == .Darwin || ODIN_OS == .NetBSD || ODIN_OS == .OpenBSD {
		euid: posix.uid_t
		egid: posix.gid_t
		if getpeereid(fd, &euid, &egid) != 0 {
			return 0, false
		}
		return euid, true
	} else {
		return 0, false
	}
}
