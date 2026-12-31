#+build linux, freebsd, darwin
package auth

import "core:c"
import "core:c/libc"
import "core:dynlib"
import "core:mem"
import "core:strings"

// Runtime-loaded PAM authentication for Linux (Linux-PAM), FreeBSD (OpenPAM), and macOS (OpenPAM).
// Loaded via dlopen so ordpd compiles without requiring libpam development headers
// and degrades cleanly if libpam is absent.

@(private)
PAM_SUCCESS :: c.int(0)
@(private)
PAM_CONV_ERR :: c.int(19)
@(private)
PAM_PROMPT_ECHO_OFF :: c.int(1)
@(private)
PAM_PROMPT_ECHO_ON :: c.int(2)
@(private)
PAM_ERROR_MSG :: c.int(3)
@(private)
PAM_TEXT_INFO :: c.int(4)

@(private)
Pam_Message :: struct {
	msg_style: c.int,
	msg:       cstring,
}

@(private)
Pam_Response :: struct {
	resp:         [^]u8,
	resp_retcode: c.int,
}

@(private)
Pam_Conv_Proc :: #type proc "c" (
	num_msg: c.int,
	msg: [^]^Pam_Message,
	resp: ^[^]Pam_Response,
	appdata_ptr: rawptr,
) -> c.int

@(private)
Pam_Conv :: struct {
	conv:        Pam_Conv_Proc,
	appdata_ptr: rawptr,
}

@(private)
Pam_Start_Proc :: #type proc "c" (service_name: cstring, user: cstring, pam_conversation: ^Pam_Conv, pamh: ^rawptr) -> c.int
@(private)
Pam_Authenticate_Proc :: #type proc "c" (pamh: rawptr, flags: c.int) -> c.int
@(private)
Pam_Acct_Mgmt_Proc :: #type proc "c" (pamh: rawptr, flags: c.int) -> c.int
@(private)
Pam_End_Proc :: #type proc "c" (pamh: rawptr, pam_status: c.int) -> c.int

@(private)
Pam_Symbols :: struct {
	loaded:       bool,
	available:    bool,
	lib:          dynlib.Library,
	start:        Pam_Start_Proc,
	authenticate: Pam_Authenticate_Proc,
	acct_mgmt:    Pam_Acct_Mgmt_Proc,
	end:          Pam_End_Proc,
}

@(private)
g_pam: Pam_Symbols

@(private)
pam_load :: proc() -> bool {
	if g_pam.loaded {
		return g_pam.available
	}
	g_pam.loaded = true

	when ODIN_OS == .Darwin {
		candidates := [?]string{"libpam.2.dylib", "/usr/lib/libpam.2.dylib", "libpam.dylib"}
	} else {
		candidates := [?]string{"libpam.so.0", "libpam.so.6", "libpam.so"}
	}
	lib: dynlib.Library
	found := false
	for name in candidates {
		l, ok := dynlib.load_library(name)
		if ok {
			lib = l
			found = true
			break
		}
	}
	if !found {
		return false
	}

	s_start, ok1 := dynlib.symbol_address(lib, "pam_start")
	s_auth, ok2 := dynlib.symbol_address(lib, "pam_authenticate")
	s_acct, ok3 := dynlib.symbol_address(lib, "pam_acct_mgmt")
	s_end, ok4 := dynlib.symbol_address(lib, "pam_end")
	if !ok1 || !ok2 || !ok3 || !ok4 {
		dynlib.unload_library(lib)
		return false
	}

	g_pam.lib = lib
	g_pam.start = cast(Pam_Start_Proc)s_start
	g_pam.authenticate = cast(Pam_Authenticate_Proc)s_auth
	g_pam.acct_mgmt = cast(Pam_Acct_Mgmt_Proc)s_acct
	g_pam.end = cast(Pam_End_Proc)s_end
	g_pam.available = true
	return true
}

@(private)
Pam_App_Data :: struct {
	username: string,
	password: string,
}

@(private)
c_alloc_copy_str :: proc "c" (s: string) -> [^]u8 {
	p := cast([^]u8)libc.malloc(c.size_t(len(s) + 1))
	if p == nil {
		return nil
	}
	if len(s) > 0 {
		libc.memcpy(p, raw_data(s), c.size_t(len(s)))
	}
	p[len(s)] = 0
	return p
}

@(private)
pam_conv_callback :: proc "c" (
	num_msg: c.int,
	msg: [^]^Pam_Message,
	resp: ^[^]Pam_Response,
	appdata_ptr: rawptr,
) -> c.int {
	if num_msg <= 0 || resp == nil || appdata_ptr == nil {
		return PAM_CONV_ERR
	}
	app := cast(^Pam_App_Data)appdata_ptr
	arr := cast([^]Pam_Response)libc.calloc(c.size_t(num_msg), size_of(Pam_Response))
	if arr == nil {
		return PAM_CONV_ERR
	}

	for i in 0 ..< int(num_msg) {
		m := msg[i]
		if m == nil {
			continue
		}
		switch m.msg_style {
		case PAM_PROMPT_ECHO_OFF:
			arr[i].resp = c_alloc_copy_str(app.password)
		case PAM_PROMPT_ECHO_ON:
			arr[i].resp = c_alloc_copy_str(app.username)
		case PAM_ERROR_MSG, PAM_TEXT_INFO:
			arr[i].resp = nil
		case:
			// Free partially allocated responses on unknown prompt type
			for j in 0 ..< i {
				if arr[j].resp != nil {
					libc.free(arr[j].resp)
				}
			}
			libc.free(arr)
			return PAM_CONV_ERR
		}
	}
	resp^ = arr
	return PAM_SUCCESS
}

// Authenticate a username/password pair against Linux-PAM or FreeBSD OpenPAM.
pam_authenticate_user :: proc(service, username, password: string) -> (ok: bool, available: bool) {
	if !pam_load() {
		return false, false
	}
	if len(username) == 0 {
		return false, true
	}

	svc_name := service if len(service) > 0 else "login"
	c_svc := strings.clone_to_cstring(svc_name, context.temp_allocator)
	c_user := strings.clone_to_cstring(username, context.temp_allocator)

	app := Pam_App_Data{username = username, password = password}
	defer mem.zero_explicit(&app, size_of(app))

	conv := Pam_Conv {
		conv        = pam_conv_callback,
		appdata_ptr = &app,
	}

	pamh: rawptr
	rc := g_pam.start(c_svc, c_user, &conv, &pamh)
	if rc != PAM_SUCCESS || pamh == nil {
		return false, true
	}

	rc = g_pam.authenticate(pamh, 0)
	if rc == PAM_SUCCESS {
		rc = g_pam.acct_mgmt(pamh, 0)
	}
	_ = g_pam.end(pamh, rc)
	return rc == PAM_SUCCESS, true
}
