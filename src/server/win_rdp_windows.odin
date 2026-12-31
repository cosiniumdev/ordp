#+build windows
package server

import "core:fmt"
import "core:sys/windows"

// Windows Remote Desktop (TermService) detection for ordpd proxy mode.
// Verifies that:
// 1. Remote Desktop connections are enabled in Registry (`fDenyTSConnections == 0`).
// 2. The Remote Desktop Services daemon (`TermService`) is currently in SERVICE_RUNNING state.
// 3. Reads the configured local RDP listening port (`RDP-Tcp\PortNumber`, default 3389).

foreign import advapi32 "system:Advapi32.lib"

@(private)
SC_HANDLE :: distinct rawptr

@(private)
SERVICE_STATUS :: struct {
	dwServiceType:             windows.DWORD,
	dwCurrentState:            windows.DWORD,
	dwControlsAccepted:        windows.DWORD,
	dwWin32ExitCode:           windows.DWORD,
	dwServiceSpecificExitCode: windows.DWORD,
	dwCheckPoint:              windows.DWORD,
	dwWaitHint:                windows.DWORD,
}

@(private)
SC_MANAGER_CONNECT :: windows.DWORD(0x0001)
@(private)
SERVICE_QUERY_STATUS :: windows.DWORD(0x0004)
@(private)
SERVICE_RUNNING :: windows.DWORD(0x00000004)

@(default_calling_convention = "system")
foreign advapi32 {
	OpenSCManagerW :: proc(lpMachineName: windows.LPCWSTR, lpDatabaseName: windows.LPCWSTR, dwDesiredAccess: windows.DWORD) -> SC_HANDLE ---
	OpenServiceW :: proc(hSCManager: SC_HANDLE, lpServiceName: windows.LPCWSTR, dwDesiredAccess: windows.DWORD) -> SC_HANDLE ---
	QueryServiceStatus :: proc(hService: SC_HANDLE, lpServiceStatus: ^SERVICE_STATUS) -> windows.BOOL ---
	CloseServiceHandle :: proc(hSCObject: SC_HANDLE) -> windows.BOOL ---
	RegQueryValueExW :: proc(
		hKey: windows.HKEY,
		lpValueName: windows.LPCWSTR,
		lpReserved: ^windows.DWORD,
		lpType: ^windows.DWORD,
		lpData: ^u8,
		lpcbData: ^windows.DWORD,
	) -> windows.LSTATUS ---
}

Win_RDP_Status :: struct {
	enabled:         bool,
	service_running: bool,
	port:            u16,
	reason:          string,
}

@(private)
reg_read_dword :: proc(root: windows.HKEY, subkey: string, value_name: string) -> (val: u32, ok: bool) {
	w_subkey := windows.utf8_to_wstring(subkey, context.temp_allocator)
	w_value := windows.utf8_to_wstring(value_name, context.temp_allocator)

	hkey: windows.HKEY
	if windows.RegOpenKeyExW(root, w_subkey, 0, windows.KEY_READ, &hkey) != 0 {
		return 0, false
	}
	defer _ = windows.RegCloseKey(hkey)

	reg_type: windows.DWORD = 0
	data: u32 = 0
	data_size := windows.DWORD(size_of(data))
	if RegQueryValueExW(hkey, w_value, nil, &reg_type, cast(^u8)&data, &data_size) != 0 {
		return 0, false
	}
	if reg_type != windows.REG_DWORD {
		return 0, false
	}
	return data, true
}

@(private)
termservice_is_running :: proc() -> (running: bool, detail: string) {
	scm := OpenSCManagerW(nil, nil, SC_MANAGER_CONNECT)
	if scm == nil {
		return false, "could not open Windows Service Control Manager"
	}
	defer _ = CloseServiceHandle(scm)

	w_svc := windows.utf8_to_wstring("TermService", context.temp_allocator)
	svc := OpenServiceW(scm, w_svc, SERVICE_QUERY_STATUS)
	if svc == nil {
		return false, "Remote Desktop Services (TermService) is not installed or inaccessible"
	}
	defer _ = CloseServiceHandle(svc)

	status: SERVICE_STATUS
	if !QueryServiceStatus(svc, &status) {
		return false, "failed to query TermService status"
	}
	if status.dwCurrentState != SERVICE_RUNNING {
		return false, fmt.tprintf("Remote Desktop Services (TermService) is not running (state=%d)", status.dwCurrentState)
	}
	return true, ""
}

windows_detect_rdp :: proc() -> Win_RDP_Status {
	st := Win_RDP_Status{port = 3389}

	if deny, ok := reg_read_dword(
		windows.HKEY_LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Terminal Server`,
		"fDenyTSConnections",
	); ok {
		st.enabled = (deny == 0)
		if !st.enabled {
			st.reason = "Windows Remote Desktop is disabled (fDenyTSConnections != 0)"
			return st
		}
	} else {
		st.reason = "could not read Windows Terminal Server configuration from registry"
		return st
	}

	if p, ok := reg_read_dword(
		windows.HKEY_LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`,
		"PortNumber",
	); ok && p >= 1 && p <= 65535 {
		st.port = u16(p)
	}

	running, detail := termservice_is_running()
	st.service_running = running
	if !running {
		st.reason = detail
	}
	return st
}
