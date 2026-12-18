#+build !linux
#+build !freebsd
package auth

pam_authenticate_user :: proc(service, username, password: string) -> (ok: bool, available: bool) {
	return false, false
}
