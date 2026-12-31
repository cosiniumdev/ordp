#+build !linux
#+build !freebsd
#+build !darwin
package auth

pam_authenticate_user :: proc(service, username, password: string) -> (ok: bool, available: bool) {
	return false, false
}
