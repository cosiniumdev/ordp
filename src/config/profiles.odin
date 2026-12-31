package config

import "core:encoding/json"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:strconv"
import "core:strings"

// Persistent connection store (~/.config/ordp/conns.conf) in simple INI key=value format.
// Stores connection options and pinned TLS certificate SHA-256 fingerprints per host.
// Passwords are NEVER stored on disk.

MAX_SHARED_DRIVES :: 8

Shared_Drive :: struct {
	name: string `json:"name"`,
	path: string `json:"path"`,
}

Profile :: struct {
	name:         string                  `json:"name"`,
	host:         string                  `json:"host"`,
	port:         u16                     `json:"port"`,
	username:     string                  `json:"username"`,
	domain:       string                  `json:"domain"`,
	width:        int                     `json:"width"`,
	height:       int                     `json:"height"`,
	hwaccel:      string                  `json:"hwaccel"`,
	sw_render:    bool                    `json:"sw_render"`,
	no_audio:     bool                    `json:"no_audio"`,
	enable_mic:   bool                    `json:"enable_mic"`,
	no_clipboard: bool                    `json:"no_clipboard"`,
	no_hidpi:     bool                    `json:"no_hidpi"`,
	pq_tunnel:    bool                    `json:"pq_tunnel"`,
	cert_sha256:  string                  `json:"cert_sha256"`,
	drives:       [dynamic]Shared_Drive   `json:"drives"`,
}

@(private)
Legacy_Profile_File :: struct {
	version:  int       `json:"version"`,
	profiles: []Profile `json:"profiles"`,
}

Profile_Store :: struct {
	path:      string,
	profiles:  [dynamic]Profile,
	allocator: mem.Allocator,
}

profile_default :: proc() -> Profile {
	return Profile {
		port    = 3389,
		width   = 1280,
		height  = 720,
		hwaccel = "auto",
	}
}

// Derive a clean Windows share name from a host directory path (e.g. "/Users/alice/Downloads" -> "Downloads").
drive_name_from_path :: proc(raw_path: string, allocator := context.allocator) -> string {
	trimmed := strings.trim_right(strings.trim_space(raw_path), "/\\")
	if len(trimmed) == 0 {
		return strings.clone("Root", allocator)
	}
	base := trimmed
	if idx := strings.last_index_any(trimmed, "/\\"); idx >= 0 && idx + 1 < len(trimmed) {
		base = trimmed[idx + 1:]
	}
	sb := strings.builder_make_len_cap(0, min(len(base), 32), allocator)
	for i in 0 ..< len(base) {
		if strings.builder_len(sb) >= 32 {
			break
		}
		ch := base[i]
		if ch < 0x20 || ch == '/' || ch == '\\' || ch == ':' || ch == '*' || ch == '?' || ch == '"' || ch == '<' || ch == '>' || ch == '|' || ch == '=' {
			strings.write_byte(&sb, '_')
		} else {
			strings.write_byte(&sb, ch)
		}
	}
	if strings.builder_len(sb) == 0 {
		strings.write_string(&sb, "Share")
	}
	return strings.to_string(sb)
}

profile_clone :: proc(p: Profile, allocator := context.allocator) -> Profile {
	drives := make([dynamic]Shared_Drive, 0, min(len(p.drives), MAX_SHARED_DRIVES), allocator)
	for d in p.drives {
		if len(drives) >= MAX_SHARED_DRIVES {
			break
		}
		if len(d.path) == 0 {
			continue
		}
		dname := strings.clone(d.name, allocator) if len(d.name) > 0 else drive_name_from_path(d.path, allocator)
		append(&drives, Shared_Drive{
			name = dname,
			path = strings.clone(d.path, allocator),
		})
	}
	return Profile {
		name         = strings.clone(p.name, allocator),
		host         = strings.clone(p.host, allocator),
		port         = p.port if p.port != 0 else 3389,
		username     = strings.clone(p.username, allocator),
		domain       = strings.clone(p.domain, allocator),
		width        = p.width if p.width >= 320 else 1280,
		height       = p.height if p.height >= 200 else 720,
		hwaccel      = strings.clone(p.hwaccel if len(p.hwaccel) > 0 else "auto", allocator),
		sw_render    = p.sw_render,
		no_audio     = p.no_audio,
		enable_mic   = p.enable_mic,
		no_clipboard = p.no_clipboard,
		no_hidpi     = p.no_hidpi,
		pq_tunnel    = p.pq_tunnel,
		cert_sha256  = strings.clone(p.cert_sha256, allocator),
		drives       = drives,
	}
}

profile_destroy :: proc(p: ^Profile, allocator := context.allocator) {
	delete(p.name, allocator)
	delete(p.host, allocator)
	delete(p.username, allocator)
	delete(p.domain, allocator)
	delete(p.hwaccel, allocator)
	delete(p.cert_sha256, allocator)
	for d in p.drives {
		delete(d.name, allocator)
		delete(d.path, allocator)
	}
	delete(p.drives)
	p^ = {}
}

default_profiles_path :: proc(allocator := context.allocator) -> string {
	if xdg, ok := os.lookup_env("XDG_CONFIG_HOME", context.temp_allocator); ok && len(xdg) > 0 {
		return fmt.aprintf("%s/ordp/conns.conf", xdg, allocator = allocator)
	}
	if home, ok := os.lookup_env("HOME", context.temp_allocator); ok && len(home) > 0 {
		return fmt.aprintf("%s/.config/ordp/conns.conf", home, allocator = allocator)
	}
	return strings.clone("conns.conf", allocator)
}

store_init :: proc(path := "", allocator := context.allocator) -> Profile_Store {
	resolved := strings.clone(path, allocator) if len(path) > 0 else default_profiles_path(allocator)
	return Profile_Store {
		path      = resolved,
		profiles  = make([dynamic]Profile, 0, 8, allocator),
		allocator = allocator,
	}
}

store_destroy :: proc(s: ^Profile_Store) {
	for &p in s.profiles {
		profile_destroy(&p, s.allocator)
	}
	delete(s.profiles)
	delete(s.path, s.allocator)
}

// Compare two SHA-256 hex fingerprints ignoring case, colons, and whitespace.
fingerprints_equal :: proc(a, b: string) -> bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	na := normalize_hex(a, context.temp_allocator)
	nb := normalize_hex(b, context.temp_allocator)
	return len(na) > 0 && na == nb
}

@(private)
normalize_hex :: proc(raw: string, allocator := context.temp_allocator) -> string {
	sb := strings.builder_make_len_cap(0, len(raw), allocator)
	for i in 0 ..< len(raw) {
		ch := raw[i]
		if ch == ':' || ch == ' ' || ch == '\t' || ch == '-' {
			continue
		}
		if ch >= 'a' && ch <= 'f' {
			ch = ch - 'a' + 'A'
		}
		strings.write_byte(&sb, ch)
	}
	return strings.to_string(sb)
}

// Format 32 raw SHA-256 bytes as "AA:BB:CC:...".
format_sha256_colon :: proc(digest: [32]u8, allocator := context.temp_allocator) -> string {
	sb := strings.builder_make_len_cap(0, 95, allocator)
	for b, i in digest {
		if i > 0 {
			strings.write_byte(&sb, ':')
		}
		fmt.sbprintf(&sb, "%02X", b)
	}
	return strings.to_string(sb)
}

@(private)
parse_bool_val :: proc(val: string) -> bool {
	v := strings.to_lower(strings.trim_space(val), context.temp_allocator)
	return v == "true" || v == "1" || v == "yes" || v == "on"
}

@(private)
parse_conns_conf :: proc(s: ^Profile_Store, content: string) {
	cur := profile_default()
	has_cur := false

	flush_cur :: proc(s: ^Profile_Store, cur: ^Profile, has_cur: ^bool) {
		if !has_cur^ {
			return
		}
		if len(cur.host) > 0 {
			cloned := profile_clone(cur^, s.allocator)
			if len(cloned.name) == 0 {
				delete(cloned.name, s.allocator)
				cloned.name = strings.clone(cloned.host, s.allocator)
			}
			append(&s.profiles, cloned)
		}
		cur^ = profile_default()
		has_cur^ = false
	}

	it := content
	for raw_line in strings.split_lines_iterator(&it) {
		line := strings.trim_space(raw_line)
		if len(line) == 0 || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && line[len(line) - 1] == ']' {
			flush_cur(s, &cur, &has_cur)
			sec := strings.trim_space(line[1 : len(line) - 1])
			cur = profile_default()
			cur.name = sec
			has_cur = true
			continue
		}
		eq := strings.index_byte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.to_lower(strings.trim_space(line[:eq]), context.temp_allocator)
		val := strings.trim_space(line[eq + 1:])
		has_cur = true

		switch key {
		case "name":
			cur.name = val
		case "host", "hostname":
			cur.host = val
		case "port":
			if p, ok := strconv.parse_int(val); ok && p > 0 && p <= 65535 {
				cur.port = u16(p)
			}
		case "username", "user", "login":
			cur.username = val
		case "domain":
			cur.domain = val
		case "width":
			if w, ok := strconv.parse_int(val); ok && w >= 320 {
				cur.width = w
			}
		case "height":
			if h, ok := strconv.parse_int(val); ok && h >= 200 {
				cur.height = h
			}
		case "size":
			if x_idx := strings.index_byte(val, 'x'); x_idx > 0 {
				w, ok1 := strconv.parse_int(val[:x_idx])
				h, ok2 := strconv.parse_int(val[x_idx + 1:])
				if ok1 && ok2 && w >= 320 && h >= 200 {
					cur.width = w
					cur.height = h
				}
			}
		case "hwaccel":
			if len(val) > 0 {
				cur.hwaccel = val
			}
		case "sw_render":
			cur.sw_render = parse_bool_val(val)
		case "no_audio":
			cur.no_audio = parse_bool_val(val)
		case "mic", "enable_mic":
			cur.enable_mic = parse_bool_val(val)
		case "no_clipboard":
			cur.no_clipboard = parse_bool_val(val)
		case "no_hidpi":
			cur.no_hidpi = parse_bool_val(val)
		case "pq_tunnel":
			cur.pq_tunnel = parse_bool_val(val)
		case "cert_sha256", "cert_pin", "cert":
			cur.cert_sha256 = val
		case "drive":
			if len(cur.drives) < MAX_SHARED_DRIVES && len(val) > 0 {
				if eq2 := strings.index_byte(val, '='); eq2 > 0 {
					dname := strings.trim_space(val[:eq2])
					dpath := strings.trim_space(val[eq2 + 1:])
					if len(dpath) > 0 {
						if cur.drives == nil {
							cur.drives = make([dynamic]Shared_Drive, 0, MAX_SHARED_DRIVES, context.temp_allocator)
						}
						append(&cur.drives, Shared_Drive{name = dname, path = dpath})
					}
				} else {
					if cur.drives == nil {
						cur.drives = make([dynamic]Shared_Drive, 0, MAX_SHARED_DRIVES, context.temp_allocator)
					}
					append(&cur.drives, Shared_Drive{name = "", path = val})
				}
			}
		}
	}
	flush_cur(s, &cur, &has_cur)
}

@(private)
clear_store_profiles :: proc(s: ^Profile_Store) {
	for &p in s.profiles {
		profile_destroy(&p, s.allocator)
	}
	clear(&s.profiles)
}

store_load :: proc(s: ^Profile_Store) -> bool {
	raw, err := os.read_entire_file(s.path, context.temp_allocator)
	if err == nil {
		clear_store_profiles(s)
		parse_conns_conf(s, string(raw))
		return true
	}

	// One-time migration from legacy profiles.json in the same directory if conns.conf doesn't exist yet.
	if strings.has_suffix(s.path, "/conns.conf") {
		legacy_path := fmt.tprintf("%s/profiles.json", s.path[:len(s.path) - len("/conns.conf")])
		if lraw, lerr := os.read_entire_file(legacy_path, context.temp_allocator); lerr == nil {
			parsed: Legacy_Profile_File
			if json.unmarshal(lraw, &parsed, .JSON, context.temp_allocator) == nil {
				clear_store_profiles(s)
				for p in parsed.profiles {
					if len(p.host) == 0 {
						continue
					}
					cloned := profile_clone(p, s.allocator)
					if len(cloned.name) == 0 {
						delete(cloned.name, s.allocator)
						cloned.name = strings.clone(cloned.host, s.allocator)
					}
					append(&s.profiles, cloned)
				}
				return true
			}
		}
	}
	return false
}

@(private)
sanitize_conf_value :: proc(val: string, allocator := context.temp_allocator) -> string {
	if !strings.contains_any(val, "\r\n") {
		return val
	}
	s, _ := strings.replace_all(val, "\r", "", allocator)
	s2, _ := strings.replace_all(s, "\n", " ", allocator)
	return s2
}

store_save :: proc(s: ^Profile_Store) -> bool {
	if slash := strings.last_index_byte(s.path, '/'); slash > 0 {
		_ = os.make_directory_all(s.path[:slash])
	}

	sb := strings.builder_make_len_cap(0, 512 + len(s.profiles) * 256, context.temp_allocator)
	strings.write_string(&sb, "# ordp saved connections (passwords are never stored)\n")

	for p in s.profiles {
		if len(p.host) == 0 {
			continue
		}
		sec_name := sanitize_conf_value(p.name if len(p.name) > 0 else p.host)
		fmt.sbprintf(&sb, "\n[%s]\n", sec_name)
		fmt.sbprintf(&sb, "host=%s\n", sanitize_conf_value(p.host))
		fmt.sbprintf(&sb, "port=%d\n", p.port if p.port != 0 else 3389)
		if len(p.username) > 0 {
			fmt.sbprintf(&sb, "username=%s\n", sanitize_conf_value(p.username))
		}
		if len(p.domain) > 0 {
			fmt.sbprintf(&sb, "domain=%s\n", sanitize_conf_value(p.domain))
		}
		fmt.sbprintf(&sb, "width=%d\n", p.width if p.width >= 320 else 1280)
		fmt.sbprintf(&sb, "height=%d\n", p.height if p.height >= 200 else 720)
		if len(p.hwaccel) > 0 && p.hwaccel != "auto" {
			fmt.sbprintf(&sb, "hwaccel=%s\n", sanitize_conf_value(p.hwaccel))
		}
		if p.sw_render {
			strings.write_string(&sb, "sw_render=true\n")
		}
		if p.no_audio {
			strings.write_string(&sb, "no_audio=true\n")
		}
		if p.enable_mic {
			strings.write_string(&sb, "mic=true\n")
		}
		if p.no_clipboard {
			strings.write_string(&sb, "no_clipboard=true\n")
		}
		if p.no_hidpi {
			strings.write_string(&sb, "no_hidpi=true\n")
		}
		if p.pq_tunnel {
			strings.write_string(&sb, "pq_tunnel=true\n")
		}
		if len(p.cert_sha256) > 0 {
			fmt.sbprintf(&sb, "cert_sha256=%s\n", sanitize_conf_value(p.cert_sha256))
		}
		for d in p.drives {
			if len(d.path) == 0 {
				continue
			}
			dname := d.name if len(d.name) > 0 else drive_name_from_path(d.path, context.temp_allocator)
			fmt.sbprintf(&sb, "drive=%s=%s\n", sanitize_conf_value(dname), sanitize_conf_value(d.path))
		}
	}

	data := transmute([]u8)strings.to_string(sb)
	tmp_path := fmt.tprintf("%s.tmp", s.path)
	if werr := os.write_entire_file(tmp_path, data); werr == nil {
		if rerr := os.rename(tmp_path, s.path); rerr == nil {
			return true
		}
		_ = os.remove(tmp_path)
	}
	return os.write_entire_file(s.path, data) == nil
}

// Find a profile by exact name first, then by host (or host:port).
store_find :: proc(s: ^Profile_Store, key: string) -> (p: Profile, idx: int, ok: bool) {
	if len(key) == 0 {
		return p, -1, false
	}
	for item, i in s.profiles {
		if item.name == key {
			return item, i, true
		}
	}
	for item, i in s.profiles {
		if strings.equal_fold(item.host, key) {
			return item, i, true
		}
		hp := fmt.tprintf("%s:%d", item.host, item.port)
		if strings.equal_fold(hp, key) {
			return item, i, true
		}
	}
	return p, -1, false
}

// Look up a previously pinned TLS certificate SHA-256 fingerprint for host:port.
store_find_cert_pin :: proc(s: ^Profile_Store, host: string, port: u16) -> (pin: string, ok: bool) {
	eff_port := port if port != 0 else 3389
	for item in s.profiles {
		item_port := item.port if item.port != 0 else 3389
		if strings.equal_fold(item.host, host) && item_port == eff_port && len(item.cert_sha256) > 0 {
			return item.cert_sha256, true
		}
	}
	return "", false
}

// Pin a TLS certificate SHA-256 fingerprint for a connection (updates matching host:port entries,
// or creates an entry if this host hasn't been saved yet).
store_pin_cert :: proc(s: ^Profile_Store, prof: Profile, cert_sha256: string) {
	if len(prof.host) == 0 || len(cert_sha256) == 0 {
		return
	}
	eff_port := prof.port if prof.port != 0 else 3389
	updated_any := false
	for &item in s.profiles {
		item_port := item.port if item.port != 0 else 3389
		if strings.equal_fold(item.host, prof.host) && item_port == eff_port {
			delete(item.cert_sha256, s.allocator)
			item.cert_sha256 = strings.clone(cert_sha256, s.allocator)
			updated_any = true
		}
	}
	if !updated_any {
		p := prof
		p.cert_sha256 = cert_sha256
		store_upsert(s, p)
	}
}

// Insert or update a profile (matched by name) and move it to the front.
// Preserves an existing pinned cert_sha256 for the same profile or host:port when p.cert_sha256 is empty.
store_upsert :: proc(s: ^Profile_Store, p: Profile) {
	if len(p.host) == 0 {
		return
	}
	clean := profile_clone(p, s.allocator)
	if len(clean.name) == 0 {
		delete(clean.name, s.allocator)
		clean.name = strings.clone(clean.host, s.allocator)
	}

	found_idx := -1
	for item, i in s.profiles {
		if item.name == clean.name {
			found_idx = i
			break
		}
	}

	if len(clean.cert_sha256) == 0 {
		if found_idx >= 0 && len(s.profiles[found_idx].cert_sha256) > 0 &&
		   strings.equal_fold(s.profiles[found_idx].host, clean.host) &&
		   s.profiles[found_idx].port == clean.port {
			delete(clean.cert_sha256, s.allocator)
			clean.cert_sha256 = strings.clone(s.profiles[found_idx].cert_sha256, s.allocator)
		} else if existing_pin, has_pin := store_find_cert_pin(s, clean.host, clean.port); has_pin {
			delete(clean.cert_sha256, s.allocator)
			clean.cert_sha256 = strings.clone(existing_pin, s.allocator)
		}
	}

	if found_idx >= 0 {
		profile_destroy(&s.profiles[found_idx], s.allocator)
		ordered_remove(&s.profiles, found_idx)
	}
	inject_at(&s.profiles, 0, clean)
}

store_remove :: proc(s: ^Profile_Store, index: int) -> bool {
	if index < 0 || index >= len(s.profiles) {
		return false
	}
	profile_destroy(&s.profiles[index], s.allocator)
	ordered_remove(&s.profiles, index)
	return true
}

profile_display_label :: proc(p: Profile, allocator := context.temp_allocator) -> string {
	if len(p.name) > 0 {
		return strings.clone(p.name, allocator)
	}
	if p.port != 0 && p.port != 3389 {
		return fmt.aprintf("%s:%d", p.host, p.port, allocator = allocator)
	}
	return strings.clone(p.host, allocator)
}
