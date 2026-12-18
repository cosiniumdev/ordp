package config

import "core:fmt"
import "core:os"
import "core:strings"
import "core:testing"

@(test)
test_conns_conf_roundtrip_and_cert_pin :: proc(t: ^testing.T) {
	tmp_path := fmt.tprintf("/tmp/ordp_conns_test_%d.conf", os.get_pid())
	defer _ = os.remove(tmp_path)

	s := store_init(tmp_path)
	defer store_destroy(&s)

	pin1 := "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
	p1_drives := make([dynamic]Shared_Drive, 0, 2, context.temp_allocator)
	append(&p1_drives, Shared_Drive{name = "Downloads", path = "/Users/l/Downloads"})
	append(&p1_drives, Shared_Drive{name = "Work", path = "/Users/l/devel"})
	p1 := Profile {
		name        = "win11-dev",
		host        = "w11evm",
		port        = 3389,
		username    = "l",
		domain      = "WORKGROUP",
		width       = 1920,
		height      = 1080,
		hwaccel     = "none",
		sw_render   = true,
		no_audio    = false,
		cert_sha256 = pin1,
		drives      = p1_drives,
	}
	p2 := Profile {
		host         = "10.0.0.50",
		port         = 3390,
		username     = "admin",
		width        = 1280,
		height       = 720,
		sw_render    = false,
		no_audio     = true,
		no_clipboard = true,
		no_hidpi     = true,
	}
	store_upsert(&s, p1)
	store_upsert(&s, p2)
	testing.expect_value(t, len(s.profiles), 2)
	// Most recently upserted moves to front.
	testing.expect_value(t, s.profiles[0].name, "10.0.0.50")
	testing.expect_value(t, s.profiles[1].name, "win11-dev")

	testing.expect(t, store_save(&s))

	// Verify key=value format and that no password field is ever serialized.
	raw, rerr := os.read_entire_file(tmp_path, context.temp_allocator)
	testing.expect(t, rerr == nil)
	text := string(raw)
	testing.expect(t, !strings.contains(text, "password="))
	testing.expect(t, strings.contains(text, "[win11-dev]"))
	testing.expect(t, strings.contains(text, "host=w11evm"))
	testing.expect(t, strings.contains(text, "cert_sha256="))

	// Reload into a fresh store.
	s2 := store_init(tmp_path)
	defer store_destroy(&s2)
	testing.expect(t, store_load(&s2))
	testing.expect_value(t, len(s2.profiles), 2)

	found, idx, ok := store_find(&s2, "win11-dev")
	testing.expect(t, ok)
	testing.expect_value(t, idx, 1)
	testing.expect_value(t, found.host, "w11evm")
	testing.expect_value(t, found.width, 1920)
	testing.expect_value(t, found.sw_render, true)
	testing.expect_value(t, len(found.drives), 2)
	testing.expect_value(t, found.drives[0].name, "Downloads")
	testing.expect_value(t, found.drives[0].path, "/Users/l/Downloads")
	testing.expect_value(t, found.drives[1].name, "Work")
	testing.expect(t, fingerprints_equal(found.cert_sha256, strings.to_lower(pin1, context.temp_allocator)))

	// Lookup cert pin by host:port.
	got_pin, has_pin := store_find_cert_pin(&s2, "W11EVM", 3389)
	testing.expect(t, has_pin)
	testing.expect(t, fingerprints_equal(got_pin, pin1))

	// Lookup by host:port fallback works too.
	found2, _, ok2 := store_find(&s2, "10.0.0.50:3390")
	testing.expect(t, ok2)
	testing.expect_value(t, found2.no_audio, true)
	testing.expect_value(t, found2.no_clipboard, true)
	testing.expect_value(t, found2.no_hidpi, true)

	// Upsert existing profile with empty cert_sha256 must preserve its pinned cert.
	p1_updated := p1
	p1_updated.width = 2560
	p1_updated.height = 1440
	p1_updated.cert_sha256 = ""
	store_upsert(&s2, p1_updated)
	testing.expect_value(t, len(s2.profiles), 2)
	testing.expect_value(t, s2.profiles[0].name, "win11-dev")
	testing.expect_value(t, s2.profiles[0].width, 2560)
	testing.expect(t, fingerprints_equal(s2.profiles[0].cert_sha256, pin1))

	// Pinning a cert for an existing host updates it in place.
	pin2 := "11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF"
	store_pin_cert(&s2, found2, pin2)
	got_pin2, has_pin2 := store_find_cert_pin(&s2, "10.0.0.50", 3390)
	testing.expect(t, has_pin2)
	testing.expect(t, fingerprints_equal(got_pin2, pin2))

	// Remove profile.
	testing.expect(t, store_remove(&s2, 1))
	testing.expect_value(t, len(s2.profiles), 1)
}
