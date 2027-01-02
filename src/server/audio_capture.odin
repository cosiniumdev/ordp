#+build linux, freebsd
package server

import "core:c"
import "core:encoding/endian"
import "core:fmt"
import "core:strings"
import "core:sys/posix"
import "core:time"

// Fail-soft server audio capture for Linux & FreeBSD (PulseAudio / PipeWire via `pactl` + `parec`).
// Runs an explicit bounded health probe (1.2s timeout) before enabling audio so an absent,
// wedged, or misconfigured sound daemon never hangs ordpd, never spams logs, and disables
// audio cleanly for the session.

Audio_Capture :: struct {
	active:          bool,
	failed:          bool,
	fd:              posix.FD,
	pid:             posix.pid_t,
	sample_rate:     u32,
	channels:        u16,
	chunk_bytes:     int, // 20ms PCM chunk (e.g. 3840 bytes at 48kHz 16-bit stereo)
	silent_streak:   int,
	backend_desc:    string,
	buf:             [dynamic]u8,
}

// Run a short command with a strict wall-clock timeout and capture stdout (stderr silenced).
@(private)
run_probe_command :: proc(
	argv_strs: []string,
	timeout_ms: c.int,
	priv := Child_Priv_Spec{},
	user_runtime_dir := "",
	allocator := context.temp_allocator,
) -> (stdout: string, ok: bool) {
	pipe_fds: [2]posix.FD
	if posix.pipe(&pipe_fds) != .OK {
		return "", false
	}
	rfd := pipe_fds[0]
	wfd := pipe_fds[1]
	_ = posix.fcntl(rfd, .SETFD, posix.FD_CLOEXEC)

	argv := make([]cstring, len(argv_strs) + 1, context.temp_allocator)
	for s, i in argv_strs {
		argv[i] = strings.clone_to_cstring(s, context.temp_allocator)
	}
	argv[len(argv_strs)] = nil
	c_rt := strings.clone_to_cstring(user_runtime_dir, context.temp_allocator) if len(user_runtime_dir) > 0 else nil

	cpid := posix.fork()
	if cpid < 0 {
		posix.close(rfd)
		posix.close(wfd)
		return "", false
	}
	if cpid == 0 {
		posix.close(rfd)
		_ = posix.setsid()
		if !apply_child_priv_drop(priv) {
			posix._exit(126)
		}
		if c_rt != nil {
			_ = posix.setenv("XDG_RUNTIME_DIR", c_rt, true)
		}
		_ = posix.dup2(wfd, posix.FD(1))
		posix.close(wfd)
		devnull := posix.open("/dev/null", {.RDWR})
		if devnull >= 0 {
			_ = posix.dup2(devnull, posix.FD(0))
			_ = posix.dup2(devnull, posix.FD(2))
			if devnull > 2 {
				posix.close(devnull)
			}
		}
		_ = posix.execvp(argv[0], raw_data(argv))
		posix._exit(127)
	}

	posix.close(wfd)
	defer posix.close(rfd)

	b := strings.builder_make(0, 512, allocator)
	deadline := time.time_add(time.now(), time.Duration(timeout_ms) * time.Millisecond)
	scratch: [512]u8
	for {
		rem_ms := c.int(time.duration_milliseconds(time.diff(time.now(), deadline)))
		if rem_ms <= 0 {
			kill_and_reap(cpid, true)
			return "", false
		}
		pfd := posix.pollfd{fd = rfd, events = {.IN}}
		pr := posix.poll(&pfd, 1, rem_ms)
		if pr <= 0 {
			kill_and_reap(cpid, true)
			return "", false
		}
		n := posix.read(rfd, raw_data(scratch[:]), len(scratch))
		if n <= 0 {
			break
		}
		strings.write_bytes(&b, scratch[:int(n)])
		if len(b.buf) > 16384 {
			break
		}
	}

	status: c.int
	r := posix.waitpid(cpid, &status, {.NOHANG})
	if r == 0 {
		// Wait briefly for child to exit cleanly after closing stdout
		for _ in 0 ..< 10 {
			time.sleep(10 * time.Millisecond)
			r = posix.waitpid(cpid, &status, {.NOHANG})
			if r != 0 {
				break
			}
		}
		if r == 0 {
			kill_and_reap(cpid, true)
			return "", false
		}
	}
	if !posix.WIFEXITED(status) || posix.WEXITSTATUS(status) != 0 {
		return "", false
	}
	return strings.to_string(b), true
}

// Probe whether PulseAudio / PipeWire-Pulse is reachable and resolve the monitor source name.
audio_probe_monitor_source :: proc(
	requested_device := "",
	verbose := false,
	allocator := context.temp_allocator,
	priv := Child_Priv_Spec{},
	user_runtime_dir := "",
) -> (source_name: string, ok: bool) {
	if _, has_parec := find_executable("parec"); !has_parec {
		if verbose {
			fmt.println("[audio] probe: `parec` not found; audio disabled")
		}
		return "", false
	}
	if _, has_pactl := find_executable("pactl"); !has_pactl {
		if verbose {
			fmt.println("[audio] probe: `pactl` not found; audio disabled")
		}
		return "", false
	}

	out, pok := run_probe_command({"pactl", "info"}, 1200, priv, user_runtime_dir, context.temp_allocator)
	if !pok {
		if verbose {
			fmt.println("[audio] probe: PulseAudio/PipeWire daemon unreachable or timed out; audio disabled")
		}
		return "", false
	}

	if len(requested_device) > 0 {
		return strings.clone(requested_device, allocator), true
	}

	// Parse `Default Sink: <sink_name>` -> `<sink_name>.monitor`
	text := out
	for line_raw in strings.split_lines_iterator(&text) {
		line := strings.trim_space(line_raw)
		if strings.has_prefix(line, "Default Sink:") {
			sink := strings.trim_space(line[len("Default Sink:"):])
			if len(sink) > 0 && sink != "@DEFAULT_SINK@" {
				return fmt.aprintf("%s.monitor", sink, allocator = allocator), true
			}
		}
	}
	if verbose {
		fmt.println("[audio] probe: no default audio sink reported by pactl; audio disabled")
	}
	return "", false
}

// Start fail-soft PCM audio capture after probing backend health.
audio_capture_start :: proc(
	ac: ^Audio_Capture,
	sample_rate: u32,
	channels: u16,
	requested_device := "",
	verbose := false,
	priv := Child_Priv_Spec{},
	user_runtime_dir := "",
) -> bool {
	audio_capture_stop(ac)
	if sample_rate < 8000 || sample_rate > 96000 || channels < 1 || channels > 2 {
		return false
	}

	source, pok := audio_probe_monitor_source(requested_device, verbose, context.temp_allocator, priv, user_runtime_dir)
	if !pok {
		return false
	}

	pipe_fds: [2]posix.FD
	if posix.pipe(&pipe_fds) != .OK {
		return false
	}
	rfd := pipe_fds[0]
	wfd := pipe_fds[1]
	_ = posix.fcntl(rfd, .SETFD, posix.FD_CLOEXEC)

	rate_str := fmt.tprintf("--rate=%d", sample_rate)
	ch_str := fmt.tprintf("--channels=%d", channels)
	dev_str := fmt.tprintf("--device=%s", source)
	argv_strs := [?]string{
		"parec",
		"--format=s16le",
		rate_str,
		ch_str,
		"--latency-msec=20",
		dev_str,
	}
	argv := make([]cstring, len(argv_strs) + 1, context.temp_allocator)
	for s, i in argv_strs {
		argv[i] = strings.clone_to_cstring(s, context.temp_allocator)
	}
	argv[len(argv_strs)] = nil
	c_rt := strings.clone_to_cstring(user_runtime_dir, context.temp_allocator) if len(user_runtime_dir) > 0 else nil

	cpid := posix.fork()
	if cpid < 0 {
		posix.close(rfd)
		posix.close(wfd)
		return false
	}
	if cpid == 0 {
		posix.close(rfd)
		_ = posix.setsid()
		if !apply_child_priv_drop(priv) {
			posix._exit(126)
		}
		if c_rt != nil {
			_ = posix.setenv("XDG_RUNTIME_DIR", c_rt, true)
		}
		_ = posix.dup2(wfd, posix.FD(1))
		posix.close(wfd)
		devnull := posix.open("/dev/null", {.RDWR})
		if devnull >= 0 {
			_ = posix.dup2(devnull, posix.FD(0))
			_ = posix.dup2(devnull, posix.FD(2))
			if devnull > 2 {
				posix.close(devnull)
			}
		}
		_ = posix.execvp(argv[0], raw_data(argv))
		posix._exit(127)
	}

	posix.close(wfd)

	// Set non-blocking mode on stdout pipe so reads never stall the RDP session loop.
	flags := posix.fcntl(rfd, .GETFL, c.int(0))
	if flags >= 0 {
		_ = posix.fcntl(rfd, .SETFL, flags | transmute(c.int)posix.O_Flags{.NONBLOCK})
	}

	// Verify capture process stays alive briefly (catches immediate connection/permission failures).
	time.sleep(100 * time.Millisecond)
	if !pid_is_alive(cpid) {
		posix.close(rfd)
		if verbose {
			fmt.eprintf("[audio] parec exited immediately for source '%s'; audio disabled\n", source)
		}
		return false
	}

	chunk_bytes := int(sample_rate) * int(channels) * 2 / 50 // 20ms frame
	chunk_bytes &= ~int(3)
	if chunk_bytes < 256 {
		chunk_bytes = 256
	}

	ac.active = true
	ac.failed = false
	ac.fd = rfd
	ac.pid = cpid
	ac.sample_rate = sample_rate
	ac.channels = channels
	ac.chunk_bytes = chunk_bytes
	ac.silent_streak = 0
	ac.backend_desc = strings.clone(source)
	ac.buf = make([dynamic]u8, 0, chunk_bytes * 4)

	fmt.printf("[audio] capture active: parec (%s, %d Hz, %dch 16-bit PCM)\n", ac.backend_desc, sample_rate, channels)
	return true
}

audio_capture_stop :: proc(ac: ^Audio_Capture) {
	if ac == nil {
		return
	}
	if ac.fd >= 0 && ac.active {
		posix.close(ac.fd)
	}
	if ac.pid > 0 {
		kill_and_reap(ac.pid, true)
	}
	delete(ac.backend_desc)
	delete(ac.buf)
	ac^ = {}
	ac.fd = -1
}

@(private)
pcm16_is_silent :: proc(data: []u8) -> bool {
	n := len(data) / 2
	for i in 0 ..< n {
		s, _ := endian.get_i16(data[i * 2:i * 2 + 2], .Little)
		if s > 2 || s < -2 {
			return false
		}
	}
	return true
}

// Drain non-blocking PCM pipe and return one 20ms chunk when ready (suppressing sustained silence).
// On unexpected EOF/error, cleanly stops capture once (`failed = true`) so callers never spam retries.
audio_capture_pop_chunk :: proc(ac: ^Audio_Capture, out_chunk: ^[dynamic]u8) -> (has_audio: bool, just_failed: bool) {
	if ac == nil || !ac.active || ac.failed || ac.fd < 0 {
		return false, false
	}

	scratch: [4096]u8
	for len(ac.buf) < ac.chunk_bytes * 4 {
		n := posix.read(ac.fd, raw_data(scratch[:]), len(scratch))
		if n > 0 {
			append(&ac.buf, ..scratch[:int(n)])
			continue
		}
		if n == 0 {
			fmt.eprintln("[audio] capture stream ended unexpectedly; disabling audio for this session")
			audio_capture_stop(ac)
			ac.failed = true
			return false, true
		}
		err := posix.errno()
		if err == .EAGAIN || err == .EWOULDBLOCK || err == .EINTR {
			break
		}
		fmt.eprintf("[audio] capture read error (%s); disabling audio for this session\n", posix.strerror(err))
		audio_capture_stop(ac)
		ac.failed = true
		return false, true
	}

	if len(ac.buf) < ac.chunk_bytes {
		return false, false
	}

	// Pop one 20ms chunk (if buffer got behind > 3 chunks, drop stale backlog to keep latency low)
	if len(ac.buf) > ac.chunk_bytes * 3 {
		drop := len(ac.buf) - ac.chunk_bytes
		copy(ac.buf[:ac.chunk_bytes], ac.buf[drop:])
		resize(&ac.buf, ac.chunk_bytes)
	}

	clear(out_chunk)
	append(out_chunk, ..ac.buf[:ac.chunk_bytes])
	rem := len(ac.buf) - ac.chunk_bytes
	if rem > 0 {
		copy(ac.buf[:rem], ac.buf[ac.chunk_bytes:])
	}
	resize(&ac.buf, rem)

	if pcm16_is_silent(out_chunk[:]) {
		ac.silent_streak += 1
		if ac.silent_streak > 10 {
			// Sustained silence (>200ms): suppress network transmission.
			return false, false
		}
	} else {
		ac.silent_streak = 0
	}
	return true, false
}
