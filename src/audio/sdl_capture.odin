package audio

import "core:c"
import "core:fmt"
import sdl "vendor:sdl3"
import "../rdpsnd"

// SDL3 stream-based PCM microphone capture backend for MS-RDPEAI (AUDIO_INPUT).
// Relies on SDL3 audio subsystem initialized by Player.

Recorder :: struct {
	subsystem_ok:    bool,
	open_failed:     bool,
	stream:          ^sdl.AudioStream,
	sample_rate:     u32,
	channels:        u16,
	bits_per_sample: u16,
	bytes_per_sec:   u32,
	verbose:         bool,
}

recorder_init :: proc(subsystem_ok: bool, verbose := false) -> Recorder {
	return Recorder {
		subsystem_ok = subsystem_ok,
		verbose      = verbose,
	}
}

recorder_close :: proc(r: ^Recorder) {
	if r.stream != nil {
		sdl.DestroyAudioStream(r.stream)
		r.stream = nil
		if r.verbose {
			fmt.printf("[audio] closed SDL3 capture stream\n")
		}
	}
	r.sample_rate = 0
	r.channels = 0
	r.bits_per_sample = 0
	r.bytes_per_sec = 0
}

recorder_reset_failure :: proc(r: ^Recorder) {
	r.open_failed = false
}

recorder_destroy :: proc(r: ^Recorder) {
	recorder_close(r)
	r.subsystem_ok = false
}

recorder_ensure_open :: proc(r: ^Recorder, f: rdpsnd.Audio_Format) -> bool {
	if !r.subsystem_ok || r.open_failed {
		return false
	}
	if r.stream != nil &&
	   r.sample_rate == f.samples_per_sec &&
	   r.channels == f.channels &&
	   r.bits_per_sample == f.bits_per_sample {
		return true
	}

	recorder_close(r)

	sdl_fmt: sdl.AudioFormat
	switch f.bits_per_sample {
	case 16:
		sdl_fmt = .S16LE
	case 8:
		sdl_fmt = .U8
	case:
		return false
	}

	spec := sdl.AudioSpec {
		format   = sdl_fmt,
		channels = c.int(f.channels),
		freq     = c.int(f.samples_per_sec),
	}
	stream := sdl.OpenAudioDeviceStream(sdl.AUDIO_DEVICE_DEFAULT_RECORDING, &spec, nil, nil)
	if stream == nil {
		r.open_failed = true
		fmt.eprintf("[audio] SDL_OpenAudioDeviceStream(recording) failed (%dHz %dch %dbit): %s\n",
			f.samples_per_sec, f.channels, f.bits_per_sample, sdl.GetError())
		return false
	}

	r.stream = stream
	r.sample_rate = f.samples_per_sec
	r.channels = f.channels
	r.bits_per_sample = f.bits_per_sample
	r.bytes_per_sec = max(f.samples_per_sec * u32(f.channels) * u32(f.bits_per_sample / 8), 1)
	_ = sdl.ResumeAudioStreamDevice(r.stream)

	if r.verbose {
		fmt.printf("[audio] opened SDL3 capture stream (%dHz, %dch, %d-bit PCM)\n",
			f.samples_per_sec, f.channels, f.bits_per_sample)
	}
	return true
}

// Returns the number of captured PCM bytes currently ready to read.
recorder_available :: proc(r: ^Recorder) -> int {
	if r.stream == nil {
		return 0
	}
	avail := sdl.GetAudioStreamAvailable(r.stream)
	if avail <= 0 {
		return 0
	}
	// Guard against stale backlog if the main loop paused or stalled (> 500ms).
	if r.bytes_per_sec > 0 {
		max_avail := c.int(r.bytes_per_sec / 2)
		if avail > max_avail {
			_ = sdl.ClearAudioStream(r.stream)
			return 0
		}
	}
	return int(avail)
}

// Reads up to len(dst) bytes of captured PCM. Returns bytes read (0 on none/error).
recorder_read_pcm :: proc(r: ^Recorder, dst: []u8) -> int {
	if r.stream == nil || len(dst) == 0 {
		return 0
	}
	n := sdl.GetAudioStreamData(r.stream, raw_data(dst), c.int(len(dst)))
	if n <= 0 {
		return 0
	}
	return int(n)
}
