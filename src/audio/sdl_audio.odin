package audio

import "core:c"
import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:time"
import sdl "vendor:sdl3"
import "../rdpsnd"

// SDL3 stream-based PCM audio output backend for MS-RDPEA (RDPSND / AUDIO_PLAYBACK_DVC).

Player :: struct {
	subsystem_ok:    bool,
	owns_subsystem:  bool,
	open_failed:     bool,
	stream:          ^sdl.AudioStream,
	sample_rate:     u32,
	channels:        u16,
	bits_per_sample: u16,
	bytes_per_sec:   u32,
	vol_left:        u16,
	vol_right:       u16,
	paused:          bool,
	last_wave_at:    time.Tick,
	verbose:         bool,
	scratch:         [dynamic]u8,
	allocator:       mem.Allocator,
}

// Initialize SDL3 audio subsystem once for the whole process so individual sessions
// can each own and destroy their own independent SDL_AudioStream without interfering.
subsystem_init :: proc(verbose := false) -> bool {
	if !sdl.InitSubSystem({.AUDIO}) {
		fmt.eprintf("[audio] SDL3 audio init failed (audio disabled): %s\n", sdl.GetError())
		return false
	}
	if verbose {
		drv := sdl.GetCurrentAudioDriver()
		fmt.printf("[audio] SDL3 audio driver: %s\n", drv if drv != nil else "<unknown>")
	}
	return true
}

subsystem_quit :: proc() {
	sdl.QuitSubSystem({.AUDIO})
}

player_create :: proc(subsystem_ok: bool, verbose := false, allocator := context.allocator) -> Player {
	return Player {
		subsystem_ok   = subsystem_ok,
		owns_subsystem = false,
		vol_left       = 0xFFFF,
		vol_right      = 0xFFFF,
		verbose        = verbose,
		scratch        = make([dynamic]u8, 0, 0, allocator),
		allocator      = allocator,
	}
}

player_init :: proc(verbose := false, allocator := context.allocator) -> Player {
	ok := subsystem_init(verbose)
	p := player_create(ok, verbose, allocator)
	p.owns_subsystem = ok
	return p
}

player_destroy :: proc(p: ^Player) {
	if p.stream != nil {
		sdl.DestroyAudioStream(p.stream)
		p.stream = nil
	}
	delete(p.scratch)
	if p.owns_subsystem && p.subsystem_ok {
		sdl.QuitSubSystem({.AUDIO})
		p.owns_subsystem = false
	}
	p.subsystem_ok = false
}

player_set_volume :: proc(p: ^Player, left, right: u16) {
	p.vol_left = left
	p.vol_right = right
}

player_close_stream :: proc(p: ^Player) {
	if p.stream != nil {
		// SDL3's macOS CoreAudio backend never calls AudioQueuePause on PauseAudioStreamDevice,
		// so HALC_IOThread/AQConverterThread keep running unless the stream is destroyed.
		sdl.DestroyAudioStream(p.stream)
		p.stream = nil
	}
	p.paused = true
}

player_is_active :: proc(p: ^Player) -> bool {
	return p != nil && p.stream != nil && !p.paused
}

// Destroy the SDL3 audio stream once queued PCM has drained and no new waves arrived
// for `idle_after`, shutting down CoreAudio's IOThread/AudioQueue completely during silence.
// The stream is transparently reopened by `player_ensure_device` on the next wave packet.
player_pause_if_idle :: proc(p: ^Player, idle_after := 2 * time.Second) {
	if p == nil || p.stream == nil || p.paused {
		return
	}
	elapsed := time.tick_since(p.last_wave_at)
	if elapsed >= idle_after {
		if sdl.GetAudioStreamQueued(p.stream) == 0 || elapsed >= idle_after + 500 * time.Millisecond {
			sdl.DestroyAudioStream(p.stream)
			p.stream = nil
			p.paused = true
		}
	}
}

@(private)
player_ensure_device :: proc(p: ^Player, f: rdpsnd.Audio_Format) -> bool {
	if !p.subsystem_ok || p.open_failed {
		return false
	}
	if p.stream != nil &&
	   p.sample_rate == f.samples_per_sec &&
	   p.channels == f.channels &&
	   p.bits_per_sample == f.bits_per_sample {
		return true
	}

	if p.stream != nil {
		sdl.DestroyAudioStream(p.stream)
		p.stream = nil
	}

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
	stream := sdl.OpenAudioDeviceStream(sdl.AUDIO_DEVICE_DEFAULT_PLAYBACK, &spec, nil, nil)
	if stream == nil {
		p.open_failed = true
		fmt.eprintf("[audio] SDL_OpenAudioDeviceStream failed (%dHz %dch %dbit): %s (disabling local playback for this session)\n",
			f.samples_per_sec, f.channels, f.bits_per_sample, sdl.GetError())
		return false
	}

	p.stream = stream
	p.sample_rate = f.samples_per_sec
	p.channels = f.channels
	p.bits_per_sample = f.bits_per_sample
	p.bytes_per_sec = max(f.samples_per_sec * u32(f.channels) * u32(f.bits_per_sample / 8), 1)
	p.paused = true

	if p.verbose {
		fmt.printf("[audio] opened SDL3 playback stream (%dHz, %dch, %d-bit PCM)\n",
			f.samples_per_sec, f.channels, f.bits_per_sample)
	}
	return true
}

player_play_pcm :: proc(p: ^Player, f: rdpsnd.Audio_Format, pcm: []u8) {
	if len(pcm) == 0 || !player_ensure_device(p, f) {
		return
	}

	// Guard against multi-second audio drift if host stalls or bursts packets.
	max_queued := c.int(p.bytes_per_sec / 2) // 500 ms cap
	if sdl.GetAudioStreamQueued(p.stream) > max_queued {
		_ = sdl.ClearAudioStream(p.stream)
	}

	// Fast path: full volume, queue directly without copying.
	if p.vol_left == 0xFFFF && p.vol_right == 0xFFFF {
		_ = sdl.PutAudioStreamData(p.stream, raw_data(pcm), c.int(len(pcm)))
	} else {
		// Apply per-channel software volume scaling.
		resize(&p.scratch, len(pcm))
		copy(p.scratch[:], pcm)
		if f.bits_per_sample == 16 {
			if f.channels == 2 {
				vl := i64(p.vol_left)
				vr := i64(p.vol_right)
				for i := 0; i + 3 < len(p.scratch); i += 4 {
					sl, _ := endian.get_i16(p.scratch[i:i + 2], .Little)
					sr, _ := endian.get_i16(p.scratch[i + 2:i + 4], .Little)
					endian.put_i16(p.scratch[i:i + 2], .Little, i16((i64(sl) * vl) >> 16))
					endian.put_i16(p.scratch[i + 2:i + 4], .Little, i16((i64(sr) * vr) >> 16))
				}
			} else {
				vm := (i64(p.vol_left) + i64(p.vol_right)) >> 1
				for i := 0; i + 1 < len(p.scratch); i += 2 {
					s, _ := endian.get_i16(p.scratch[i:i + 2], .Little)
					endian.put_i16(p.scratch[i:i + 2], .Little, i16((i64(s) * vm) >> 16))
				}
			}
		} else if f.bits_per_sample == 8 {
			vm := (i64(p.vol_left) + i64(p.vol_right)) >> 1
			for i in 0 ..< len(p.scratch) {
				centered := i64(p.scratch[i]) - 128
				p.scratch[i] = u8(clamp(((centered * vm) >> 16) + 128, 0, 255))
			}
		}
		_ = sdl.PutAudioStreamData(p.stream, raw_data(p.scratch), c.int(len(p.scratch)))
	}
	p.last_wave_at = time.tick_now()
	if p.paused {
		_ = sdl.ResumeAudioStreamDevice(p.stream)
		p.paused = false
	}
}

player_latency_ms :: proc(p: ^Player) -> u16 {
	if p.stream == nil || p.bytes_per_sec == 0 {
		return 0
	}
	queued := sdl.GetAudioStreamQueued(p.stream)
	if queued <= 0 {
		return 0
	}
	ms := (u64(queued) * 1000) / u64(p.bytes_per_sec)
	return u16(min(ms, 65535))
}
