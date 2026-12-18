# ordp

`ordp` is a Remote Desktop Protocol (RDP) client and server written in [Odin](https://odin-lang.org/).
The RDP protocol is implemented directly without relying on other libraries such as FreeRDP.

## Components

- **`ordp`**: Native desktop client for Linux and macOS (SDL3, OpenSSL-3, FFmpeg, Apple VideoToolbox).
- **`ordpd`**: Headless RDP server for Linux and FreeBSD (OpenSSL-3, with runtime-loaded X11, PAM, and FFmpeg).
- **`web/ordp.wasm`**: Optional browser RDP client using WebCodecs H.264 and a local WebSocket-to-TLS proxy.

## Features

### Client (`ordp`)

- TLS and CredSSP/NLA (NTLMv2) authentication with interactive password prompt, CA verification, and TOFU certificate pinning.
- Graphics Pipeline Extension (EGFX) with H.264 AVC420 and AVC444 decoding (Apple VideoToolbox on macOS, FFmpeg CUVID/QSV/V4L2M2M/software on Linux) and ZGFX decompression.
- HiDPI scaling and dynamic desktop resize.
- Multi-tab and multi-window sessions with saved connection profiles.
- Bidirectional clipboard (text, images, and files) with live client-side toggle.
- Audio playbac, microphone input, and local folder sharing.

### Server (`ordpd`)

- Single-port multi-session RDP server compatible with `ordp` and Windows `mstsc.exe`.
- TLS + PAM and CredSSP/NLA authentication using salted per-user `ResponseKeyNT` credentials (no plaintext passwords stored).
- Persistent headless X11 sessions (`Xorg` with `xf86-video-dummy` or `Xvfb` fallback via `-displayfd`) with no systemd dependency.
- Hardware H.264 AVC420 encoding via VA-API (AMD/Intel) and NVENC, software `libx264` fallback, pure-Odin ZGFX fallback, zero-copy MIT-SHM capture, and SIMD color conversion.
- Multi-user system daemon support with per-session UID/GID privilege drop, FreeBSD `rc.d` script, and kernel-authenticated `--list-sessions` / `--destroy-session` control socket.
- Bidirectional X11 text clipboard and audio capture.

## Requirements

- [Odin](https://odin-lang.org/) compiler
- **Client (`ordp`)**: OpenSSL 3, SDL3, FFmpeg (`libavcodec`, `libavutil`)
- **Server (`ordpd`)**: OpenSSL 3 (compile-time); `Xorg` (`xf86-video-dummy`) or `Xvfb`, X11 shared libraries, and optional FFmpeg / `libpam` / `parec` at runtime

## Build

```sh
# Build client (ordp)
make build

# Build server (ordpd) — links OpenSSL only, works on headless Linux and FreeBSD hosts
make server

# Build both client and server
make all

# Run unit and integration tests
make test

# Optional: build WebAssembly browser client
make wasm
```

`scripts/setup_libs.sh` automatically detects Linux, macOS, and FreeBSD library paths.

## Run

### Client (`ordp`)

```sh
# Connect to a host (prompts for password if not supplied)
./ordp <host[:port]> <username>

# Connect with a specific size and optional shared drive
./ordp 192.168.1.10 alice -s 1920x1080 --drive share=/path/to/folder

# Supply password via environment variable or file
ORDP_PASSWD=secret ./ordp 192.168.1.10 alice
./ordp 192.168.1.10 alice -p /path/to/password.txt

# List saved connection profiles
./ordp --list-profiles
```

### Server (`ordpd`)

```sh
# Optional: store a salted NTLMv2 ResponseKeyNT entry for CredSSP/NLA clients (like mstsc.exe)
./ordpd --set-password <username>

# Start server on port 3389 (auto-generates a self-signed TLS cert on first run)
./ordpd -l 0.0.0.0:3389

# Useful server options
./ordpd -l 0.0.0.0:3389 --backend auto --encoder auto --crf 24 -v
./ordpd --list-sessions
./ordpd --destroy-session <id|username|all>
```

On FreeBSD, copy `scripts/ordpd.rc.freebsd` to `/usr/local/etc/rc.d/ordpd`, run `sysrc ordpd_enable="YES"`, and start with `service ordpd start`.

## License

Copyright 2026 Cosinium. Licensed under the Apache License, Version 2.0.
See LICENSE for details.
