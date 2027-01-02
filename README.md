# ordp

`ordp` is a Remote Desktop Protocol (RDP) client and server written in
[Odin](https://odin-lang.org/).

https://github.com/user-attachments/assets/e0bbca8e-18dd-4e48-a951-c54f969a7539

## Components

- **`ordp`**: SDL-3 based desktop client for Linux and macOS.
- **`ordpd`**: RDP server for Linux/FreeBSD (headless X11 & headless Wayland), macOS (single-user desktop), and Windows (post-quantum TLS 1.3 RDP proxy).
- **`web/ordp.wasm`**: Browser RDP client using WebSocket.

## Features

### Client (`ordp`)

- Authentication and security: TLS 1.3 (including OpenSSL 3.5 post-quantum `X25519MLKEM768` and `ML-DSA` certificates), `--pq-tunnel` outer tunnel mode, CredSSP/NLA (NTLMv2) authentication, certificate pinning.
- H.264 AVC420 and AVC444 decoding (Apple VideoToolbox on macOS, FFmpeg CUVID/QSV/V4L2M2M/software on Linux).
- HiDPI scaling, dynamic desktop resize, resolution locking.
- Multiple session profiles.
- Bidirectional clipboard (text, images, and files).
- Audio: playback, mic input.
- Local file sharing.

### Server (`ordpd`)

- Linux & FreeBSD: multi-session headless X11 (`Xorg`/`Xvfb`) and headless Wayland (`labwc`/`sway`/`wayfire` via `ext-image-copy-capture-v1`/`zwlr-screencopy-v1`, `zwlr-output-management-v1`, `zwlr-virtual-pointer-v1`, `zwp-virtual-keyboard-v1`, and `ext-data-control-v1`/`zwlr-data-control-v1`) server with TLS + PAM and CredSSP/NLA, hardware H.264 AVC420 encoding (VA-API / NVENC / `libx264`), bidirectional clipboard, and audio capture.
- macOS: single-user current-session server using ScreenCaptureKit, Apple VideoToolbox hardware H.264 encoding, CoreGraphics input, NSPasteboard clipboard, and macOS PAM.
- Windows: post-quantum TLS 1.3 proxy mode that detects whether local Windows Remote Desktop (`TermService`) is running and wraps it on a non-conflicting port for `ordp --pq-tunnel`.
- Compatible with `ordp` and Windows `mstsc.exe` (direct mode), with optional `--cert-type mldsa65` post-quantum certificates on OpenSSL 3.5+.

## Requirements

- [Odin](https://odin-lang.org/) compiler
- **Client (`ordp`)**: OpenSSL 3, SDL3, FFmpeg (`libavcodec`, `libavutil`)
- **Server (`ordpd`)**: OpenSSL 3 (compile-time); `Xorg` (`xf86-video-dummy`) / `Xvfb` (X11) or a headless wlroots Wayland compositor (`labwc`, `sway`, `wayfire`), plus optional FFmpeg/`libpam`/`libxkbcommon`/`parec` at runtime

## Build

```sh
# Build client (ordp)
make build

# Build server (ordpd)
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

# Connect through a post-quantum TLS 1.3 tunnel (for Windows ordpd proxy)
./ordp 192.168.1.20:3399 alice --pq-tunnel

# List saved connection profiles
./ordp --list-profiles
```

### Server (`ordpd`)

```sh
# Optional: store a salted NTLMv2 ResponseKeyNT entry for CredSSP/NLA clients (like mstsc.exe)
./ordpd --set-password <username>

# Start server on port 3389 (auto-generates a self-signed TLS cert on first run)
./ordpd -l 0.0.0.0:3389

# Useful server options (Linux/FreeBSD/macOS)
./ordpd -l 0.0.0.0:3389 --backend auto --encoder auto --crf 24 -v
./ordpd --list-sessions
./ordpd --destroy-session <id|username|all>

# Windows (build with OpenSSL 3.5+ `libssl.lib` / `libcrypto.lib` in LIB path)
odin build src/server -out:ordpd.exe -o:speed
ordpd.exe -l 0.0.0.0:3399 --cert-type mldsa65 -v
```

On macOS, grant Screen Recording and Accessibility permissions to the terminal or `ordpd` binary in System Settings -> Privacy & Security.
On Windows, `ordpd.exe` checks that Remote Desktop is enabled and `TermService` is running, and refuses to start if the listening port conflicts with local RDP (default `3389`).
On FreeBSD, copy `scripts/ordpd.rc.freebsd` to `/usr/local/etc/rc.d/ordpd`, run `sysrc ordpd_enable="YES"`, and start with `service ordpd start`.

## License

Copyright 2026 Cosinium. Licensed under the Apache License, Version 2.0.
See LICENSE for details.
