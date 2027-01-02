#!/usr/bin/env sh
# Detect host OS and prepare native library paths/symlinks for ordp / ordpd:
#   - Client (ordp):  SDL3, OpenSSL 3, FFmpeg libavcodec + libavutil
#   - Server (ordpd): OpenSSL 3 only (use --server-only on headless hosts,
#                     or --server-static to statically link OpenSSL 3)
# Writes linker flags to $LIB_DIR/ldflags (client), $LIB_DIR/server_ldflags (server),
# and $LIB_DIR/server_static_ldflags (static-OpenSSL server).

set -eu

LIB_DIR="${1:-.lib}"
MODE="${2:-client}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OS="$(uname -s)"
ARCH="$(uname -m)"

mkdir -p "$LIB_DIR"
LDFLAGS=""
SERVER_LDFLAGS=""

append_flag() {
	if [ -z "$LDFLAGS" ]; then
		LDFLAGS="$1"
	else
		LDFLAGS="$LDFLAGS $1"
	fi
}

append_server_flag() {
	if [ -z "$SERVER_LDFLAGS" ]; then
		SERVER_LDFLAGS="$1"
	else
		SERVER_LDFLAGS="$SERVER_LDFLAGS $1"
	fi
}

setup_macos() {
	BREW=""
	if command -v brew >/dev/null 2>&1; then
		BREW="$(command -v brew)"
	elif [ -x /opt/homebrew/bin/brew ]; then
		BREW="/opt/homebrew/bin/brew"
	elif [ -x /usr/local/bin/brew ]; then
		BREW="/usr/local/bin/brew"
	fi

	find_dylib_dir() {
		name="$1"
		pkg="$2"
		if [ -n "$BREW" ]; then
			pfx="$("$BREW" --prefix "$pkg" 2>/dev/null || true)"
			if [ -n "$pfx" ] && [ -e "$pfx/lib/$name" ]; then
				printf '%s\n' "$pfx/lib"
				return 0
			fi
		fi
		for d in \
			"/opt/homebrew/opt/$pkg/lib" \
			"/opt/homebrew/lib" \
			"/usr/local/opt/$pkg/lib" \
			"/usr/local/lib" \
			"/opt/local/lib"
		do
			if [ -e "$d/$name" ]; then
				printf '%s\n' "$d"
				return 0
			fi
		done
		return 1
	}

	MISSING=""
	find_dylib_dir "libssl.dylib" "openssl@3" >/dev/null || MISSING="$MISSING openssl@3"
	if [ "$MODE" != "--server-only" ] && [ "$MODE" != "--server-static" ]; then
		find_dylib_dir "libSDL3.dylib" "sdl3" >/dev/null || MISSING="$MISSING sdl3"
		find_dylib_dir "libavcodec.dylib" "ffmpeg" >/dev/null || MISSING="$MISSING ffmpeg"
	fi

	if [ -n "$MISSING" ]; then
		if [ -n "$BREW" ]; then
			echo "[ordp] macOS ($ARCH): installing missing Homebrew libraries:$MISSING"
			# shellcheck disable=SC2086
			"$BREW" install $MISSING
		else
			echo "[ordp] error: missing macOS libraries:$MISSING" >&2
			echo "[ordp] install Homebrew (https://brew.sh) and run: brew install$MISSING" >&2
			exit 1
		fi
	fi

	SSL_LIB="$(find_dylib_dir "libssl.dylib" "openssl@3")"
	if [ "$MODE" = "--server-static" ]; then
		if [ ! -e "$SSL_LIB/libssl.a" ] || [ ! -e "$SSL_LIB/libcrypto.a" ]; then
			echo "[ordp] error: missing static OpenSSL archives (libssl.a / libcrypto.a) in $SSL_LIB" >&2
			exit 1
		fi
		mkdir -p "$LIB_DIR/static"
		ln -sf "$SSL_LIB/libssl.a" "$LIB_DIR/static/libssl.a"
		ln -sf "$SSL_LIB/libcrypto.a" "$LIB_DIR/static/libcrypto.a"
		SERVER_LDFLAGS="-Wl,-dead_strip -L$LIB_DIR/static"
		return 0
	fi
	append_server_flag "-L$SSL_LIB"
	append_server_flag "-Wl,-rpath,$SSL_LIB"

	if [ "$MODE" != "--server-only" ]; then
		SDL3_LIB="$(find_dylib_dir "libSDL3.dylib" "sdl3")"
		FFMPEG_LIB="$(find_dylib_dir "libavcodec.dylib" "ffmpeg")"

		SEEN=""
		for dir in "$SDL3_LIB" "$SSL_LIB" "$FFMPEG_LIB"; do
			case " $SEEN " in
				*" $dir "*) continue ;;
			esac
			SEEN="$SEEN $dir"
			append_flag "-L$dir"
			append_flag "-Wl,-rpath,$dir"
		done

		if [ -f "$SCRIPT_DIR/Info.plist" ]; then
			append_flag "-Wl,-sectcreate,__TEXT,__info_plist,$SCRIPT_DIR/Info.plist"
		fi
		echo "[ordp] macOS ($ARCH) library paths configured: $SEEN"
	fi
}

setup_unix_so() {
	SEARCH_DIRS="$1"

	link_so() {
		link_name="$1"
		shift
		for dir in $SEARCH_DIRS; do
			[ -d "$dir" ] || continue
			for pat in "$@"; do
				for cand in "$dir"/$pat; do
					if [ -e "$cand" ]; then
						ln -sf "$cand" "$LIB_DIR/$link_name"
						return 0
					fi
				done
			done
		done
		return 1
	}

	if [ "$MODE" = "--server-static" ]; then
		STATIC_DIR="$LIB_DIR/static"
		mkdir -p "$STATIC_DIR"
		rm -f "$STATIC_DIR/libssl.a" "$STATIC_DIR/libcrypto.a"

		find_archive() {
			name="$1"
			for dir in $SEARCH_DIRS; do
				[ -d "$dir" ] || continue
				if [ -e "$dir/$name" ]; then
					printf '%s\n' "$dir/$name"
					return 0
				fi
			done
			return 1
		}

		MISSING=""
		SSL_A="$(find_archive "libssl.a" || true)"
		CRYPTO_A="$(find_archive "libcrypto.a" || true)"
		[ -n "$SSL_A" ] && ln -sf "$SSL_A" "$STATIC_DIR/libssl.a" || MISSING="$MISSING libssl.a"
		[ -n "$CRYPTO_A" ] && ln -sf "$CRYPTO_A" "$STATIC_DIR/libcrypto.a" || MISSING="$MISSING libcrypto.a"

		if [ -n "$MISSING" ]; then
			echo "[ordp] error: missing static OpenSSL archives:$MISSING" >&2
			if [ "$OS" = "FreeBSD" ]; then
				echo "[ordp] FreeBSD: pkg install openssl" >&2
			else
				echo "[ordp] Debian/Ubuntu: sudo apt-get install libssl-dev zlib1g-dev libzstd-dev" >&2
				echo "[ordp] Fedora:        sudo dnf install openssl-devel zlib-ng-compat-static libzstd-static" >&2
			fi
			exit 1
		fi

		STATIC_EXTRA=""
		if [ -n "$(find_archive "libz.a" || true)" ]; then
			STATIC_EXTRA="$STATIC_EXTRA -lz"
		fi
		if [ -n "$(find_archive "libzstd.a" || true)" ]; then
			STATIC_EXTRA="$STATIC_EXTRA -lzstd"
		fi

		append_server_flag "-Wl,--gc-sections"
		append_server_flag "-Wl,-s"
		append_server_flag "-L$STATIC_DIR"
		if [ -n "$STATIC_EXTRA" ]; then
			append_server_flag "-Wl,-Bstatic$STATIC_EXTRA"
			append_server_flag "-Wl,-Bdynamic"
		fi
		return 0
	fi

	MISSING=""
	link_so "libssl.so" "libssl.so" "libssl.so.3" "libssl.so.30" || MISSING="$MISSING libssl3"
	link_so "libcrypto.so" "libcrypto.so" "libcrypto.so.3" "libcrypto.so.30" || MISSING="$MISSING libcrypto3"

	if [ "$MODE" != "--server-only" ]; then
		link_so "libSDL3.so" "libSDL3.so" "libSDL3.so.0" "libSDL3.so.*" || MISSING="$MISSING libsdl3"
		link_so "libavcodec.so" "libavcodec.so" "libavcodec.so.61" "libavcodec.so.62" "libavcodec.so.60" "libavcodec.so.59" || MISSING="$MISSING libavcodec"
		link_so "libavutil.so" "libavutil.so" "libavutil.so.59" "libavutil.so.60" "libavutil.so.58" "libavutil.so.57" || MISSING="$MISSING libavutil"
	fi

	if [ -n "$MISSING" ]; then
		echo "[ordp] error: missing $OS shared libraries:$MISSING" >&2
		if [ "$OS" = "FreeBSD" ]; then
			echo "[ordp] FreeBSD: pkg install openssl sdl3 ffmpeg" >&2
		else
			echo "[ordp] Debian/Ubuntu: sudo apt-get install libsdl3-0 libssl3 libavcodec-extra libavutil59" >&2
			echo "[ordp] Fedora:        sudo dnf install SDL3 openssl-libs ffmpeg-free-libs" >&2
			echo "[ordp] Arch:          sudo pacman -S sdl3 openssl ffmpeg" >&2
		fi
		exit 1
	fi

	append_flag "-L$LIB_DIR"
	append_server_flag "-L$LIB_DIR"
}

case "$OS" in
	Darwin)
		setup_macos
		;;
	Linux)
		setup_unix_so "/usr/lib/${ARCH}-linux-gnu /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu /usr/lib64 /usr/lib"
		;;
	FreeBSD)
		setup_unix_so "/usr/local/lib /usr/lib"
		;;
	*)
		echo "[ordp] unsupported host OS: $OS" >&2
		exit 1
		;;
esac

if [ "$MODE" = "--server-static" ]; then
	printf '%s\n' "$SERVER_LDFLAGS" > "$LIB_DIR/server_static_ldflags"
	touch "$LIB_DIR/.server_static_ready"
else
	printf '%s\n' "$SERVER_LDFLAGS" > "$LIB_DIR/server_ldflags"
	touch "$LIB_DIR/.server_ready"
	if [ "$MODE" != "--server-only" ]; then
		printf '%s\n' "$LDFLAGS" > "$LIB_DIR/ldflags"
		touch "$LIB_DIR/.ready"
	fi
fi
