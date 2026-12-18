(() => {
  "use strict";

  const connectView = document.getElementById("connect-view");
  const sessionView = document.getElementById("session-view");
  const connectForm = document.getElementById("connect-form");
  const connectBtn  = document.getElementById("connect-btn");
  const errBox      = document.getElementById("err-box");
  const labelEl     = document.getElementById("session-label");
  const metaEl      = document.getElementById("session-meta");
  const btnMute     = document.getElementById("btn-mute");
  const btnFs       = document.getElementById("btn-fs");
  const btnDisc     = document.getElementById("btn-disc");
  const viewport    = document.getElementById("viewport");
  const canvas      = document.getElementById("rdp-canvas");
  const ctx         = canvas.getContext("2d", { alpha: false });

  let wasmExports = null;
  let wasmMem     = null;
  let ws          = null;
  let audioCtx    = null;
  let audioNextT  = 0;
  let audioMuted  = false;
  let rdpWidth    = 1280;
  let rdpHeight   = 720;
  let lastClipTxt = "";

  // Per-surface WebCodecs H.264 decoder state
  const decoders = new Map();
  let frameTsUs = 0;

  function showError(msg) {
    errBox.textContent = msg;
    errBox.style.display = "block";
    connectBtn.disabled = false;
    connectBtn.textContent = "Connect";
  }

  function hideError() {
    errBox.style.display = "none";
  }

  function readWasmBytes(ptr, len) {
    return new Uint8Array(wasmMem.buffer, ptr, len);
  }

  function readWasmStr(ptr, len) {
    if (!ptr || len <= 0) return "";
    return new TextDecoder().decode(new Uint8Array(wasmMem.buffer, ptr, len));
  }

  function allocWasmBytes(u8) {
    if (!u8 || u8.length === 0) return [0, 0];
    const ptr = wasmExports.ordp_wasm_alloc(u8.length);
    new Uint8Array(wasmMem.buffer, ptr, u8.length).set(u8);
    return [ptr, u8.length];
  }

  // -------------------------------------------------------------------------
  // Annex-B H.264 NALU Scanner + WebCodecs VideoDecoder
  // -------------------------------------------------------------------------

  function scanAnnexB(data) {
    let hasSps = false;
    let hasIdr = false;
    let codecStr = "avc1.640028"; // High Profile L4.0 default
    const len = data.length;
    for (let i = 0; i + 4 < len; i++) {
      let scLen = 0;
      if (data[i] === 0 && data[i + 1] === 0 && data[i + 2] === 1) {
        scLen = 3;
      } else if (data[i] === 0 && data[i + 1] === 0 && data[i + 2] === 0 && data[i + 3] === 1) {
        scLen = 4;
      }
      if (scLen === 0) continue;
      const naluStart = i + scLen;
      if (naluStart >= len) break;
      const naluType = data[naluStart] & 0x1F;
      if (naluType === 7 && naluStart + 3 < len) {
        hasSps = true;
        const p = data[naluStart + 1].toString(16).padStart(2, "0");
        const c = data[naluStart + 2].toString(16).padStart(2, "0");
        const l = data[naluStart + 3].toString(16).padStart(2, "0");
        codecStr = `avc1.${p}${c}${l}`;
      } else if (naluType === 5) {
        hasIdr = true;
      }
      i = naluStart;
    }
    return { hasSps, hasIdr, codecStr };
  }

  function closeAllDecoders() {
    for (const st of decoders.values()) {
      try { st.dec.close(); } catch (_) {}
    }
    decoders.clear();
  }

  function decodeH264Nalu(surfaceId, naluCopy, rx, ry, rw, rh) {
    if (typeof VideoDecoder === "undefined") {
      return;
    }
    const info = scanAnnexB(naluCopy);
    let st = decoders.get(surfaceId);

    if (!st || (info.hasSps && st.codec !== info.codecStr)) {
      if (st) {
        try { st.dec.close(); } catch (_) {}
      }
      const targetRect = { x: rx, y: ry, w: rw, h: rh };
      const dec = new VideoDecoder({
        output: (frame) => {
          const dw = targetRect.w > 0 ? targetRect.w : frame.displayWidth;
          const dh = targetRect.h > 0 ? targetRect.h : frame.displayHeight;
          ctx.drawImage(frame, targetRect.x, targetRect.y, dw, dh);
          frame.close();
        },
        error: (e) => {
          console.warn("[ordp-wasm] VideoDecoder error:", e);
        },
      });
      dec.configure({
        codec: info.codecStr,
        optimizeForLatency: true,
        hardwareAcceleration: "prefer-hardware",
      });
      st = { dec, codec: info.codecStr, gotKey: false, targetRect };
      decoders.set(surfaceId, st);
    }

    st.targetRect.x = rx;
    st.targetRect.y = ry;
    st.targetRect.w = rw;
    st.targetRect.h = rh;

    const isKey = info.hasIdr || info.hasSps;
    if (!st.gotKey && !isKey) {
      return; // Wait for first IDR keyframe
    }
    if (isKey) st.gotKey = true;

    if (st.dec.state === "configured") {
      frameTsUs += 16667;
      st.dec.decode(new EncodedVideoChunk({
        type: isKey ? "key" : "delta",
        timestamp: frameTsUs,
        data: naluCopy,
      }));
    }
  }

  // -------------------------------------------------------------------------
  // Web Audio API PCM Playback (RDPSND)
  // -------------------------------------------------------------------------

  function playPcm(rate, channels, bits, pcmBytes) {
    if (audioMuted || bits !== 16 || channels < 1 || channels > 2) return;
    if (!audioCtx) {
      const AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return;
      audioCtx = new AC({ sampleRate: rate });
      audioNextT = audioCtx.currentTime;
    }
    if (audioCtx.state === "suspended") {
      audioCtx.resume().catch(() => {});
    }
    const samplesPerCh = Math.floor(pcmBytes.length / (2 * channels));
    if (samplesPerCh <= 0) return;

    const buf = audioCtx.createBuffer(channels, samplesPerCh, rate);
    const view = new DataView(pcmBytes.buffer, pcmBytes.byteOffset, pcmBytes.byteLength);
    for (let ch = 0; ch < channels; ch++) {
      const out = buf.getChannelData(ch);
      for (let i = 0; i < samplesPerCh; i++) {
        out[i] = view.getInt16((i * channels + ch) * 2, true) / 32768.0;
      }
    }
    const src = audioCtx.createBufferSource();
    src.buffer = buf;
    src.connect(audioCtx.destination);
    const now = audioCtx.currentTime;
    if (audioNextT < now || audioNextT > now + 0.4) {
      audioNextT = now + 0.02;
    }
    src.start(audioNextT);
    audioNextT += buf.duration;
  }

  // -------------------------------------------------------------------------
  // Load Odin js_wasm32 Module
  // -------------------------------------------------------------------------

  async function ensureWasmLoaded() {
    if (wasmExports) return;
    const memInterface = new odin.WasmMemoryInterface();
    const ordpEnv = {
      js_send_bytes: (ptr, len) => {
        if (ws && ws.readyState === WebSocket.OPEN && len > 0) {
          ws.send(readWasmBytes(ptr, len).slice());
        }
      },
      js_on_status: (code, ptr, len) => {
        const msg = readWasmStr(ptr, len);
        metaEl.textContent = `${rdpWidth}x${rdpHeight} — ${msg}`;
        if (code === 1) {
          connectView.style.display = "none";
          sessionView.style.display = "flex";
          canvas.focus();
        } else if (code === 3 || code === 2) {
          if (sessionView.style.display !== "flex") {
            showError(msg || "Connection failed");
          }
        }
      },
      js_on_reset_gfx: (w, h) => {
        rdpWidth = w;
        rdpHeight = h;
        canvas.width = w;
        canvas.height = h;
        closeAllDecoders();
        metaEl.textContent = `${w}x${h} — Connected`;
      },
      js_on_h264_nalu: (surfaceId, isAux, ptr, len, rx, ry, rw, rh) => {
        if (isAux !== 0 || len <= 0) return;
        const copy = readWasmBytes(ptr, len).slice();
        decodeH264Nalu(surfaceId, copy, rx, ry, rw, rh);
      },
      js_on_rgba_rect: (x, y, w, h, ptr, len) => {
        if (w <= 0 || h <= 0 || len < w * h * 4) return;
        const clamped = new Uint8ClampedArray(readWasmBytes(ptr, w * h * 4).slice());
        ctx.putImageData(new ImageData(clamped, w, h), x, y);
      },
      js_on_audio_pcm: (rate, channels, bits, ptr, len) => {
        if (len <= 0) return;
        playPcm(rate, channels, bits, readWasmBytes(ptr, len).slice());
      },
      js_on_clip_text: (ptr, len) => {
        const txt = readWasmStr(ptr, len);
        if (txt) {
          lastClipTxt = txt;
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(txt).catch(() => {});
          }
        }
      },
      js_log: (ptr, len) => {
        console.log(readWasmStr(ptr, len));
      },
    };

    const imports = odin.setupDefaultImports(memInterface, null, memInterface.memory);
    imports.ordp_env = ordpEnv;

    const resp = await fetch("ordp.wasm");
    const { instance } = await WebAssembly.instantiateStreaming(resp, imports);
    wasmExports = instance.exports;
    wasmMem = wasmExports.memory;
    memInterface.setExports(wasmExports);
    memInterface.setMemory(wasmMem);
    if (wasmExports._start) wasmExports._start();
  }

  // -------------------------------------------------------------------------
  // Connection Lifecycle
  // -------------------------------------------------------------------------

  function disconnect() {
    if (ws) {
      try { ws.close(); } catch (_) {}
      ws = null;
    }
    if (wasmExports) {
      wasmExports.ordp_session_destroy();
    }
    closeAllDecoders();
    sessionView.style.display = "none";
    connectView.style.display = "flex";
    connectBtn.disabled = false;
    connectBtn.textContent = "Connect";
  }

  connectForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    hideError();
    const host   = document.getElementById("host").value.trim();
    const port   = parseInt(document.getElementById("port").value, 10) || 3389;
    const user   = document.getElementById("user").value.trim();
    const pass   = document.getElementById("pass").value;
    const domain = document.getElementById("domain").value.trim();
    if (!host || !user) return;

    connectBtn.disabled = true;
    connectBtn.textContent = "Connecting...";
    try {
      await ensureWasmLoaded();
    } catch (e) {
      showError("Failed to load ordp.wasm: " + e.message);
      return;
    }

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const initW = Math.min(Math.max(Math.round(window.innerWidth * dpr) & ~3, 640), 3840);
    const initH = Math.min(Math.max(Math.round((window.innerHeight - 36) * dpr) & ~3, 400), 2160);
    const scalePct = Math.round(dpr * 100);
    labelEl.textContent = `${host}:${port}`;

    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${location.host}/ws?host=${encodeURIComponent(host)}&port=${port}&user=${encodeURIComponent(user)}`;
    ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";

    ws.onmessage = (msgEv) => {
      if (typeof msgEv.data === "string") {
        const ctrl = JSON.parse(msgEv.data);
        if (ctrl.type === "error") {
          showError(ctrl.message || "Proxy error");
          disconnect();
          return;
        }
        if (ctrl.type === "tls_ready") {
          const enc = new TextEncoder();
          const pubBytes = ctrl.pubkey ? Uint8Array.from(atob(ctrl.pubkey), c => c.charCodeAt(0)) : new Uint8Array(0);
          const shaBytes = new Uint8Array(32);
          if (ctrl.sha256 && ctrl.sha256.length === 64) {
            for (let i = 0; i < 32; i++) {
              shaBytes[i] = parseInt(ctrl.sha256.slice(i * 2, i * 2 + 2), 16);
            }
          }
          const [uPtr, uLen] = allocWasmBytes(enc.encode(user));
          const [pPtr, pLen] = allocWasmBytes(enc.encode(pass));
          const [dPtr, dLen] = allocWasmBytes(enc.encode(domain));
          const [kPtr, kLen] = allocWasmBytes(pubBytes);
          const [sPtr, sLen] = allocWasmBytes(shaBytes);
          wasmExports.ordp_session_start(
            uPtr, uLen, pPtr, pLen, dPtr, dLen,
            initW, initH, scalePct, ctrl.protocol >>> 0,
            kPtr, kLen, sPtr, sLen
          );
          if (uPtr) wasmExports.ordp_wasm_free(uPtr);
          if (pPtr) wasmExports.ordp_wasm_free(pPtr);
          if (dPtr) wasmExports.ordp_wasm_free(dPtr);
          if (kPtr) wasmExports.ordp_wasm_free(kPtr);
          if (sPtr) wasmExports.ordp_wasm_free(sPtr);
        }
      } else if (msgEv.data instanceof ArrayBuffer) {
        const u8 = new Uint8Array(msgEv.data);
        const [ptr, len] = allocWasmBytes(u8);
        if (ptr) {
          wasmExports.ordp_on_recv(ptr, len);
          wasmExports.ordp_wasm_free(ptr);
        }
      }
    };

    ws.onerror = () => {
      if (sessionView.style.display !== "flex") {
        showError("WebSocket connection failed");
      }
    };
    ws.onclose = () => {
      if (sessionView.style.display === "flex") {
        metaEl.textContent = `${rdpWidth}x${rdpHeight} — Disconnected`;
      }
    };
  });

  btnDisc.addEventListener("click", disconnect);
  btnMute.addEventListener("click", () => {
    audioMuted = !audioMuted;
    btnMute.textContent = audioMuted ? "Audio: MUTED" : "Audio: ON";
    btnMute.classList.toggle("active", audioMuted);
  });
  btnFs.addEventListener("click", () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(() => {});
    } else {
      document.exitFullscreen().catch(() => {});
    }
  });

  // -------------------------------------------------------------------------
  // Mouse, Wheel, Keyboard (DOM KeyboardEvent.code -> PS/2 Scancodes) & Resize
  // -------------------------------------------------------------------------

  function mapCoords(ev) {
    const rect = canvas.getBoundingClientRect();
    const x = Math.round(((ev.clientX - rect.left) / Math.max(rect.width, 1)) * canvas.width);
    const y = Math.round(((ev.clientY - rect.top) / Math.max(rect.height, 1)) * canvas.height);
    return [Math.max(0, Math.min(canvas.width - 1, x)), Math.max(0, Math.min(canvas.height - 1, y))];
  }

  canvas.addEventListener("contextmenu", (e) => e.preventDefault());
  canvas.addEventListener("pointermove", (e) => {
    if (!wasmExports) return;
    const [x, y] = mapCoords(e);
    wasmExports.ordp_send_mouse(0x0800, x, y); // PTRFLAGS_MOVE
  });
  canvas.addEventListener("pointerdown", (e) => {
    if (!wasmExports) return;
    canvas.focus();
    const [x, y] = mapCoords(e);
    const btnFlag = e.button === 0 ? 0x1000 : (e.button === 2 ? 0x2000 : (e.button === 1 ? 0x4000 : 0));
    if (btnFlag) wasmExports.ordp_send_mouse(0x8000 | btnFlag, x, y);
  });
  canvas.addEventListener("pointerup", (e) => {
    if (!wasmExports) return;
    const [x, y] = mapCoords(e);
    const btnFlag = e.button === 0 ? 0x1000 : (e.button === 2 ? 0x2000 : (e.button === 1 ? 0x4000 : 0));
    if (btnFlag) wasmExports.ordp_send_mouse(btnFlag, x, y);
  });
  canvas.addEventListener("wheel", (e) => {
    if (!wasmExports) return;
    e.preventDefault();
    const [x, y] = mapCoords(e);
    const delta = e.deltaY < 0 ? 0x0078 : (0x0100 | (0x00FF & (-0x0078)));
    wasmExports.ordp_send_mouse(0x0200 | delta, x, y);
  }, { passive: false });

  // DOM KeyboardEvent.code -> [scancode, extended]
  const SCANCODES = {
    Escape: [0x01, 0], Digit1: [0x02, 0], Digit2: [0x03, 0], Digit3: [0x04, 0], Digit4: [0x05, 0],
    Digit5: [0x06, 0], Digit6: [0x07, 0], Digit7: [0x08, 0], Digit8: [0x09, 0], Digit9: [0x0A, 0],
    Digit0: [0x0B, 0], Minus: [0x0C, 0], Equal: [0x0D, 0], Backspace: [0x0E, 0], Tab: [0x0F, 0],
    KeyQ: [0x10, 0], KeyW: [0x11, 0], KeyE: [0x12, 0], KeyR: [0x13, 0], KeyT: [0x14, 0],
    KeyY: [0x15, 0], KeyU: [0x16, 0], KeyI: [0x17, 0], KeyO: [0x18, 0], KeyP: [0x19, 0],
    BracketLeft: [0x1A, 0], BracketRight: [0x1B, 0], Enter: [0x1C, 0], ControlLeft: [0x1D, 0],
    KeyA: [0x1E, 0], KeyS: [0x1F, 0], KeyD: [0x20, 0], KeyF: [0x21, 0], KeyG: [0x22, 0],
    KeyH: [0x23, 0], KeyJ: [0x24, 0], KeyK: [0x25, 0], KeyL: [0x26, 0], Semicolon: [0x27, 0],
    Quote: [0x28, 0], Backquote: [0x29, 0], ShiftLeft: [0x2A, 0], Backslash: [0x2B, 0],
    KeyZ: [0x2C, 0], KeyX: [0x2D, 0], KeyC: [0x2E, 0], KeyV: [0x2F, 0], KeyB: [0x30, 0],
    KeyN: [0x31, 0], KeyM: [0x32, 0], Comma: [0x33, 0], Period: [0x34, 0], Slash: [0x35, 0],
    ShiftRight: [0x36, 0], AltLeft: [0x38, 0], Space: [0x39, 0], CapsLock: [0x3A, 0],
    F1: [0x3B, 0], F2: [0x3C, 0], F3: [0x3D, 0], F4: [0x3E, 0], F5: [0x3F, 0], F6: [0x40, 0],
    F7: [0x41, 0], F8: [0x42, 0], F9: [0x43, 0], F10: [0x44, 0], F11: [0x57, 0], F12: [0x58, 0],
    ControlRight: [0x1D, 1], AltRight: [0x38, 1], Home: [0x47, 1], ArrowUp: [0x48, 1],
    PageUp: [0x49, 1], ArrowLeft: [0x4B, 1], ArrowRight: [0x4D, 1], End: [0x4F, 1],
    ArrowDown: [0x50, 1], PageDown: [0x51, 1], Insert: [0x52, 1], Delete: [0x53, 1],
    MetaLeft: [0x5B, 1], MetaRight: [0x5C, 1], NumpadEnter: [0x1C, 1],
  };

  function pushClipboardTextToRdp(txt) {
    if (!wasmExports || !txt || txt === lastClipTxt) return false;
    lastClipTxt = txt;
    const [ptr, len] = allocWasmBytes(new TextEncoder().encode(txt));
    if (ptr) {
      wasmExports.ordp_set_clipboard_text(ptr, len);
      wasmExports.ordp_wasm_free(ptr);
      return true;
    }
    return false;
  }

  async function syncClipboardFromBrowser() {
    if (!wasmExports || sessionView.style.display !== "flex") return false;
    if (!navigator.clipboard || !navigator.clipboard.readText) return false;
    try {
      const txt = await navigator.clipboard.readText();
      return pushClipboardTextToRdp(txt);
    } catch (_) {
      return false;
    }
  }

  window.addEventListener("focus", () => {
    syncClipboardFromBrowser();
  });

  function handleKey(e, pressed) {
    if (!wasmExports || sessionView.style.display !== "flex") return;
    const sc = SCANCODES[e.code];
    if (!sc) return;
    e.preventDefault();
    if (pressed && e.code === "KeyV" && e.ctrlKey && !e.altKey) {
      syncClipboardFromBrowser().then((changed) => {
        if (changed) {
          setTimeout(() => wasmExports && wasmExports.ordp_send_key(sc[0], sc[1], 1), 40);
        } else if (wasmExports) {
          wasmExports.ordp_send_key(sc[0], sc[1], 1);
        }
      });
      return;
    }
    wasmExports.ordp_send_key(sc[0], sc[1], pressed ? 1 : 0);
  }
  window.addEventListener("keydown", (e) => handleKey(e, true));
  window.addEventListener("keyup", (e) => handleKey(e, false));

  let resizeTimer = null;
  new ResizeObserver(() => {
    if (!wasmExports || sessionView.style.display !== "flex") return;
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.min(Math.max(Math.round(viewport.clientWidth * dpr) & ~3, 320), 3840);
      const h = Math.min(Math.max(Math.round(viewport.clientHeight * dpr) & ~3, 200), 2160);
      wasmExports.ordp_send_resize(w, h, Math.round(dpr * 100));
    }, 300);
  }).observe(viewport);
})();
