#!/usr/bin/env python3
"""
Zero-dependency HTTP static server + WebSocket-to-RDP TLS gateway for ordp-wasm.

Usage:
    python3 web/proxy.py [--host 127.0.0.1] [--port 8080]

Opens http://127.0.0.1:8080 and proxies /ws?host=<rdp_host>&port=3389&user=<user>
by performing X.224 Connection Request/Confirm + TLS upgrade, extracting the
server's SubjectPublicKeyInfo BIT STRING (for CredSSP pubKeyAuth) and cert
SHA-256 (for NTLM CBT), then relaying raw binary WebSocket frames <-> TLS.
"""

import argparse
import asyncio
import base64
import hashlib
import json
import mimetypes
import os
import ssl
import struct
import urllib.parse

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WEB_DIR = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------------------
# Minimal ASN.1 DER parser to extract SubjectPublicKeyInfo BIT STRING bytes
# (exact match for OpenSSL X509_get0_pubkey_bitstr used in CredSSP pubKeyAuth)
# ---------------------------------------------------------------------------

def _der_read_tlv(buf: bytes, pos: int):
    tag = buf[pos]
    pos += 1
    b = buf[pos]
    pos += 1
    if b & 0x80 == 0:
        length = b
    else:
        n = b & 0x7F
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    val = buf[pos:pos + length]
    return tag, val, pos + length


def extract_cert_pubkey_bitstr(cert_der: bytes) -> bytes:
    """Return the raw BIT STRING payload (excluding unused-bits byte) from X.509 SPKI."""
    _, cert_seq, _ = _der_read_tlv(cert_der, 0)
    _, tbs, _ = _der_read_tlv(cert_seq, 0)
    pos = 0
    # Optional [0] EXPLICIT version
    if tbs[pos] == 0xA0:
        _, _, pos = _der_read_tlv(tbs, pos)
    # serialNumber, signature, issuer, validity, subject (5 fields)
    for _ in range(5):
        _, _, pos = _der_read_tlv(tbs, pos)
    # subjectPublicKeyInfo SEQUENCE { algorithm, subjectPublicKey BIT STRING }
    _, spki, _ = _der_read_tlv(tbs, pos)
    spos = 0
    _, _, spos = _der_read_tlv(spki, spos)  # skip algorithm
    tag, bitstr, _ = _der_read_tlv(spki, spos)
    if tag != 0x03 or len(bitstr) < 2:
        raise ValueError("Invalid subjectPublicKey BIT STRING")
    return bitstr[1:]  # skip unused-bits leading byte


# ---------------------------------------------------------------------------
# Minimal RFC 6455 WebSocket framing over asyncio StreamReader / StreamWriter
# ---------------------------------------------------------------------------

async def ws_send_frame(writer: asyncio.StreamWriter, opcode: int, payload: bytes):
    n = len(payload)
    header = bytearray([0x80 | opcode])
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    writer.write(bytes(header) + payload)
    await writer.drain()


async def ws_recv_frame(reader: asyncio.StreamReader):
    hdr = await reader.readexactly(2)
    opcode = hdr[0] & 0x0F
    masked = (hdr[1] & 0x80) != 0
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    mask = await reader.readexactly(4) if masked else b""
    data = bytearray(await reader.readexactly(length))
    if masked:
        for i in range(length):
            data[i] ^= mask[i & 3]
    return opcode, bytes(data)


# ---------------------------------------------------------------------------
# RDP X.224 Connection Request / Confirm + TLS Upgrade
# ---------------------------------------------------------------------------

def build_x224_nego_req(username: str) -> bytes:
    cookie = f"Cookie: mstshash={username[:9]}\r\n".encode("ascii", errors="ignore") if username else b""
    # RDP_NEG_REQ: type=0x01, flags=0x00, len=8, requestedProtocols = HYBRID (2) | SSL (1) = 3
    neg_req = struct.pack("<BBHI", 0x01, 0x00, 8, 0x00000003)
    cr = bytes([0xE0, 0x00, 0x00, 0x00, 0x00, 0x00]) + cookie + neg_req
    x224 = bytes([len(cr)]) + cr
    total_len = 4 + len(x224)
    return struct.pack("!BBH", 0x03, 0x00, total_len) + x224


async def read_tpkt(reader: asyncio.StreamReader) -> bytes:
    hdr = await reader.readexactly(4)
    if hdr[0] != 0x03:
        raise ValueError(f"Expected TPKT version 3, got 0x{hdr[0]:02x}")
    total_len = struct.unpack("!H", hdr[2:4])[0]
    if total_len < 4:
        raise ValueError("Invalid TPKT length")
    return await reader.readexactly(total_len - 4)


async def handle_ws_rdp(ws_reader: asyncio.StreamReader, ws_writer: asyncio.StreamWriter, params: dict):
    host = params.get("host", [""])[0].strip()
    port = int(params.get("port", ["3389"])[0])
    user = params.get("user", [""])[0].strip()
    if not host:
        await ws_send_frame(ws_writer, 0x1, json.dumps({"type": "error", "message": "Missing host"}).encode())
        return

    rdp_writer = None
    try:
        print(f"[proxy] connecting TCP to {host}:{port} (user={user!r})...")
        rdp_reader, rdp_writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=10.0)

        # 1. X.224 Connection Request -> Connection Confirm
        rdp_writer.write(build_x224_nego_req(user))
        await rdp_writer.drain()
        cc = await asyncio.wait_for(read_tpkt(rdp_reader), timeout=10.0)
        if len(cc) < 7 or cc[1] != 0xD0:
            raise ValueError("Invalid X.224 Connection Confirm")
        selected_proto = 0
        if len(cc) >= 15 and cc[7] == 0x02:  # TYPE_RDP_NEG_RSP
            selected_proto = struct.unpack("<I", cc[11:15])[0]
        elif len(cc) >= 15 and cc[7] == 0x03:  # TYPE_RDP_NEG_FAILURE
            fail_code = struct.unpack("<I", cc[11:15])[0]
            raise ValueError(f"RDP server rejected negotiation (code=0x{fail_code:x})")

        # 2. Upgrade TCP socket to TLS
        pubkey_b64 = ""
        sha256_hex = ""
        if selected_proto & 0x03:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            await rdp_writer.start_tls(ctx, server_hostname=host)
            ssl_obj = rdp_writer.get_extra_info("ssl_object")
            cert_der = ssl_obj.getpeercert(binary_form=True)
            if cert_der:
                sha256_hex = hashlib.sha256(cert_der).hexdigest()
                pubkey_bytes = extract_cert_pubkey_bitstr(cert_der)
                pubkey_b64 = base64.b64encode(pubkey_bytes).decode("ascii")
            print(f"[proxy] TLS ready for {host}:{port} (proto=0x{selected_proto:x}, pubkey={len(pubkey_bytes)}B)")

        ready_msg = json.dumps({
            "type": "tls_ready",
            "protocol": selected_proto,
            "pubkey": pubkey_b64,
            "sha256": sha256_hex,
        }).encode("utf-8")
        await ws_send_frame(ws_writer, 0x1, ready_msg)

        # 3. Bidirectional binary relay: WebSocket <-> TLS RDP stream
        async def ws_to_rdp():
            while True:
                opcode, data = await ws_recv_frame(ws_reader)
                if opcode == 0x8:  # Close
                    break
                if opcode == 0x9:  # Ping -> Pong
                    await ws_send_frame(ws_writer, 0xA, data)
                elif opcode == 0x2 and data:  # Binary
                    rdp_writer.write(data)
                    await rdp_writer.drain()

        async def rdp_to_ws():
            while True:
                chunk = await rdp_reader.read(65536)
                if not chunk:
                    break
                await ws_send_frame(ws_writer, 0x2, chunk)

        t1 = asyncio.create_task(ws_to_rdp())
        t2 = asyncio.create_task(rdp_to_ws())
        done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for p in pending:
            p.cancel()
        for d in done:
            _ = d.exception() if not d.cancelled() else None

    except Exception as exc:
        print(f"[proxy] error for {host}:{port}: {exc}")
        try:
            await ws_send_frame(ws_writer, 0x1, json.dumps({"type": "error", "message": str(exc)}).encode())
        except Exception:
            pass
    finally:
        if rdp_writer is not None:
            try:
                rdp_writer.close()
                await rdp_writer.wait_closed()
            except Exception:
                pass
        try:
            await ws_send_frame(ws_writer, 0x8, b"")
        except Exception:
            pass


# ---------------------------------------------------------------------------
# HTTP Static File + WebSocket Upgrade Handler
# ---------------------------------------------------------------------------

async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        req_line = await asyncio.wait_for(reader.readline(), timeout=10.0)
        if not req_line:
            return
        parts = req_line.decode("latin1").strip().split(" ")
        if len(parts) < 2:
            return
        method, target = parts[0], parts[1]

        headers = {}
        while True:
            line = await reader.readline()
            if not line or line in (b"\r\n", b"\n"):
                break
            if b":" in line:
                k, v = line.decode("latin1").split(":", 1)
                headers[k.strip().lower()] = v.strip()

        parsed = urllib.parse.urlsplit(target)
        if parsed.path == "/ws" and headers.get("upgrade", "").lower() == "websocket":
            ws_key = headers.get("sec-websocket-key", "")
            accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            writer.write(resp.encode("ascii"))
            await writer.drain()
            params = urllib.parse.parse_qs(parsed.query)
            await handle_ws_rdp(reader, writer, params)
            return

        if method not in ("GET", "HEAD"):
            writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return

        rel = "index.html" if parsed.path in ("/", "") else parsed.path.lstrip("/")
        full = os.path.realpath(os.path.join(WEB_DIR, rel))
        if not full.startswith(os.path.realpath(WEB_DIR)) or not os.path.isfile(full):
            writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found")
            await writer.drain()
            return

        ctype = "application/wasm" if full.endswith(".wasm") else (mimetypes.guess_type(full)[0] or "application/octet-stream")
        with open(full, "rb") as f:
            body = f.read()
        hdr = (
            "HTTP/1.1 200 OK\r\n"
            f"Content-Type: {ctype}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(hdr if method == "HEAD" else hdr + body)
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def main():
    ap = argparse.ArgumentParser(description="ordp-wasm HTTP & WebSocket-to-RDP TLS proxy")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()

    srv = await asyncio.start_server(handle_client, args.host, args.port)
    print(f"[ordp-wasm] serving http://{args.host}:{args.port} (WebSocket proxy at /ws)")
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
