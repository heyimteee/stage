#!/usr/bin/env python3
"""lab-connect: minimal RFB client for the Glance Lab background session.

Logs in to macOS Screen Sharing as the dedicated stage account with Apple Remote Desktop
authentication (security type 30: Diffie-Hellman, MD5 of the shared secret as an AES-128 key,
AES-128-ECB over 64-byte username + 64-byte password blocks). Logging in as a user who is not at
the console creates (or reattaches to) that user's background session. Optionally grabs one full
framebuffer as PNG and holds the connection for a while.

Never connects as the console user. The password is read from a private file and is never
printed or passed on a command line.

Usage: lab-connect.py --host H [--port 5900] [--hold SECONDS] [--png OUT.png] [--do ACTION]...
"""
import numpy as np
import argparse, hashlib, os, secrets, socket, struct, subprocess, sys, time, zlib

SECRET = os.path.expanduser("~/.local/share/glance-lab/stage-account.secret")
USERFILE = os.path.expanduser("~/.local/share/glance-lab/stage-account.user")
CONSOLE_USER = os.environ.get("STAGE_CONSOLE_USER", "consoleuser")


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"connection closed after {len(buf)}/{n} bytes")
        buf += chunk
    return buf


def aes128_ecb(key, data):
    out = subprocess.run(
        ["openssl", "enc", "-aes-128-ecb", "-nopad", "-K", key.hex()],
        input=data, capture_output=True, check=True,
    ).stdout
    assert len(out) == len(data)
    return out


def ard_auth(s, user, password):
    gen, keylen = struct.unpack(">HH", recv_exact(s, 4))
    prime = int.from_bytes(recv_exact(s, keylen), "big")
    server_pub = int.from_bytes(recv_exact(s, keylen), "big")
    priv = secrets.randbits(keylen * 8) % (prime - 2) + 1
    client_pub = pow(gen, priv, prime)
    shared = pow(server_pub, priv, prime).to_bytes(keylen, "big")
    key = hashlib.md5(shared).digest()
    creds = bytearray(secrets.token_bytes(128))
    u, p = user.encode() + b"\0", password.encode() + b"\0"
    if len(u) > 64 or len(p) > 64:
        raise ValueError("username/password too long for ARD auth")
    creds[0:len(u)] = u
    creds[64:64 + len(p)] = p
    s.sendall(aes128_ecb(key, bytes(creds)) + client_pub.to_bytes(keylen, "big"))
    return keylen


def png_write(path, w, h, rgb_rows):
    raw = b"".join(b"\0" + row for row in rgb_rows)
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=5900)
    ap.add_argument("--hold", type=float, default=5.0)
    ap.add_argument("--png")
    ap.add_argument("--do", action="append", default=[],
                    help="shot PATH [SCALE] | click X Y | key NAME | type TEXT | typesecret | combo MOD+KEY | stream S | sleep S")
    a = ap.parse_args()

    user = open(USERFILE).read().strip()
    if user == CONSOLE_USER:
        sys.exit("refusing: lab-connect never logs in as the console user")
    password = open(SECRET).read()

    s = socket.create_connection((a.host, a.port), timeout=20)
    version = recv_exact(s, 12)
    print("server version:", version.decode().strip())
    s.sendall(version)  # Apple servers speak RFB 003.889
    n = recv_exact(s, 1)[0]
    if n == 0:
        reason_len = struct.unpack(">I", recv_exact(s, 4))[0]
        sys.exit("server refused: " + recv_exact(s, reason_len).decode(errors="replace"))
    types = list(recv_exact(s, n))
    print("security types:", types)
    if 30 not in types:
        sys.exit("ARD auth (30) not offered")
    s.sendall(bytes([30]))
    keylen = ard_auth(s, user, password)
    result = struct.unpack(">I", recv_exact(s, 4))[0]
    if result != 0:
        try:
            rl = struct.unpack(">I", recv_exact(s, 4))[0]
            reason = recv_exact(s, rl).decode(errors="replace")
        except Exception:
            reason = ""
        sys.exit(f"authentication failed (result {result}) {reason}")
    print(f"authenticated as {user} (ARD, {keylen * 8}-bit DH)")

    s.sendall(b"\x01")  # ClientInit: shared
    w, h = struct.unpack(">HH", recv_exact(s, 4))
    pf = recv_exact(s, 16)
    bpp, depth, big, truecolor, rmax, gmax, bmax, rsh, gsh, bsh = struct.unpack(">BBBBHHHBBB", pf[:13])
    name = recv_exact(s, struct.unpack(">I", recv_exact(s, 4))[0]).decode(errors="replace")
    print(f"session framebuffer {w}x{h} bpp={bpp} depth={depth} name={name!r}")

    # Ask for a fixed little-endian BGRX pixel format so frames decode with byte slicing.
    s.sendall(struct.pack(">Bxxx", 0) + struct.pack(">BBBBHHHBBBxxx", 32, 24, 0, 1, 255, 255, 255, 16, 8, 0))
    s.sendall(struct.pack(">BxH", 2, 1) + struct.pack(">i", 0))  # SetEncodings: Raw only
    fb = np.zeros((h, w, 3), dtype=np.uint8)
    state = {"x": w // 2, "y": h // 2}

    def capture(path, scale):
        s.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, w, h))
        got, deadline = 0, time.time() + 60
        s.settimeout(60)
        while got < w * h and time.time() < deadline:
            mtype = recv_exact(s, 1)[0]
            if mtype == 2:      # bell
                continue
            if mtype == 3:      # server cut text
                recv_exact(s, 3); recv_exact(s, struct.unpack(">I", recv_exact(s, 4))[0]); continue
            if mtype != 0:
                raise RuntimeError(f"unexpected server message {mtype}")
            _, nrects = struct.unpack(">BH", recv_exact(s, 3))
            for _ in range(nrects):
                x, y, rw, rh, enc = struct.unpack(">HHHHi", recv_exact(s, 12))
                if enc != 0:
                    raise RuntimeError(f"non-raw encoding {enc}")
                px = np.frombuffer(recv_exact(s, rw * rh * 4), dtype=np.uint8).reshape(rh, rw, 4)
                fb[y:y + rh, x:x + rw] = px[:, :, 2::-1]
                got += rw * rh
        small = fb[::scale, ::scale]
        png_write(path, small.shape[1], small.shape[0], [r.tobytes() for r in small])
        print(f"shot {path} ({small.shape[1]}x{small.shape[0]}, 1 px = {scale} fb px)")

    def pointer(x, y, buttons):
        s.sendall(struct.pack(">BBHH", 5, buttons, x, y))

    def key(sym):
        s.sendall(struct.pack(">BBxxI", 4, 1, sym)); time.sleep(0.03)
        s.sendall(struct.pack(">BBxxI", 4, 0, sym)); time.sleep(0.03)

    KEYS = {"Return": 0xFF0D, "Tab": 0xFF09, "Escape": 0xFF1B, "Space": 0x20, "BackSpace": 0xFF08,
            "Left": 0xFF51, "Up": 0xFF52, "Right": 0xFF53, "Down": 0xFF54,
            "Shift": 0xFFE1, "Control": 0xFFE3, "Option": 0xFFE9, "Command": 0xFFEB, "Meta": 0xFFE7}
    SHIFTED = set('ABCDEFGHIJKLMNOPQRSTUVWXYZ~!@#$%^&*()_+{}|:"<>?')

    def typechar(ch):
        if ch in SHIFTED:
            s.sendall(struct.pack(">BBxxI", 4, 1, KEYS["Shift"])); time.sleep(0.02)
            key(ord(ch))
            s.sendall(struct.pack(">BBxxI", 4, 0, KEYS["Shift"])); time.sleep(0.02)
        else:
            key(ord(ch))
    for act in a.do:
        op, _, arg = act.partition(" ")
        if op == "shot":
            path, _, sc = arg.partition(" ")
            capture(path, int(sc or 6))
        elif op == "click":     # framebuffer coordinates
            x, y = map(int, arg.split())
            pointer(x, y, 0); time.sleep(0.15); pointer(x, y, 1); time.sleep(0.08); pointer(x, y, 0)
        elif op == "key":
            key(KEYS[arg])
        elif op == "type":      # literal ASCII text; keysym == code point
            for ch in arg:
                typechar(ch)
        elif op == "typesecret":  # the stage password, never echoed
            for ch in password:
                typechar(ch)
        elif op == "combo":     # e.g. "combo Command+space": hold modifiers, tap last key
            parts = arg.split("+")
            mods = [KEYS[m] for m in parts[:-1]]
            last = parts[-1]
            sym = KEYS.get(last) or KEYS.get(last.capitalize()) or ord(last)
            for m in mods:
                s.sendall(struct.pack(">BBxxI", 4, 1, m)); time.sleep(0.03)
            key(sym)
            for m in reversed(mods):
                s.sendall(struct.pack(">BBxxI", 4, 0, m)); time.sleep(0.03)
        elif op == "stream":    # act like a live viewer: keep requesting incremental updates, discard pixels
            end = time.time() + float(arg)
            frames = rects = 0
            s.settimeout(5)
            s.sendall(struct.pack(">BBHHHH", 3, 1, 0, 0, w, h))
            while time.time() < end:
                mtype = recv_exact(s, 1)[0]
                if mtype == 2:
                    continue
                if mtype == 3:
                    recv_exact(s, 3); recv_exact(s, struct.unpack(">I", recv_exact(s, 4))[0]); continue
                if mtype != 0:
                    raise RuntimeError(f"unexpected server message {mtype}")
                _, n = struct.unpack(">BH", recv_exact(s, 3))
                for _ in range(n):
                    x, y, rw, rh, enc = struct.unpack(">HHHHi", recv_exact(s, 12))
                    recv_exact(s, rw * rh * 4)
                    rects += 1
                frames += 1
                s.sendall(struct.pack(">BBHHHH", 3, 1, 0, 0, w, h))
            print(f"stream: {frames} updates, {rects} rects in {arg}s")
        elif op == "move":      # pointer move without clicking (framebuffer coordinates)
            x, y = map(int, arg.split())
            pointer(x, y, 0)
        elif op == "sleep":
            time.sleep(float(arg))
        else:
            raise SystemExit(f"unknown action {act!r}")
        print("done:", act if op != "typesecret" else "typesecret")
    if a.png:
        capture(a.png, 1)

    time.sleep(a.hold)
    s.close()
    print("disconnected (background session persists)")


if __name__ == "__main__":
    main()
