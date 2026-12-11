"""Quick SOCKS5 reachability/exit-IP check for a proxy URL (no deps).

Usage: py -3.13 tools/check_socks.py "socks5://user:pass@host:port"
"""
import socket
import ssl
import struct
import sys
from urllib.parse import urlparse


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("connection closed")
        buf += chunk
    return buf


def socks5_connect(host, port, user, pwd, dst_host, dst_port, timeout=12.0):
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    # greeting: version 5, methods: no-auth + user/pass
    s.sendall(b"\x05\x02\x00\x02")
    ver, method = recv_exact(s, 2)
    if ver != 5:
        raise OSError(f"bad socks version {ver}")
    if method == 2:
        u = user.encode()
        p = pwd.encode()
        s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        _, status = recv_exact(s, 2)
        if status != 0:
            raise OSError(f"socks auth failed ({status})")
    elif method != 0:
        raise OSError(f"no acceptable auth method (offered {method})")
    # CONNECT with domain name
    req = b"\x05\x01\x00\x03" + bytes([len(dst_host)]) + dst_host.encode() + struct.pack("!H", dst_port)
    s.sendall(req)
    ver, rep, _, atyp = recv_exact(s, 4)
    if rep != 0:
        raise OSError(f"socks connect failed (rep={rep})")
    if atyp == 1:
        recv_exact(s, 4)
    elif atyp == 3:
        ln = recv_exact(s, 1)[0]
        recv_exact(s, ln)
    elif atyp == 4:
        recv_exact(s, 16)
    recv_exact(s, 2)
    return s


def main():
    url = sys.argv[1] if len(sys.argv) > 1 else "socks5://19543657:qwe123456@64.81.39.190:18888"
    u = urlparse(url)
    print(f"proxy: {u.hostname}:{u.port} user={u.username}")
    try:
        raw = socks5_connect(u.hostname, u.port, u.username or "", u.password or "", "ipinfo.io", 443)
    except Exception as exc:  # noqa: BLE001
        print(f"CONNECT FAILED: {exc}")
        return 1
    print("SOCKS5 handshake: OK")
    try:
        ctx = ssl.create_default_context()
        tls = ctx.wrap_socket(raw, server_hostname="ipinfo.io")
        tls.sendall(b"GET /json HTTP/1.1\r\nHost: ipinfo.io\r\nUser-Agent: agpatch-check\r\nConnection: close\r\n\r\n")
        data = b""
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            data += chunk
        body = data.split(b"\r\n\r\n", 1)[-1]
        print("exit info:", body.decode("utf-8", "replace")[:600])
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"TLS/HTTP FAILED: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
