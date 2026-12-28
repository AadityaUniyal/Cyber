"""Network sinkhole for the dynamic sandbox (docs/adr/0004, threat model T2).

The sandbox container's only network peer. It answers every DNS lookup with its own
address, accepts TCP on common ports (TLS on 443 and 8443, with a self-signed
certificate), reads what the package sends and logs it as JSON lines on stdout:

    {"kind": "dns", "name": "collector.invalid"}
    {"kind": "tcp", "port": 443, "tls": true, "data": "<base64, at most 64 KiB>"}

Nothing is ever forwarded anywhere. Standard library only: the image copies this one file.
Run:  python sinkhole.py [--ip 10.99.0.2] --cert cert.pem --key key.pem
"""

import argparse
import base64
import json
import socket
import socketserver
import ssl
import struct
import sys
import threading
from collections.abc import Callable
from typing import Any

MAX_CAPTURE = 64 * 1024
READ_TIMEOUT = 3.0
TCP_PORTS = (80, 443, 8080, 8443)
TLS_PORTS = frozenset({443, 8443})
_LOCK = threading.Lock()

QTYPE_A = 1
_FLAG_RESPONSE = 0x8000
_FLAG_RD = 0x0100
_FLAG_RA = 0x0080
_RCODE_FORMERR = 1


def emit(event: dict[str, Any]) -> None:
    with _LOCK:
        sys.stdout.write(json.dumps(event, sort_keys=True) + "\n")
        sys.stdout.flush()


# ----------------------------------------------------------------------------- DNS
def parse_query(packet: bytes) -> tuple[int, str, int, int, bytes]:
    """Return (id, name, qtype, flags, question bytes). Raises ValueError if malformed."""
    if len(packet) < 12:
        raise ValueError("short packet")
    query_id, flags, qdcount = struct.unpack("!HHH", packet[:6])
    if qdcount < 1:
        raise ValueError("no question")
    labels, pos = [], 12
    while True:
        if pos >= len(packet):
            raise ValueError("truncated name")
        length = packet[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0:  # compression pointers never appear in a question we accept
            raise ValueError("compressed name")
        label = packet[pos + 1 : pos + 1 + length]
        if len(label) != length:
            raise ValueError("truncated label")
        labels.append(label.decode("ascii", "replace"))
        pos += 1 + length
    if pos + 4 > len(packet):
        raise ValueError("truncated question")
    qtype = struct.unpack("!H", packet[pos : pos + 2])[0]
    return query_id, ".".join(labels), qtype, flags, packet[12 : pos + 4]


def build_response(packet: bytes, answer_ip: str) -> tuple[bytes, str | None]:
    """Answer A queries with ``answer_ip``; other types get an empty answer."""
    try:
        query_id, name, qtype, flags, question = parse_query(packet)
    except ValueError:
        if len(packet) < 2:
            return b"", None
        header = struct.pack("!HHHHHH", struct.unpack("!H", packet[:2])[0],
                             _FLAG_RESPONSE | _RCODE_FORMERR, 0, 0, 0, 0)  # fmt: skip
        return header, None
    answers = b""
    if qtype == QTYPE_A:
        # Name pointer to offset 12, type A, class IN, TTL 60, 4-byte address.
        answers = struct.pack("!HHHIH", 0xC00C, QTYPE_A, 1, 60, 4) + socket.inet_aton(answer_ip)
    out_flags = _FLAG_RESPONSE | _FLAG_RA | (flags & _FLAG_RD)
    header = struct.pack("!HHHHHH", query_id, out_flags, 1, 1 if answers else 0, 0, 0)
    return header + question + answers, name


class _DnsHandler(socketserver.BaseRequestHandler):
    answer_ip = "127.0.0.1"

    def handle(self) -> None:
        packet, sock = self.request
        response, name = build_response(packet, self.answer_ip)
        if name is not None:
            emit({"kind": "dns", "name": name.lower()})
        if response:
            sock.sendto(response, self.client_address)


# ----------------------------------------------------------------------------- TCP
_HTTP_METHODS = frozenset({b"GET", b"POST", b"PUT", b"HEAD", b"PATCH", b"DELETE", b"OPTIONS"})


def is_http(data: bytes) -> bool:
    return data[:16].split(b" ", 1)[0] in _HTTP_METHODS


def http_complete(data: bytes) -> bool:
    """True once a whole HTTP request has arrived, so the client gets its reply at once."""
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        return False
    headers = {
        k.strip().lower(): v.strip()
        for k, _, v in (line.partition(b":") for line in head.split(b"\r\n")[1:])
    }
    if b"chunked" in headers.get(b"transfer-encoding", b"").lower():
        return body.endswith(b"0\r\n\r\n")
    length = headers.get(b"content-length", b"0")
    return len(body) >= int(length) if length.isdigit() else True


def capture(read: Callable[[int], bytes]) -> bytes:
    """Read what the client sends: until it closes, stops, completes a request or hits the cap."""
    data = b""
    while len(data) < MAX_CAPTURE:
        try:
            chunk = read(min(16384, MAX_CAPTURE - len(data)))
        except (TimeoutError, OSError):
            break
        if not chunk:
            break
        data += chunk
        if is_http(data) and http_complete(data):
            break
    return data


def reply_for(data: bytes) -> bytes:
    if is_http(data):
        return b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    return b""


def make_tcp_handler(
    port: int, tls: ssl.SSLContext | None
) -> type[socketserver.BaseRequestHandler]:
    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            conn: socket.socket = self.request
            conn.settimeout(READ_TIMEOUT)
            if tls is not None:
                try:
                    conn = tls.wrap_socket(conn, server_side=True)
                except (ssl.SSLError, OSError) as exc:
                    emit({"kind": "tcp", "port": port, "tls": True, "data": "",
                          "error": exc.__class__.__name__})  # fmt: skip
                    return
            data = capture(conn.recv)
            emit({"kind": "tcp", "port": port, "tls": tls is not None,
                  "data": base64.b64encode(data).decode()})  # fmt: skip
            try:
                if reply := reply_for(data):
                    conn.sendall(reply)
            except OSError:
                pass

    return Handler


class _ThreadingTCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _ThreadingUDP(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(ip: str, cert: str | None, key: str | None, bind: str = "0.0.0.0") -> None:  # noqa: S104 - inside the sandbox network only
    tls = None
    if cert and key:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
    _DnsHandler.answer_ip = ip
    servers: list[socketserver.BaseServer] = [_ThreadingUDP((bind, 53), _DnsHandler)]
    for port in TCP_PORTS:
        servers.append(
            _ThreadingTCP((bind, port), make_tcp_handler(port, tls if port in TLS_PORTS else None))
        )
    for server in servers[1:]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    emit({"kind": "ready", "ip": ip})
    servers[0].serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description="PackSentinel sandbox sinkhole")
    parser.add_argument(
        "--ip", default="auto", help="address to answer DNS lookups with; auto = this container's"
    )
    parser.add_argument("--cert")
    parser.add_argument("--key")
    args = parser.parse_args()
    ip = socket.gethostbyname(socket.gethostname()) if args.ip == "auto" else args.ip
    serve(ip, args.cert, args.key)


if __name__ == "__main__":
    main()
