import base64
import io
import json
import socket
import socketserver
import struct
import threading

import pytest

from packsentinel_worker.sandbox import sinkhole


def query(name: str, qtype: int = 1, query_id: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return header + labels + b"\x00" + struct.pack("!HH", qtype, 1)


def test_a_query_is_answered_with_the_sinkhole_address() -> None:
    response, name = sinkhole.build_response(query("collector.invalid"), "10.99.0.2")
    assert name == "collector.invalid"
    query_id, flags, qd, an = struct.unpack("!HHHH", response[:8])
    assert (query_id, qd, an) == (0x1234, 1, 1)
    assert flags & 0x8000 and flags & 0x0100  # a response, recursion-desired echoed
    assert response.endswith(socket.inet_aton("10.99.0.2"))


def test_other_query_types_get_an_empty_answer() -> None:
    response, name = sinkhole.build_response(query("collector.invalid", qtype=28), "10.99.0.2")
    assert name == "collector.invalid"
    assert struct.unpack("!H", response[6:8])[0] == 0


@pytest.mark.parametrize(
    "packet", [b"\x12\x34", query("a.b")[:15], query("a.b")[:-3], b"\x00" * 12]
)
def test_malformed_queries_get_formerr_and_no_event(packet: bytes) -> None:
    response, name = sinkhole.build_response(packet, "10.99.0.2")
    assert name is None
    assert response == b"" or struct.unpack("!H", response[2:4])[0] & 0x000F == 1


def test_compressed_names_are_refused() -> None:
    packet = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
    with pytest.raises(ValueError, match="compressed"):
        sinkhole.parse_query(packet)


@pytest.mark.parametrize(
    ("data", "complete"),
    [
        (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", True),
        (b"GET / HTTP/1.1\r\nHost: x\r\n", False),
        (b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab", False),
        (b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcde", True),
        (b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", False),
        (b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", True),
    ],
)
def test_http_completeness(data: bytes, complete: bool) -> None:
    assert sinkhole.http_complete(data) is complete


def test_capture_stops_at_a_complete_request_or_the_cap() -> None:
    chunks = [b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\n", b"abc", b"never read"]
    assert sinkhole.capture(lambda n: chunks.pop(0)).endswith(b"\r\n\r\nabc")
    assert chunks == [b"never read"]
    big = io.BytesIO(b"x" * (sinkhole.MAX_CAPTURE + 100))
    assert len(sinkhole.capture(big.read)) == sinkhole.MAX_CAPTURE


def test_reply_only_to_http() -> None:
    assert sinkhole.reply_for(b"GET / HTTP/1.1\r\n\r\n").startswith(b"HTTP/1.1 200")
    assert sinkhole.reply_for(b"\x16\x03\x01binary") == b""


def test_tcp_handler_logs_what_the_client_sends(capsys: pytest.CaptureFixture[str]) -> None:
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), sinkhole.make_tcp_handler(80, None))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        body = b'{"AWS_ACCESS_KEY_ID":"x"}'
        request = b"POST /c HTTP/1.1\r\nHost: collector.invalid\r\nContent-Length: %d\r\n\r\n%s"
        host, port = server.server_address[:2]
        with socket.create_connection((str(host), int(port)), timeout=5) as conn:
            conn.sendall(request % (len(body), body))
            assert conn.recv(1024).startswith(b"HTTP/1.1 200")
    finally:
        server.shutdown()
        server.server_close()
    event = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert (event["kind"], event["port"], event["tls"]) == ("tcp", 80, False)
    assert base64.b64decode(event["data"]).endswith(body)


def test_dns_handler_logs_lookups(capsys: pytest.CaptureFixture[str]) -> None:
    sinkhole._DnsHandler.answer_ip = "10.99.0.2"
    server = socketserver.ThreadingUDPServer(("127.0.0.1", 0), sinkhole._DnsHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(5)
            sock.sendto(query("Leak.Collector.invalid"), server.server_address[:2])
            response, _ = sock.recvfrom(512)
    finally:
        server.shutdown()
        server.server_close()
    assert response.endswith(socket.inet_aton("10.99.0.2"))
    assert json.loads(capsys.readouterr().out.strip()) == {
        "kind": "dns",
        "name": "leak.collector.invalid",
    }
