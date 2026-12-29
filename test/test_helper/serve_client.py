"""Sends requests to `fnox proxy serve` as another machine would.

usage: serve_client.py HOST PATH HEADER [--repeat N] -- COMMAND...

COMMAND connects to `fnox proxy accept`, usually with ssh. Sends N requests at
once over that connection, as HTTP/2, and prints each reply. Only the parts of
HTTP/2 that this needs are here.
"""

import json
import struct
import subprocess
import sys

DATA, HEADERS, RST_STREAM, SETTINGS, PING, GOAWAY, WINDOW_UPDATE = 0, 1, 3, 4, 6, 7, 8
ACK = END_STREAM = 1
END_HEADERS = 4


def frame(kind, flags, stream, body=b""):
    return struct.pack(">I", len(body))[1:] + struct.pack(">BBI", kind, flags, stream) + body


def text(value):
    value = value.encode()
    assert len(value) < 127
    return bytes([len(value)]) + value


def header(name, value):
    return b"\x00" + text(name) + text(value)


def main():
    split = sys.argv.index("--")
    host, path, line, *rest = sys.argv[1:split]
    repeat = int(rest[1]) if rest else 1
    child = subprocess.Popen(
        sys.argv[split + 1 :], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    )

    def send(data):
        child.stdin.write(data)
        child.stdin.flush()

    streams = [1 + 2 * index for index in range(repeat)]
    request = f"GET {path} HTTP/1.1\r\nhost: {host}\r\n{line}\r\n\r\n".encode()
    claimed = json.dumps({"session": "session-1"})
    try:
        send(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(SETTINGS, 0, 0))
        for stream in streams:
            block = header(":method", "CONNECT") + header(":authority", host + ":443")
            block += header("fnox-protocol", "1") + header("fnox-client", claimed)
            send(frame(HEADERS, END_HEADERS, stream, block))
    except BrokenPipeError:
        sys.exit("refused")
    replies = {stream: b"" for stream in streams}
    waiting = set(streams)
    while waiting:
        head = child.stdout.read(9)
        if len(head) < 9:
            sys.exit(f"connection closed: {head!r}")
        length = int.from_bytes(head[:3], "big")
        kind, flags, stream = struct.unpack(">BBI", head[3:])
        body = child.stdout.read(length)
        if kind == SETTINGS and not flags & ACK:
            send(frame(SETTINGS, ACK, 0))
        elif kind == PING and not flags & ACK:
            send(frame(PING, ACK, 0, body))
        elif kind == HEADERS and stream in waiting:
            # 0x88 is `:status: 200`
            if body[:1] == b"\x88":
                send(frame(DATA, 0, stream, request))
        elif kind == DATA:
            replies[stream] += body
        # A server may reset a stream that it has finished answering
        elif kind == GOAWAY or (kind == RST_STREAM and stream in waiting):
            sys.exit(f"stopped by the server: {kind} {body!r}")
        if kind in (HEADERS, DATA) and flags & END_STREAM:
            waiting.discard(stream)
    child.stdin.close()
    child.wait()
    for reply in replies.values():
        print(reply.decode())


main()
