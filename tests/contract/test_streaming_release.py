"""T37/T38. Run the real HTTP transfer loops with an in-process synthetic peer."""

import hashlib
import tracemalloc

import pytest

from synology_dsm.sources.webapi.client import CHUNK_SIZE, FS_DOWNLOAD, Client
from synology_dsm.sources.webapi.writes import FS_UPLOAD, WriteClient

SIZE = 2 << 30
# SHA-256 of 2048 one-MiB runs. Run i contains only the byte (i % 256).
EXPECTED = "66c6b1accaff2dee3e96756374bc138be848e41415ec208137eb837136cf1f6d"


def blocks():
    for offset in range(0, SIZE, CHUNK_SIZE):
        yield bytes([(offset >> 20) % 256]) * CHUNK_SIZE


class Peer:
    status = 200

    def __init__(self):
        self.headers = {}
        self.sent = 0
        self.stream = blocks()
        self.digest = hashlib.sha256()

    def request(self, method, path, *args):
        assert (method, path) == ("POST", "/webapi/entry.cgi")

    putrequest = request

    def putheader(self, name, value):
        self.headers[name.lower()] = value

    def endheaders(self):
        assert "transfer-encoding" not in self.headers

    def send(self, data):
        if self.sent == 0:
            assert data.endswith(b"application/octet-stream\r\n\r\n")
        elif self.sent + len(data) == int(self.headers["content-length"]):
            assert data.endswith(b"--\r\n")
        else:
            self.digest.update(data)
        self.sent += len(data)

    def getresponse(self):
        return self

    def getheader(self, key):
        return {"Content-Type": "application/octet-stream", "Content-Length": str(SIZE)}[key]

    def read(self, size):
        if self.sent:
            return b'{"success":true,"data":{}}'
        assert size == CHUNK_SIZE
        return next(self.stream, b"")

    def close(self):
        pass


@pytest.mark.parametrize("upload", [True, False])
def test_two_gib_transfer(upload):
    peer = Peer()
    transport = object.__new__(WriteClient if upload else Client)
    transport.access_probe = False
    transport._open = lambda timeout: peer
    tracemalloc.start()
    try:
        if upload:
            transport.upload_stream(
                FS_UPLOAD,
                "upload",
                2,
                "entry.cgi",
                fields={"path": "/fixture"},
                filename="fixture.bin",
                size=SIZE,
                chunks=blocks(),
            )
            assert peer.sent == int(peer.headers["content-length"]) > SIZE
        else:
            assert (
                transport.download_stream(
                    FS_DOWNLOAD, "download", 2, "entry.cgi", on_chunk=peer.digest.update
                )
                == SIZE
            )
        assert peer.digest.hexdigest() == EXPECTED
        _, peak = tracemalloc.get_traced_memory()
        assert peak < 64 << 20
        print("Upload" if upload else "Download", "peak bytes", peak)
    finally:
        tracemalloc.stop()
