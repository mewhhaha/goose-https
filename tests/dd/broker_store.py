"""D25 single-host disposable policy store. Never used by the transport."""
from dataclasses import dataclass
import fcntl
from hashlib import sha256
import os
import signal
import struct

# Fixed-length fields, little endian. The checksum detects corruption only.
FRAME = struct.Struct("<8s32s121sq113s121sq40s")
MAGIC = b"DDFENCE1"
CUTS = ("partial", "file", "rename", "directory")


def epoch(record):
    return struct.unpack_from("<q", record, 8)[0]


@dataclass
class State:
    current: bytes
    highest: int
    approved: bytes | None
    pending: bytes | None = None
    serial: int = 0
    owner: bytes | None = None

    def validate(self):
        if not (self.current.startswith(b"DDSTv01\n") and 0 < epoch(self.current) <= self.highest
                and struct.unpack_from("<q", self.current, 113)[0] > 0 and self.serial >= 0):
            raise ValueError("invalid head")
        if self.approved and (not self.approved.startswith(b"DDSTv01\n")
                              or epoch(self.approved) != self.highest):
            raise ValueError("invalid approval")
        if self.pending and (self.owner or not self.pending.startswith(b"DDSTv01\n")
                             or epoch(self.pending) != self.highest
                             or struct.unpack_from("<q", self.pending, 113)[0]
                             < struct.unpack_from("<q", self.current, 113)[0]):
            raise ValueError("invalid pending decision")
        if self.owner and (self.serial <= 0 or self.owner[32:] != struct.pack("<q", self.serial)):
            raise ValueError("invalid owner")


def read_state(directory, scope):
    fd = os.open("head", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as src:
        raw = src.read(FRAME.size + 33)
    if len(raw) != FRAME.size + 32 or sha256(raw[:-32]).digest() != raw[-32:]:
        raise ValueError("damaged policy state")
    magic, domain, head, highest, approved, pending, serial, owner = FRAME.unpack(raw[:-32])
    if magic != MAGIC or domain != scope:
        raise ValueError("incorrect broker identity")
    state = State(head, highest, approved if any(approved) else None,
                  pending if any(pending) else None, serial, owner if any(owner) else None)
    state.validate()
    return state


class Store:
    def __init__(self, path, scope, initial):
        self.scope = scope
        self.directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.fault = None
        # Held by the broker process until exit. Never share this open file
        # description with a replacement member, authority client or worker.
        fcntl.flock(self.directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if initial:
            if os.listdir(self.directory):
                raise ValueError("refusing to initialize existing broker")
            self.state = State(initial, epoch(initial), initial[:113])
            self.commit(b"I")
        else:
            self.state = read_state(self.directory, scope)
            # Finish synchronizing a visible rename before accepting any
            # commands. Never promote an orphaned staging file.
            os.fsync(self.directory)
            # An interrupted withdrawal may have left an old approval on
            # disk. Require explicit approval above the durable floor.
            self.state.approved = None

    def commit(self, operation):
        def checkpoint(phase):
            if self.fault == (operation, phase):
                os.kill(os.getpid(), signal.SIGKILL)

        s = self.state
        s.validate()
        frame = FRAME.pack(MAGIC, self.scope, s.current, s.highest, s.approved or b"",
                           s.pending or b"", s.serial, s.owner or b"")
        data = frame + sha256(frame).digest()
        # Fail-stop on every error. No in-memory transition survives a
        # failed commit, no success reply precedes the directory barrier.
        fd = os.open("next", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_TRUNC,
                     0o600, dir_fd=self.directory)
        with os.fdopen(fd, "wb", buffering=0) as out:
            if out.write(data[:32]) != 32:
                raise OSError("short header")
            checkpoint("partial")
            if out.write(data[32:]) != len(data)-32:
                raise OSError("short record")
            os.fsync(fd)
            checkpoint("file")
        os.replace("next", "head", src_dir_fd=self.directory, dst_dir_fd=self.directory)
        checkpoint("rename")
        os.fsync(self.directory)
        checkpoint("directory")
