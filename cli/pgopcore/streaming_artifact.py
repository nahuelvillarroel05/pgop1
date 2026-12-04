"""Bounded, coherent acquisition of selected ext4 files and portable ZIPs."""
from hashlib import sha256
from io import BytesIO
import os
import struct
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
from zlib import crc32, decompressobj, error as DeflateError

from .execution_evidence import _unique, valid_name
from .linux_sources import open_root
from .runtime.candidate.linux_identity_probe import file_identity, inspect_identity, open_identity
import json


BLOCK = 256 * 1024
MAX_BYTES = 1024**3
MAX_EXPANSION = 256 * 1024**2
MAX_MEMBERS = 4096
MANIFEST = "MANIFEST.json"
CENTRAL_ENTRY = struct.Struct("<4s6H3I5H2I")


class StreamingArtifact:
    def __init__(self, root, name, *, budget):
        if not valid_name(name) or type(budget) is not int or not 0 <= budget <= MAX_BYTES:
            raise ValueError("invalid artifact acquisition grant")
        self.root, self.name = root, name
        self.root_fd = open_root(root)
        self.file = None
        try:
            fd = open_identity(self.root_fd, name)
            try:
                self.identity = file_identity(fd)
                if self.identity["size"] > budget:
                    raise ValueError("artifact exceeds explicit budget")
                self.file = open(f"/proc/self/fd/{fd}", "rb", buffering=0)
                self.check()
            finally:
                os.close(fd)
        except BaseException:
            self.close()
            raise
        self.offset = 0
        self.hasher = sha256()
        self.failed = False

    def check(self):
        current = open_root(self.root)
        try:
            before, now = os.fstat(self.root_fd), os.fstat(current)
            if ((before.st_dev, before.st_ino) != (now.st_dev, now.st_ino)
                    or file_identity(self.file.fileno()) != self.identity
                    or inspect_identity(current, self.name) != self.identity):
                raise ValueError("artifact identity changed")
        finally:
            os.close(current)

    def close(self):
        if self.file is not None:
            self.file.close()
        os.close(self.root_fd)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def read_at(self, offset, size):
        if not 0 <= size <= BLOCK or not 0 <= offset <= self.identity["size"] - size:
            raise ValueError("invalid staged read")
        self.check()
        raw = os.pread(self.file.fileno(), size, offset)
        if len(raw) != size:
            raise ValueError("incomplete staged read")
        self.check()
        return raw

    def advance(self):
        if self.failed:
            raise ValueError("acquisition failed")
        size = min(BLOCK, self.identity["size"] - self.offset)
        try:
            self.hasher.update(self.read_at(self.offset, size))
            self.offset += size
            if self.offset == self.identity["size"]:
                return dict(identity=self.identity.copy(), sha256=self.hasher.hexdigest())
        except BaseException:
            self.failed = True
            raise
        return None

    def acquire(self):
        while (result := self.advance()) is None:
            pass
        return result


def check_directory_records(directory, count, start):
    """Walk the bounded metadata slice before any per-entry materialization."""
    position = 0
    for _ in range(count):
        if position + CENTRAL_ENTRY.size > len(directory):
            raise BadZipFile("truncated central directory record")
        (signature, made_by, needed, flags, method, _, _, _, compressed,
         size, name_len, extra_len, comment_len, disk, _, _, local_offset) = (
            CENTRAL_ENTRY.unpack_from(directory, position))
        if (signature != b"PK\x01\x02" or disk or extra_len or not name_len
                or flags & ~0x800 or method not in (ZIP_STORED, ZIP_DEFLATED)
                or size == 0xFFFFFFFF or compressed == 0xFFFFFFFF
                or local_offset + 30 > start
                or (made_by & 0xFF) > 63 or needed > 63):
            raise BadZipFile("unsupported central directory record")
        position += CENTRAL_ENTRY.size + name_len + comment_len
        if position > len(directory):
            raise BadZipFile("truncated central directory fields")
    if position != len(directory):
        raise BadZipFile("central directory record count differs")

def directory_bounds(artifact):
    # Restrict this profile to single-disk, non-ZIP64 archives without comments.
    size = artifact.identity["size"]
    if size < 22:
        raise BadZipFile("missing end record")
    sig, disk, start_disk, local_count, count, length, offset, comment = struct.unpack(
        "<4s4H2IH", artifact.read_at(size - 22, 22))
    if (sig != b"PK\x05\x06" or disk or start_disk or comment or local_count != count
            or not 1 <= count <= MAX_MEMBERS or length > BLOCK or offset + length != size - 22):
        raise BadZipFile("unsupported or oversized directory")
    directory = artifact.read_at(offset, length)
    if directory[-20:-16] == b"PK\x06\x07":
        raise BadZipFile("unsupported ZIP64 locator")
    check_directory_records(directory, count, offset)
    record = struct.pack("<4s4H2IH", sig, disk, start_disk, count, count, length, 0, 0)
    return count, offset, directory + record


def member_bytes(artifact, info, end):
    header_size = 30
    header = artifact.read_at(info.header_offset, header_size)
    sig, _, flags, method, _, _, crc, compressed, size, name_len, extra_len = struct.unpack(
        "<4s5H3I2H", header)
    if (sig != b"PK\x03\x04" or flags != info.flag_bits or flags & ~0x800
            or method != info.compress_type or method not in (ZIP_STORED, ZIP_DEFLATED)
            or (crc, compressed, size) != (info.CRC, info.compress_size, info.file_size)
            or name_len != len(info.orig_filename) or extra_len or info.extra):
        raise BadZipFile("unsupported or inconsistent local header")
    name_offset = info.header_offset + header_size
    if artifact.read_at(name_offset, name_len) != info.orig_filename.encode("ascii"):
        raise BadZipFile("member name mismatch")
    data_offset = name_offset + name_len
    if data_offset + compressed != end:
        raise BadZipFile("member boundaries differ from inventory")
    decoder = decompressobj(-15) if method == ZIP_DEFLATED else None
    count = check = 0
    remaining = compressed
    while remaining:
        span = min(65536, remaining)
        raw = artifact.read_at(data_offset, span)
        remaining -= span
        data_offset += span
        while raw:
            try:
                out = decoder.decompress(raw, min(BLOCK, size - count + 1)) if decoder else raw
            except DeflateError as exc:
                raise BadZipFile("corrupt DEFLATE stream") from exc
            raw = decoder.unconsumed_tail if decoder else b""
            count += len(out)
            if count > size or (decoder and (decoder.unused_data or (decoder.eof and remaining))):
                raise BadZipFile("member expansion or trailing bytes")
            check = crc32(out, check)
            if out:
                yield out
    if count != size or check != crc or (decoder and not decoder.eof):
        raise BadZipFile("member CRC, length or end of stream mismatch")


def verify_zip(root, name, *, budget, expanded_budget, require_manifest=False):
    if type(expanded_budget) is not int or not 0 <= expanded_budget <= MAX_EXPANSION:
        raise ValueError("invalid expansion budget")
    with StreamingArtifact(root, name, budget=budget) as artifact:
        count, start, directory = directory_bounds(artifact)
        # Materialization takes place on only the prevalidated metadata slice.
        # The original pinned file is used for each member below.
        with ZipFile(BytesIO(directory)) as archive:
            entries = sorted(archive.infolist(), key=lambda member: member.header_offset)
        names = set()
        prefixes = {}
        directories = set()
        if len(entries) != count or entries[0].header_offset != 0:
            raise BadZipFile("invalid inventory")
        if sum(info.file_size for info in entries) > expanded_budget:
            raise BadZipFile("expansion budget exceeded")
        for info in entries:
            path = info.orig_filename
            if (not valid_name(path) or path != info.filename or path in names
                    or (info.external_attr >> 28) not in (0, 8)):
                raise BadZipFile("invalid or duplicate member name")
            names.add(path)
            parts = path.split("/")
            for i in range(1, len(parts) + 1):
                prefix = "/".join(parts[:i])
                if i < len(parts):
                    directories.add(prefix)
                if prefixes.setdefault(prefix.casefold(), prefix) != prefix:
                    raise BadZipFile("ambiguous member name")
        if names & directories:
            raise BadZipFile("member also names a directory")
        manifest = None
        members = {}
        ends = [entry.header_offset for entry in entries[1:]] + [start]
        for info, end in zip(entries, ends, strict=True):
            member = member_bytes(artifact, info, end)
            if info.filename == MANIFEST:
                if info.file_size > BLOCK:
                    raise BadZipFile("manifest budget exceeded")
                manifest = json.loads(b"".join(member), object_pairs_hook=_unique)
            else:
                h = sha256()
                for raw in member:
                    h.update(raw)
                members[info.filename] = h.hexdigest()
        if (MANIFEST in names or require_manifest) and manifest != members:
            raise BadZipFile("manifest differs from acquired members")
        return dict(artifact.acquire(), members=members, crc="PASS",
                    expanded=sum(info.file_size for info in entries),
                    manifest_verified=MANIFEST in names)
