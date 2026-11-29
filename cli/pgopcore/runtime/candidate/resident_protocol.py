"""Length-prefixed local IPC. Header and capture bounds precede allocation."""
import json

HEADER_BYTES = 4096
TRANSPORT_BYTES = 8 << 20


def unique(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("DUPLICATE_FIELD")
    return value


def receive(stream, limit, *, expected=None, eof=False):
    prefix = stream.read(4)
    if eof and prefix == b"":
        return None
    if len(prefix) != 4:
        raise ValueError("TRUNCATED_PREFIX")
    size = int.from_bytes(prefix, "big")
    if size > limit or (expected is not None and size != expected):
        raise ValueError("FRAME_SIZE")
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("TRUNCATED_FRAME")
    return data


def header(data):
    value = json.loads(data.decode("ascii"), object_pairs_hook=unique)
    if not isinstance(value, dict) or type(value.get("version")) is not int or value["version"] != 1:
        raise ValueError("PROTOCOL_VERSION")
    if type(value.get("id")) is not int or not 0 < value["id"] < 2**63:
        raise ValueError("PROTOCOL_ID")
    return value


def send(stream, data):
    stream.write(len(data).to_bytes(4, "big"))
    stream.write(data)
