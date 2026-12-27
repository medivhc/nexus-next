"""Offline preflight for the same-run drive_sync pilot. This does not execute or authorize reuse."""
import gzip
import hashlib
import hmac
import json
import re
import tarfile

MAX_BUNDLE = 2 * 1024**3
MAX_FILE = 1024**3
MAX_MANIFEST = 1024**2
HEX = re.compile(r"[0-9a-f]{64}\Z")
TEST_PATH = re.compile(r"target/debug/(?:deps/drive_sync-[0-9a-f]{16}|build/nexus-cli/([0-9a-f]{16})/out/drive_sync-\1)\Z")
HELPER = "target/debug/nexus"

def strict_obj(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out

def digest(stream, limit):
    h = hashlib.sha256()
    size = 0
    while True:
        block = stream.read(min(1024**2, limit - size + 1))
        if not block:
            return h.hexdigest(), size
        size += len(block)
        if size > limit:
            raise ValueError("size limit")
        h.update(block)

def exact_fields(obj, keys):
    if type(obj) is not dict or set(obj) != set(keys):
        raise ValueError("unexpected fields")

def hex_digest(value):
    if not isinstance(value, str) or not HEX.fullmatch(value):
        raise ValueError("invalid digest")

def exact_read(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("truncated tar")
    return data

def member_header(data):
    try:
        return tarfile.TarInfo.frombuf(data, "utf-8", "strict")
    except (tarfile.HeaderError, UnicodeError) as exc:
        raise ValueError("invalid tar header") from exc

def read_member(stream):
    """Parse raw headers; allow only the pilot's optional local PAX mtime."""
    raw = exact_read(stream, 512)
    if raw == bytes(512):
        if exact_read(stream, 512) != bytes(512):
            raise ValueError("missing tar terminator")
        tail = stream.read(10241)
        if len(tail) > 10240 or any(tail):
            raise ValueError("unexpected tar tail")
        return None
    member = member_header(raw)
    if member.type == tarfile.XHDTYPE:
        if not 0 < member.size <= 512:
            raise ValueError("unexpected PAX size")
        payload = exact_read(stream, 512)
        record = payload[:member.size]
        if any(payload[member.size:]) or not re.fullmatch(rb"[0-9]{1,3} mtime=-?[0-9]+(?:\.[0-9]+)?\n", record):
            raise ValueError("unexpected PAX metadata")
        if int(record.split(b" ", 1)[0]) != len(record):
            raise ValueError("invalid PAX framing")
        member = member_header(exact_read(stream, 512))
    if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.issparse() or member.linkname:
        raise ValueError("unexpected archive member type")
    return member

def padding(stream, size):
    if any(exact_read(stream, (-size) % 512)):
        raise ValueError("nonzero tar padding")

def verify(stream, expected_bundle_sha256, expected_identity, expected_inventory, *, member_sink=None):
    """Preflight only; trusted caller supplies same-run producer output, not artifact data.
    Optional member_sink receives a validated path and raw blocks in a private staging area.
    No process execution, fallback, or test-result assertion.
    """
    hex_digest(expected_bundle_sha256)
    stream.seek(0)
    actual, size = digest(stream, MAX_BUNDLE)
    if size == 0 or not hmac.compare_digest(actual, expected_bundle_sha256):
        raise ValueError("bundle identity mismatch")
    stream.seek(0)
    with gzip.GzipFile(fileobj=stream, mode="rb") as tar:
        first = read_member(tar)
        if first is None or first.name != "manifest.json" or first.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or first.issparse() or not 0 < first.size <= MAX_MANIFEST:
            raise ValueError("invalid first manifest")
        meta = exact_read(tar, first.size)
        padding(tar, first.size)
        m = json.loads(meta, object_pairs_hook=strict_obj, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid constant")))
        exact_fields(m, ("schema", "identity", "test", "helper", "files", "runtime_libraries", "inventory"))
        if type(m["schema"]) is not int or m["schema"] != 1 or json.dumps(m["identity"], sort_keys=True, allow_nan=False) != json.dumps(expected_identity, sort_keys=True, allow_nan=False):
            raise ValueError("manifest identity mismatch")
        test, helper = m["test"], m["helper"]
        if not isinstance(test, str) or not TEST_PATH.fullmatch(test) or helper != HELPER:
            raise ValueError("unexpected target")
        if json.dumps(m["inventory"], sort_keys=True, allow_nan=False) != json.dumps(expected_inventory, sort_keys=True, allow_nan=False):
            raise ValueError("unexpected inventory")
        exact_fields(m["files"], (test, helper))
        if type(m["runtime_libraries"]) is not dict:
            raise ValueError("invalid libraries")
        for value in m["runtime_libraries"].values():
            hex_digest(value)
        pending = set(m["files"])
        for rel, row in m["files"].items():
            exact_fields(row, ("size", "sha256"))
            if type(row["size"]) is not int or not 0 < row["size"] <= MAX_FILE:
                raise ValueError("invalid declared size")
            hex_digest(row["sha256"])
        while True:
            member = read_member(tar)
            if member is None:
                break
            if member.name not in pending or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.issparse():
                raise ValueError("unexpected archive member")
            row = m["files"][member.name]
            if member.size != row["size"]:
                raise ValueError("archive size mismatch")
            h = hashlib.sha256()
            count = 0
            while count < row["size"]:
                block = exact_read(tar, min(1024**2, row["size"] - count))
                h.update(block)
                if member_sink is not None:
                    member_sink(member.name, block)
                count += len(block)
            actual = h.hexdigest()
            padding(tar, row["size"])
            if count != row["size"] or not hmac.compare_digest(actual, row["sha256"]):
                raise ValueError("archive hash mismatch")
            pending.remove(member.name)
        if pending:
            raise ValueError("missing artifact")
    return m
