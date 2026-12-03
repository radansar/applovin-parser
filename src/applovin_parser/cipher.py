# -*- coding: utf-8 -*-
"""
AppLovin MAX v1 & v2 Cryptographic Engine.

Implements exact wire framing, custom Base64 armoring, key derivation, and the
64-bit MurmurHash3-based stream cipher (both decryption and encryption) used by
AppLovin SDK (`Lcom/applovin/impl/s4;` on Android and `AppLovinSDK.framework` on iOS).

Zero external dependencies (Python standard library only).
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
import struct
import time
from dataclasses import dataclass
from typing import Any

# ---------------------------------------------------------------------------
# Global Protocol Constants (Compiled into every copy of the AppLovin SDK)
# ---------------------------------------------------------------------------

# Maps SHA-1(salt_32_bytes) -> (platform_family, salt_32_bytes)
APPLOVIN_SALTS: dict[str, tuple[str, bytes]] = {
    # Android v1 (`Lcom/applovin/impl/s4;->a:[B`)
    "96943fdea087a1d759e08734fce0068af23ef96e": (
        "android_v1",
        bytes.fromhex("ad9ecb90e38a37753b08f4f1496ebd397504e66142f47d5b8999e2727b3633b3"),
    ),
    # iOS v1 (`AppLovinSDK` Mach-O `__DATA,__data`)
    "578efbfe648d76493fe2f12e21ac789d317ac6d1": (
        "ios_v1",
        bytes.fromhex("66b6599eea5b9b6c3c5563929016071d5f87ed8cbf8105c096aa28128227b0ef"),
    ),
    # Shared Android + iOS v2 (`Lcom/applovin/impl/s4;->b:[B` / Mach-O `__DATA,__data`)
    "8a2387b7dbed018e5e485792eac2b56833ce8a3a": (
        "shared_v2",
        bytes.fromhex("120c1c1411171a0915030e1d040002070a1d061401") + (b"\x00" * 11),
    ),
}

SALT_SHA1_BY_FAMILY: dict[str, str] = {
    fam: sha1_hex for sha1_hex, (fam, _salt) in APPLOVIN_SALTS.items()
}

# Exact 98-byte wire prefix: `<1|2>:<40-hex salt SHA1>:<54-char sdk_key[32:86]>:`
WIRE_PREFIX_LEN = 98
WIRE_PREFIX_RE = re.compile(rb"^([12]):([0-9a-f]{40}):([A-Za-z0-9_-]{54}):")
EMBEDDED_TOKEN_RE = re.compile(rb"([12]):([0-9a-f]{40}):([A-Za-z0-9_-]{54}):([A-Za-z0-9_*-]{12,})")

# MurmurHash3 64-bit mixing constants used in AppLovin's PRNG block function
_MMH3_C1 = 0xC2B2AE3D27D4EB4F
_MMH3_C2 = 0x85EBCA77C2B2AE63
_MASK64 = 0xFFFFFFFFFFFFFFFF


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ParsedEnvelope:
    """Parsed outer AppLovin wire header prior to decryption."""
    version: str
    salt_sha1: str
    platform_family: str
    sdk_key_suffix: str
    tail_bytes: bytes


@dataclass
class DecryptedPayload:
    """Result of decrypting an AppLovin v1 or v2 wire payload."""
    version: str
    platform_family: str
    salt_sha1: str
    sdk_key_suffix: str
    timestamp_ms: int
    shift_mode: str
    was_gzipped: bool
    uncompressed_len_header: int | None
    armor_mode: str
    content_kind: str  # "json" | "gif" | "text" | "binary"
    plaintext_bytes: bytes
    json_data: Any | None = None
    text: str | None = None

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "platform_family": self.platform_family,
            "salt_sha1": self.salt_sha1,
            "sdk_key_suffix": self.sdk_key_suffix,
            "timestamp_ms": self.timestamp_ms,
            "shift_mode": self.shift_mode,
            "was_gzipped": self.was_gzipped,
            "uncompressed_len_header": self.uncompressed_len_header,
            "armor_mode": self.armor_mode,
            "content_kind": self.content_kind,
            "plaintext_len": len(self.plaintext_bytes),
        }


# ---------------------------------------------------------------------------
# Low-Level Helpers (Custom Base64, Key Derivation, 64-Bit Stream Mixer)
# ---------------------------------------------------------------------------

def _s64(x: int) -> int:
    """Convert unsigned/arbitrary Python int to signed 64-bit integer (Java `long`)."""
    x &= _MASK64
    return x - 0x10000000000000000 if (x & 0x8000000000000000) else x


def applovin_b64_decode(armored: str | bytes) -> bytes:
    """Decode AppLovin custom Base64 (`-` -> `+`, `_` -> `/`, `*` -> `=`)."""
    if isinstance(armored, bytes):
        s = armored.decode("ascii")
    else:
        s = armored
    s = s.strip().replace("-", "+").replace("_", "/").replace("*", "=")
    s += "=" * ((-len(s)) % 4)
    return base64.b64decode(s)


def applovin_b64_encode(raw: bytes) -> str:
    """Encode bytes into AppLovin custom Base64 (`+` -> `-`, `/` -> `_`, `=` -> `*`)."""
    std = base64.b64encode(raw).decode("ascii")
    return std.replace("+", "-").replace("/", "_").replace("=", "*")


def validate_sdk_key(sdk_key: str) -> str:
    """Validate and normalize an 86-character AppLovin SDK key."""
    k = sdk_key.strip()
    if len(k) < 86:
        raise ValueError(f"AppLovin SDK key must be at least 86 characters (got {len(k)})")
    return k


def derive_key32(salt32: bytes, sdk_key: str) -> bytes:
    """
    Derive the 32-byte symmetric stream key:
        key32 = SHA-256(salt_32_bytes || UTF8(sdk_key[0:32]))
    Note: The wire header exposes `sdk_key[32:86]` (54 chars) in cleartext while
    keeping `sdk_key[0:32]` secret inside the app binary/manifest.
    """
    k = validate_sdk_key(sdk_key)
    return hashlib.sha256(salt32 + k[:32].encode("utf-8")).digest()


def _xor_murmur_stream(data: bytes, key32: bytes, nonce_u64: int, signed_shifts: bool) -> bytes:
    """
    Core AppLovin 64-bit counter-mode MurmurHash3 XOR stream cipher.
    - `v1` uses Java signed arithmetic shifts (`shr-long`: `signed_shifts=True`).
    - `v2` uses unsigned logical shifts (`ushr-long`: `signed_shifts=False`).
    Symmetric (encryption == decryption).
    """
    n = len(data)
    out = bytearray(n)
    c1_s = _s64(_MMH3_C1)
    c2_s = _s64(_MMH3_C2)

    for off in range(0, n, 8):
        if signed_shifts:
            x = _s64(_s64(nonce_u64) + off)
            x = _s64(x ^ (x >> 33))
            x = _s64(x * c1_s)
            x = _s64(x ^ (x >> 29))
            x = _s64(x * c2_s)
            x = _s64(x ^ (x >> 32))
            xu = x & _MASK64
        else:
            xu = (nonce_u64 + off) & _MASK64
            xu ^= xu >> 33
            xu = (xu * _MMH3_C1) & _MASK64
            xu ^= xu >> 29
            xu = (xu * _MMH3_C2) & _MASK64
            xu ^= xu >> 32

        blk_len = min(8, n - off)
        for j in range(blk_len):
            pos = off + j
            out[pos] = data[pos] ^ key32[pos & 31] ^ ((xu >> (8 * j)) & 0xFF)

    return bytes(out)


def _classify_plaintext(pt: bytes, strip_v1_whitespace: bool = False) -> tuple[str, bytes, Any | None, str | None]:
    """Classify decrypted bytes into JSON, GIF89a/GIF87a pixel, UTF-8 text, or binary."""
    if pt.startswith((b"GIF89a", b"GIF87a")):
        return "gif", pt, None, None

    candidate = pt.rstrip(b"\x00").strip() if strip_v1_whitespace else pt
    if candidate.startswith((b"{", b"[")):
        try:
            txt = candidate.decode("utf-8")
            parsed = json.loads(txt)
            return "json", candidate, parsed, txt
        except Exception:
            pass

    try:
        txt = candidate.decode("utf-8")
        # Printable UTF-8 check (allowing tabs/newlines)
        if txt and all(ch.isprintable() or ch in "\r\n\t" for ch in txt):
            return "text", candidate, None, txt
    except UnicodeDecodeError:
        pass

    return "binary", pt, None, None


# ---------------------------------------------------------------------------
# Envelope Inspection & Full Payload Decryption
# ---------------------------------------------------------------------------

def parse_envelope(raw: bytes | str) -> ParsedEnvelope | None:
    """
    Parse the 98-byte AppLovin wire prefix `<ver>:<40hex_salt_sha1>:<54char_suffix>:`
    without requiring the secret 86-char SDK key.
    """
    raw_bytes = raw.encode("latin-1") if isinstance(raw, str) else raw
    raw_bytes = raw_bytes.lstrip()
    if len(raw_bytes) < WIRE_PREFIX_LEN + 8:
        return None
    m = WIRE_PREFIX_RE.match(raw_bytes[:WIRE_PREFIX_LEN])
    if not m:
        return None
    ver = m.group(1).decode("ascii")
    salt_sha1 = m.group(2).decode("ascii")
    suffix = m.group(3).decode("ascii")
    fam_info = APPLOVIN_SALTS.get(salt_sha1)
    fam = fam_info[0] if fam_info else "unknown"
    return ParsedEnvelope(
        version=ver,
        salt_sha1=salt_sha1,
        platform_family=fam,
        sdk_key_suffix=suffix,
        tail_bytes=raw_bytes[WIRE_PREFIX_LEN:],
    )


def decrypt_payload(raw: bytes | str, sdk_key: str) -> DecryptedPayload:
    """
    Decrypt an AppLovin `v1` or `v2` payload (request body, response body, `GIF89a`
    pixel response, query parameter, or embedded mediation bidder token).

    Raises `ValueError` if the envelope, SDK key suffix, salt, or ciphertext is invalid.
    """
    env = parse_envelope(raw)
    if env is None:
        raise ValueError("Input does not start with a valid AppLovin v1/v2 wire header")

    k = validate_sdk_key(sdk_key)
    if not k[:86].endswith(env.sdk_key_suffix):
        raise ValueError(
            f"SDK key suffix mismatch: wire expects '...{env.sdk_key_suffix}', "
            f"provided key ends with '...{k[32:86]}'"
        )

    salt_entry = APPLOVIN_SALTS.get(env.salt_sha1)
    if salt_entry is None:
        raise ValueError(f"Unknown AppLovin salt SHA-1: {env.salt_sha1}")
    fam, salt32 = salt_entry
    key32 = derive_key32(salt32, k[:86])

    if env.version == "1":
        return _decrypt_v1_body(env, fam, key32)
    return _decrypt_v2_body(env, fam, key32)


def _decrypt_v1_body(env: ParsedEnvelope, fam: str, key32: bytes) -> DecryptedPayload:
    try:
        armored_str = env.tail_bytes.decode("ascii").strip()
        blob = applovin_b64_decode(armored_str)
    except Exception as exc:
        raise ValueError(f"Invalid v1 custom-Base64 payload: {exc}") from exc

    if len(blob) < 8:
        raise ValueError(f"v1 decoded blob too short ({len(blob)} bytes)")

    nonce_bytes = bytes(blob[i] ^ key32[i] for i in range(8))
    nonce_u64 = struct.unpack("<Q", nonce_bytes)[0]
    ciphertext = blob[8:]

    # v1 uses signed 64-bit arithmetic shifts (`shr-long` / `int64_t >>`);
    # try signed first, then unsigned as fallback for custom SDK builds.
    best_binary: DecryptedPayload | None = None
    for signed_mode in (True, False):
        pt = _xor_murmur_stream(ciphertext, key32, nonce_u64, signed_shifts=signed_mode)
        kind, clean_pt, jdata, txt = _classify_plaintext(pt, strip_v1_whitespace=True)
        res = DecryptedPayload(
            version="1",
            platform_family=fam,
            salt_sha1=env.salt_sha1,
            sdk_key_suffix=env.sdk_key_suffix,
            timestamp_ms=nonce_u64,
            shift_mode="signed_shr64" if signed_mode else "unsigned_ushr64",
            was_gzipped=False,
            uncompressed_len_header=None,
            armor_mode="custom_b64",
            content_kind=kind,
            plaintext_bytes=clean_pt,
            json_data=jdata,
            text=txt,
        )
        if kind in ("json", "gif", "text"):
            return res
        if best_binary is None:
            best_binary = res

    assert best_binary is not None
    return best_binary


def _decrypt_v2_body(env: ParsedEnvelope, fam: str, key32: bytes) -> DecryptedPayload:
    key_u64 = struct.unpack("<Q", key32[:8])[0]
    tail = env.tail_bytes

    # v2 supports two wire encodings:
    #   1) "raw_binary" (z=false, standard HTTP POST/response bodies): 16B header + raw ciphertext
    #   2) "custom_b64_chunked" (z=true, embedded bidder tokens): 24-char custom-B64(16B header) + custom-B64(ciphertext)
    candidates: list[tuple[str, bytes]] = []
    if len(tail) >= 28 and all(32 <= b < 127 for b in tail[:28]):
        try:
            s_tail = tail.decode("ascii").strip()
            hdr16 = applovin_b64_decode(s_tail[:24])
            c_rest = applovin_b64_decode(s_tail[24:])
            if len(hdr16) == 16:
                candidates.append(("custom_b64_chunked", hdr16 + c_rest))
        except Exception:
            pass
    candidates.append(("raw_binary", tail))

    for armor_mode, body in candidates:
        if len(body) < 18:
            continue
        uncomp_len, enc_nonce = struct.unpack("<QQ", body[:16])
        nonce_u64 = enc_nonce ^ key_u64
        ciphertext = body[16:]

        # v2 uses unsigned 64-bit logical shifts (`ushr-long`); try unsigned first, signed second.
        for signed_mode in (False, True):
            dec = _xor_murmur_stream(ciphertext, key32, nonce_u64, signed_shifts=signed_mode)
            if dec[:2] == b"\x1f\x8b":
                try:
                    pt = gzip.decompress(dec)
                except Exception:
                    continue
                kind, clean_pt, jdata, txt = _classify_plaintext(pt, strip_v1_whitespace=False)
                return DecryptedPayload(
                    version="2",
                    platform_family=fam,
                    salt_sha1=env.salt_sha1,
                    sdk_key_suffix=env.sdk_key_suffix,
                    timestamp_ms=nonce_u64,
                    shift_mode="signed_shr64" if signed_mode else "unsigned_ushr64",
                    was_gzipped=True,
                    uncompressed_len_header=uncomp_len,
                    armor_mode=armor_mode,
                    content_kind=kind,
                    plaintext_bytes=clean_pt,
                    json_data=jdata,
                    text=txt,
                )

    raise ValueError("v2 decryption failed: inner stream did not produce valid GZIP magic (1f 8b)")


# ---------------------------------------------------------------------------
# Payload Encryption (For Round-Trip Testing & Interactive mitmproxy Re-Encoding)
# ---------------------------------------------------------------------------

def _coerce_plaintext_bytes(plaintext: bytes | str | dict[str, Any] | list[Any]) -> bytes:
    if isinstance(plaintext, bytes):
        return plaintext
    if isinstance(plaintext, str):
        return plaintext.encode("utf-8")
    return json.dumps(plaintext, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def encrypt_v1(
    plaintext: bytes | str | dict[str, Any] | list[Any],
    sdk_key: str,
    platform: str = "android",
    timestamp_ms: int | None = None,
) -> bytes:
    """
    Encrypt plaintext (`bytes`, `str`, `dict`, or `list`) into AppLovin `v1` wire format:
        `1:<40hex_salt_sha1>:<sdk_key[32:86]>:<custom_b64(enc_nonce8 || ciphertext)>`
    """
    k = validate_sdk_key(sdk_key)[:86]
    pt_bytes = _coerce_plaintext_bytes(plaintext)
    fam = "ios_v1" if platform.lower().startswith("ios") else "android_v1"
    salt_sha1 = SALT_SHA1_BY_FAMILY[fam]
    _, salt32 = APPLOVIN_SALTS[salt_sha1]
    key32 = derive_key32(salt32, k)

    ts = int(time.time() * 1000) if timestamp_ms is None else (timestamp_ms & _MASK64)
    ts_bytes = struct.pack("<Q", ts)
    enc_nonce = bytes(ts_bytes[i] ^ key32[i] for i in range(8))
    ciphertext = _xor_murmur_stream(pt_bytes, key32, ts, signed_shifts=True)
    armored = applovin_b64_encode(enc_nonce + ciphertext)
    return f"1:{salt_sha1}:{k[32:86]}:{armored}".encode("ascii")


def encrypt_v2(
    plaintext: bytes | str | dict[str, Any] | list[Any],
    sdk_key: str,
    base64_armor: bool = False,
    timestamp_ms: int | None = None,
) -> bytes:
    """
    Encrypt plaintext (`bytes`, `str`, `dict`, or `list`) into AppLovin `v2` wire format:
        `2:8a2387b7dbed018e5e485792eac2b56833ce8a3a:<sdk_key[32:86]>:<16B_hdr + gzip_cipher>`
    When `base64_armor=True` (`z=true` bidder token mode), the 16-byte header and
    ciphertext are each custom-Base64-encoded and concatenated.
    """
    k = validate_sdk_key(sdk_key)[:86]
    pt_bytes = _coerce_plaintext_bytes(plaintext)
    salt_sha1 = SALT_SHA1_BY_FAMILY["shared_v2"]
    _, salt32 = APPLOVIN_SALTS[salt_sha1]
    key32 = derive_key32(salt32, k)
    key_u64 = struct.unpack("<Q", key32[:8])[0]

    ts = int(time.time() * 1000) if timestamp_ms is None else (timestamp_ms & _MASK64)
    compressed = gzip.compress(pt_bytes)
    hdr16 = struct.pack("<QQ", len(pt_bytes), ts ^ key_u64)
    ciphertext = _xor_murmur_stream(compressed, key32, ts, signed_shifts=False)

    prefix = f"2:{salt_sha1}:{k[32:86]}:".encode("ascii")
    if base64_armor:
        tail = (applovin_b64_encode(hdr16) + applovin_b64_encode(ciphertext)).encode("ascii")
        return prefix + tail
    return prefix + hdr16 + ciphertext
