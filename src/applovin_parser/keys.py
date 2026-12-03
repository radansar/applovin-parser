# -*- coding: utf-8 -*-
"""
100% Generic AppLovin 86-Character SDK Key Resolver & Binary Extractor.

Because AppLovin wire headers expose the trailing 54 characters `sdk_key[32:86]`
in cleartext while keeping `sdk_key[0:32]` secret inside the app binary or init
traffic, `KeyStore` resolves keys dynamically from:
  1. Explicit CLI strings / environment variables / JSON or newline keyfiles.
  2. Static Android binaries (`.apk`, `.apks` split bundles, `AndroidManifest.xml`
     binary AXML, `classes*.dex`, `resources.arsc`) — both blind (`applovin.sdk.key`
     manifest parser) and suffix-targeted.
  3. Static iOS binaries (`.ipa`, `.app` bundles, `Info.plist` `AppLovinSdkKey`,
     Mach-O binaries, React Native `main.jsbundle`, Flutter `App` snapshots).
  4. Live HTTP flows & HAR files (cleartext init requests, adapter configs, headers).

Zero external dependencies (Python standard library only).
"""
from __future__ import annotations

import io
import json
import plistlib
import re
import struct
import zipfile
from pathlib import Path
from typing import Iterable

SDK_KEY_EXACT_RE = re.compile(r"^[A-Za-z0-9_-]{86}$")
SDK_KEY_BYTES_RE = re.compile(rb"[A-Za-z0-9_-]{86}")

# Context markers near hardcoded SDK keys in DEX / Mach-O / JS bundles when doing blind scans
_BLIND_CONTEXT_MARKERS = (
    b"applovin.sdk.key",
    b"AppLovinSdkKey",
    b"AppLovinSdk",
    b"applovin_sdk_key",
    b"sdkKey",
)


# ---------------------------------------------------------------------------
# Pure-Python Android Binary XML (AXML) `<meta-data>` Extractor
# ---------------------------------------------------------------------------

def extract_keys_from_axml(axml_bytes: bytes) -> list[str]:
    """
    Parse compiled Android Binary XML (`AndroidManifest.xml`) using only `struct`
    to extract `<meta-data android:name="applovin.sdk.key" android:value="..."/>`
    plus any 86-char token in the AXML string pool when `"applovin.sdk.key"` is present.
    """
    if len(axml_bytes) < 16:
        return []
    magic, _total_size = struct.unpack_from("<II", axml_bytes, 0)
    if magic != 0x00080003:  # RES_XML_TYPE
        return []

    strings: list[str] = []
    pos = 8
    n = len(axml_bytes)
    found: list[str] = []

    while pos + 8 <= n:
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", axml_bytes, pos)
        if chunk_size < 8 or pos + chunk_size > n:
            break

        # RES_STRING_POOL_TYPE = 0x0001
        if chunk_type == 0x0001 and chunk_size >= 28:
            str_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
                "<IIIII", axml_bytes, pos + 8
            )
            is_utf8 = bool(flags & 0x00000100)
            offsets_base = pos + header_size
            pool_base = pos + strings_start
            for i in range(min(str_count, 200000)):
                if offsets_base + (i + 1) * 4 > pos + chunk_size:
                    break
                s_off = struct.unpack_from("<I", axml_bytes, offsets_base + i * 4)[0]
                p = pool_base + s_off
                if p >= pos + chunk_size:
                    strings.append("")
                    continue
                try:
                    if is_utf8:
                        # Skip utf16 char len varint (1 or 2 bytes)
                        if axml_bytes[p] & 0x80:
                            p += 2
                        else:
                            p += 1
                        # Read utf8 byte len varint (1 or 2 bytes)
                        b0 = axml_bytes[p]
                        if b0 & 0x80:
                            b_len = ((b0 & 0x7F) << 8) | axml_bytes[p + 1]
                            p += 2
                        else:
                            b_len = b0
                            p += 1
                        strings.append(axml_bytes[p : p + b_len].decode("utf-8", errors="replace"))
                    else:
                        u16_len = struct.unpack_from("<H", axml_bytes, p)[0]
                        p += 2
                        if u16_len & 0x8000:
                            u16_len = ((u16_len & 0x7FFF) << 16) | struct.unpack_from("<H", axml_bytes, p)[0]
                            p += 2
                        strings.append(axml_bytes[p : p + u16_len * 2].decode("utf-16le", errors="replace"))
                except Exception:
                    strings.append("")

        # RES_XML_START_ELEMENT_TYPE = 0x0102
        elif chunk_type == 0x0102 and strings and pos + 36 <= n:
            _ns, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                "<iiHHH", axml_bytes, pos + 16
            )
            elem_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            if elem_name == "meta-data" and attr_size >= 20:
                attr_base = pos + 16 + attr_start
                md_name = None
                md_val = None
                for a_i in range(attr_count):
                    ap = attr_base + a_i * attr_size
                    if ap + 20 > pos + chunk_size:
                        break
                    _a_ns, a_name_idx, a_raw_val, _t_size, _res0, a_type, a_data = struct.unpack_from(
                        "<iiiHBBI", axml_bytes, ap
                    )
                    aname = strings[a_name_idx] if 0 <= a_name_idx < len(strings) else ""
                    aval = None
                    if 0 <= a_raw_val < len(strings):
                        aval = strings[a_raw_val]
                    elif a_type == 0x03 and 0 <= a_data < len(strings):  # TYPE_STRING
                        aval = strings[a_data]
                    if aname == "name":
                        md_name = aval
                    elif aname == "value":
                        md_val = aval
                if md_name and "applovin" in md_name.lower() and md_val:
                    v = md_val.strip()
                    if SDK_KEY_EXACT_RE.match(v) and v not in found:
                        found.append(v)

        pos += chunk_size

    # Fallback if string pool had `applovin.sdk.key` via resource indirection
    if not found and any("applovin" in s.lower() for s in strings):
        for s in strings:
            if SDK_KEY_EXACT_RE.match(s) and s not in found:
                found.append(s)

    return found


def _extract_keys_from_plist_obj(obj: object, found: list[str], key_hint: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            _extract_keys_from_plist_obj(v, found, ks)
    elif isinstance(obj, list):
        for item in obj:
            _extract_keys_from_plist_obj(item, found, key_hint)
    elif isinstance(obj, str):
        s = obj.strip()
        if SDK_KEY_EXACT_RE.match(s) and ("applovin" in key_hint.lower() or key_hint.lower() in ("sdkkey", "sdk_key", "key")):
            if s not in found:
                found.append(s)


# ---------------------------------------------------------------------------
# KeyStore Class
# ---------------------------------------------------------------------------

class KeyStore:
    """
    Thread-safe-ish in-memory registry mapping 54-char wire suffixes `sdk_key[32:86]`
    to full 86-char AppLovin SDK keys, with on-demand binary and live-traffic harvesting.
    """

    def __init__(self, cache_file: Path | str | None = None) -> None:
        self._by_suffix: dict[str, str] = {}
        self._sources: dict[str, str] = {}
        self._binary_paths: list[Path] = []
        self._scanned_binaries_for_suffix: dict[str, set[Path]] = {}
        self._pending_suffixes: set[str] = set()
        self.cache_file: Path | None = Path(cache_file) if cache_file else None
        if self.cache_file and self.cache_file.is_file():
            self.load_keyfile(self.cache_file)

    def __len__(self) -> int:
        return len(self._by_suffix)

    @property
    def keys_by_suffix(self) -> dict[str, str]:
        return dict(self._by_suffix)

    def add_key(self, sdk_key: str, source: str = "manual") -> bool:
        """Register an 86-character AppLovin SDK key. Returns True if newly added."""
        k = sdk_key.strip()
        if len(k) < 86 or not SDK_KEY_EXACT_RE.match(k[:86]):
            return False
        k86 = k[:86]
        suf = k86[32:86]
        is_new = suf not in self._by_suffix
        self._by_suffix[suf] = k86
        if is_new:
            self._sources[suf] = source
            self._pending_suffixes.discard(suf)
            if self.cache_file:
                self._persist_cache()
        return is_new

    def add_keys(self, keys: Iterable[str], source: str = "manual") -> int:
        return sum(1 for k in keys if self.add_key(k, source=source))

    def register_binary_path(self, path: Path | str, eager_manifest_scan: bool = True) -> int:
        """
        Register an `.apk`, `.apks`, `.ipa`, or directory of app binaries.
        Optionally performs a fast manifest/plist scan immediately and keeps binaries
        indexed for on-demand 54-char suffix recovery (for Flutter/RN/DEX keys).
        """
        p = Path(path)
        bins: list[Path] = []
        if p.is_file() and p.suffix.lower() in (".apk", ".apks", ".ipa"):
            bins.append(p)
        elif p.is_dir():
            for ext in ("*.apk", "*.apks", "*.ipa"):
                bins.extend(sorted(p.rglob(ext)))

        added = 0
        for bp in bins:
            if bp not in self._binary_paths:
                self._binary_paths.append(bp)
            if eager_manifest_scan:
                added += self.extract_from_binary(bp, fast_manifest_only=True)
        return added

    def load_keyfile(self, path: Path | str) -> int:
        """Load SDK keys from a JSON list/dict or plain-text newline-delimited file."""
        p = Path(path)
        txt = p.read_text(encoding="utf-8").strip()
        if not txt:
            return 0
        added = 0
        try:
            obj = json.loads(txt)
            if isinstance(obj, list):
                for item in obj:
                    if isinstance(item, str):
                        added += int(self.add_key(item, source=f"file:{p.name}"))
                    elif isinstance(item, dict) and "sdk_key" in item:
                        added += int(self.add_key(str(item["sdk_key"]), source=f"file:{p.name}"))
            elif isinstance(obj, dict):
                for k, v in obj.items():
                    if isinstance(v, str) and len(v) >= 86:
                        added += int(self.add_key(v, source=f"file:{p.name}"))
                    elif isinstance(v, dict) and isinstance(v.get("full_sdk_key"), str):
                        added += int(self.add_key(v["full_sdk_key"], source=f"file:{p.name}"))
                    elif isinstance(k, str) and len(k) >= 86:
                        added += int(self.add_key(k, source=f"file:{p.name}"))
            return added
        except json.JSONDecodeError:
            pass

        for line in txt.splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                added += int(self.add_key(line, source=f"file:{p.name}"))
        return added

    def _persist_cache(self) -> None:
        if not self.cache_file:
            return
        try:
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                suf: {"sdk_key": full_k, "source": self._sources.get(suf, "unknown")}
                for suf, full_k in sorted(self._by_suffix.items())
            }
            self.cache_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except Exception:
            pass

    def resolve_suffix(self, suffix_54: str) -> str | None:
        """
        Return the full 86-character SDK key for `suffix_54` (`sdk_key[32:86]`).
        If not yet cached, lazily scans any registered `.apk`/`.apks`/`.ipa` archives
        for the exact 54-char suffix (ASCII & UTF-16LE).
        """
        if suffix_54 in self._by_suffix:
            return self._by_suffix[suffix_54]

        self._pending_suffixes.add(suffix_54)
        already = self._scanned_binaries_for_suffix.setdefault(suffix_54, set())
        for bp in self._binary_paths:
            if bp in already:
                continue
            already.add(bp)
            self._scan_archive_for_suffixes(bp, {suffix_54})
            if suffix_54 in self._by_suffix:
                return self._by_suffix[suffix_54]
        return None

    def harvest_from_bytes(self, blob: bytes, source: str = "traffic") -> list[str]:
        """
        Passively inspect cleartext HTTP URLs, headers, or JSON/HTML/JS bodies for:
          1. Any 86-char key matching a pending 54-char wire suffix (`<32chars><suffix54>`), OR
          2. Any 86-char key appearing near AppLovin context markers (`sdk_key`, `applovin`).
        Returns list of newly discovered full 86-char keys.
        """
        if len(blob) < 86:
            return []
        newly_found: list[str] = []

        # 1. Exact suffix match against any pending wire suffixes (zero false positives)
        for suf in list(self._pending_suffixes):
            sb = suf.encode("ascii")
            idx = blob.find(sb)
            while idx != -1:
                if idx >= 32 and blob[idx - 1 : idx] != b":":
                    cand = blob[idx - 32 : idx + 54]
                    if SDK_KEY_BYTES_RE.fullmatch(cand):
                        k86 = cand.decode("ascii")
                        if self.add_key(k86, source=source):
                            newly_found.append(k86)
                        break
                idx = blob.find(sb, idx + 1)

        # 2. Context-assisted harvesting (e.g. `"sdk_key":"<86chars>"` or `sdk_key=<86chars>`)
        low = blob.lower()
        if b"applovin" in low or b"sdk_key" in low or b"sdkkey" in low:
            for m in re.finditer(
                rb"(?:sdk_?key|applovinsdkkey|applovin\.sdk\.key)[\"'=:\s]{1,12}([A-Za-z0-9_-]{86})(?![A-Za-z0-9_-])",
                blob,
                flags=re.IGNORECASE,
            ):
                k86 = m.group(1).decode("ascii")
                if self.add_key(k86, source=source):
                    newly_found.append(k86)

        return newly_found

    def extract_from_binary(self, binary_path: Path | str, fast_manifest_only: bool = False) -> int:
        """
        Extract AppLovin 86-char SDK keys directly from an `.apk`, `.apks`, or `.ipa`
        even before any network traffic is captured.
        """
        bp = Path(binary_path)
        if not bp.is_file():
            return 0
        added = 0
        try:
            with zipfile.ZipFile(bp, "r") as zf:
                added += self._extract_from_zip(zf, source_label=bp.name, fast_manifest_only=fast_manifest_only)
        except Exception:
            pass
        return added

    def _extract_from_zip(self, zf: zipfile.ZipFile, source_label: str, fast_manifest_only: bool) -> int:
        added = 0
        for name in zf.namelist():
            low = name.lower()
            if low.endswith(".apk"):
                try:
                    data = zf.read(name)
                    with zipfile.ZipFile(io.BytesIO(data), "r") as sub_zf:
                        added += self._extract_from_zip(
                            sub_zf, source_label=f"{source_label}!{Path(name).name}", fast_manifest_only=fast_manifest_only
                        )
                except Exception:
                    pass
                continue

            if low == "androidmanifest.xml" or low.endswith("/androidmanifest.xml"):
                try:
                    for k in extract_keys_from_axml(zf.read(name)):
                        added += int(self.add_key(k, source=f"{source_label}:{name}"))
                except Exception:
                    pass

            elif low.endswith("info.plist") and "watch" not in low:
                try:
                    pl = plistlib.loads(zf.read(name))
                    plist_keys: list[str] = []
                    _extract_keys_from_plist_obj(pl, plist_keys)
                    for k in plist_keys:
                        added += int(self.add_key(k, source=f"{source_label}:{name}"))
                except Exception:
                    pass

            elif not fast_manifest_only and (
                low.endswith((".dex", ".jsbundle", ".bundle", ".json"))
                or ("payload/" in low and ".app/" in low and "." not in Path(name).name)
                or low.endswith("app.framework/app")
                or low.endswith("libapp.so")
            ):
                try:
                    blob = zf.read(name)
                except Exception:
                    continue
                added += len(self.harvest_from_bytes(blob, source=f"{source_label}:{name}"))
                # Also check 256-byte windows around blind context markers
                for marker in _BLIND_CONTEXT_MARKERS:
                    idx = blob.find(marker)
                    while idx != -1:
                        win = blob[max(0, idx - 160) : idx + 256]
                        for m in SDK_KEY_BYTES_RE.finditer(win):
                            k86 = m.group(0).decode("ascii")
                            added += int(self.add_key(k86, source=f"{source_label}:{name}"))
                        idx = blob.find(marker, idx + 1)

        return added

    def _scan_archive_for_suffixes(self, bp: Path, suffixes: set[str]) -> int:
        if not suffixes or not bp.is_file():
            return 0
        ascii_map = {s.encode("ascii"): s for s in suffixes if s not in self._by_suffix}
        utf16_map = {s.encode("utf-16le"): s for s in suffixes if s not in self._by_suffix}
        if not ascii_map:
            return 0

        added = 0

        def scan_blob(data: bytes, entry_label: str) -> None:
            nonlocal added
            for sb, suf in list(ascii_map.items()):
                if suf in self._by_suffix:
                    continue
                idx = data.find(sb)
                while idx != -1:
                    if idx >= 32 and data[idx - 1 : idx] != b":":
                        cand = data[idx - 32 : idx + 54]
                        if SDK_KEY_BYTES_RE.fullmatch(cand):
                            if self.add_key(cand.decode("ascii"), source=entry_label):
                                added += 1
                            break
                    idx = data.find(sb, idx + 1)

            for usb, suf in list(utf16_map.items()):
                if suf in self._by_suffix:
                    continue
                idx = data.find(usb)
                while idx != -1:
                    if idx >= 64:
                        try:
                            s86 = data[idx - 64 : idx + 108].decode("utf-16le")
                            if SDK_KEY_EXACT_RE.match(s86):
                                if self.add_key(s86, source=entry_label):
                                    added += 1
                                break
                        except Exception:
                            pass
                    idx = data.find(usb, idx + 2)

        def walk_zip(zf: zipfile.ZipFile, label: str) -> None:
            for name in zf.namelist():
                if all(s in self._by_suffix for s in suffixes):
                    return
                low = name.lower()
                if low.endswith((".png", ".jpg", ".jpeg", ".webp", ".ttf", ".otf", ".mp3", ".mp4", ".ogg")):
                    continue
                try:
                    data = zf.read(name)
                except Exception:
                    continue
                if low.endswith(".apk"):
                    try:
                        with zipfile.ZipFile(io.BytesIO(data), "r") as sub_zf:
                            walk_zip(sub_zf, f"{label}!{Path(name).name}")
                    except Exception:
                        pass
                else:
                    if low.endswith(".plist") and data.startswith(b"bplist"):
                        try:
                            pl = plistlib.loads(data)
                            data = data + b"\n" + json.dumps(pl, default=str).encode("utf-8")
                        except Exception:
                            pass
                    scan_blob(data, f"{label}:{name}")

        try:
            with zipfile.ZipFile(bp, "r") as top_zf:
                walk_zip(top_zf, bp.name)
        except Exception:
            pass

        return added
