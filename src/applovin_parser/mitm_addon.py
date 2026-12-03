# -*- coding: utf-8 -*-
"""
Live `mitmproxy` / `mitmdump` / `mitmweb` Addon & Interactive Contentview for AppLovin MAX.

Usage:
    # 1. Live capture / replay with automatic binary SDK-key extraction & JSONL streaming:
    mitmweb -s mitm_applovin.py --set applovin_binaries=C:/path/to/apks_or_ipas --set applovin_jsonl=applovin_live.jsonl

    # 2. Live capture providing explicit 86-char SDK key(s) or a keyfile:
    mitmdump -s mitm_applovin.py --set applovin_keys="86_CHAR_SDK_KEY_HERE"

    # 3. Replay an existing .mitm dump and export decrypted bodies:
    mitmdump -nr capture.mitm -s mitm_applovin.py --set applovin_binaries=./apps --set applovin_jsonl=out.jsonl

What this addon does automatically:
  - Registers a native **mitmproxy Contentview (`AppLovin MAX`)** (`InteractiveContentview` on
    mitmproxy 11+/12+) so clicking ANY encrypted `1:...` / `2:...` request, response, `GIF89a`
    pixel, or third-party Vungle/IronSource bidder-token payload in `mitmweb` or `mitmproxy`
    renders pretty-printed decrypted JSON directly in the UI *without mutating live wire bytes*
    (and even supports live re-encryption if you edit the JSON in `mitmproxy`!).
  - Passively harvests 86-character AppLovin SDK keys from cleartext init traffic in real time.
  - Annotates `flow.comment` and `flow.metadata["applovin"]` (and optional `X-AppLovin-Decrypted`
    headers) so encrypted IDFA/GAID/IDFV leaks stand out immediately in the flow list.
  - Optionally streams structured decrypted records to `--set applovin_jsonl=<path>`.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from .cipher import (
    EMBEDDED_TOKEN_RE,
    decrypt_payload,
    encrypt_v1,
    encrypt_v2,
    parse_envelope,
)
from .extractor import (
    APPLOVIN_DOMAINS,
    DecryptedItem,
    _maybe_decompress_http_body,
    scan_http_exchange,
    summarize_applovin_json,
)
from .keys import KeyStore


def _format_item_for_contentview(raw_data: bytes, keystore: KeyStore) -> str:
    """Format raw body or embedded bidder tokens into human-readable JSON/YAML for mitmproxy UI."""
    decompressed = _maybe_decompress_http_body(raw_data)
    env = parse_envelope(decompressed)

    if env is not None:
        full_key = keystore.resolve_suffix(env.sdk_key_suffix)
        if not full_key:
            return json.dumps(
                {
                    "_applovin_envelope": {
                        "status": "KEY_MISSING",
                        "version": env.version,
                        "platform_family": env.platform_family,
                        "salt_sha1": env.salt_sha1,
                        "sdk_key_suffix": env.sdk_key_suffix,
                        "hint": (
                            "Provide the 86-char SDK key via --set applovin_keys=<KEY>, "
                            "--set applovin_keyfile=<FILE>, or --set applovin_binaries=<APK_IPA_DIR>."
                        ),
                    }
                },
                indent=2,
            )
        dec = decrypt_payload(decompressed, full_key)
        if dec.json_data is not None:
            # Return clean JSON with a top `_applovin_meta` block so it is both valid JSON and re-encodable!
            wrapped = {
                "_applovin_meta": {
                    "version": dec.version,
                    "platform_family": dec.platform_family,
                    "timestamp_ms": dec.timestamp_ms,
                    "armor_mode": dec.armor_mode,
                    "sdk_key_suffix": dec.sdk_key_suffix,
                },
                "payload": dec.json_data,
            }
            return json.dumps(wrapped, indent=2, ensure_ascii=False)
        if dec.content_kind == "gif":
            return json.dumps(
                {
                    "_applovin_meta": dec.to_metadata_dict(),
                    "gif_ascii_header": dec.plaintext_bytes[:6].decode("ascii", errors="replace"),
                    "gif_hex": dec.plaintext_bytes.hex(),
                },
                indent=2,
            )
        return json.dumps(
            {
                "_applovin_meta": dec.to_metadata_dict(),
                "text": dec.text or dec.plaintext_bytes.hex(),
            },
            indent=2,
            ensure_ascii=False,
        )

    # Check for embedded AppLovin bidder tokens inside a third-party request (e.g. Vungle)
    tokens_out = []
    for m in EMBEDDED_TOKEN_RE.finditer(decompressed):
        tok_bytes = m.group(0)
        tok_env = parse_envelope(tok_bytes)
        if tok_env is None:
            continue
        fk = keystore.resolve_suffix(tok_env.sdk_key_suffix)
        if not fk:
            tokens_out.append(
                {
                    "status": "KEY_MISSING",
                    "version": tok_env.version,
                    "sdk_key_suffix": tok_env.sdk_key_suffix,
                }
            )
        else:
            dec = decrypt_payload(tok_bytes, fk)
            tokens_out.append(
                {
                    "meta": dec.to_metadata_dict(),
                    "payload": dec.json_data if dec.json_data is not None else dec.text,
                }
            )
    if tokens_out:
        return json.dumps({"_embedded_applovin_bidder_tokens": tokens_out}, indent=2, ensure_ascii=False)

    raise ValueError("Not an AppLovin encrypted payload")


def _reencode_from_contentview(prettified: str, original_data: bytes, keystore: KeyStore) -> bytes:
    """
    Re-encrypt edited JSON from mitmproxy's interactive editor back into valid
    AppLovin `v1` or `v2` wire format!
    """
    orig_env = parse_envelope(original_data)
    if orig_env is None:
        raise ValueError("Interactive re-encoding is only supported on direct AppLovin v1/v2 bodies")
    full_key = keystore.resolve_suffix(orig_env.sdk_key_suffix)
    if not full_key:
        raise ValueError(f"Cannot re-encrypt without full SDK key for suffix {orig_env.sdk_key_suffix}")

    edited_obj = json.loads(prettified)
    if isinstance(edited_obj, dict) and "_applovin_meta" in edited_obj and "payload" in edited_obj:
        meta = edited_obj["_applovin_meta"]
        inner_payload = edited_obj["payload"]
        ts_ms = meta.get("timestamp_ms")
        armor_mode = meta.get("armor_mode", "")
    else:
        inner_payload = edited_obj
        ts_ms = None
        armor_mode = ""

    pt_bytes = json.dumps(inner_payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if orig_env.version == "1":
        plat = "ios" if orig_env.platform_family == "ios_v1" else "android"
        return encrypt_v1(pt_bytes, full_key, platform=plat, timestamp_ms=ts_ms)
    return encrypt_v2(
        pt_bytes,
        full_key,
        base64_armor=(armor_mode == "custom_b64_chunked"),
        timestamp_ms=ts_ms,
    )


class AppLovinMitmContentview:
    """
    Native `mitmproxy` InteractiveContentview (compatible with mitmproxy 11+ / 12+).
    Automatically renders decrypted AppLovin JSON in `mitmproxy` & `mitmweb` and
    supports interactive JSON editing + re-encryption.
    """

    def __init__(self, keystore: KeyStore) -> None:
        self._keystore = keystore

    @property
    def name(self) -> str:
        return "AppLovin MAX"

    @property
    def syntax_highlight(self) -> str:
        # mitmproxy's built-in JSON contentview uses "yaml" syntax highlighting
        return "yaml"

    def render_priority(self, data: bytes, metadata: Any) -> float:
        if not data:
            return -1.0
        decomp = _maybe_decompress_http_body(data)
        if parse_envelope(decomp) is not None:
            return 2.5
        if (b"1:" in decomp or b"2:" in decomp) and EMBEDDED_TOKEN_RE.search(decomp):
            return 1.5
        return -1.0

    def prettify(self, data: bytes, metadata: Any) -> str:
        return _format_item_for_contentview(data, self._keystore)

    def reencode(self, prettified: str, metadata: Any) -> bytes:
        orig = getattr(metadata, "original_data", None) or b""
        return _reencode_from_contentview(prettified, orig, self._keystore)

    def __lt__(self, other: Any) -> bool:
        return self.name < getattr(other, "name", "")


class AppLovinMitmAddon:
    """Main `mitmproxy` event addon."""

    def __init__(self, keystore: KeyStore | None = None) -> None:
        self.keystore = keystore if keystore is not None else KeyStore()
        self.contentview = AppLovinMitmContentview(self.keystore)
        self._cv_registered = False
        self._configured_fingerprint: tuple[str, str, str] | None = None
        self._pending_flows: list[Any] = []

    # ------------------------------------------------------------------
    # mitmproxy Lifecycle Hooks
    # ------------------------------------------------------------------

    def load(self, loader: Any) -> None:
        loader.add_option(
            name="applovin_keys",
            typespec=str,
            default=os.environ.get("APPLOVIN_SDK_KEYS", ""),
            help="Comma-separated 86-char AppLovin SDK keys.",
        )
        loader.add_option(
            name="applovin_keyfile",
            typespec=str,
            default=os.environ.get("APPLOVIN_KEYFILE", ""),
            help="Path to JSON/text keyfile (also used to persist newly harvested SDK keys).",
        )
        loader.add_option(
            name="applovin_binaries",
            typespec=str,
            default=os.environ.get("APPLOVIN_BINARIES", ""),
            help="Path to APK/APKS/IPA file or directory for automatic AppLovin SDK key extraction.",
        )
        loader.add_option(
            name="applovin_jsonl",
            typespec=str,
            default=os.environ.get("APPLOVIN_JSONL", ""),
            help="Optional output .jsonl file path to log all decrypted AppLovin payloads live.",
        )
        loader.add_option(
            name="applovin_replace_body",
            typespec=bool,
            default=False,
            help="Replace flow request/response bodies with decrypted JSON after upstream response completes.",
        )
        loader.add_option(
            name="applovin_annotate_headers",
            typespec=bool,
            default=True,
            help="Add X-AppLovin-Decrypted-Summary response header and flow.comment annotations.",
        )

        # Register custom Contentview in mitmproxy UI / mitmweb
        try:
            from mitmproxy import contentviews
            contentviews.add(self.contentview)
            self._cv_registered = True
        except Exception:
            self._cv_registered = False

    def done(self) -> None:
        if self._cv_registered:
            try:
                from mitmproxy import contentviews
                if hasattr(contentviews, "remove"):
                    contentviews.remove(self.contentview)
            except Exception:
                pass

    def configure(self, updated: set[str]) -> None:
        try:
            from mitmproxy import ctx
            opts = ctx.options
        except Exception:
            return

        fp = (
            getattr(opts, "applovin_keys", ""),
            getattr(opts, "applovin_keyfile", ""),
            getattr(opts, "applovin_binaries", ""),
        )
        if fp == self._configured_fingerprint:
            return
        self._configured_fingerprint = fp

        raw_keys, keyfile, binaries = fp
        if keyfile:
            kf_path = Path(keyfile).expanduser()
            self.keystore.cache_file = kf_path
            if kf_path.is_file():
                n = self.keystore.load_keyfile(kf_path)
                self._log_info(f"[AppLovin] Loaded {n} SDK key(s) from {kf_path}")

        if raw_keys:
            parts = [p.strip() for p in raw_keys.replace(";", ",").split(",") if p.strip()]
            n = self.keystore.add_keys(parts, source="mitm_option")
            if n:
                self._log_info(f"[AppLovin] Added {n} SDK key(s) from --set applovin_keys")

        if binaries:
            for bpart in [p.strip() for p in binaries.split(os.pathsep) if p.strip()]:
                bp = Path(bpart).expanduser()
                if bp.exists():
                    n = self.keystore.register_binary_path(bp, eager_manifest_scan=True)
                    self._log_info(
                        f"[AppLovin] Indexed binary path {bp} ({n} manifest/plist SDK key(s) pre-extracted; "
                        f"total keys={len(self.keystore)})"
                    )

    def request(self, flow: Any) -> None:
        """Passively harvest cleartext SDK keys on outbound requests."""
        req = getattr(flow, "request", None)
        if req is None:
            return
        url = getattr(req, "pretty_url", "") or getattr(req, "url", "")
        raw_req = getattr(req, "raw_content", b"") or b""
        new_keys = []
        new_keys.extend(self.keystore.harvest_from_bytes(url.encode("utf-8", errors="ignore"), source="live_url"))
        if raw_req and not raw_req.startswith((b"1:", b"2:")):
            decomp = _maybe_decompress_http_body(raw_req, req.headers.get("content-encoding", ""))
            new_keys.extend(self.keystore.harvest_from_bytes(decomp, source="live_req_body"))
        if new_keys:
            self._log_info(f"[AppLovin] Auto-harvested {len(new_keys)} SDK key(s) from live request traffic!")
            self._retry_pending_flows()

    def response(self, flow: Any) -> None:
        """Decrypt request & response payloads once the HTTP exchange finishes."""
        self._process_completed_flow(flow, is_retry=False)

    # ------------------------------------------------------------------
    # Internal Processing & Annotation
    # ------------------------------------------------------------------

    def _process_completed_flow(self, flow: Any, is_retry: bool = False) -> bool:
        req = getattr(flow, "request", None)
        resp = getattr(flow, "response", None)
        if req is None:
            return False

        url = getattr(req, "pretty_url", "") or getattr(req, "url", "")
        method = getattr(req, "method", "GET")
        req_headers = dict(req.headers.items()) if hasattr(req, "headers") else {}
        resp_headers = dict(resp.headers.items()) if (resp is not None and hasattr(resp, "headers")) else {}
        raw_req = getattr(req, "raw_content", b"") or b""
        raw_resp = (getattr(resp, "raw_content", b"") or b"") if resp is not None else b""

        before_keys = len(self.keystore)
        items = scan_http_exchange(
            url=url,
            method=method,
            req_body=raw_req,
            resp_body=raw_resp,
            keystore=self.keystore,
            req_headers=req_headers,
            resp_headers=resp_headers,
            harvest_keys=not is_retry,
        )
        if len(self.keystore) > before_keys and not is_retry:
            self._retry_pending_flows()

        if not items:
            return False

        # Track flows that had missing keys so if a later init flow reveals the key, we backfill them!
        if any(it.decrypted is None for it in items) and not is_retry:
            if len(self._pending_flows) < 256 and flow not in self._pending_flows:
                self._pending_flows.append(flow)

        records = [it.to_dict(include_full_json=True) for it in items]
        if hasattr(flow, "metadata") and isinstance(flow.metadata, dict):
            flow.metadata["applovin"] = records

        opts = self._get_opts()
        annotate = True if opts is None else bool(getattr(opts, "applovin_annotate_headers", True))
        replace_body = False if opts is None else bool(getattr(opts, "applovin_replace_body", False))
        jsonl_path = "" if opts is None else str(getattr(opts, "applovin_jsonl", "") or "")

        summary_badge = self._build_flow_badge(items)
        if annotate:
            existing_comment = getattr(flow, "comment", "") or ""
            if "[AppLovin" not in existing_comment:
                flow.comment = f"{summary_badge} {existing_comment}".strip()
            elif is_retry:
                flow.comment = summary_badge
            if resp is not None and hasattr(resp, "headers"):
                resp.headers["X-AppLovin-Decrypted"] = summary_badge

        if replace_body:
            for it in items:
                if it.decrypted is None:
                    continue
                if it.location == "request_body" and it.decrypted.json_data is not None:
                    req.text = json.dumps(it.decrypted.json_data, indent=2, ensure_ascii=False)
                    req.headers["content-type"] = "application/json; charset=utf-8"
                    req.headers.pop("content-encoding", None)
                elif it.location == "response_body":
                    if it.decrypted.json_data is not None and resp is not None:
                        resp.text = json.dumps(it.decrypted.json_data, indent=2, ensure_ascii=False)
                        resp.headers["content-type"] = "application/json; charset=utf-8"
                        resp.headers.pop("content-encoding", None)
                    elif it.decrypted.content_kind == "gif" and resp is not None:
                        resp.raw_content = it.decrypted.plaintext_bytes
                        resp.headers["content-type"] = "image/gif"

        if jsonl_path and any(it.decrypted is not None for it in items):
            self._append_jsonl(jsonl_path, url, method, getattr(resp, "status_code", None), records)

        return any(it.decrypted is not None for it in items)

    def _retry_pending_flows(self) -> None:
        still_pending = []
        for f in self._pending_flows:
            ok = self._process_completed_flow(f, is_retry=True)
            if not ok:
                still_pending.append(f)
        self._pending_flows = still_pending

    @staticmethod
    def _build_flow_badge(items: list[DecryptedItem]) -> str:
        parts = []
        for it in items:
            loc_short = {
                "request_body": "req",
                "response_body": "resp",
                "embedded_bidder_token": "bidder-tok",
            }.get(it.location, it.location)
            if it.decrypted is None:
                parts.append(f"{loc_short}:v{it.envelope.version}(key-missing:{it.envelope.sdk_key_suffix[:8]}..)")
                continue
            d = it.decrypted
            tags = [f"{loc_short}:v{d.version}:{d.content_kind}"]
            if it.telemetry:
                ids = list(it.telemetry.get("identifiers", {}).keys())
                if ids:
                    clean_ids = [x.split(".")[-1] for x in ids[:3]]
                    tags.append("IDs=" + "+".join(clean_ids))
                dnt = it.telemetry.get("consent_and_att", {}).get("dnt")
                if dnt is not None:
                    tags.append(f"dnt={dnt}")
            parts.append(" ".join(tags))
        return "[AppLovin " + " | ".join(parts) + "]"

    @staticmethod
    def _append_jsonl(jsonl_path: str, url: str, method: str, status_code: int | None, records: list[dict[str, Any]]) -> None:
        p = Path(jsonl_path).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts_unix": round(time.time(), 3),
            "method": method,
            "url": url,
            "status_code": status_code,
            "applovin_items": records,
        }
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    @staticmethod
    def _get_opts() -> Any:
        try:
            from mitmproxy import ctx
            return ctx.options
        except Exception:
            return None

    @staticmethod
    def _log_info(msg: str) -> None:
        try:
            import logging
            logging.getLogger("applovin_parser").info(msg)
        except Exception:
            pass


addons = [AppLovinMitmAddon()]
