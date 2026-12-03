# -*- coding: utf-8 -*-
"""
Wire-Level AppLovin Flow / HAR Scanner & Structured Telemetry Extractor.

Detects and decrypts AppLovin payloads across all four wire locations:
  1. Direct HTTP request bodies (`1:...` and `2:...` raw or Base64)
  2. Direct HTTP response bodies (`1:...` and `2:...`, including `GIF89a` pixels)
  3. URL query parameters (`?p=1:...`, `?data=1:...`, etc.)
  4. Embedded AppLovin bidder tokens inside third-party mediation requests
     (Vungle/Liftoff, IronSource/LevelPlay, Unity, AdMob, etc., including GZIP bodies)
"""
from __future__ import annotations

import base64
import gzip
import json
import urllib.parse
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .cipher import (
    EMBEDDED_TOKEN_RE,
    DecryptedPayload,
    ParsedEnvelope,
    decrypt_payload,
    parse_envelope,
)
from .keys import KeyStore

APPLOVIN_DOMAINS = ("applovin.com", "applvn.com")


@dataclass
class DecryptedItem:
    """A single AppLovin payload found (decrypted or key-missing) inside an HTTP exchange."""
    location: str  # "request_body" | "response_body" | "query_param:<name>" | "embedded_bidder_token"
    envelope: ParsedEnvelope
    decrypted: DecryptedPayload | None
    telemetry: dict[str, Any] | None = None
    error: str | None = None

    def to_dict(self, include_full_json: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "location": self.location,
            "version": self.envelope.version,
            "platform_family": self.envelope.platform_family,
            "salt_sha1": self.envelope.salt_sha1,
            "sdk_key_suffix": self.envelope.sdk_key_suffix,
            "decrypted_ok": self.decrypted is not None,
        }
        if self.decrypted is not None:
            out.update(self.decrypted.to_metadata_dict())
            if self.telemetry:
                out["telemetry_summary"] = self.telemetry
            if include_full_json:
                if self.decrypted.json_data is not None:
                    out["payload"] = self.decrypted.json_data
                elif self.decrypted.content_kind == "gif":
                    out["payload_gif_hex"] = self.decrypted.plaintext_bytes.hex()
                elif self.decrypted.text is not None:
                    out["payload_text"] = self.decrypted.text
                else:
                    out["payload_b64"] = base64.b64encode(self.decrypted.plaintext_bytes).decode("ascii")
        elif self.error:
            out["error"] = self.error
        return out


# ---------------------------------------------------------------------------
# Structured Privacy & Telemetry Summarizer
# ---------------------------------------------------------------------------

def summarize_applovin_json(obj: Any) -> dict[str, Any]:
    """
    Extract high-signal privacy, identifier, consent, and hardware-fingerprinting
    fields from a decrypted AppLovin JSON request or response.
    """
    if not isinstance(obj, dict):
        return {}

    summary: dict[str, Any] = {
        "identifiers": {},
        "consent_and_att": {},
        "app": {},
        "device_fingerprint": {},
    }

    dev = obj.get("device_info") if isinstance(obj.get("device_info"), dict) else {}
    app = obj.get("app_info") if isinstance(obj.get("app_info"), dict) else {}

    # 1. Identifiers (Note: on Android, AppLovin places GAID inside `device_info.idfa`!)
    for src_name, src_dict in (("root", obj), ("device_info", dev), ("app_info", app)):
        for k in (
            "idfa",
            "idfv",
            "advertising_id",
            "gaid",
            "api_did",
            "compass_random_token",
            "applovin_random_token",
            "cuid",
        ):
            val = src_dict.get(k)
            if val not in (None, ""):
                label = k if src_name == "root" else f"{src_name}.{k}"
                summary["identifiers"][label] = val

    # Check waterfall ad-response echoes (`ads[].mimp_urls`, `mclick_urls`)
    ads = obj.get("ads")
    if isinstance(ads, list) and ads:
        summary["ad_response_count"] = len(ads)
        echoed_params: set[str] = set()
        for ad in ads[:10]:
            if not isinstance(ad, dict):
                continue
            for url_list_key in ("mimp_urls", "mclick_urls", "imp_urls"):
                ulist = ad.get(url_list_key)
                if isinstance(ulist, list):
                    for u in ulist[:5]:
                        if isinstance(u, str):
                            for qk, qv in urllib.parse.parse_qsl(urllib.parse.urlsplit(u).query):
                                if qv and any(t in qk.lower() for t in ("idfa", "idfv", "advertising_id", "gaid", "did")):
                                    echoed_params.add(f"{qk}={qv}")
        if echoed_params:
            summary["identifiers"]["response_ad_markup_echoes"] = sorted(echoed_params)

    # 2. Consent / ATT / Do-Not-Track state
    for k in ("dnt", "dnt_code", "att_info", "is_al_gdpr"):
        if k in dev:
            summary["consent_and_att"][k] = dev[k]
    for k in ("has_user_consent", "is_age_restricted_user", "do_not_sell", "tcf"):
        if k in obj:
            summary["consent_and_att"][k] = obj[k]

    # 3. App & SDK metadata
    for k in ("package_name", "app_name", "app_version", "sdk_version", "mediator", "test_ads"):
        if k in app:
            summary["app"][k] = app[k]
        elif k in obj:
            summary["app"][k] = obj[k]

    # 4. Device / UI / Audio / Network fingerprint signals
    for k in (
        "os",
        "platform",
        "model",
        "brand",
        "revision",
        "locale",
        "tz_offset",
        "carrier",
        "mcc",
        "mnc",
        "sim",
        "network",
        "volume",
        "mute_switch",
        "font",
        "scale",
        "dx",
        "dy",
        "ppi",
        "ua",
        "batterylevel",
        "battery_state",
    ):
        if k in dev:
            summary["device_fingerprint"][k] = dev[k]

    adapters = obj.get("installed_mediation_adapters") or app.get("installed_mediation_adapters")
    if isinstance(adapters, list):
        summary["installed_mediation_adapters_count"] = len(adapters)

    # Prune empty sub-dicts
    return {k: v for k, v in summary.items() if v not in ({}, [], None)}


# ---------------------------------------------------------------------------
# Generic HTTP Exchange Scanner
# ---------------------------------------------------------------------------

def _maybe_decompress_http_body(raw: bytes, content_encoding: str = "") -> bytes:
    if not raw:
        return b""
    ce = content_encoding.lower().strip()
    if raw[:2] == b"\x1f\x8b" or ce in ("gzip", "x-gzip"):
        try:
            return gzip.decompress(raw)
        except Exception:
            return raw
    if ce == "deflate":
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return zlib.decompress(raw, wbits)
            except Exception:
                pass
    return raw


def _decrypt_with_keystore(raw_blob: bytes, location: str, keystore: KeyStore) -> DecryptedItem | None:
    env = parse_envelope(raw_blob)
    if env is None:
        return None
    full_key = keystore.resolve_suffix(env.sdk_key_suffix)
    if not full_key:
        return DecryptedItem(
            location=location,
            envelope=env,
            decrypted=None,
            error=f"Missing 86-char SDK key for suffix '{env.sdk_key_suffix}'",
        )
    try:
        dec = decrypt_payload(raw_blob, full_key)
        telem = summarize_applovin_json(dec.json_data) if dec.json_data is not None else None
        return DecryptedItem(location=location, envelope=env, decrypted=dec, telemetry=telem)
    except Exception as exc:
        return DecryptedItem(location=location, envelope=env, decrypted=None, error=str(exc))


def scan_http_exchange(
    url: str,
    method: str,
    req_body: bytes,
    resp_body: bytes,
    keystore: KeyStore,
    req_headers: dict[str, str] | None = None,
    resp_headers: dict[str, str] | None = None,
    harvest_keys: bool = True,
) -> list[DecryptedItem]:
    """
    Inspect a complete HTTP request/response pair (URL, headers, request body,
    and response body) for AppLovin payloads and embedded bidder tokens.
    """
    req_h = {k.lower(): v for k, v in (req_headers or {}).items()}
    resp_h = {k.lower(): v for k, v in (resp_headers or {}).items()}

    req_dec_body = _maybe_decompress_http_body(req_body, req_h.get("content-encoding", ""))
    resp_dec_body = _maybe_decompress_http_body(resp_body, resp_h.get("content-encoding", ""))

    # 1. Passively harvest any cleartext 86-char SDK keys present in URL/headers/bodies
    if harvest_keys:
        keystore.harvest_from_bytes(url.encode("utf-8", errors="ignore"), source="http_url")
        if req_h:
            hdr_blob = "\n".join(f"{k}: {v}" for k, v in req_h.items()).encode("utf-8", errors="ignore")
            keystore.harvest_from_bytes(hdr_blob, source="http_req_headers")
        if req_dec_body and not req_dec_body.startswith((b"1:", b"2:")):
            keystore.harvest_from_bytes(req_dec_body, source="http_req_body")
        if resp_dec_body and not resp_dec_body.startswith((b"1:", b"2:")):
            keystore.harvest_from_bytes(resp_dec_body, source="http_resp_body")

    parsed_url = urllib.parse.urlsplit(url)
    host = (parsed_url.hostname or "").lower()
    is_applovin_host = any(host == d or host.endswith("." + d) for d in APPLOVIN_DOMAINS)

    items: list[DecryptedItem] = []

    # 2. Check URL query parameters (`?p=1:...`, etc.)
    if parsed_url.query and ("1:" in parsed_url.query or "2:" in parsed_url.query):
        for qk, qv in urllib.parse.parse_qsl(parsed_url.query):
            if qv.startswith(("1:", "2:")):
                item = _decrypt_with_keystore(qv.encode("latin-1", errors="ignore"), f"query_param:{qk}", keystore)
                if item is not None:
                    items.append(item)

    # 3. Direct request body (`1:...` or `2:...`)
    if req_dec_body and req_dec_body.lstrip().startswith((b"1:", b"2:")):
        item = _decrypt_with_keystore(req_dec_body, "request_body", keystore)
        if item is not None:
            items.append(item)
    # 4. Embedded AppLovin bidder tokens inside third-party mediation requests (e.g. Vungle, IronSource)
    elif req_dec_body and not is_applovin_host and (b"1:" in req_dec_body or b"2:" in req_dec_body):
        for m in EMBEDDED_TOKEN_RE.finditer(req_dec_body):
            item = _decrypt_with_keystore(m.group(0), "embedded_bidder_token", keystore)
            if item is not None:
                items.append(item)

    # 5. Direct response body (`1:...` or `2:...`)
    if resp_dec_body and resp_dec_body.lstrip().startswith((b"1:", b"2:")):
        item = _decrypt_with_keystore(resp_dec_body, "response_body", keystore)
        if item is not None:
            items.append(item)
    elif resp_dec_body and not is_applovin_host and (b"1:" in resp_dec_body or b"2:" in resp_dec_body):
        for m in EMBEDDED_TOKEN_RE.finditer(resp_dec_body):
            item = _decrypt_with_keystore(m.group(0), "embedded_response_token", keystore)
            if item is not None:
                items.append(item)

    return items


# ---------------------------------------------------------------------------
# HAR File Reader (Supports both standard base64 and mitmproxy HAR exports)
# ---------------------------------------------------------------------------

def _recover_har_bytes(blob_dict: dict[str, Any] | None) -> bytes:
    if not blob_dict:
        return b""
    txt = blob_dict.get("text")
    if not txt or not isinstance(txt, str):
        return b""
    enc = str(blob_dict.get("encoding") or blob_dict.get("_encoding") or "").lower()
    if enc == "base64":
        try:
            return base64.b64decode(txt, validate=False)
        except Exception:
            return b""

    # Exact mitmproxy HAR `postData.text` / `content.text` byte recovery:
    # mitmproxy decodes non-base64 bodies using charset from mimeType (defaulting to
    # utf-8 for *json* and latin-1 for octet-stream / text/plain).
    mime = str(blob_dict.get("mimeType") or "").lower()
    charset = None
    if ";" in mime:
        for part in mime.split(";")[1:]:
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() == "charset":
                    charset = v.strip()
                    break
    if not charset:
        charset = "utf-8" if "json" in mime else "latin-1"
    try:
        return txt.encode(charset, errors="strict")
    except (LookupError, UnicodeEncodeError):
        try:
            return txt.encode("latin-1", errors="strict")
        except UnicodeEncodeError:
            return txt.encode("utf-8", errors="surrogateescape")


def scan_har_file(har_path: Path | str, keystore: KeyStore) -> Iterator[dict[str, Any]]:
    """
    Two-pass scan over a `.har` file:
      - Pass 1 harvests any cleartext 86-char AppLovin SDK keys anywhere in the HAR.
      - Pass 2 decrypts every AppLovin request, response, query param, and bidder token.
    """
    hp = Path(har_path)
    raw_file_bytes = hp.read_bytes()

    # Pre-register all 54-char wire suffixes appearing in this HAR so Pass 1 can match them!
    for m in EMBEDDED_TOKEN_RE.finditer(raw_file_bytes):
        suf = m.group(3).decode("ascii")
        keystore.resolve_suffix(suf)
    keystore.harvest_from_bytes(raw_file_bytes, source=f"har:{hp.name}")

    har_obj = json.loads(raw_file_bytes.decode("utf-8", errors="surrogateescape"))
    entries = har_obj.get("log", {}).get("entries", [])

    for idx, entry in enumerate(entries):
        req = entry.get("request", {})
        resp = entry.get("response", {})
        url = req.get("url", "")
        if not url:
            continue
        method = (req.get("method") or "GET").upper()
        req_h = {h.get("name", ""): h.get("value", "") for h in req.get("headers", []) if isinstance(h, dict)}
        resp_h = {h.get("name", ""): h.get("value", "") for h in resp.get("headers", []) if isinstance(h, dict)}
        req_b = _recover_har_bytes(req.get("postData"))
        resp_b = _recover_har_bytes(resp.get("content"))

        items = scan_http_exchange(
            url=url,
            method=method,
            req_body=req_b,
            resp_body=resp_b,
            keystore=keystore,
            req_headers=req_h,
            resp_headers=resp_h,
            harvest_keys=False,
        )
        if items:
            yield {
                "har_file": str(hp),
                "entry_index": idx,
                "startedDateTime": entry.get("startedDateTime"),
                "method": method,
                "url": url,
                "status": resp.get("status"),
                "items": [it.to_dict(include_full_json=True) for it in items],
            }
