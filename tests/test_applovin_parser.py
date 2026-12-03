# -*- coding: utf-8 -*-
"""
Self-contained unit & integration test suite for `applovin-parser`
(including live `mitmproxy` addon and InteractiveContentview verification).

Uses exclusively synthetic keys and synthetic payloads (100% public-safe).
"""
from __future__ import annotations

import base64
import gzip
import io
import json
import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from applovin_parser import (  # noqa: E402
    KeyStore,
    decrypt_payload,
    encrypt_v1,
    encrypt_v2,
    extract_keys_from_axml,
    parse_envelope,
    scan_har_file,
    scan_http_exchange,
)
from applovin_parser.cli import main as cli_main  # noqa: E402
from applovin_parser.mitm_addon import AppLovinMitmAddon, AppLovinMitmContentview  # noqa: E402

# Synthetic 86-character test SDK keys (32-char secret prefix + 54-char wire suffix)
SYNTH_KEY_A = "TestSecretPrefix0123456789ABCDEF" + " WireSuffix54CharsForUnitTestingAppLovinCipherEngine01".replace(" ", "_")
SYNTH_KEY_B = "Another32CharSecretPrefix_XYZ987" + "Second54CharPublicWireSuffixForMediationBidderTokens02"
assert len(SYNTH_KEY_A) == 86
assert len(SYNTH_KEY_B) == 86

GIF_1X1 = bytes.fromhex(
    "47494638396101000100800000ffffff00000021f90401000000002c00000000010001000002024401003b"
)


def _build_minimal_axml_with_meta_data(meta_name: str, meta_value: str) -> bytes:
    """Construct a valid minimal Android Binary XML (`RES_XML_TYPE = 0x00080003`) in UTF-16LE."""
    pool_strs = ["meta-data", "name", "value", meta_name, meta_value]
    encoded_entries = []
    for s in pool_strs:
        u16 = s.encode("utf-16le")
        encoded_entries.append(struct.pack("<H", len(s)) + u16 + b"\x00\x00")

    offsets = []
    cur = 0
    for e in encoded_entries:
        offsets.append(cur)
        cur += len(e)
    pool_blob = b"".join(encoded_entries)
    while len(pool_blob) % 4 != 0:
        pool_blob += b"\x00"

    sp_header_size = 28
    strings_start = sp_header_size + len(offsets) * 4
    sp_chunk_size = strings_start + len(pool_blob)
    sp_chunk = (
        struct.pack("<HHI", 0x0001, sp_header_size, sp_chunk_size)
        + struct.pack("<IIIII", len(pool_strs), 0, 0, strings_start, 0)
        + b"".join(struct.pack("<I", o) for o in offsets)
        + pool_blob
    )

    # RES_XML_START_ELEMENT_TYPE (0x0102) with 2 attributes (`name` and `value`)
    attr1 = struct.pack("<iiiHBBI", -1, 1, 3, 8, 0, 0x03, 3)
    attr2 = struct.pack("<iiiHBBI", -1, 2, 4, 8, 0, 0x03, 4)
    elem_header_size = 16
    elem_chunk_size = 36 + len(attr1) + len(attr2)
    elem_chunk = (
        struct.pack("<HHI", 0x0102, elem_header_size, elem_chunk_size)
        + struct.pack("<II", 1, 0xFFFFFFFF)
        + struct.pack("<iiHHH", -1, 0, 20, 20, 2)
        + struct.pack("<HHH", 0, 0, 0)
        + attr1
        + attr2
    )

    total_size = 8 + len(sp_chunk) + len(elem_chunk)
    return struct.pack("<II", 0x00080003, total_size) + sp_chunk + elem_chunk


class TestAppLovinParser(unittest.TestCase):
    def test_v1_android_and_ios_roundtrip(self) -> None:
        sample = {
            "device_info": {
                "idfa": "00000000-1111-2222-3333-444444444444",
                "idfv": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "dnt": False,
                "volume": 0.65,
            },
            "app_info": {"package_name": "com.example.demo", "sdk_version": "13.0.1"},
        }
        pt = json.dumps(sample)
        # Test both normal epoch ms and high-bit u64 nonce (tests signed 64-bit shift!)
        for plat in ("android", "ios"):
            for ts in (1764770000123, 0xF123456789ABCDEF):
                wire = encrypt_v1(pt, SYNTH_KEY_A, platform=plat, timestamp_ms=ts)
                env = parse_envelope(wire)
                self.assertIsNotNone(env)
                assert env is not None
                self.assertEqual(env.version, "1")
                self.assertEqual(env.sdk_key_suffix, SYNTH_KEY_A[32:86])

                dec = decrypt_payload(wire, SYNTH_KEY_A)
                self.assertEqual(dec.content_kind, "json")
                self.assertEqual(dec.timestamp_ms, ts)
                self.assertEqual(dec.json_data, sample)

    def test_v1_encrypted_gif89a_pixel(self) -> None:
        wire_gif = encrypt_v1(GIF_1X1, SYNTH_KEY_A, platform="ios", timestamp_ms=1764770000999)
        dec = decrypt_payload(wire_gif, SYNTH_KEY_A)
        self.assertEqual(dec.content_kind, "gif")
        self.assertEqual(dec.plaintext_bytes, GIF_1X1)

    def test_v2_raw_and_chunked_b64_bidder_token(self) -> None:
        sample = {
            "device_info": {"idfa": "11111111-2222-3333-4444-555555555555", "dnt": True},
            "installed_mediation_adapters": [{"class": "VungleMediationAdapter"}, {"class": "GoogleMediationAdapter"}],
        }
        pt = json.dumps(sample).encode("utf-8")

        # Mode A: raw binary HTTP body (z=false)
        wire_raw = encrypt_v2(pt, SYNTH_KEY_B, base64_armor=False, timestamp_ms=1764771111222)
        dec_raw = decrypt_payload(wire_raw, SYNTH_KEY_B)
        self.assertEqual(dec_raw.version, "2")
        self.assertEqual(dec_raw.armor_mode, "raw_binary")
        self.assertEqual(dec_raw.uncompressed_len_header, len(pt))
        self.assertEqual(dec_raw.json_data, sample)

        # Mode B: chunked custom-Base64 bidder token (z=true)
        wire_tok = encrypt_v2(pt, SYNTH_KEY_B, base64_armor=True, timestamp_ms=1764771111222)
        self.assertTrue(all(32 <= b < 127 for b in wire_tok))
        dec_tok = decrypt_payload(wire_tok, SYNTH_KEY_B)
        self.assertEqual(dec_tok.armor_mode, "custom_b64_chunked")
        self.assertEqual(dec_tok.json_data, sample)

    def test_static_axml_apk_and_ipa_key_extraction(self) -> None:
        axml = _build_minimal_axml_with_meta_data("applovin.sdk.key", SYNTH_KEY_A)
        self.assertEqual(extract_keys_from_axml(axml), [SYNTH_KEY_A])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1. Build synthetic .apk with compiled AXML
            apk_path = tmp_dir / "sample.apk"
            with zipfile.ZipFile(apk_path, "w") as zf:
                zf.writestr("AndroidManifest.xml", axml)

            # 2. Build synthetic .ipa with binary Info.plist (`AppLovinSdkKey`) + RN bundle suffix key
            ipa_path = tmp_dir / "sample.ipa"
            bplist = plistlib.dumps({"CFBundleIdentifier": "com.example.ios", "AppLovinSdkKey": SYNTH_KEY_B}, fmt=plistlib.FMT_BINARY)
            with zipfile.ZipFile(ipa_path, "w") as zf:
                zf.writestr("Payload/Demo.app/Info.plist", bplist)

            ks = KeyStore()
            added = ks.register_binary_path(tmp_dir, eager_manifest_scan=True)
            self.assertEqual(added, 2)
            self.assertEqual(ks.resolve_suffix(SYNTH_KEY_A[32:86]), SYNTH_KEY_A)
            self.assertEqual(ks.resolve_suffix(SYNTH_KEY_B[32:86]), SYNTH_KEY_B)

    def test_embedded_bidder_token_and_har_scanner(self) -> None:
        bid_tok = encrypt_v2({"bid_signal": "applovin_max", "device_info": {"idfv": "V-1"}}, SYNTH_KEY_B, base64_armor=True).decode("ascii")
        vungle_outer = gzip.compress(json.dumps({"app": "demo", "bid_tokens": [bid_tok]}).encode("utf-8"))

        ks = KeyStore()
        ks.add_key(SYNTH_KEY_B)
        items = scan_http_exchange(
            url="https://adx.ads.vungle.com/api/v7/ads",
            method="POST",
            req_body=vungle_outer,
            resp_body=b"{}",
            keystore=ks,
            req_headers={"Content-Encoding": "gzip"},
        )
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].location, "embedded_bidder_token")
        assert items[0].decrypted is not None
        self.assertEqual(items[0].decrypted.json_data["bid_signal"], "applovin_max")

        # Also test two-pass HAR scan where the SDK key appears in a separate cleartext HAR entry!
        v1_req = encrypt_v1({"device_info": {"idfa": "IDFA-TEST-1", "dnt": False}}, SYNTH_KEY_A).decode("ascii")
        har_doc = {
            "log": {
                "entries": [
                    {
                        "startedDateTime": "2026-12-03T12:00:00Z",
                        "request": {
                            "method": "POST",
                            "url": "https://ms.applovin.com/5.0/i",
                            "headers": [],
                            "postData": {"text": v1_req},
                        },
                        "response": {
                            "status": 200,
                            "headers": [],
                            "content": {
                                "encoding": "base64",
                                "text": base64.b64encode(encrypt_v1(GIF_1X1, SYNTH_KEY_A)).decode("ascii"),
                            },
                        },
                    },
                    {
                        "startedDateTime": "2026-12-03T12:00:02Z",
                        "request": {
                            "method": "GET",
                            "url": f"https://d.applovin.com/init?sdk_key={SYNTH_KEY_A}",
                            "headers": [],
                        },
                        "response": {"status": 200, "headers": [], "content": {"text": "{}"}},
                    },
                ]
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            hp = Path(tmp) / "capture.har"
            out_jsonl = Path(tmp) / "out.jsonl"
            hp.write_text(json.dumps(har_doc), encoding="utf-8")

            rc = cli_main(["scan-har", str(hp), "-o", str(out_jsonl)])
            self.assertEqual(rc, 0)
            lines = [json.loads(l) for l in out_jsonl.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(lines), 1)
            self.assertEqual(len(lines[0]["items"]), 2)
            self.assertTrue(all(it["decrypted_ok"] for it in lines[0]["items"]))

    def test_mitmproxy_addon_and_interactive_contentview(self) -> None:
        try:
            from mitmproxy.contentviews import Metadata
            from mitmproxy.test import tflow
        except ImportError:
            self.skipTest("mitmproxy not installed")

        ks = KeyStore()
        addon = AppLovinMitmAddon(keystore=ks)
        cv = AppLovinMitmContentview(ks)

        req_payload = {"device_info": {"idfa": "SYNTH-IDFA", "idfv": "SYNTH-IDFV", "dnt": False}}
        wire_v2 = encrypt_v2(json.dumps(req_payload), SYNTH_KEY_A, base64_armor=False, timestamp_ms=1764772222333)
        wire_resp = encrypt_v1(json.dumps({"status": "ok", "ads": []}), SYNTH_KEY_A, platform="android")

        # 1. Flow arrives BEFORE SDK key is known -> marked pending
        f1 = tflow.tflow(resp=True)
        f1.request.url = "https://ms4.applovin.com/1.0/mediate"
        f1.request.method = "POST"
        f1.request.raw_content = wire_v2
        f1.response.raw_content = wire_resp
        addon.request(f1)
        addon.response(f1)
        self.assertIn("key-missing", f1.comment)

        # 2. Subsequent flow leaks cleartext sdk_key -> addon auto-harvests key AND backfills f1!
        f2 = tflow.tflow(resp=True)
        f2.request.url = f"https://example-config.test/bootstrap?sdk_key={SYNTH_KEY_A}"
        addon.request(f2)
        self.assertIn("req:v2:json", f1.comment)
        self.assertIn("IDs=idfa+idfv", f1.comment)
        self.assertEqual(f1.metadata["applovin"][0]["payload"], req_payload)

        # 3. Verify InteractiveContentview prettify + live reencode!
        meta = Metadata(original_data=wire_v2)
        self.assertGreater(cv.render_priority(wire_v2, meta), 2.0)
        pretty = cv.prettified = cv.prettify(wire_v2, meta)
        pretty_obj = json.loads(pretty)
        self.assertEqual(pretty_obj["payload"]["device_info"]["idfa"], "SYNTH-IDFA")

        # Edit IDFA inside mitmproxy's interactive view and re-encrypt back to AppLovin v2 wire bytes!
        pretty_obj["payload"]["device_info"]["idfa"] = "00000000-0000-0000-0000-000000000000"
        pretty_obj["payload"]["device_info"]["dnt"] = True
        reencoded = cv.reencode(json.dumps(pretty_obj), meta)
        re_dec = decrypt_payload(reencoded, SYNTH_KEY_A)
        self.assertEqual(re_dec.json_data["device_info"]["idfa"], "00000000-0000-0000-0000-000000000000")
        self.assertTrue(re_dec.json_data["device_info"]["dnt"])


if __name__ == "__main__":
    unittest.main()
