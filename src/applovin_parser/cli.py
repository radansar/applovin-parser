# -*- coding: utf-8 -*-
"""
Command-Line Interface for `applovin-parser`.

Subcommands:
  - `decrypt`      : Decrypt a single AppLovin `v1` or `v2` payload from argument, file, or stdin.
  - `inspect`      : Parse the 98-byte wire header (`version`, `salt`, `54-char suffix`) without a key.
  - `extract-keys` : Extract 86-char AppLovin SDK keys from APK / APKS / IPA binaries or HAR files.
  - `scan-har`     : Batch-decrypt all AppLovin requests, responses, pixels, and bidder tokens in HAR(s).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .cipher import EMBEDDED_TOKEN_RE, decrypt_payload, parse_envelope
from .extractor import scan_har_file, summarize_applovin_json
from .keys import KeyStore


def _build_keystore_from_args(args: argparse.Namespace) -> KeyStore:
    ks = KeyStore()
    for kf in getattr(args, "keyfile", None) or []:
        ks.load_keyfile(kf)
    for k in getattr(args, "sdk_key", None) or []:
        for part in k.replace(";", ",").split(","):
            if part.strip():
                ks.add_key(part.strip(), source="cli")
    for bp in getattr(args, "binaries", None) or []:
        ks.register_binary_path(bp, eager_manifest_scan=True)
    return ks


def _cmd_inspect(args: argparse.Namespace) -> int:
    raw = Path(args.infile).read_bytes() if args.infile else (
        args.payload.encode("latin-1") if args.payload else sys.stdin.buffer.read()
    )
    env = parse_envelope(raw)
    if env is None:
        print("Error: Input does not start with a valid AppLovin v1/v2 wire header.", file=sys.stderr)
        return 1
    info = {
        "version": env.version,
        "platform_family": env.platform_family,
        "salt_sha1": env.salt_sha1,
        "sdk_key_suffix_54": env.sdk_key_suffix,
        "ciphertext_tail_bytes": len(env.tail_bytes),
    }
    print(json.dumps(info, indent=2))
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    raw = Path(args.infile).read_bytes() if args.infile else (
        args.payload.encode("latin-1") if args.payload else sys.stdin.buffer.read()
    )
    env = parse_envelope(raw)
    if env is None:
        print("Error: Input does not start with a valid AppLovin v1/v2 wire header.", file=sys.stderr)
        return 1

    ks = _build_keystore_from_args(args)
    full_key = ks.resolve_suffix(env.sdk_key_suffix)
    if not full_key:
        print(
            f"Error: Missing 86-char SDK key for wire suffix '{env.sdk_key_suffix}'.\n"
            "Provide --sdk-key, --keyfile, or --binaries pointing to the APK/APKS/IPA.",
            file=sys.stderr,
        )
        return 2

    dec = decrypt_payload(raw, full_key)
    if args.raw:
        sys.stdout.buffer.write(dec.plaintext_bytes)
        return 0

    if args.meta:
        out = {
            "meta": dec.to_metadata_dict(),
            "telemetry_summary": summarize_applovin_json(dec.json_data) if dec.json_data is not None else None,
            "payload": dec.json_data if dec.json_data is not None else (
                dec.text if dec.text is not None else dec.plaintext_bytes.hex()
            ),
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
    elif dec.json_data is not None:
        print(json.dumps(dec.json_data, indent=2, ensure_ascii=False))
    elif dec.text is not None:
        print(dec.text)
    else:
        print(json.dumps({"meta": dec.to_metadata_dict(), "hex": dec.plaintext_bytes.hex()}, indent=2))
    return 0


def _cmd_extract_keys(args: argparse.Namespace) -> int:
    ks = KeyStore()
    targets: list[Path] = []
    for raw_p in args.paths:
        p = Path(raw_p)
        if p.is_file():
            targets.append(p)
        elif p.is_dir():
            for ext in ("*.apk", "*.apks", "*.ipa", "*.har"):
                targets.extend(sorted(p.rglob(ext)))

    for tp in targets:
        suf_low = tp.suffix.lower()
        if suf_low == ".har":
            blob = tp.read_bytes()
            for m in EMBEDDED_TOKEN_RE.finditer(blob):
                ks.resolve_suffix(m.group(3).decode("ascii"))
            ks.harvest_from_bytes(blob, source=f"har:{tp.name}")
        elif suf_low in (".apk", ".apks", ".ipa"):
            ks.extract_from_binary(tp, fast_manifest_only=not args.deep)

    result = {
        suf: {"sdk_key": full_k, "source": ks._sources.get(suf, "unknown")}
        for suf, full_k in sorted(ks.keys_by_suffix.items())
    }
    txt = json.dumps(result, indent=2)
    if args.output:
        Path(args.output).write_text(txt + "\n", encoding="utf-8")
        print(f"Extracted {len(result)} unique 86-char AppLovin SDK key(s) -> {args.output}", file=sys.stderr)
    else:
        print(txt)
    return 0


def _cmd_scan_har(args: argparse.Namespace) -> int:
    ks = _build_keystore_from_args(args)
    har_files: list[Path] = []
    for raw_p in args.hars:
        p = Path(raw_p)
        if p.is_file():
            har_files.append(p)
        elif p.is_dir():
            har_files.extend(sorted(p.rglob("*.har")))

    out_fh = Path(args.output).open("w", encoding="utf-8") if args.output else None
    total_exchanges = 0
    total_items = 0
    decrypted_items = 0

    try:
        for hp in har_files:
            for rec in scan_har_file(hp, ks):
                total_exchanges += 1
                for it in rec["items"]:
                    total_items += 1
                    if it["decrypted_ok"]:
                        decrypted_items += 1
                line = json.dumps(rec, ensure_ascii=False)
                if out_fh is not None:
                    out_fh.write(line + "\n")
                else:
                    print(line)
    finally:
        if out_fh is not None:
            out_fh.close()

    print(
        f"[applovin-parser] Scanned {len(har_files)} HAR(s): "
        f"{decrypted_items}/{total_items} payload(s) decrypted across {total_exchanges} HTTP exchange(s).",
        file=sys.stderr,
    )
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="applovin-parser",
        description="Decrypt and inspect AppLovin MAX v1/v2 payloads, extract SDK keys, and scan HAR captures.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    def add_key_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("-k", "--sdk-key", action="append", help="86-char AppLovin SDK key (repeatable or comma-separated).")
        sp.add_argument("--keyfile", action="append", help="JSON or newline-delimited SDK keyfile.")
        sp.add_argument("-b", "--binaries", action="append", help="APK/APKS/IPA file or directory for automatic key resolution.")

    p_ins = sub.add_parser("inspect", help="Parse the 98-byte wire header without needing the secret SDK key.")
    p_ins.add_argument("payload", nargs="?", help="Raw `1:...` or `2:...` string (reads stdin if omitted).")
    p_ins.add_argument("-i", "--infile", help="Read raw payload bytes from file.")
    p_ins.set_defaults(func=_cmd_inspect)

    p_dec = sub.add_parser("decrypt", help="Decrypt a single `v1` or `v2` AppLovin payload.")
    p_dec.add_argument("payload", nargs="?", help="Raw `1:...` or `2:...` string (reads stdin if omitted).")
    p_dec.add_argument("-i", "--infile", help="Read raw payload bytes from file.")
    p_dec.add_argument("--meta", action="store_true", help="Include cipher metadata and extracted telemetry summary.")
    p_dec.add_argument("--raw", action="store_true", help="Write raw decrypted bytes to stdout.")
    add_key_opts(p_dec)
    p_dec.set_defaults(func=_cmd_decrypt)

    p_ext = sub.add_parser("extract-keys", help="Extract 86-char AppLovin SDK keys from APK/APKS/IPA binaries or HARs.")
    p_ext.add_argument("paths", nargs="+", help="Files or directories (`.apk`, `.apks`, `.ipa`, `.har`).")
    p_ext.add_argument("--deep", action="store_true", help="Also scan DEX, Mach-O, JS bundles, and Flutter snapshots.")
    p_ext.add_argument("-o", "--output", help="Write discovered keys JSON to file.")
    p_ext.set_defaults(func=_cmd_extract_keys)

    p_har = sub.add_parser("scan-har", help="Batch-decrypt AppLovin traffic and embedded bidder tokens in HAR file(s).")
    p_har.add_argument("hars", nargs="+", help="HAR file(s) or directories.")
    p_har.add_argument("-o", "--output", help="Output `.jsonl` file path (prints JSONL to stdout if omitted).")
    add_key_opts(p_har)
    p_har.set_defaults(func=_cmd_scan_har)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
