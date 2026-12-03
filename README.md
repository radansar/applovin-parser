# `applovin-parser` — AppLovin MAX `v1` & `v2` Decryptor, SDK Key Extractor & Live `mitmproxy` Addon

A standalone, **zero-dependency** Python library, CLI, and live **`mitmproxy` / `mitmweb` / `mitmdump` addon** for inspecting, decrypting, and re-encoding AppLovin MAX SDK network payloads (`v1` and `v2`) across Android and iOS.

- **100% Generic & Public-Safe:** Ships only AppLovin's three global SDK protocol salts (`android_v1`, `ios_v1`, `shared_v2`). App-specific 86-character SDK keys are resolved dynamically from `.apk` / `.apks` / `.ipa` binaries, cleartext initialization traffic, HAR files, or CLI flags.
- **Complete Protocol Coverage:**
  - **AppLovin `v1` (`1:<40hex_sha1>:<54char_suffix>:<custom_b64>`)**: 64-bit signed MurmurHash3 counter-mode stream cipher (outbound requests, waterfall responses, and `v1`-encrypted `GIF89a` 1×1 tracking pixels on `rt.applovin.com/4.0/pix`).
  - **AppLovin `v2` (`2:8a2387b7...:<54char_suffix>:<16B_hdr + gzip_cipher>`)**: Both raw binary HTTP bodies (`z=false`) and chunked custom-Base64 mediation bidder tokens (`z=true`) embedded inside third-party ad requests (Vungle/Liftoff, IronSource/LevelPlay, AdMob, Unity, etc.).
  - **Pure-Python Static Key Extractor:** Parses compiled Android Binary XML (`AndroidManifest.xml` `<meta-data android:name="applovin.sdk.key"/>`), iOS `Info.plist` (`AppLovinSdkKey`), DEX bytecode, React Native `main.jsbundle`, and Flutter `App` snapshots without external dependencies.

---

## Quick Start

### 1. Live `mitmproxy` / `mitmweb` / `mitmdump` Addon (Recommended)

You can load [mitm_applovin.py](./mitm_applovin.py) directly in `mitmweb`, `mitmproxy`, or `mitmdump` without even installing the package:

```bash
# Point at an APK/APKS/IPA file or folder of app binaries + stream decrypted JSONL to disk:
mitmweb -s mitm_applovin.py \
  --set applovin_binaries=/path/to/apks_or_ipas \
  --set applovin_jsonl=applovin_decrypted.jsonl

# Or pass known 86-character SDK key(s) / a persistent JSON keyfile:
mitmdump -s mitm_applovin.py \
  --set applovin_keys="YOUR_86_CHAR_APPLOVIN_SDK_KEY" \
  --set applovin_keyfile=learned_keys.json \
  --set applovin_jsonl=applovin_decrypted.jsonl

# Replay an existing mitmproxy capture (.mitm) offline:
mitmdump -nr session.mitm -s mitm_applovin.py \
  --set applovin_binaries=/path/to/apps \
  --set applovin_jsonl=replayed.jsonl
```

#### What happens live inside `mitmproxy` / `mitmweb`:
1. **Native `AppLovin MAX` Interactive Contentview:** Clicking any encrypted `1:...` or `2:...` request/response (or a third-party Vungle/IronSource bid request carrying an AppLovin bidder token) automatically renders syntax-highlighted decrypted JSON in the body inspector **without mutating the live encrypted wire bytes** sent to AppLovin's servers.
2. **Interactive Edit & Re-Encrypt:** In `mitmproxy` (11+/12+), editing the JSON inside the `AppLovin MAX` contentview automatically re-encrypts your modified JSON back into valid `v1` or `v2` wire format.
3. **Automatic Key Harvesting & Backfill:** If an app's 86-character SDK key is observed later in cleartext initialization traffic, the addon automatically caches it and backfills earlier pending flows in the session.
4. **Flow-Table Badges:** Encrypted flows are tagged in `flow.comment` and `X-AppLovin-Decrypted` (e.g., `[AppLovin req:v2:json IDs=idfa+idfv dnt=False | resp:v1:json]`).
5. **Optional Body Replacement for HAR Exports:** Add `--set applovin_replace_body=true` if you want `flow.request` / `flow.response` bodies overwritten with cleartext JSON *after* the upstream response arrives (useful when exporting decrypted `.har` files from `mitmdump`).

---

### 2. Optional Installation & CLI Usage (`applovin-parser`)

```bash
pip install -e .
```

#### Extract 86-Char SDK Keys from `.apk`, `.apks`, `.ipa`, or `.har` Files
```bash
# Fast manifest / Info.plist extraction:
applovin-parser extract-keys /path/to/apps -o keys.json

# Deep scan (also inspects DEX, Mach-O, React Native bundles & Flutter snapshots):
applovin-parser extract-keys /path/to/apps --deep -o keys.json
```

#### Inspect a Wire Header (No Secret Key Required)
```bash
applovin-parser inspect "1:96943fdea087a1d759e08734fce0068af23ef96e:..."
```

#### Decrypt a Single Payload (`v1` or `v2`)
```bash
applovin-parser decrypt -i raw_body.bin --binaries /path/to/app.apk --meta
```

#### Batch-Scan `.har` Captures
```bash
applovin-parser scan-har capture.har --binaries /path/to/apps -o decrypted.jsonl
```

---

### 3. Python Library API

```python
from applovin_parser import KeyStore, decrypt_payload, parse_envelope, summarize_applovin_json

ks = KeyStore()
ks.register_binary_path("app.apk")  # Auto-extracts 86-char applovin.sdk.key

env = parse_envelope(raw_http_body)
if env:
    sdk_key = ks.resolve_suffix(env.sdk_key_suffix)
    result = decrypt_payload(raw_http_body, sdk_key)
    print(result.version, result.timestamp_ms, result.content_kind)
    print(summarize_applovin_json(result.json_data))
```

---

## Wire Format & Cryptographic Specification

Every encrypted AppLovin `v1` or `v2` payload begins with a 98-byte ASCII prefix:

```text
<version: "1"|"2">:<40-hex SHA1(salt32)>:<54-char sdk_key[32:86]>:<payload>
```

| Salt SHA-1 (`parts[1]`) | Family | 32-Byte Protocol Salt (Hex) |
|---|---|---|
| `96943fdea087a1d759e08734fce0068af23ef96e` | Android `v1` | `ad9ecb90e38a37753b08f4f1496ebd397504e66142f47d5b8999e2727b3633b3` |
| `578efbfe648d76493fe2f12e21ac789d317ac6d1` | iOS `v1` | `66b6599eea5b9b6c3c5563929016071d5f87ed8cbf8105c096aa28128227b0ef` |
| `8a2387b7dbed018e5e485792eac2b56833ce8a3a` | Shared `v2` | `120c1c1411171a0915030e1d040002070a1d061401` + `00` × 11 |

1. **Key Derivation:** The wire header exposes `sdk_key[32:86]` (`54` chars) in cleartext while withholding the secret first `32` chars (`sdk_key[0:32]`):
   $$\text{key}_{32} = \text{SHA-256}\!\left(\text{salt}_{32} \,\|\, \text{UTF8}(\text{sdk\_key}[0:32])\right)$$
2. **Stream Mixer:** At each 8-byte block offset `off = 0, 8, 16, ...`, `x = nonce + off` is mixed with MurmurHash3 constants `0xc2b2ae3d27d4eb4f` and `0x85ebca77c2b2ae63` using 64-bit signed shifts in `v1` (`shr-long`) and unsigned shifts + inner `GZIP` compression in `v2` (`ushr-long`).

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```
