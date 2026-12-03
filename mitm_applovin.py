# -*- coding: utf-8 -*-
"""
Top-level `mitmproxy` / `mitmdump` / `mitmweb` script entrypoint.

Can be invoked directly without installing the package first:
    mitmweb -s ./mitm_applovin.py --set applovin_binaries=/path/to/apps
    mitmdump -s ./mitm_applovin.py --set applovin_keys="86_CHAR_SDK_KEY"
"""
from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from applovin_parser.mitm_addon import addons  # noqa: E402, F401
