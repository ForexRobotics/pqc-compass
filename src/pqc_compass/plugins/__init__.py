# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Service plugins for `pqc-compass local`: one module per service, found automatically.

To add a service, drop a module here that defines `PLUGIN = Plugin(...)` (see
base.py and CONTRIBUTING.md). Modules whose names start with "_" are skipped.
"""

from __future__ import annotations

import importlib
import pkgutil

from .base import Plugin


def discover() -> list[Plugin]:
    found: list[Plugin] = []
    for info in pkgutil.iter_modules(__path__):
        if info.name.startswith("_") or info.name == "base":
            continue
        module = importlib.import_module(f"{__name__}.{info.name}")
        plugin = getattr(module, "PLUGIN", None)
        if isinstance(plugin, Plugin):
            found.append(plugin)
    return sorted(found, key=lambda p: p.name)
