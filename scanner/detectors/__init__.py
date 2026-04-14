"""Plugin registry for security detectors.

Adding a new detector:
    1. Create scanner/detectors/mycheck.py
    2. Import `register` from this module
    3. Decorate each check function with @register

    @register
    def check_my_thing(data: dict, deep_scan: bool = False) -> list[Finding]:
        ...

The CLI auto-discovers all .py files in this directory at startup.
"""

from __future__ import annotations

import importlib
import pkgutil
from pathlib import Path
from typing import Callable, List

_REGISTRY: List[Callable] = []


def register(fn: Callable) -> Callable:
    """Decorator — add fn to the global check registry."""
    _REGISTRY.append(fn)
    return fn


def _load_all() -> None:
    pkg_dir = Path(__file__).parent
    for _, module_name, _ in pkgutil.iter_modules([str(pkg_dir)]):
        importlib.import_module(f"scanner.detectors.{module_name}")


def get_all_checks() -> List[Callable]:
    """Return every registered check function, importing modules on first call."""
    if not _REGISTRY:
        _load_all()
    return list(_REGISTRY)
