"""Input loader — reads JSON, YAML, HCL, or plaintext from file or stdin.

Format detection order:
  1. JSON (stdlib)
  2. YAML (pyyaml, if installed)
  3. HCL  (python-hcl2, if installed)
  4. Plaintext — returned as {"_raw": "<content>"}
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional


def _try_json(text: str) -> Optional[Dict[str, Any]]:
    try:
        result = json.loads(text)
        if isinstance(result, dict):
            return result
        if isinstance(result, list):
            return {"_items": result}
    except (json.JSONDecodeError, ValueError):
        pass
    return None


def _try_yaml(text: str) -> Optional[Dict[str, Any]]:
    try:
        import yaml  # PyYAML
        result = yaml.safe_load(text)
        if isinstance(result, dict):
            return result
    except ImportError:
        pass  # PyYAML not installed; skip
    except Exception:
        pass
    return None


def _try_hcl(text: str) -> Optional[Dict[str, Any]]:
    try:
        import hcl2  # python-hcl2
        import io
        result = hcl2.load(io.StringIO(text))
        if isinstance(result, dict):
            return result
    except ImportError:
        pass  # python-hcl2 not installed; skip
    except Exception:
        pass
    return None


def load(source: Optional[str] = None) -> Dict[str, Any]:
    """Load and parse input from a file path or stdin.

    Parameters
    ----------
    source:
        File path string, or None to read from stdin.

    Returns
    -------
    Parsed dict.  For unrecognised formats, returns {"_raw": <text>}.

    Raises
    ------
    FileNotFoundError  if *source* path does not exist.
    ValueError         if stdin is empty.
    """
    if source:
        path = Path(source)
        if not path.exists():
            raise FileNotFoundError(f"Input file not found: {source}")
        text = path.read_text(encoding="utf-8", errors="replace")
    else:
        text = sys.stdin.read()
        if not text.strip():
            raise ValueError("No input received on stdin.")

    text = text.strip()

    for parser in (_try_json, _try_yaml, _try_hcl):
        result = parser(text)
        if result is not None:
            return result

    # Fallback: return raw text so pattern-based detectors can still run
    return {"_raw": text}
