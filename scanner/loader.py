"""Input loader: reads JSON, YAML or Terraform (HCL) from a file or stdin.

Files are parsed by extension. Stdin and unknown extensions are tried as JSON,
then YAML, then HCL. Input that cannot be parsed raises ValueError: a scanner
that reports "no findings" on a file it could not read is worse than an error.
"""

from __future__ import annotations

import codecs
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

import hcl2
import yaml

from scanner.normalize import normalize


# ── YAML with CloudFormation short-form intrinsics (!Ref, !Sub, !GetAtt ...) ──

class _CfnLoader(yaml.SafeLoader):
    pass


def _intrinsic(loader: yaml.SafeLoader, tag: str, node: yaml.Node) -> Dict[str, Any]:
    if isinstance(node, yaml.ScalarNode):
        value: Any = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)
    return {tag if tag in ("Ref", "Condition") else f"Fn::{tag}": value}


_CfnLoader.add_multi_constructor("!", _intrinsic)


# ── parsers ───────────────────────────────────────────────────────────────────

_HCL_OPTIONS = hcl2.SerializationOptions(
    strip_string_quotes=True,
    preserve_heredocs=False,
    explicit_blocks=False,
    with_comments=False,
)


def _parse_json(text: str) -> Any:
    return json.loads(text)


def _parse_yaml(text: str) -> Any:
    return yaml.load(text, Loader=_CfnLoader)  # subclass of SafeLoader


def _parse_hcl(text: str) -> Any:
    return hcl2.loads(text + "\n", serialization_options=_HCL_OPTIONS)


_PARSERS = {"JSON": _parse_json, "YAML": _parse_yaml, "HCL": _parse_hcl}
_BY_EXTENSION = {".json": "JSON", ".yaml": "YAML", ".yml": "YAML", ".tf": "HCL", ".hcl": "HCL"}


def _decode(raw: bytes) -> str:
    # Windows PowerShell's `aws ... > file.json` writes UTF-16 with a BOM.
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def _parse(text: str, extension: str) -> Dict[str, Any]:
    known = _BY_EXTENSION.get(extension)
    errors = []
    for name in [known] if known else list(_PARSERS):
        try:
            result = _PARSERS[name](text)
        except Exception as exc:  # each parser library raises its own error types
            first_line = (str(exc).strip() or type(exc).__name__).splitlines()[0]
            errors.append(f"{name}: {first_line}")
            continue
        if isinstance(result, dict):
            return result
        if isinstance(result, list):
            return {"_items": result}
        errors.append(f"{name}: top level is not an object or list")
    raise ValueError("Could not parse input. " + "; ".join(errors))


def load(source: Optional[str] = None) -> Dict[str, Any]:
    """Load input from a file path, or from stdin if `source` is None.

    Returns a dict in the shape the detectors read (see scanner/normalize.py).
    Raises OSError if the file cannot be read, ValueError if it is empty or
    cannot be parsed.
    """
    if source:
        path = Path(source)
        if not path.exists():
            raise FileNotFoundError(f"Input file not found: {source}")
        text = _decode(path.read_bytes())
        extension = path.suffix.lower()
    else:
        text = sys.stdin.read().lstrip("\ufeff")
        extension = ""

    if not text.strip():
        raise ValueError("Input is empty.")

    return normalize(_parse(text, extension))
