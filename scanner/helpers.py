"""Small helpers shared by the detectors.

Templates often contain values that are only known at deploy time, such as
{"Ref": "Param"} in CloudFormation or "${var.name}" in Terraform. The scanner
cannot evaluate those, so the helpers treat them as "cannot tell" and the
detectors do not raise a finding on them.
"""

from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Any, Dict, Iterator, List, Optional, Tuple


def as_list(value: Any) -> List[Any]:
    """AWS lets most lists be written as a single value; always return a list."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def strings(value: Any) -> List[str]:
    return [v for v in as_list(value) if isinstance(v, str)]


def is_unresolved(value: Any) -> bool:
    """True for CloudFormation intrinsics and Terraform expressions."""
    if isinstance(value, dict) and len(value) == 1:
        key = next(iter(value))
        return key == "Ref" or str(key).startswith("Fn::")
    return isinstance(value, str) and "${" in value


def enabled(value: Any) -> bool:
    """True if a boolean setting is on, or if we cannot tell."""
    return value is True or str(value).lower() == "true" or is_unresolved(value)


def cfn_resources(data: Dict, *types: str) -> Iterator[Tuple[str, Dict]]:
    """Yield (logical name, Properties) for CloudFormation resources of the given types."""
    resources = data.get("Resources")
    if not isinstance(resources, dict):
        return
    for name, res in resources.items():
        if isinstance(res, dict) and res.get("Type") in types:
            props = res.get("Properties") or {}
            if isinstance(props, dict):
                yield str(name), props


# ── policy documents ──────────────────────────────────────────────────────────

def policy_documents(obj: Any, name: Optional[str] = None) -> Iterator[Tuple[Optional[str], List[Dict]]]:
    """Find every policy document in the input. Yields (resource name, statements)."""
    if isinstance(obj, list):
        for item in obj:
            yield from policy_documents(item, name)
    elif isinstance(obj, dict):
        if obj.get("IsDefaultVersion") is False:
            return  # an old version of a managed policy is not in effect
        if "Statement" in obj:
            yield name, [s for s in as_list(obj["Statement"]) if isinstance(s, dict)]
            return
        for key, value in obj.items():
            if key == "Resources" and isinstance(value, dict):
                for res_name, res in value.items():
                    yield from policy_documents(res, str(res_name))
            else:
                yield from policy_documents(value, name)


def covers_action(stmt: Dict, action: str) -> bool:
    """True if the statement's Action (or NotAction) applies to `action`.

    Handles wildcards such as s3:*, iam:Create* and *.
    """
    key = "NotAction" if "NotAction" in stmt else "Action"
    matched = any(fnmatchcase(action.lower(), p.lower()) for p in strings(stmt.get(key)))
    return not matched if key == "NotAction" else matched


def is_open_principal(principal: Any) -> bool:
    """True for Principal: "*" and {"AWS": "*"}, including the list forms."""
    if isinstance(principal, dict):
        return any("*" in strings(v) for v in principal.values())
    return "*" in strings(principal)


def condition_entries(stmt: Dict) -> Iterator[Tuple[str, str, List[str]]]:
    """Yield (operator, key, values) from a Condition block, lower-cased."""
    condition = stmt.get("Condition")
    if not isinstance(condition, dict):
        return
    for operator, keys in condition.items():
        if isinstance(keys, dict):
            for key, values in keys.items():
                yield str(operator).lower(), str(key).lower(), [str(v).lower() for v in as_list(values)]
