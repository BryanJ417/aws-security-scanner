"""IAM security detector.

Checks
------
- Wildcard Action + Resource in Allow statement          CRITICAL
- AdministratorAccess managed policy attached            CRITICAL
- Root account access keys present                       CRITICAL
- sts:AssumeRole allowed for * principal without conds   HIGH
- Sensitive actions reachable without MFA condition      HIGH
- [deep] Privilege escalation action chains              CRITICAL
- Inline IAM policies in CloudFormation                  MEDIUM
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Set, Tuple

from scanner.detectors import register
from scanner.report import Finding

# Actions that enable privilege escalation to admin
_PRIV_ESC_ACTIONS: Set[str] = {
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachgrouppolicy",
    "iam:attachrolepolicy",
    "iam:putuserpolicy",
    "iam:putgrouppolicy",
    "iam:putrolepolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:passrole",
    "iam:addusertogroup",
    "ec2:runinstances",
    "lambda:createfunction",
    "lambda:updatefunctioncode",
    "lambda:invokefunction",
    "cloudformation:createstack",
    "glue:createdevendpoint",
}

_SENSITIVE_DESTRUCTIVE: Set[str] = {
    "iam:deleteuser",
    "iam:updateaccountpasswordpolicy",
    "ec2:terminateinstances",
    "s3:deletebucket",
    "cloudtrail:deletetrail",
    "cloudtrail:stoplogging",
    "iam:detachuserpolicy",
    "iam:deletepolicy",
}


# ── helpers ───────────────────────────────────────────────────────────────────

def _as_list(val: Any) -> List[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [v for v in val if isinstance(v, str)]
    return []


def _wildcard_action(actions: List[str]) -> bool:
    return any(a in ("*", "*:*") for a in actions)


def _wildcard_resource(resource: Any) -> bool:
    if isinstance(resource, str):
        return resource == "*"
    if isinstance(resource, list):
        return "*" in resource
    return False


def _has_mfa_condition(condition: Any) -> bool:
    if not isinstance(condition, dict):
        return False
    for _, cond_map in condition.items():
        if isinstance(cond_map, dict):
            for key in cond_map:
                if "mfa" in key.lower() or "multifactor" in key.lower():
                    return True
    return False


def _snippet(obj: Any, max_len: int = 400) -> str:
    try:
        s = json.dumps(obj, indent=2)
    except Exception:
        s = str(obj)
    return s[:max_len] + ("…" if len(s) > max_len else "")


# ── statement extraction (handles multiple input shapes) ──────────────────────

def _extract_statements(data: Dict[str, Any]) -> List[Dict]:
    stmts: List[Dict] = []

    def _pull(doc: Any) -> None:
        if isinstance(doc, dict) and "Statement" in doc:
            raw = doc["Statement"]
            if isinstance(raw, list):
                stmts.extend([s for s in raw if isinstance(s, dict)])

    # Direct IAM policy document
    _pull(data)

    # Nested under PolicyDocument / Document / Version
    for key in ("PolicyDocument", "Document"):
        if key in data:
            _pull(data[key])

    # CloudFormation Resources
    resources = data.get("Resources", {})
    if isinstance(resources, dict):
        for res in resources.values():
            if not isinstance(res, dict):
                continue
            props = res.get("Properties", {})
            if not isinstance(props, dict):
                continue
            _pull(props.get("PolicyDocument", {}))
            _pull(props.get("AssumeRolePolicyDocument", {}))
            for inline in props.get("Policies", []):
                if isinstance(inline, dict):
                    _pull(inline.get("PolicyDocument", {}))

    return stmts


# ── individual checks ─────────────────────────────────────────────────────────

def _check_wildcard_all(stmts: List[Dict]) -> List[Finding]:
    hits = [
        s for s in stmts
        if s.get("Effect", "Allow") == "Allow"
        and _wildcard_action(_as_list(s.get("Action", [])))
        and _wildcard_resource(s.get("Resource", ""))
    ]
    if not hits:
        return []
    return [Finding(
        title="IAM Policy Grants Action:* on Resource:* (Full Admin Wildcard)",
        service="IAM",
        severity="CRITICAL",
        description=(
            "A policy statement uses Action:'*' and Resource:'*' with Effect:Allow, "
            "granting unrestricted administrative access to every AWS service and resource."
        ),
        impact=(
            "Any principal with this policy attached has complete account control: "
            "IAM manipulation, data exfiltration from any S3 bucket, EC2 instance takeover, "
            "and persistence via new IAM users or access keys."
        ),
        evidence=_snippet(hits[0]),
        remediation=[
            "Replace wildcard permissions with the minimum actions required for the task.",
            "Use IAM Access Analyzer to auto-generate least-privilege policies from CloudTrail activity.",
            "Enforce least privilege with permission boundaries on roles created by automation.",
            "Enable AWS Config rule 'iam-policy-no-statements-with-admin-access'.",
        ],
        reference="CIS AWS Foundations Benchmark v1.4 §1.16; AWS Well-Architected SEC 03",
    )]


def _check_administrator_access(data: Dict[str, Any]) -> List[Finding]:
    hits: List[str] = []

    def _walk(obj: Any) -> None:
        if isinstance(obj, str) and "AdministratorAccess" in obj and "arn:aws:iam::aws:policy" in obj:
            hits.append(obj)
        elif isinstance(obj, dict):
            for v in obj.values():
                _walk(v)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)

    _walk(data)
    if not hits:
        return []
    return [Finding(
        title="AWS AdministratorAccess Managed Policy Attached",
        service="IAM",
        severity="CRITICAL",
        description=(
            "The AWS-managed AdministratorAccess policy is attached to one or more principals. "
            "This policy allows all actions on all resources with no restrictions."
        ),
        impact=(
            "Compromise of any principal holding this policy gives an attacker full account "
            "takeover. No service-level restriction applies, enabling mass data exfiltration, "
            "infrastructure destruction, and persistent backdoors."
        ),
        evidence=hits[0],
        remediation=[
            "Remove AdministratorAccess from all non-break-glass accounts.",
            "Create scoped service-specific policies following least privilege.",
            "Use AWS Organizations SCPs to deny AdministratorAccess attachment in member accounts.",
            "Require MFA and IP-restricted conditions for any remaining admin principals.",
        ],
        reference="CIS AWS Foundations Benchmark v1.4 §1.16; NIST SP 800-53 AC-6",
    )]


def _check_root_access_keys(data: Dict[str, Any]) -> List[Finding]:
    # SummaryMap from get-account-summary
    summary = data.get("SummaryMap", {})
    if isinstance(summary, dict) and summary.get("AccountAccessKeysPresent", 0) > 0:
        return [Finding(
            title="Root Account Has Active Access Keys",
            service="IAM",
            severity="CRITICAL",
            description=(
                "The AWS root account has one or more active programmatic access keys. "
                "Root credentials bypass all IAM policy restrictions."
            ),
            impact=(
                "Compromised root keys give irrevocable full account control. An attacker "
                "can delete all IAM users, remove MFA, close the account, and override "
                "every security control in place."
            ),
            evidence=_snippet({"SummaryMap": {"AccountAccessKeysPresent": summary["AccountAccessKeysPresent"]}}),
            remediation=[
                "Delete all root account access keys immediately via IAM console -> Security credentials.",
                "Use IAM roles or users with specific permissions for all automation.",
                "Enable MFA on the root account and store credentials in a privileged vault.",
                "Set up AWS Config rule 'root-access-key-check' to alert on future creation.",
            ],
            reference="CIS AWS Foundations Benchmark v1.4 §1.4; AWS Security Best Practices",
        )]
    return []


def _check_assume_role_open_principal(stmts: List[Dict]) -> List[Finding]:
    hits = []
    for s in stmts:
        if s.get("Effect") != "Allow":
            continue
        actions = [a.lower() for a in _as_list(s.get("Action", []))]
        if "sts:assumerole" not in actions and "*" not in actions:
            continue
        principal = s.get("Principal", {})
        is_open = principal == "*" or (
            isinstance(principal, dict) and (
                principal.get("AWS") == "*" or principal.get("Service") == "*"
            )
        )
        if is_open and not _has_mfa_condition(s.get("Condition")):
            hits.append(s)
    if not hits:
        return []
    return [Finding(
        title="sts:AssumeRole Permitted for Any Principal Without Conditions",
        service="IAM",
        severity="HIGH",
        description=(
            "A role trust policy allows Principal:'*' to call sts:AssumeRole with no "
            "conditions (e.g., no ExternalId, no MFA, no IP restriction). Any authenticated "
            "AWS entity in any account can assume this role."
        ),
        impact=(
            "An attacker with any AWS credentials can assume this role and inherit its "
            "permissions. Combined with sensitive permissions, this enables cross-account "
            "privilege escalation and confused-deputy attacks."
        ),
        evidence=_snippet(hits[0]),
        remediation=[
            "Restrict Principal to specific account IDs or role ARNs.",
            "For cross-account access, add Condition: {StringEquals: {sts:ExternalId: '<unique-id>'}}.",
            "For human access, add Condition: {Bool: {'aws:MultiFactorAuthPresent': 'true'}}.",
            "Audit all role trust policies with: aws iam list-roles | jq '.Roles[].AssumeRolePolicyDocument'",
        ],
        reference="CIS AWS Foundations Benchmark v1.4 §1.16; AWS IAM Confused Deputy Prevention",
    )]


def _check_sensitive_no_mfa(stmts: List[Dict]) -> List[Finding]:
    hits = []
    for s in stmts:
        if s.get("Effect") != "Allow":
            continue
        actions_lower = set(a.lower() for a in _as_list(s.get("Action", [])))
        has_sensitive = bool(actions_lower & _SENSITIVE_DESTRUCTIVE) or _wildcard_action(list(actions_lower))
        if not has_sensitive:
            continue
        if not _wildcard_resource(s.get("Resource", "")):
            continue
        if not _has_mfa_condition(s.get("Condition")):
            hits.append(s)
    if not hits:
        return []
    return [Finding(
        title="Destructive Actions Allowed on * Resource Without MFA Condition",
        service="IAM",
        severity="HIGH",
        description=(
            "Policy statements allow sensitive destructive actions (e.g., s3:DeleteBucket, "
            "cloudtrail:StopLogging, iam:DeleteUser) on all resources without requiring MFA. "
            "Stolen credentials are immediately usable for maximum damage."
        ),
        impact=(
            "A single compromised access key or session token is sufficient to delete "
            "infrastructure, disable audit logging, or exfiltrate data without a second factor."
        ),
        evidence=_snippet(hits[0]),
        remediation=[
            "Add Condition: {Bool: {'aws:MultiFactorAuthPresent': 'true'}} to sensitive statements.",
            "Create a Deny policy: deny all destructive actions when MultiFactorAuthPresent is false.",
            "Migrate human users to AWS IAM Identity Center with mandatory MFA.",
            "Enable AWS Config rule 'mfa-enabled-for-iam-console-access'.",
        ],
        reference="CIS AWS Foundations Benchmark v1.4 §1.10, §1.14",
    )]


def _check_inline_policies(data: Dict[str, Any]) -> List[Finding]:
    resources_with_inline: List[str] = []
    for res_name, res in data.get("Resources", {}).items():
        if not isinstance(res, dict):
            continue
        if not res.get("Type", "").startswith("AWS::IAM::"):
            continue
        props = res.get("Properties", {})
        if isinstance(props, dict) and props.get("Policies"):
            resources_with_inline.append(res_name)
    if not resources_with_inline:
        return []
    return [Finding(
        title="Inline IAM Policies Detected in CloudFormation Template",
        service="IAM",
        severity="MEDIUM",
        description=(
            f"Inline policies are embedded on: {', '.join(resources_with_inline[:5])}. "
            "Inline policies cannot be shared, versioned, or audited via IAM Access Analyzer."
        ),
        impact=(
            "Inline policies are invisible to centralized policy auditing tools, increasing "
            "the risk of excessive permissions persisting undetected across identity lifecycle events."
        ),
        evidence=f"Resources: {resources_with_inline[:5]}",
        remediation=[
            "Convert inline policies to customer-managed policies (AWS::IAM::ManagedPolicy).",
            "Attach managed policies via ManagedPolicyArns property instead of Policies.",
            "Enable AWS Config rule 'iam-no-inline-policy-check'.",
        ],
        reference="CIS AWS Foundations Benchmark v1.4 §1.16; AWS IAM Best Practices",
    )]


def _check_privilege_escalation_paths(stmts: List[Dict]) -> List[Finding]:
    """Deep scan: detect multi-step privilege escalation action chains."""
    granted: Set[str] = set()
    for s in stmts:
        if s.get("Effect") != "Allow":
            continue
        for a in _as_list(s.get("Action", [])):
            a_lower = a.lower()
            if a_lower == "*":
                granted |= _PRIV_ESC_ACTIONS
                break
            # Handle service-level wildcards like iam:*
            if a_lower.endswith(":*"):
                prefix = a_lower[:-2]
                granted |= {p for p in _PRIV_ESC_ACTIONS if p.startswith(prefix + ":")}
            elif a_lower in _PRIV_ESC_ACTIONS:
                granted.add(a_lower)

    if not granted:
        return []

    paths: List[str] = []
    if "iam:createpolicyversion" in granted or "iam:setdefaultpolicyversion" in granted:
        paths.append(
            "iam:CreatePolicyVersion -> insert Action:*/Resource:* version -> instant admin access"
        )
    if "iam:attachuserpolicy" in granted or "iam:attachrolepolicy" in granted:
        paths.append(
            "iam:AttachUserPolicy / AttachRolePolicy -> attach AdministratorAccess -> full account access"
        )
    if "iam:passrole" in granted and "ec2:runinstances" in granted:
        paths.append(
            "iam:PassRole + ec2:RunInstances -> launch EC2 with privileged role -> "
            "exfiltrate credentials via IMDS (http://169.254.169.254/latest/meta-data/iam/security-credentials/)"
        )
    if "iam:passrole" in granted and "lambda:createfunction" in granted:
        paths.append(
            "iam:PassRole + lambda:CreateFunction -> deploy Lambda with admin execution role -> "
            "invoke arbitrary AWS API calls"
        )
    if "iam:createaccesskey" in granted:
        paths.append(
            "iam:CreateAccessKey -> create keys for any existing high-privilege user -> "
            "inherit that user's permissions without their knowledge"
        )
    if not paths:
        paths.append(f"Dangerous actions present: {', '.join(sorted(granted)[:6])}")

    return [Finding(
        title="[DEEP SCAN] Privilege Escalation Path Detected via Dangerous IAM Actions",
        service="IAM",
        severity="CRITICAL",
        description=(
            "The policy grants one or more IAM actions that can be chained to achieve "
            "administrative access without directly holding admin permissions. "
            "These are known privilege escalation vectors documented by Rhino Security Labs."
        ),
        impact=(
            "An attacker who compromises a principal holding these permissions can escalate "
            "to full account admin through multi-step API calls, bypassing alerts triggered "
            "by direct AdministratorAccess grants."
        ),
        evidence=f"Dangerous actions granted: {', '.join(sorted(granted)[:8])}",
        remediation=[
            "Remove or restrict all privilege-escalation-capable IAM actions listed above.",
            "Apply IAM permission boundaries to cap the maximum permissions any role can grant.",
            "Use AWS Organizations SCPs to restrict iam:PassRole and iam:CreatePolicyVersion org-wide.",
            "Enable GuardDuty finding type: PrivilegeEscalation:IAMUser/AdministrativePermissions.",
            *[f"Escalation path: {p}" for p in paths[:3]],
        ],
        reference=(
            "MITRE ATT&CK T1078 (Valid Accounts); "
            "Rhino Security Labs 'AWS IAM Privilege Escalation Methods'"
        ),
    )]


# ── main registered check ─────────────────────────────────────────────────────

@register
def check_iam(data: Dict[str, Any], deep_scan: bool = False) -> List[Finding]:
    stmts = _extract_statements(data)
    findings: List[Finding] = []

    findings += _check_wildcard_all(stmts)
    findings += _check_administrator_access(data)
    findings += _check_root_access_keys(data)

    if stmts:
        findings += _check_assume_role_open_principal(stmts)
        findings += _check_sensitive_no_mfa(stmts)
        findings += _check_inline_policies(data)
        if deep_scan:
            findings += _check_privilege_escalation_paths(stmts)

    return findings
