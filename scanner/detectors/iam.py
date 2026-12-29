"""IAM security detector.

Checks
------
- Wildcard Action + Resource in Allow statement          CRITICAL
- AdministratorAccess managed policy attached            CRITICAL
- Root account access keys present                       CRITICAL
- sts:AssumeRole allowed for * principal without conds   HIGH
- Destructive actions on * without MFA condition         HIGH
- Inline IAM policies                                    MEDIUM
- [deep] Privilege escalation action chains              CRITICAL
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Tuple

from scanner.detectors import register
from scanner.helpers import (
    cfn_resources, condition_entries, covers_action, is_open_principal, policy_documents, strings,
)
from scanner.report import Finding

# Known privilege escalation paths: every action in the first item must be granted.
_PRIV_ESC_PATHS: List[Tuple[Tuple[str, ...], str]] = [
    (("iam:CreatePolicyVersion",), "insert Action:*/Resource:* policy version -> instant admin access"),
    (("iam:SetDefaultPolicyVersion",), "switch a policy back to an older, more permissive version"),
    (("iam:AttachUserPolicy",), "attach AdministratorAccess to own user"),
    (("iam:AttachGroupPolicy",), "attach AdministratorAccess to own group"),
    (("iam:AttachRolePolicy",), "attach AdministratorAccess to an assumable role"),
    (("iam:PutUserPolicy",), "write an inline admin policy on own user"),
    (("iam:PutGroupPolicy",), "write an inline admin policy on own group"),
    (("iam:PutRolePolicy",), "write an inline admin policy on an assumable role"),
    (("iam:AddUserToGroup",), "join a more privileged group"),
    (("iam:CreateAccessKey",), "create keys for any existing high-privilege user"),
    (("iam:CreateLoginProfile",), "set a console password for a user that has none"),
    (("iam:UpdateLoginProfile",), "reset another user's console password"),
    (("iam:PassRole", "ec2:RunInstances"),
     "launch EC2 with privileged role -> read its credentials via IMDS"),
    (("iam:PassRole", "lambda:CreateFunction"), "deploy Lambda with admin execution role"),
    (("iam:PassRole", "cloudformation:CreateStack"), "create a stack that runs with a privileged role"),
    (("iam:PassRole", "glue:CreateDevEndpoint"), "create a Glue endpoint with a privileged role"),
    (("lambda:UpdateFunctionCode",), "replace the code of a function that has a privileged role"),
]

_SENSITIVE_DESTRUCTIVE = (
    "iam:deleteuser",
    "iam:updateaccountpasswordpolicy",
    "ec2:terminateinstances",
    "s3:deletebucket",
    "cloudtrail:deletetrail",
    "cloudtrail:stoplogging",
    "iam:detachuserpolicy",
    "iam:deletepolicy",
)


# ── helpers ───────────────────────────────────────────────────────────────────

def _wildcard_action(stmt: Dict) -> bool:
    return any(a in ("*", "*:*") for a in strings(stmt.get("Action")))


def _wildcard_resource(stmt: Dict) -> bool:
    return "*" in strings(stmt.get("Resource"))


def _identity_allows(stmts: List[Dict]) -> List[Dict]:
    """Allow statements of identity policies.

    Statements with a Principal belong to resource policies (bucket, KMS key, VPC
    endpoint). There, Resource:* only means "this resource", not the account.
    """
    return [s for s in stmts
            if s.get("Effect") == "Allow" and "Principal" not in s and "NotPrincipal" not in s]


def _requires_mfa(stmt: Dict) -> bool:
    """True if an Allow only applies to MFA sessions.

    BoolIfExists does not count: long-term access keys send no MFA key at all, and
    IfExists lets a missing key through.
    """
    return any(
        (op == "bool" and key == "aws:multifactorauthpresent" and values == ["true"])
        or (op.startswith("numericlessthan") and not op.endswith("ifexists")
            and key == "aws:multifactorauthage")
        for op, key, values in condition_entries(stmt)
    )


def _denied_without_mfa(stmts: List[Dict], action: str) -> bool:
    """True if the same document denies `action` to sessions without MFA."""
    return any(
        s.get("Effect") == "Deny" and _wildcard_resource(s) and covers_action(s, action)
        and any(op == "boolifexists" and key == "aws:multifactorauthpresent" and values == ["false"]
                for op, key, values in condition_entries(s))
        for s in stmts
    )


def _own_user_only(stmt: Dict) -> bool:
    """True for self-service statements limited to the caller's own IAM user."""
    resources = strings(stmt.get("Resource"))
    return bool(resources) and all("${aws:username}" in r for r in resources)


def _evidence(hits: List[Dict]) -> str:
    more = f"\n(+{len(hits) - 1} more matching statement(s))" if len(hits) > 1 else ""
    return _snippet(hits[0]) + more


def _snippet(obj: Any, max_len: int = 400) -> str:
    try:
        s = json.dumps(obj, indent=2)
    except Exception:
        s = str(obj)
    return s[:max_len] + ("…" if len(s) > max_len else "")


# ── individual checks ─────────────────────────────────────────────────────────

def _check_wildcard_all(stmts: List[Dict]) -> List[Finding]:
    hits = [s for s in _identity_allows(stmts) if _wildcard_action(s) and _wildcard_resource(s)]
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
        evidence=_evidence(hits),
        remediation=[
            "Replace wildcard permissions with the minimum actions required for the task.",
            "Use IAM Access Analyzer to generate least-privilege policies from CloudTrail activity.",
            "Enforce least privilege with permission boundaries on roles created by automation.",
            "Enable AWS Config rule 'iam-policy-no-statements-with-admin-access'.",
        ],
        reference="CIS AWS Foundations Benchmark v5.0.0 1.15; AWS Well-Architected SEC 03",
    )]


# Any partition (aws, aws-us-gov, aws-cn, ${AWS::Partition}), but not the narrower
# AdministratorAccess-Amplify / AdministratorAccess-AWSElasticBeanstalk policies.
_ADMIN_POLICY_ARN = re.compile(r":iam::aws:policy/AdministratorAccess$")


def _check_administrator_access(data: Dict[str, Any]) -> List[Finding]:
    hits: List[str] = []

    def _walk(obj: Any) -> None:
        if isinstance(obj, str):
            if _ADMIN_POLICY_ARN.search(obj):
                hits.append(obj)
        elif isinstance(obj, dict):
            # Naming the ARN inside a policy document (e.g. an SCP that denies attaching
            # it) or listing it with no attachments does not grant anything.
            if "Statement" in obj or obj.get("AttachmentCount") == 0:
                return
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
        reference="CIS AWS Foundations Benchmark v5.0.0 1.15; NIST SP 800-53 AC-6",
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
                "Set up AWS Config rule 'iam-root-access-key-check' to alert on future creation.",
            ],
            reference="CIS AWS Foundations Benchmark v5.0.0 1.3; AWS Security Hub IAM.4",
        )]
    return []


def _check_assume_role_open_principal(stmts: List[Dict]) -> List[Finding]:
    hits = [
        s for s in stmts
        if s.get("Effect") == "Allow"
        and "Resource" not in s  # role trust policies never have a Resource element
        and covers_action(s, "sts:AssumeRole")
        and is_open_principal(s.get("Principal"))
        and not s.get("Condition")
    ]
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
        evidence=_evidence(hits),
        remediation=[
            "Restrict Principal to specific account IDs or role ARNs.",
            "For cross-account access, add Condition: {StringEquals: {sts:ExternalId: '<unique-id>'}}.",
            "For human access, add Condition: {Bool: {'aws:MultiFactorAuthPresent': 'true'}}.",
            "Audit all role trust policies with: aws iam list-roles | jq '.Roles[].AssumeRolePolicyDocument'",
        ],
        reference="AWS IAM User Guide: The confused deputy problem",
    )]


def _check_sensitive_no_mfa(documents: List[List[Dict]]) -> List[Finding]:
    hits = []
    for stmts in documents:
        exposed = [a for a in _SENSITIVE_DESTRUCTIVE if not _denied_without_mfa(stmts, a)]
        hits += [
            s for s in _identity_allows(stmts)
            if _wildcard_resource(s) and not _requires_mfa(s)
            and any(covers_action(s, a) for a in exposed)
        ]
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
        evidence=_evidence(hits),
        remediation=[
            "Add Condition: {Bool: {'aws:MultiFactorAuthPresent': 'true'}} to sensitive statements.",
            "Or add a Deny statement in the same policy with {BoolIfExists: {'aws:MultiFactorAuthPresent': 'false'}}.",
            "Migrate human users to AWS IAM Identity Center with mandatory MFA.",
            "Enable AWS Config rule 'mfa-enabled-for-iam-console-access'.",
        ],
        reference="AWS IAM Best Practices (require MFA)",
    )]


def _check_inline_policies(data: Dict[str, Any]) -> List[Finding]:
    # AWS::IAM::Policy is itself an inline policy; AWS::IAM::ManagedPolicy is not.
    resources_with_inline = [name for name, _ in cfn_resources(data, "AWS::IAM::Policy")]
    resources_with_inline += [
        name for name, props in cfn_resources(data, "AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group")
        if props.get("Policies")
    ]
    if not resources_with_inline:
        return []
    return [Finding(
        title="Inline IAM Policies Detected",
        service="IAM",
        severity="MEDIUM",
        description=(
            f"Inline policies are embedded on: {', '.join(resources_with_inline[:5])}. "
            "Inline policies cannot be reused, versioned or rolled back."
        ),
        impact=(
            "Permissions are spread across individual identities, which makes them harder to "
            "review centrally and easier to miss when access should be removed."
        ),
        evidence=f"Resources: {resources_with_inline[:5]}",
        remediation=[
            "Convert inline policies to customer-managed policies (AWS::IAM::ManagedPolicy).",
            "Attach managed policies via ManagedPolicyArns property instead of Policies.",
            "Enable AWS Config rule 'iam-no-inline-policy-check'.",
        ],
        reference="AWS IAM User Guide: Managed policies and inline policies",
    )]


def _check_privilege_escalation_paths(stmts: List[Dict]) -> List[Finding]:
    """Deep scan: detect multi-step privilege escalation action chains."""
    allows = [s for s in _identity_allows(stmts) if not _own_user_only(s)]
    paths = [
        f"{' + '.join(actions)} -> {result}"
        for actions, result in _PRIV_ESC_PATHS
        if all(any(covers_action(s, a) for s in allows) for a in actions)
    ]
    if not paths:
        return []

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
        evidence="Actions granted: " + ", ".join(p.split(" -> ")[0] for p in paths),
        remediation=[
            "Remove or restrict the actions listed in the evidence, or scope them to specific resources.",
            "Apply IAM permission boundaries to cap the maximum permissions any role can grant.",
            "Use AWS Organizations SCPs to restrict iam:PassRole and iam:CreatePolicyVersion org-wide.",
            "Enable GuardDuty finding type: PrivilegeEscalation:IAMUser/AnomalousBehavior.",
            *[f"Escalation path: {p}" for p in paths],
        ],
        reference=(
            "MITRE ATT&CK T1078 (Valid Accounts); "
            "Rhino Security Labs 'AWS IAM Privilege Escalation Methods'"
        ),
    )]


# ── main registered check ─────────────────────────────────────────────────────

@register
def check_iam(data: Dict[str, Any], deep_scan: bool = False) -> List[Finding]:
    documents = [stmts for _, stmts in policy_documents(data)]
    stmts = [s for doc in documents for s in doc]

    findings: List[Finding] = []
    findings += _check_wildcard_all(stmts)
    findings += _check_administrator_access(data)
    findings += _check_root_access_keys(data)
    findings += _check_assume_role_open_principal(stmts)
    findings += _check_sensitive_no_mfa(documents)
    findings += _check_inline_policies(data)
    if deep_scan:
        findings += _check_privilege_escalation_paths(stmts)
    return findings
