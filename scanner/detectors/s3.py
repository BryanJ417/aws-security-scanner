"""S3 security detector.

Checks
------
- Bucket policy Principal:* allows s3:GetObject (public read)   CRITICAL
- Block Public Access partly or fully turned off                 HIGH
  (not declared in a template: LOW, on by default since 2023)
- Bucket policy without an aws:SecureTransport deny              HIGH
- No bucket versioning                                           MEDIUM
- No access logging enabled                                      MEDIUM
- No explicit encryption setting (S3 falls back to SSE-S3)       LOW
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterator, List, Tuple

from scanner.detectors import register
from scanner.helpers import (
    cfn_resources, condition_entries, covers_action, enabled, is_open_principal, is_unresolved,
    policy_documents, strings,
)
from scanner.report import Finding


def _snippet(obj: Any, max_len: int = 400) -> str:
    try:
        s = json.dumps(obj, indent=2)
    except Exception:
        s = str(obj)
    return s[:max_len] + ("…" if len(s) > max_len else "")


# Condition keys that tie a request to a known organisation, account, network or
# resource. A Principal:"*" statement limited by one of these is not public.
_RESTRICTING_KEYS = {
    "aws:principalorgid", "aws:principalorgpaths", "aws:principalaccount", "aws:principalarn",
    "aws:sourceaccount", "aws:sourcearn", "aws:sourceorgid", "aws:sourceip", "aws:sourcevpc",
    "aws:sourcevpce", "aws:userid", "s3:dataaccesspointaccount", "s3:dataaccesspointarn",
}
_RESTRICTING_OPERATORS = {
    "stringequals", "stringequalsignorecase", "stringlike", "arnequals", "arnlike", "ipaddress",
}


def _any_value(value: str) -> bool:
    """True if a condition value matches anyone: open CIDRs, or wildcards with no account ID."""
    return value in ("0.0.0.0/0", "::/0") or ("*" in value and not re.search(r"\d{12}", value))


def _is_restricted(stmt: Dict) -> bool:
    return any(
        op in _RESTRICTING_OPERATORS and key in _RESTRICTING_KEYS
        and not any(_any_value(v) for v in values)
        for op, key, values in condition_entries(stmt)
    )


# ── extract helpers ───────────────────────────────────────────────────────────

def _cfn_buckets(data: Dict) -> List[Dict]:
    """Return S3 bucket resource Property dicts from a CloudFormation template."""
    return [{"_name": name, **props} for name, props in cfn_resources(data, "AWS::S3::Bucket")]


def _bucket_policies(data: Dict) -> Iterator[Tuple[str, List[Dict]]]:
    """Yield (bucket or resource name, statements) for each bucket policy.

    IAM identity policies have no Principal, and trust/KMS/SNS policies have no S3
    actions, so neither is treated as a bucket policy.
    """
    declared = {name for name, _ in cfn_resources(data, "AWS::S3::BucketPolicy")}
    for name, stmts in policy_documents(data):
        with_principal = [s for s in stmts if "Principal" in s]
        s3 = any(
            any(a.lower().startswith("s3:") for a in strings(s.get("Action")) + strings(s.get("NotAction")))
            or any(":s3:::" in r for r in strings(s.get("Resource")))
            for s in with_principal
        )
        if s3 or name in declared:
            arns = [r for s in stmts for r in strings(s.get("Resource")) if ":s3:::" in r]
            yield name or (arns[0].split(":::")[1].split("/")[0] if arns else "unknown"), stmts


# ── checks ────────────────────────────────────────────────────────────────────

def _check_public_read_policy(data: Dict) -> List[Finding]:
    """Bucket policy that allows s3:GetObject for Principal:*."""
    findings = []
    for source_name, stmts in _bucket_policies(data):
        for stmt in stmts:
            if (stmt.get("Effect") == "Allow" and is_open_principal(stmt.get("Principal"))
                    and covers_action(stmt, "s3:GetObject") and not _is_restricted(stmt)):
                findings.append(Finding(
                    title="S3 Bucket Policy Grants Public Read Access (s3:GetObject for Principal:*)",
                    service="S3",
                    severity="CRITICAL",
                    description=(
                        f"Bucket '{source_name}' has a policy statement that allows "
                        "s3:GetObject (or broader) for Principal:'*', making all bucket "
                        "objects readable by anyone on the internet without authentication."
                    ),
                    impact=(
                        "Every object in the bucket is publicly accessible. Sensitive data "
                        "(credentials, PII, source code, backups) can be indexed by search "
                        "engines and downloaded by any unauthenticated party."
                    ),
                    evidence=_snippet(stmt),
                    remediation=[
                        "Remove the public Allow statement from the bucket policy.",
                        "Enable S3 Block Public Access at the account level: "
                        "aws s3control put-public-access-block --account-id <id> "
                        "--public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,"
                        "BlockPublicPolicy=true,RestrictPublicBuckets=true",
                        "Use pre-signed URLs for temporary, authenticated object access.",
                        "Enable Amazon Macie to detect buckets with sensitive public data.",
                    ],
                    reference="CIS AWS Foundations Benchmark v5.0.0 2.1.4",
                ))
    return findings


def _check_public_access_block(data: Dict) -> List[Finding]:
    """Verify S3 Block Public Access is fully enabled."""
    findings = []

    def _evaluate(config: Dict, bucket_name: str) -> None:
        required = [
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets",
        ]
        missing = [k for k in required if not enabled(config.get(k, False))]
        if missing:
            findings.append(Finding(
                title=f"S3 Block Public Access Not Fully Enabled on '{bucket_name}'",
                service="S3",
                severity="HIGH",
                description=(
                    f"Bucket '{bucket_name}' is missing these Block Public Access settings: "
                    f"{', '.join(missing)}. Without all four settings, ACLs or bucket policies "
                    "can inadvertently expose objects publicly."
                ),
                impact=(
                    "Any misconfigured bucket policy or ACL can make objects publicly readable. "
                    "AWS recommends enabling all four settings as a safety net even when "
                    "no public policies are intended."
                ),
                evidence=_snippet(config),
                remediation=[
                    "Enable all four Block Public Access settings:",
                    "aws s3api put-public-access-block --bucket <name> "
                    "--public-access-block-configuration BlockPublicAcls=true,"
                    "IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
                    "Apply at the account level to protect all current and future buckets.",
                ],
                reference="CIS AWS Foundations Benchmark v5.0.0 2.1.4",
            ))

    # aws s3api get-public-access-block output
    config = data.get("PublicAccessBlockConfiguration")
    if isinstance(config, dict):
        _evaluate(config, data.get("BucketName", "unknown"))

    # CloudFormation buckets
    for bucket in _cfn_buckets(data):
        pab = bucket.get("PublicAccessBlockConfiguration")
        if isinstance(pab, dict) and not is_unresolved(pab):
            _evaluate(pab, bucket.get("_name", "unknown"))
        elif pab is None:
            # Not in the template. S3 turns it on for buckets created since April 2023,
            # so this is a reminder to declare it, not evidence of exposure.
            findings.append(Finding(
                title=f"S3 Block Public Access Not Declared for '{bucket.get('_name', 'unknown')}'",
                service="S3",
                severity="LOW",
                description=(
                    f"Bucket '{bucket.get('_name')}' has no Block Public Access settings in this "
                    "file. New buckets get all four settings by default, but the template does not "
                    "show or enforce that."
                ),
                impact=(
                    "A bucket created before April 2023, or changed by hand later, may not have "
                    "the protection the template's reader assumes."
                ),
                evidence=_snippet({k: v for k, v in bucket.items() if k != "_name"}),
                remediation=[
                    "Add PublicAccessBlockConfiguration to the bucket (aws_s3_bucket_public_access_block in Terraform):",
                    "PublicAccessBlockConfiguration:",
                    "  BlockPublicAcls: true",
                    "  IgnorePublicAcls: true",
                    "  BlockPublicPolicy: true",
                    "  RestrictPublicBuckets: true",
                ],
                reference="CIS AWS Foundations Benchmark v5.0.0 2.1.4",
            ))

    return findings


def _check_encryption(data: Dict) -> List[Finding]:
    findings = []

    # aws s3api get-bucket-encryption output
    if "ServerSideEncryptionConfiguration" in data:
        enc = data["ServerSideEncryptionConfiguration"]
        if not isinstance(enc, dict) or not enc.get("Rules"):
            findings.append(_make_encryption_finding(data.get("BucketName", "unknown")))

    # CloudFormation
    for bucket in _cfn_buckets(data):
        if not bucket.get("BucketEncryption"):
            findings.append(_make_encryption_finding(bucket.get("_name", "unknown")))

    return findings


def _make_encryption_finding(bucket_name: str) -> Finding:
    return Finding(
        title=f"S3 Bucket '{bucket_name}' Has No Explicit Encryption Setting",
        service="S3",
        severity="LOW",
        description=(
            f"Bucket '{bucket_name}' does not declare default encryption. S3 has encrypted all "
            "new objects with SSE-S3 since January 2023, so new data is not stored in plaintext, "
            "but the choice of key is left to the default."
        ),
        impact=(
            "With SSE-S3 there is no customer-managed key, so access to the data cannot be "
            "controlled or audited through KMS. Objects uploaded before January 2023 may still "
            "be unencrypted."
        ),
        evidence=f"No BucketEncryption / ServerSideEncryptionConfiguration found for '{bucket_name}'",
        remediation=[
            "If the data needs key-level access control or audit, set SSE-KMS as the default: "
            "aws s3api put-bucket-encryption --bucket <name> "
            "--server-side-encryption-configuration "
            "'{\"Rules\":[{\"ApplyServerSideEncryptionByDefault\":{\"SSEAlgorithm\":\"aws:kms\","
            "\"KMSMasterKeyID\":\"<key-arn>\"}}]}'",
            "Otherwise declare SSE-S3 (AES256) so the setting is visible in the template.",
        ],
        reference="AWS Security Hub S3.17; NIST SP 800-53 SC-28",
    )


def _check_https_enforced(data: Dict) -> List[Finding]:
    """Every bucket policy should deny requests where aws:SecureTransport is false."""
    findings = []
    for name, stmts in _bucket_policies(data):
        denies_http = any(
            s.get("Effect") == "Deny" and is_open_principal(s.get("Principal"))
            and covers_action(s, "s3:GetObject")
            and any(op in ("bool", "boolifexists") and key == "aws:securetransport" and values == ["false"]
                    for op, key, values in condition_entries(s))
            for s in stmts
        )
        if denies_http:
            continue
        findings.append(Finding(
            title="S3 Bucket Policy Does Not Enforce HTTPS (aws:SecureTransport Missing)",
            service="S3",
            severity="HIGH",
            description=(
                f"The bucket policy on '{name}' does not include a Deny statement requiring "
                "aws:SecureTransport:true. Without this, objects can be accessed "
                "over unencrypted HTTP, exposing data in transit."
            ),
            impact=(
                "Data transmitted over HTTP is vulnerable to network interception (MITM attacks). "
                "Access keys and object content can be captured on untrusted networks."
            ),
            evidence=f"No Deny on aws:SecureTransport=false in the policy for '{name}'",
            remediation=[
                "Add the following statement to the bucket policy:",
                '{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::BUCKET/*","arn:aws:s3:::BUCKET"],"Condition":{"Bool":{"aws:SecureTransport":"false"}}}',
                "Apply this to all buckets that store sensitive data.",
            ],
            reference="CIS AWS Foundations Benchmark v5.0.0 2.1.1; AWS S3 Security Best Practices",
        ))
    return findings


def _versioned(bucket: Dict) -> bool:
    config = bucket.get("VersioningConfiguration")
    if is_unresolved(config):
        return True  # cannot tell
    status = config.get("Status") if isinstance(config, dict) else None
    return status == "Enabled" or is_unresolved(status)


def _check_versioning(data: Dict) -> List[Finding]:
    findings = []

    if "VersioningConfiguration" in data and not _versioned(data):
        findings.append(_make_versioning_finding(data.get("BucketName", "unknown")))

    for bucket in _cfn_buckets(data):
        if not _versioned(bucket):
            findings.append(_make_versioning_finding(bucket.get("_name", "unknown")))

    return findings


def _make_versioning_finding(bucket_name: str) -> Finding:
    return Finding(
        title=f"S3 Bucket '{bucket_name}' Does Not Have Versioning Enabled",
        service="S3",
        severity="MEDIUM",
        description=(
            f"Bucket '{bucket_name}' does not have versioning enabled. Without versioning, "
            "deleted or overwritten objects cannot be recovered."
        ),
        impact=(
            "Accidental deletion, ransomware overwriting objects, or a supply-chain attack "
            "replacing objects with malicious versions results in permanent data loss."
        ),
        evidence=f"VersioningConfiguration.Status != Enabled for '{bucket_name}'",
        remediation=[
            "Enable versioning: aws s3api put-bucket-versioning --bucket <name> "
            "--versioning-configuration Status=Enabled",
            "Pair versioning with a lifecycle rule to expire non-current versions after N days.",
            "Enable MFA Delete to require MFA for permanent deletion of versioned objects.",
        ],
        reference="AWS Security Hub S3.14",
    )


def _check_access_logging(data: Dict) -> List[Finding]:
    findings = []

    # aws s3api get-bucket-logging output — empty LoggingEnabled means disabled
    if "LoggingEnabled" in data and not data["LoggingEnabled"]:
        findings.append(_make_logging_finding(data.get("BucketName", "unknown")))

    buckets = _cfn_buckets(data)
    log_targets = json.dumps(
        [(b.get("LoggingConfiguration") or {}).get("DestinationBucketName") for b in buckets
         if isinstance(b.get("LoggingConfiguration"), dict)], default=str)
    for bucket in buckets:
        # The bucket that receives the logs should not log to itself.
        names = [n for n in (bucket["_name"], bucket.get("BucketName")) if isinstance(n, str)]
        if any(re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", log_targets) for n in names):
            continue
        if not bucket.get("LoggingConfiguration"):
            findings.append(_make_logging_finding(bucket.get("_name", "unknown")))

    return findings


def _make_logging_finding(bucket_name: str) -> Finding:
    return Finding(
        title=f"S3 Access Logging Not Enabled on Bucket '{bucket_name}'",
        service="S3",
        severity="MEDIUM",
        description=(
            f"Server access logging is disabled on bucket '{bucket_name}'. "
            "Access logs record all requests made to the bucket including requester identity, "
            "object key, action, and response code."
        ),
        impact=(
            "Data exfiltration events, unauthorized access, and enumeration attacks go "
            "undetected. Forensic investigation and incident response are severely hindered."
        ),
        evidence=f"No LoggingConfiguration / LoggingEnabled for '{bucket_name}'",
        remediation=[
            "Enable access logging to a dedicated log bucket:",
            "aws s3api put-bucket-logging --bucket <name> --bucket-logging-status "
            "'{\"LoggingEnabled\":{\"TargetBucket\":\"<log-bucket>\",\"TargetPrefix\":\"<name>/\"}}'",
            "Configure lifecycle rules on the log bucket to expire logs after 90 days.",
        ],
        reference="AWS Security Hub S3.9; AWS S3 Security Best Practices",
    )


# ── main registered check ─────────────────────────────────────────────────────

@register
def check_s3(data: Dict[str, Any], deep_scan: bool = False) -> List[Finding]:
    findings: List[Finding] = []
    findings += _check_public_read_policy(data)
    findings += _check_public_access_block(data)
    findings += _check_encryption(data)
    findings += _check_https_enforced(data)
    findings += _check_versioning(data)
    findings += _check_access_logging(data)
    return findings
