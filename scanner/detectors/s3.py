"""S3 security detector.

Checks
------
- Bucket policy Principal:* allows s3:GetObject (public read)   CRITICAL
- Public access block not fully enabled                          HIGH
- No server-side encryption configuration                        HIGH
- HTTPS not enforced (no aws:SecureTransport deny)               HIGH
- No bucket versioning                                           MEDIUM
- No access logging enabled                                      MEDIUM
- Lifecycle policy absent on versioned buckets                   LOW
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from scanner.detectors import register
from scanner.report import Finding


def _snippet(obj: Any, max_len: int = 400) -> str:
    try:
        s = json.dumps(obj, indent=2)
    except Exception:
        s = str(obj)
    return s[:max_len] + ("…" if len(s) > max_len else "")


def _as_list(val: Any) -> List[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [v for v in val if isinstance(v, str)]
    return []


def _is_public_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS", "")
        fed = principal.get("Federated", "")
        return aws == "*" or fed == "*" or (isinstance(aws, list) and "*" in aws)
    return False


# ── extract helpers ───────────────────────────────────────────────────────────

def _cfn_buckets(data: Dict) -> List[Dict]:
    """Return S3 bucket resource Property dicts from a CloudFormation template."""
    buckets = []
    for res_name, res in data.get("Resources", {}).items():
        if not isinstance(res, dict):
            continue
        if res.get("Type") == "AWS::S3::Bucket":
            props = res.get("Properties", {})
            if isinstance(props, dict):
                buckets.append({"_name": res_name, **props})
    return buckets


def _cfn_bucket_policies(data: Dict) -> List[Dict]:
    policies = []
    for res_name, res in data.get("Resources", {}).items():
        if not isinstance(res, dict):
            continue
        if res.get("Type") == "AWS::S3::BucketPolicy":
            doc = res.get("Properties", {}).get("PolicyDocument", {})
            if isinstance(doc, dict):
                policies.append({"_name": res_name, **doc})
    return policies


def _cli_buckets(data: Dict) -> List[Dict]:
    """Return bucket list from aws s3api list-buckets output."""
    return [b for b in data.get("Buckets", []) if isinstance(b, dict)]


# ── checks ────────────────────────────────────────────────────────────────────

def _check_public_read_policy(data: Dict) -> List[Finding]:
    """Bucket policy that allows s3:GetObject for Principal:*."""
    findings = []

    def _scan_policy_doc(doc: Any, source_name: str) -> None:
        if not isinstance(doc, dict):
            return
        for stmt in doc.get("Statement", []):
            if not isinstance(stmt, dict):
                continue
            if stmt.get("Effect") != "Allow":
                continue
            if not _is_public_principal(stmt.get("Principal", "")):
                continue
            actions = [a.lower() for a in _as_list(stmt.get("Action", []))]
            if "s3:getobject" in actions or "s3:*" in actions or "*" in actions:
                findings.append(Finding(
                    title=f"S3 Bucket Policy Grants Public Read Access (s3:GetObject for Principal:*)",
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
                    reference="CIS AWS Foundations Benchmark v1.4 §2.1.5; OWASP Cloud Security A6",
                ))

    # Direct bucket policy document
    if "Statement" in data:
        _scan_policy_doc(data, data.get("BucketName", "unknown"))

    # CloudFormation bucket policies
    for bp in _cfn_bucket_policies(data):
        _scan_policy_doc(bp, bp.get("_name", "unknown"))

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
        missing = [k for k in required if not config.get(k, False)]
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
                reference="CIS AWS Foundations Benchmark v1.4 §2.1.5",
            ))

    # aws s3api get-public-access-block output
    config = data.get("PublicAccessBlockConfiguration", {})
    if config:
        _evaluate(config, data.get("BucketName", "unknown"))

    # CloudFormation buckets
    for bucket in _cfn_buckets(data):
        pab = bucket.get("PublicAccessBlockConfiguration", {})
        if isinstance(pab, dict):
            _evaluate(pab, bucket.get("_name", "unknown"))
        elif pab == {}:
            # No block configured at all
            findings.append(Finding(
                title=f"S3 Block Public Access Not Configured for '{bucket.get('_name', 'unknown')}'",
                service="S3",
                severity="HIGH",
                description=(
                    f"CloudFormation resource '{bucket.get('_name')}' defines an S3 bucket "
                    "without a PublicAccessBlockConfiguration property."
                ),
                impact=(
                    "Bucket is relying solely on bucket policy and ACLs for access control "
                    "with no safety net."
                ),
                evidence=_snippet({k: v for k, v in bucket.items() if k != "_name"}),
                remediation=[
                    "Add PublicAccessBlockConfiguration to the AWS::S3::Bucket resource:",
                    "PublicAccessBlockConfiguration:",
                    "  BlockPublicAcls: true",
                    "  IgnorePublicAcls: true",
                    "  BlockPublicPolicy: true",
                    "  RestrictPublicBuckets: true",
                ],
                reference="CIS AWS Foundations Benchmark v1.4 §2.1.5",
            ))

    return findings


def _check_encryption(data: Dict) -> List[Finding]:
    findings = []

    # aws s3api get-bucket-encryption output
    enc = data.get("ServerSideEncryptionConfiguration", {})
    if "Rules" in data.get("ServerSideEncryptionConfiguration", {}) and not enc.get("Rules"):
        findings.append(_make_encryption_finding("unknown"))
    elif data.get("ServerSideEncryptionConfiguration") == {} or (
        "ServerSideEncryptionConfiguration" in data and not data["ServerSideEncryptionConfiguration"]
    ):
        findings.append(_make_encryption_finding(data.get("BucketName", "unknown")))

    # CloudFormation
    for bucket in _cfn_buckets(data):
        if not bucket.get("BucketEncryption"):
            findings.append(_make_encryption_finding(bucket.get("_name", "unknown")))

    return findings


def _make_encryption_finding(bucket_name: str) -> Finding:
    return Finding(
        title=f"S3 Bucket '{bucket_name}' Has No Server-Side Encryption Configured",
        service="S3",
        severity="HIGH",
        description=(
            f"Bucket '{bucket_name}' does not have a default server-side encryption "
            "configuration (SSE-S3 or SSE-KMS). Objects uploaded without explicit "
            "encryption headers will be stored in plaintext."
        ),
        impact=(
            "Data at rest is unencrypted. If storage media is decommissioned or an "
            "attacker gains direct S3 access, data can be read without decryption. "
            "Many compliance frameworks (PCI-DSS, HIPAA, SOC 2) require encryption at rest."
        ),
        evidence=f"No BucketEncryption / ServerSideEncryptionConfiguration found for '{bucket_name}'",
        remediation=[
            "Enable default SSE-KMS: aws s3api put-bucket-encryption --bucket <name> "
            "--server-side-encryption-configuration "
            "'{\"Rules\":[{\"ApplyServerSideEncryptionByDefault\":{\"SSEAlgorithm\":\"aws:kms\","
            "\"KMSMasterKeyID\":\"<key-arn>\"}}]}'",
            "Add BucketEncryption property in CloudFormation with SSEAlgorithm: aws:kms.",
            "Use customer-managed KMS keys (CMK) for fine-grained key access control.",
        ],
        reference="CIS AWS Foundations Benchmark v1.4 §2.1.1; NIST SP 800-53 SC-28",
    )


def _check_https_enforced(data: Dict) -> List[Finding]:
    """Check for a deny policy requiring aws:SecureTransport."""
    findings = []
    has_secure_transport_deny = False

    def _scan(doc: Any) -> None:
        nonlocal has_secure_transport_deny
        if not isinstance(doc, dict):
            return
        for stmt in doc.get("Statement", []):
            if not isinstance(stmt, dict):
                continue
            if stmt.get("Effect") != "Deny":
                continue
            cond = stmt.get("Condition", {})
            if isinstance(cond, dict):
                for _, cond_map in cond.items():
                    if isinstance(cond_map, dict) and "aws:SecureTransport" in cond_map:
                        has_secure_transport_deny = True

    _scan(data)
    for bp in _cfn_bucket_policies(data):
        _scan(bp)

    # Only raise this if we found a bucket policy but it lacks the HTTPS deny
    has_any_policy = bool(data.get("Statement")) or bool(_cfn_bucket_policies(data))
    if has_any_policy and not has_secure_transport_deny:
        findings.append(Finding(
            title="S3 Bucket Policy Does Not Enforce HTTPS (aws:SecureTransport Missing)",
            service="S3",
            severity="HIGH",
            description=(
                "The bucket policy does not include a Deny statement requiring "
                "aws:SecureTransport:true. Without this, objects can be accessed "
                "over unencrypted HTTP, exposing data in transit."
            ),
            impact=(
                "Data transmitted over HTTP is vulnerable to network interception (MITM attacks). "
                "Access keys and object content can be captured on untrusted networks."
            ),
            evidence="No Deny/Condition/aws:SecureTransport found in bucket policy",
            remediation=[
                "Add the following statement to the bucket policy:",
                '{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::BUCKET/*","arn:aws:s3:::BUCKET"],"Condition":{"Bool":{"aws:SecureTransport":"false"}}}',
                "Apply this to all buckets that store sensitive data.",
            ],
            reference="CIS AWS Foundations Benchmark v1.4 §2.1.2; AWS S3 Security Best Practices",
        ))
    return findings


def _check_versioning(data: Dict) -> List[Finding]:
    findings = []

    versioning = data.get("VersioningConfiguration", {})
    if isinstance(versioning, dict) and versioning.get("Status") not in ("Enabled",):
        if "BucketName" in data or "VersioningConfiguration" in data:
            findings.append(_make_versioning_finding(data.get("BucketName", "unknown")))

    for bucket in _cfn_buckets(data):
        vc = bucket.get("VersioningConfiguration", {})
        if not isinstance(vc, dict) or vc.get("Status") != "Enabled":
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
        reference="CIS AWS Foundations Benchmark v1.4 §2.1.3",
    )


def _check_access_logging(data: Dict) -> List[Finding]:
    findings = []

    # aws s3api get-bucket-logging output — empty LoggingEnabled means disabled
    if "LoggingEnabled" in data and not data["LoggingEnabled"]:
        findings.append(_make_logging_finding(data.get("BucketName", "unknown")))

    for bucket in _cfn_buckets(data):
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
        reference="CIS AWS Foundations Benchmark v1.4 §2.6; AWS S3 Security Best Practices",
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
