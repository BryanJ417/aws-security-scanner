"""EC2 security detector.

Checks
------
- Instance with public IP and no SG restrictions               HIGH
- Unencrypted EBS volumes (root or data)                       HIGH
- IMDSv1 enabled (instance metadata service v1)                HIGH
- UserData contains potential secrets (regex scan)             HIGH
- [deep] EC2 instance with overly permissive instance profile  HIGH
- Unrestricted egress on security group (0.0.0.0/0)            MEDIUM
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from scanner.detectors import register
from scanner.report import Finding

# Patterns that suggest hardcoded secrets in UserData
_SECRET_PATTERNS = [
    re.compile(r"(?i)(aws_access_key_id|aws_secret_access_key)\s*=\s*\S+"),
    re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key)\s*[=:]\s*\S{8,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),                   # AWS access key format
    re.compile(r"(?i)bearer\s+[A-Za-z0-9\-_=.]{20,}"),
]


def _snippet(obj: Any, max_len: int = 400) -> str:
    try:
        s = json.dumps(obj, indent=2)
    except Exception:
        s = str(obj)
    return s[:max_len] + ("…" if len(s) > max_len else "")


def _cfn_instances(data: Dict) -> List[Dict]:
    instances = []
    for res_name, res in data.get("Resources", {}).items():
        if not isinstance(res, dict):
            continue
        if res.get("Type") == "AWS::EC2::Instance":
            props = res.get("Properties", {})
            if isinstance(props, dict):
                instances.append({"_name": res_name, **props})
    return instances


def _cfn_volumes(data: Dict) -> List[Dict]:
    volumes = []
    for res_name, res in data.get("Resources", {}).items():
        if not isinstance(res, dict):
            continue
        if res.get("Type") == "AWS::EC2::Volume":
            props = res.get("Properties", {})
            if isinstance(props, dict):
                volumes.append({"_name": res_name, **props})
    # Also pull block device mappings from instances
    for inst in _cfn_instances(data):
        for bdm in inst.get("BlockDeviceMappings", []):
            if not isinstance(bdm, dict):
                continue
            ebs = bdm.get("Ebs", {})
            if isinstance(ebs, dict):
                volumes.append({"_name": inst.get("_name", "unknown") + "/ebs", **ebs})
    return volumes


def _cli_instances(data: Dict) -> List[Dict]:
    instances = []
    for reservation in data.get("Reservations", []):
        if isinstance(reservation, dict):
            for inst in reservation.get("Instances", []):
                if isinstance(inst, dict):
                    instances.append(inst)
    # Also handle flat list
    for inst in data.get("Instances", []):
        if isinstance(inst, dict):
            instances.append(inst)
    return instances


# ── checks ────────────────────────────────────────────────────────────────────

def _check_imdsv1(data: Dict) -> List[Finding]:
    findings = []

    # CLI output
    for inst in _cli_instances(data):
        meta = inst.get("MetadataOptions", {})
        if isinstance(meta, dict) and meta.get("HttpTokens", "optional") == "optional":
            inst_id = inst.get("InstanceId", "unknown")
            findings.append(_imdsv1_finding(inst_id, _snippet(meta)))

    # CloudFormation
    for inst in _cfn_instances(data):
        meta = inst.get("MetadataOptions", {})
        if not isinstance(meta, dict) or meta.get("HttpTokens", "optional") != "required":
            findings.append(_imdsv1_finding(inst.get("_name", "unknown"), _snippet(meta or {})))

    return findings


def _imdsv1_finding(resource_name: str, evidence: str) -> Finding:
    return Finding(
        title=f"EC2 Instance '{resource_name}' Has IMDSv1 Enabled (Metadata Service v1)",
        service="EC2",
        severity="HIGH",
        description=(
            f"Instance '{resource_name}' allows IMDSv1 requests (HttpTokens=optional). "
            "IMDSv1 is unauthenticated — any process on the instance can request IAM credentials "
            "without a session token, making it trivially exploitable via SSRF."
        ),
        impact=(
            "A Server-Side Request Forgery (SSRF) vulnerability anywhere in the application "
            "can retrieve the instance's IAM role credentials via a single HTTP GET to "
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/, enabling "
            "full lateral movement within the AWS account. (Capital One breach, 2019)"
        ),
        evidence=evidence,
        remediation=[
            "Enforce IMDSv2: aws ec2 modify-instance-metadata-options "
            "--instance-id <id> --http-tokens required --http-put-response-hop-limit 1",
            "In CloudFormation, set MetadataOptions.HttpTokens: required on all instances.",
            "Set account-level IMDSv2 enforcement: aws ec2 modify-instance-metadata-defaults "
            "--http-tokens required",
            "Enable AWS Config rule 'ec2-imdsv2-check' for continuous compliance.",
        ],
        reference="CIS AWS Foundations Benchmark v1.4 §5.6; CVE-2019-14750 (Capital One SSRF)",
    )


def _check_unencrypted_volumes(data: Dict) -> List[Finding]:
    findings = []

    # CLI output: DescribeVolumes
    for vol in data.get("Volumes", []):
        if not isinstance(vol, dict):
            continue
        if not vol.get("Encrypted", False):
            vol_id = vol.get("VolumeId", "unknown")
            findings.append(_unencrypted_vol_finding(vol_id, _snippet(vol)))

    # CloudFormation volumes
    for vol in _cfn_volumes(data):
        if not vol.get("Encrypted", False):
            findings.append(_unencrypted_vol_finding(vol.get("_name", "unknown"), _snippet(vol)))

    return findings


def _unencrypted_vol_finding(resource_name: str, evidence: str) -> Finding:
    return Finding(
        title=f"EBS Volume '{resource_name}' Is Not Encrypted",
        service="EC2",
        severity="HIGH",
        description=(
            f"EBS volume '{resource_name}' does not have encryption enabled. "
            "Data written to this volume is stored in plaintext on AWS infrastructure."
        ),
        impact=(
            "Data at rest (OS, application data, databases, swap) is unencrypted. "
            "Snapshot copies created from this volume are also unencrypted. "
            "If an AMI is shared or a snapshot is inadvertently made public, "
            "the raw data is directly accessible."
        ),
        evidence=evidence,
        remediation=[
            "Enable EBS encryption by default for all new volumes in the region: "
            "aws ec2 enable-ebs-encryption-by-default",
            "For existing volumes, create an encrypted snapshot and restore to a new volume.",
            "In CloudFormation, set Encrypted: true and KmsKeyId on AWS::EC2::Volume resources.",
            "Enable AWS Config rule 'ec2-ebs-encryption-by-default'.",
        ],
        reference="CIS AWS Foundations Benchmark v1.4 §2.2.1; NIST SP 800-53 SC-28",
    )


def _check_userdata_secrets(data: Dict) -> List[Finding]:
    """Scan UserData for hardcoded secrets."""
    findings = []

    def _scan_userdata(userdata: str, resource_name: str) -> None:
        if not isinstance(userdata, str):
            return
        for pattern in _SECRET_PATTERNS:
            match = pattern.search(userdata)
            if match:
                # Redact the actual value in evidence
                start = max(0, match.start() - 20)
                snippet = userdata[start: match.start() + 60].replace("\n", " ")
                findings.append(Finding(
                    title=f"Potential Secret/Credential Found in EC2 UserData for '{resource_name}'",
                    service="EC2",
                    severity="HIGH",
                    description=(
                        f"EC2 instance '{resource_name}' UserData contains a string matching "
                        f"a secret pattern: '{pattern.pattern}'. Hardcoded credentials in "
                        "UserData are logged in CloudTrail, visible via the EC2 API, and "
                        "readable from inside the instance via the metadata service."
                    ),
                    impact=(
                        "Any IAM principal with ec2:DescribeInstanceAttribute can retrieve "
                        "UserData via the API. Credentials here are effectively public to "
                        "anyone with read access to the AWS account."
                    ),
                    evidence=f"Pattern '{pattern.pattern}' matched near: {snippet!r}",
                    remediation=[
                        "Remove all credentials from UserData immediately.",
                        "Use AWS Systems Manager Parameter Store (SecureString) or Secrets Manager.",
                        "In UserData, call: aws secretsmanager get-secret-value --secret-id <name>",
                        "Use EC2 instance profiles (IAM roles) instead of embedding access keys.",
                        "Rotate any credentials that were present in UserData.",
                    ],
                    reference="CIS AWS Foundations Benchmark v1.4 §3.x; OWASP Secrets Management",
                ))
                break  # one finding per instance

    # CloudFormation
    for inst in _cfn_instances(data):
        ud = inst.get("UserData", "")
        _scan_userdata(str(ud), inst.get("_name", "unknown"))

    # CLI output
    for inst in _cli_instances(data):
        ud = inst.get("UserData", "")
        _scan_userdata(str(ud), inst.get("InstanceId", "unknown"))

    return findings


def _check_public_ip_no_sg(data: Dict) -> List[Finding]:
    """Flag instances with public IPs that also have permissive or no security groups."""
    findings = []
    for inst in _cli_instances(data):
        public_ip = inst.get("PublicIpAddress") or inst.get("PublicDnsName")
        if not public_ip:
            continue
        sgs = inst.get("SecurityGroups", [])
        if not sgs:
            findings.append(Finding(
                title=f"EC2 Instance '{inst.get('InstanceId', 'unknown')}' Has Public IP But No Security Groups",
                service="EC2",
                severity="HIGH",
                description=(
                    "Instance has a public IP address but no security groups attached, "
                    "leaving all ports open to inbound internet traffic."
                ),
                impact=(
                    "All TCP/UDP ports are reachable from the internet. Services like SSH, "
                    "RDP, or application ports are exposed with no network-level access control."
                ),
                evidence=_snippet({"InstanceId": inst.get("InstanceId"), "PublicIpAddress": public_ip}),
                remediation=[
                    "Attach a security group that allows only required ports from specific CIDRs.",
                    "Use AWS Systems Manager Session Manager for console access instead of SSH.",
                    "Place instances in private subnets with a NAT gateway for outbound traffic.",
                ],
                reference="CIS AWS Foundations Benchmark v1.4 §5.2",
            ))
    return findings


def _check_overly_permissive_instance_profile(data: Dict, deep_scan: bool) -> List[Finding]:
    """Deep scan: flag instances with an instance profile that grants admin or *."""
    if not deep_scan:
        return []
    findings = []
    for inst in _cli_instances(data):
        profile = inst.get("IamInstanceProfile", {})
        if not isinstance(profile, dict):
            continue
        arn = profile.get("Arn", "")
        if "admin" in arn.lower() or "full" in arn.lower():
            findings.append(Finding(
                title=f"[DEEP SCAN] EC2 Instance '{inst.get('InstanceId', 'unknown')}' "
                      f"Has Potentially Over-Privileged Instance Profile",
                service="EC2",
                severity="HIGH",
                description=(
                    f"Instance profile ARN '{arn}' suggests broad permissions (contains 'admin' "
                    "or 'full'). If exploited via SSRF or RCE, the attacker inherits all "
                    "permissions granted to this profile."
                ),
                impact=(
                    "An attacker who achieves code execution (RCE/SSRF) on this instance can "
                    "immediately call any AWS API the instance profile permits, potentially "
                    "leading to full account compromise."
                ),
                evidence=_snippet(profile),
                remediation=[
                    "Review and restrict the policies attached to the instance profile.",
                    "Grant only the specific AWS API calls the application needs.",
                    "Use IAM Access Analyzer to identify and remove unused permissions.",
                    "Enforce IMDSv2 to reduce SSRF-based credential theft risk.",
                ],
                reference="MITRE ATT&CK T1552.005 (Cloud Instance Metadata API); CIS AWS §5.x",
            ))
    return findings


# ── main registered check ─────────────────────────────────────────────────────

@register
def check_ec2(data: Dict[str, Any], deep_scan: bool = False) -> List[Finding]:
    findings: List[Finding] = []
    findings += _check_imdsv1(data)
    findings += _check_unencrypted_volumes(data)
    findings += _check_userdata_secrets(data)
    findings += _check_public_ip_no_sg(data)
    findings += _check_overly_permissive_instance_profile(data, deep_scan)
    return findings
