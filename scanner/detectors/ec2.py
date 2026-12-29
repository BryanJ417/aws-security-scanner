"""EC2 security detector.

Checks
------
- IMDSv1 allowed (HttpTokens: optional)                        HIGH
  (HttpTokens not set in a template: MEDIUM, depends on AMI/account)
- Unencrypted EBS volumes (root or data)                       HIGH
- UserData contains potential secrets (regex scan)             HIGH
- Instance with public IP and no security groups listed        HIGH
- [deep] EC2 instance with overly permissive instance profile  HIGH
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, Dict, List

from scanner.detectors import register
from scanner.helpers import cfn_resources, enabled, is_unresolved
from scanner.report import Finding

# A value that is looked up at boot rather than hardcoded: $VAR, ${Param}, $(aws ...),
# `aws ...`, {{resolve:secretsmanager:...}} or a <placeholder>.
_NOT_A_LOOKUP = r"(?![\"']?(?:\$|`|\{\{|<))"

# Patterns that suggest hardcoded secrets in UserData: (label, regex)
_SECRET_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AWS credential assignment", re.compile(
        r"(?i)(aws_access_key_id|aws_secret_access_key|aws_session_token)[\"']?\s*[=:]\s*" + _NOT_A_LOOKUP + r"\S+")),
    # (?<!:) skips Secrets Manager ARNs, which contain ":secret:<name>"
    ("password/secret/token assignment", re.compile(
        r"(?i)(?<!:)(password|passwd|secret|token|api[_-]?key)[\"']?\s*[=:]\s*" + _NOT_A_LOOKUP + r"\S{8,}")),
    ("bearer token", re.compile(r"(?i)bearer\s+[A-Za-z0-9\-_=.]{20,}")),
]


def _snippet(obj: Any, max_len: int = 400) -> str:
    try:
        s = json.dumps(obj, indent=2)
    except Exception:
        s = str(obj)
    return s[:max_len] + ("…" if len(s) > max_len else "")


def _cfn_instances(data: Dict) -> List[Dict]:
    """Instances and launch templates, which take the same properties."""
    instances = [{"_name": name, **props} for name, props in cfn_resources(data, "AWS::EC2::Instance")]
    for name, props in cfn_resources(data, "AWS::EC2::LaunchTemplate"):
        template = props.get("LaunchTemplateData")
        if isinstance(template, dict):
            instances.append({"_name": name, **template})
    return instances


def _cfn_volumes(data: Dict) -> List[Dict]:
    volumes = [{"_name": name, **props} for name, props in cfn_resources(data, "AWS::EC2::Volume")]
    # Also pull block device mappings from instances
    for inst in _cfn_instances(data):
        mappings = inst.get("BlockDeviceMappings")
        for bdm in mappings if isinstance(mappings, list) else []:
            # Mappings without Ebs are instance store or NoDevice entries
            if isinstance(bdm, dict) and isinstance(bdm.get("Ebs"), dict):
                volumes.append({"_name": inst["_name"] + "/ebs", **bdm["Ebs"]})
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
    # aws ec2 describe-instance-attribute --attribute userData
    if "UserData" in data and "InstanceId" in data:
        instances.append(data)
    return instances


def _plain_text(value: Any) -> str:
    """Flatten UserData to text: Fn::Base64 / Fn::Sub / Fn::Join, {"Value": ...} and base64."""
    if isinstance(value, dict):
        if "Ref" in value:
            return "${" + str(value["Ref"]) + "}"
        if "Fn::Join" in value and isinstance(value["Fn::Join"], list) and len(value["Fn::Join"]) == 2:
            separator, parts = value["Fn::Join"]
            return str(separator).join(_plain_text(p) for p in parts) if isinstance(parts, list) else ""
        if "Fn::GetAtt" in value:
            return "${GetAtt}"
        return "".join(_plain_text(v) for v in value.values())
    if isinstance(value, list):  # Fn::Sub with a variable map: [text, {...}]
        return _plain_text(value[0]) if value else ""
    text = str(value or "")
    try:
        return base64.b64decode("".join(text.split()), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return text  # not base64


def _redact(line: str) -> str:
    """Keep the first few characters of the matched text so the finding is locatable."""
    return line[:12] + "..." if "=" not in line and ":" not in line else re.split(r"[=:]", line)[0] + "=<redacted>"


# ── checks ────────────────────────────────────────────────────────────────────

def _check_imdsv1(data: Dict) -> List[Finding]:
    findings = []

    # CLI output always states the effective value
    for inst in _cli_instances(data):
        meta = inst.get("MetadataOptions")
        if (isinstance(meta, dict) and meta.get("HttpTokens") == "optional"
                and meta.get("HttpEndpoint") != "disabled"):
            findings.append(_imdsv1_finding(inst.get("InstanceId", "unknown"), _snippet(meta)))

    # Templates
    for inst in _cfn_instances(data):
        meta = inst.get("MetadataOptions") or {}
        if not isinstance(meta, dict) or is_unresolved(meta) or meta.get("HttpEndpoint") == "disabled":
            continue
        tokens = meta.get("HttpTokens")
        if tokens == "optional":
            findings.append(_imdsv1_finding(inst["_name"], _snippet(meta)))
        elif tokens is None and not inst.get("LaunchTemplate"):
            findings.append(_imds_not_enforced_finding(inst["_name"]))

    return findings


def _imds_not_enforced_finding(resource_name: str) -> Finding:
    return Finding(
        title=f"EC2 Instance '{resource_name}' Does Not Set HttpTokens (IMDSv2 Not Enforced)",
        service="EC2",
        severity="MEDIUM",
        description=(
            f"'{resource_name}' does not set MetadataOptions.HttpTokens. Whether IMDSv1 is allowed "
            "then depends on the account default and the AMI (Amazon Linux 2023 requires IMDSv2, "
            "many older AMIs do not)."
        ),
        impact=(
            "If the defaults allow IMDSv1, an SSRF vulnerability in the application can read the "
            "instance's IAM role credentials from the metadata service."
        ),
        evidence="MetadataOptions.HttpTokens is not set",
        remediation=[
            "Set MetadataOptions.HttpTokens: required (metadata_options { http_tokens = \"required\" } "
            "in Terraform).",
            "Set the account default: aws ec2 modify-instance-metadata-defaults --http-tokens required",
        ],
        reference="CIS AWS Foundations Benchmark v5.0.0 5.7; AWS Security Hub EC2.8",
    )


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
        reference="CIS AWS Foundations Benchmark v5.0.0 5.7; AWS Security Hub EC2.8",
    )


def _check_unencrypted_volumes(data: Dict) -> List[Finding]:
    findings = []

    # CLI output: DescribeVolumes
    for vol in data.get("Volumes", []):
        if not isinstance(vol, dict):
            continue
        if not enabled(vol.get("Encrypted")):
            vol_id = vol.get("VolumeId", "unknown")
            findings.append(_unencrypted_vol_finding(vol_id, _snippet(vol)))

    # CloudFormation volumes
    for vol in _cfn_volumes(data):
        if not enabled(vol.get("Encrypted")):
            findings.append(_unencrypted_vol_finding(vol.get("_name", "unknown"), _snippet(vol)))

    return findings


def _unencrypted_vol_finding(resource_name: str, evidence: str) -> Finding:
    return Finding(
        title=f"EBS Volume '{resource_name}' Is Not Encrypted",
        service="EC2",
        severity="HIGH",
        description=(
            f"EBS volume '{resource_name}' does not have encryption enabled. Unless EBS "
            "encryption by default is turned on for the region, its data is stored unencrypted."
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
        reference="CIS AWS Foundations Benchmark v5.0.0 5.1.1; NIST SP 800-53 SC-28",
    )


def _check_userdata_secrets(data: Dict) -> List[Finding]:
    """Scan UserData for hardcoded secrets."""
    findings = []

    def _scan_userdata(raw: Any, resource_name: str) -> None:
        userdata = _plain_text(raw)
        for label, pattern in _SECRET_PATTERNS:
            match = pattern.search(userdata)
            if match:
                line_no = userdata.count("\n", 0, match.start()) + 1
                findings.append(Finding(
                    title=f"Potential Secret/Credential Found in EC2 UserData for '{resource_name}'",
                    service="EC2",
                    severity="HIGH",
                    description=(
                        f"EC2 instance '{resource_name}' UserData contains what looks like "
                        f"a hardcoded secret ({label}). UserData is visible via the EC2 API and "
                        "readable from inside the instance via the metadata service."
                    ),
                    impact=(
                        "Any IAM principal with ec2:DescribeInstanceAttribute can retrieve "
                        "UserData via the API, so read access to EC2 is enough to "
                        "obtain the credential."
                    ),
                    evidence=f"UserData line {line_no}: {_redact(match.group(0))}",
                    remediation=[
                        "Remove all credentials from UserData immediately.",
                        "Use AWS Systems Manager Parameter Store (SecureString) or Secrets Manager.",
                        "In UserData, call: aws secretsmanager get-secret-value --secret-id <name>",
                        "Use EC2 instance profiles (IAM roles) instead of embedding access keys.",
                        "Rotate any credentials that were present in UserData.",
                    ],
                    reference="CIS AWS Foundations Benchmark v5.0.0 1.17 (use instance roles); OWASP Secrets Management Cheat Sheet",
                ))
                break  # one finding per instance

    # CloudFormation
    for inst in _cfn_instances(data):
        _scan_userdata(inst.get("UserData"), inst.get("_name", "unknown"))

    # CLI output
    for inst in _cli_instances(data):
        _scan_userdata(inst.get("UserData"), inst.get("InstanceId", "unknown"))

    return findings


def _check_public_ip_no_sg(data: Dict) -> List[Finding]:
    """Flag instances that have a public IP but list no security groups."""
    findings = []
    for inst in _cli_instances(data):
        public_ip = inst.get("PublicIpAddress") or inst.get("PublicDnsName")
        if not public_ip:
            continue
        if inst.get("SecurityGroups") == []:
            findings.append(Finding(
                title=f"EC2 Instance '{inst.get('InstanceId', 'unknown')}' Has Public IP But No Security Groups",
                service="EC2",
                severity="HIGH",
                description=(
                    "Instance has a public IP address but its SecurityGroups list is empty. AWS "
                    "normally attaches at least one group, so inbound filtering cannot be confirmed."
                ),
                impact=(
                    "If no security group applies, services like SSH, RDP or application ports may "
                    "be reachable from the internet."
                ),
                evidence=_snippet({"InstanceId": inst.get("InstanceId"), "PublicIpAddress": public_ip}),
                remediation=[
                    "Attach a security group that allows only required ports from specific CIDRs.",
                    "Use AWS Systems Manager Session Manager for console access instead of SSH.",
                    "Place instances in private subnets with a NAT gateway for outbound traffic.",
                ],
                reference="AWS Security Hub EC2.9 (public IPv4 address)",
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
                reference="MITRE ATT&CK T1552.005 (Cloud Instance Metadata API)",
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
