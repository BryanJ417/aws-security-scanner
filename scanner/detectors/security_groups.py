"""Security Group detector.

Checks
------
- SSH (22) or RDP (3389) open to 0.0.0.0/0 or ::/0        CRITICAL
- All traffic (-1) inbound allowed from 0.0.0.0/0           CRITICAL
- Database ports exposed to internet                         HIGH
- Admin ports (WinRM 5985/5986) open to 0.0.0.0/0           HIGH
- [deep] Lateral movement: unrestricted intra-VPC traffic    MEDIUM
- Overly permissive egress (all traffic to 0.0.0.0/0)        MEDIUM
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from scanner.detectors import register
from scanner.report import Finding

_OPEN_CIDRS = {"0.0.0.0/0", "::/0"}

_DB_PORTS = {
    3306: "MySQL/MariaDB",
    5432: "PostgreSQL",
    1433: "SQL Server",
    1521: "Oracle DB",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
    9300: "Elasticsearch",
    5984: "CouchDB",
}

_ADMIN_PORTS = {
    22: "SSH",
    3389: "RDP",
    5985: "WinRM HTTP",
    5986: "WinRM HTTPS",
    23: "Telnet",
}


def _snippet(obj: Any, max_len: int = 400) -> str:
    try:
        s = json.dumps(obj, indent=2)
    except Exception:
        s = str(obj)
    return s[:max_len] + ("…" if len(s) > max_len else "")


def _extract_sgs(data: Dict) -> List[Dict]:
    """Extract security group records from multiple input shapes."""
    sgs = []

    # aws ec2 describe-security-groups
    for sg in data.get("SecurityGroups", []):
        if isinstance(sg, dict):
            sgs.append(sg)

    # Single security group object
    if "GroupId" in data and "IpPermissions" in data:
        sgs.append(data)

    # CloudFormation
    for res_name, res in data.get("Resources", {}).items():
        if not isinstance(res, dict):
            continue
        if res.get("Type") == "AWS::EC2::SecurityGroup":
            props = res.get("Properties", {})
            if isinstance(props, dict):
                # Normalize CFN to CLI shape
                ingress = props.get("SecurityGroupIngress", [])
                egress = props.get("SecurityGroupEgress", [])
                sgs.append({
                    "_name": res_name,
                    "_cfn": True,
                    "GroupId": res_name,
                    "GroupName": props.get("GroupDescription", res_name),
                    "IpPermissions": _normalize_cfn_rules(ingress),
                    "IpPermissionsEgress": _normalize_cfn_rules(egress),
                })

    return sgs


def _normalize_cfn_rules(rules: Any) -> List[Dict]:
    """Convert CloudFormation SecurityGroupIngress/Egress to CLI IpPermissions shape."""
    if not isinstance(rules, list):
        return []
    normalized = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        cidr = rule.get("CidrIp", rule.get("CidrIpv6", ""))
        from_port = rule.get("FromPort", -1)
        to_port = rule.get("ToPort", -1)
        proto = rule.get("IpProtocol", "-1")
        norm: Dict[str, Any] = {
            "IpProtocol": str(proto),
            "FromPort": from_port,
            "ToPort": to_port,
        }
        if cidr:
            if ":" in cidr:
                norm["Ipv6Ranges"] = [{"CidrIpv6": cidr}]
            else:
                norm["IpRanges"] = [{"CidrIp": cidr}]
        normalized.append(norm)
    return normalized


def _get_open_cidrs_in_rule(rule: Dict) -> List[str]:
    open_cidrs = []
    for ip_range in rule.get("IpRanges", []):
        if isinstance(ip_range, dict) and ip_range.get("CidrIp") in _OPEN_CIDRS:
            open_cidrs.append(ip_range["CidrIp"])
    for ip_range in rule.get("Ipv6Ranges", []):
        if isinstance(ip_range, dict) and ip_range.get("CidrIpv6") in _OPEN_CIDRS:
            open_cidrs.append(ip_range["CidrIpv6"])
    return open_cidrs


def _port_in_range(port: int, from_port: Any, to_port: Any) -> bool:
    try:
        return int(from_port) <= port <= int(to_port)
    except (TypeError, ValueError):
        return False


def _rule_allows_port(rule: Dict, port: int) -> bool:
    proto = str(rule.get("IpProtocol", ""))
    if proto == "-1":
        return True  # All traffic
    if proto not in ("tcp", "6", "udp", "17"):
        return False
    return _port_in_range(port, rule.get("FromPort", -1), rule.get("ToPort", -1))


# ── checks ────────────────────────────────────────────────────────────────────

def _check_admin_ports_open(sgs: List[Dict]) -> List[Finding]:
    findings = []
    for sg in sgs:
        sg_id = sg.get("GroupId", sg.get("_name", "unknown"))
        sg_name = sg.get("GroupName", sg_id)
        for rule in sg.get("IpPermissions", []):
            if not isinstance(rule, dict):
                continue
            open_cidrs = _get_open_cidrs_in_rule(rule)
            if not open_cidrs:
                continue
            for port, service in _ADMIN_PORTS.items():
                if _rule_allows_port(rule, port):
                    severity = "CRITICAL" if port in (22, 3389) else "HIGH"
                    findings.append(Finding(
                        title=(
                            f"Security Group '{sg_name}' Exposes {service} (Port {port}) "
                            f"to the Internet ({', '.join(open_cidrs)})"
                        ),
                        service="EC2/VPC",
                        severity=severity,
                        description=(
                            f"Security group '{sg_id}' ({sg_name}) allows inbound {service} "
                            f"(port {port}/tcp) from {', '.join(open_cidrs)}. "
                            "This exposes the management interface to brute-force attacks "
                            "from any IP on the internet."
                        ),
                        impact=(
                            f"Any host on the internet can attempt {service} authentication. "
                            "Weak or default credentials, unpatched vulnerabilities, or "
                            "credential stuffing attacks can lead to full server compromise."
                        ),
                        evidence=_snippet(rule),
                        remediation=[
                            f"Remove the 0.0.0.0/0 rule for port {port} from security group {sg_id}.",
                            f"Restrict to specific known IP ranges (VPN CIDR, jump host IP).",
                            "Use AWS Systems Manager Session Manager for SSH/RDP instead of "
                            "exposing management ports.",
                            "Enable AWS Security Hub finding: EC2.14 / EC2.18.",
                        ],
                        reference=(
                            "CIS AWS Foundations Benchmark v1.4 §5.2, §5.3; "
                            "AWS Security Hub EC2.14"
                        ),
                    ))
    return findings


def _check_all_traffic_open(sgs: List[Dict]) -> List[Finding]:
    findings = []
    for sg in sgs:
        sg_id = sg.get("GroupId", sg.get("_name", "unknown"))
        sg_name = sg.get("GroupName", sg_id)
        for rule in sg.get("IpPermissions", []):
            if not isinstance(rule, dict):
                continue
            if str(rule.get("IpProtocol", "")) != "-1":
                continue
            open_cidrs = _get_open_cidrs_in_rule(rule)
            if open_cidrs:
                findings.append(Finding(
                    title=(
                        f"Security Group '{sg_name}' Allows ALL Inbound Traffic "
                        f"from Internet ({', '.join(open_cidrs)})"
                    ),
                    service="EC2/VPC",
                    severity="CRITICAL",
                    description=(
                        f"Security group '{sg_id}' has an inbound rule with IpProtocol:-1 "
                        f"(all traffic) from {', '.join(open_cidrs)}. "
                        "Every port on every protocol is reachable from the internet."
                    ),
                    impact=(
                        "Complete exposure of all services running on attached resources. "
                        "Attackers can reach any open port without restriction."
                    ),
                    evidence=_snippet(rule),
                    remediation=[
                        f"Delete the all-traffic inbound rule from security group {sg_id}.",
                        "Add specific allow rules for only the ports and protocols required.",
                        "Apply the principle of least privilege to all security group rules.",
                        "Enable VPC Flow Logs to audit actual traffic before tightening rules.",
                    ],
                    reference="CIS AWS Foundations Benchmark v1.4 §5.4; AWS Security Hub EC2.19",
                ))
    return findings


def _check_database_ports_open(sgs: List[Dict]) -> List[Finding]:
    findings = []
    for sg in sgs:
        sg_id = sg.get("GroupId", sg.get("_name", "unknown"))
        sg_name = sg.get("GroupName", sg_id)
        for rule in sg.get("IpPermissions", []):
            if not isinstance(rule, dict):
                continue
            open_cidrs = _get_open_cidrs_in_rule(rule)
            if not open_cidrs:
                continue
            for port, db_name in _DB_PORTS.items():
                if _rule_allows_port(rule, port):
                    findings.append(Finding(
                        title=(
                            f"Security Group '{sg_name}' Exposes {db_name} "
                            f"(Port {port}) to the Internet"
                        ),
                        service="EC2/VPC",
                        severity="HIGH",
                        description=(
                            f"Security group '{sg_id}' allows inbound {db_name} "
                            f"(port {port}) from {', '.join(open_cidrs)}. "
                            "Database ports should never be accessible from the public internet."
                        ),
                        impact=(
                            f"The {db_name} database is directly accessible from the internet. "
                            "SQL injection, brute force, and exploitation of database CVEs "
                            "are all possible without network-level protection."
                        ),
                        evidence=_snippet(rule),
                        remediation=[
                            f"Remove internet-facing rule for port {port} from {sg_id}.",
                            "Place database instances in private subnets with no internet route.",
                            "Allow access only from application server security groups, not CIDRs.",
                            "Use VPC peering or PrivateLink for cross-service database access.",
                        ],
                        reference=(
                            f"CIS AWS Foundations Benchmark v1.4 §5.x; "
                            f"AWS Security Hub RDS.2"
                        ),
                    ))
    return findings


def _check_permissive_egress(sgs: List[Dict]) -> List[Finding]:
    findings = []
    for sg in sgs:
        sg_id = sg.get("GroupId", sg.get("_name", "unknown"))
        sg_name = sg.get("GroupName", sg_id)
        for rule in sg.get("IpPermissionsEgress", []):
            if not isinstance(rule, dict):
                continue
            if str(rule.get("IpProtocol", "")) != "-1":
                continue
            open_cidrs = _get_open_cidrs_in_rule(rule)
            if open_cidrs:
                findings.append(Finding(
                    title=f"Security Group '{sg_name}' Has Unrestricted Outbound (Egress) to Internet",
                    service="EC2/VPC",
                    severity="MEDIUM",
                    description=(
                        f"Security group '{sg_id}' allows all outbound traffic to "
                        f"{', '.join(open_cidrs)}. While this is the default AWS behavior, "
                        "it enables exfiltration and C2 callbacks from compromised instances."
                    ),
                    impact=(
                        "A compromised instance can initiate outbound connections to attacker "
                        "infrastructure for C2 communication, data exfiltration, or crypto mining "
                        "without any network-level blocking."
                    ),
                    evidence=_snippet(rule),
                    remediation=[
                        "Restrict egress to only required destinations (specific IPs/CIDRs/ports).",
                        "Use VPC endpoints for AWS service access instead of internet egress.",
                        "Deploy an egress filtering proxy (AWS Network Firewall) for internet access.",
                        "Enable VPC Flow Logs to identify actual outbound traffic patterns first.",
                    ],
                    reference="CIS AWS Foundations Benchmark v1.4 §5.5; AWS VPC Best Practices",
                ))
    return findings


def _check_lateral_movement(sgs: List[Dict]) -> List[Finding]:
    """Deep scan: security groups referencing other security groups for broad access."""
    findings = []
    for sg in sgs:
        sg_id = sg.get("GroupId", sg.get("_name", "unknown"))
        for rule in sg.get("IpPermissions", []):
            if not isinstance(rule, dict):
                continue
            if str(rule.get("IpProtocol", "")) != "-1":
                continue
            for pair in rule.get("UserIdGroupPairs", []):
                if isinstance(pair, dict) and pair.get("GroupId"):
                    findings.append(Finding(
                        title=(
                            f"[DEEP SCAN] Security Group '{sg_id}' Allows All Traffic "
                            f"from Another Security Group '{pair['GroupId']}'"
                        ),
                        service="EC2/VPC",
                        severity="MEDIUM",
                        description=(
                            f"Security group '{sg_id}' has an all-traffic inbound rule "
                            f"sourced from security group '{pair['GroupId']}'. "
                            "Any instance in the source group can reach any port on "
                            "instances in this group, enabling lateral movement."
                        ),
                        impact=(
                            "A compromised instance in the source security group can pivot "
                            "to all instances in this group on any port — including internal "
                            "services, databases, and admin interfaces."
                        ),
                        evidence=_snippet(rule),
                        remediation=[
                            "Replace the all-traffic rule with specific port/protocol rules.",
                            "Implement micro-segmentation: separate security groups per service tier.",
                            "Enable VPC Flow Logs and GuardDuty for lateral movement detection.",
                        ],
                        reference="MITRE ATT&CK T1021 (Remote Services); CIS AWS §5.x",
                    ))
    return findings


# ── main registered check ─────────────────────────────────────────────────────

@register
def check_security_groups(data: Dict[str, Any], deep_scan: bool = False) -> List[Finding]:
    sgs = _extract_sgs(data)
    if not sgs:
        return []

    findings: List[Finding] = []
    findings += _check_all_traffic_open(sgs)
    findings += _check_admin_ports_open(sgs)
    findings += _check_database_ports_open(sgs)
    findings += _check_permissive_egress(sgs)
    if deep_scan:
        findings += _check_lateral_movement(sgs)
    return findings
