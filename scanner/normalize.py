"""Convert each supported input into one of the shapes the detectors read.

The detectors understand two shapes: CloudFormation templates ("Resources") and
AWS CLI output ("SecurityGroups", "trailList", "Reservations" ...). This module
rewrites everything else into those two:

  - Terraform          -> CloudFormation-style Resources, CLI-style SecurityGroups
  - AWS Config         -> same
  - get-bucket-policy  -> the policy document inside the JSON string
  - bare lists         -> the CLI key they came from (aws ... --query 'Volumes')

Anything that had to be skipped is listed under "_warnings" for the CLI to print.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import unquote

from scanner.helpers import as_list, policy_documents

# Top-level keys (besides policy documents) that at least one detector reads.
_KNOWN_KEYS = {
    "Resources", "SecurityGroups", "IpPermissions", "SummaryMap", "AttachedPolicies",
    "trailList", "TrailList", "Trail", "IsLogging", "Reservations", "Instances", "Volumes",
    "UserData", "PublicAccessBlockConfiguration", "ServerSideEncryptionConfiguration",
    "VersioningConfiguration", "LoggingEnabled",
}

# Key that identifies the items of a bare list, and the CLI key they belong under.
_LIST_ITEMS = {"IpPermissions": "SecurityGroups", "VolumeId": "Volumes",
               "TrailARN": "trailList", "InstanceId": "Instances"}


def is_supported(data: Dict[str, Any]) -> bool:
    """False if no detector would look at anything in this input."""
    return bool(_KNOWN_KEYS & set(data)) or any(True for _ in policy_documents(data))


def normalize(data: Dict[str, Any]) -> Dict[str, Any]:
    if "_items" in data:
        return _from_list(data)
    if "configurationItems" in data:
        return _from_config(data)
    if any(k in data for k in ("resource", "data", "module", "provider", "terraform")):
        return _from_terraform(data)
    if isinstance(data.get("Policy"), str):  # aws s3api get-bucket-policy
        return _json_doc(data["Policy"]) or data
    if set(data) <= {"Status", "MFADelete"} and "Status" in data:  # get-bucket-versioning
        return {"VersioningConfiguration": data}
    return data


def _from_list(data: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for item in data["_items"]:
        for marker, key in _LIST_ITEMS.items():
            if isinstance(item, dict) and marker in item:
                out.setdefault(key, []).append(item)
                break
    return out or data


def _json_doc(text: Any) -> Optional[Dict]:
    """Parse a policy document held as a JSON string (possibly URL-encoded)."""
    if isinstance(text, dict):
        return text
    for candidate in (text, unquote(str(text))):
        try:
            doc = json.loads(candidate)
        except (TypeError, ValueError):
            continue
        if isinstance(doc, dict):
            return doc
    return None


# ── AWS Config snapshots ──────────────────────────────────────────────────────

def _pascal(obj: Any) -> Any:
    """AWS Config uses camelCase keys where the AWS CLI uses PascalCase."""
    if isinstance(obj, dict):
        return {k[:1].upper() + k[1:]: _pascal(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_pascal(v) for v in obj]
    return obj


def _from_config(data: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"Resources": {}, "_warnings": []}
    for item in as_list(data["configurationItems"]):
        if not isinstance(item, dict):
            continue
        conf = _pascal(_json_doc(item.get("configuration")) or {})
        kind = item.get("resourceType")
        name = item.get("resourceName") or item.get("resourceId") or "unknown"
        if not conf:
            continue  # deleted resources have no configuration
        if kind == "AWS::EC2::SecurityGroup":
            for rule in conf.get("IpPermissions", []) + conf.get("IpPermissionsEgress", []):
                # IpRanges is a list of plain strings here; Ipv4Ranges has the CLI shape
                rule["IpRanges"] = rule.get("Ipv4Ranges") or [
                    {"CidrIp": c} for c in rule.get("IpRanges", []) if isinstance(c, str)]
            out.setdefault("SecurityGroups", []).append(conf)
        elif kind == "AWS::EC2::Instance":
            out.setdefault("Instances", []).append(conf)
        elif kind == "AWS::EC2::Volume":
            out.setdefault("Volumes", []).append(conf)
        elif kind == "AWS::CloudTrail::Trail":
            out.setdefault("trailList", []).append(conf)
        elif kind == "AWS::S3::Bucket":
            _config_bucket(out["Resources"], name, item.get("supplementaryConfiguration"))
        elif kind in ("AWS::IAM::Policy", "AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"):
            out["Resources"][name] = _config_iam(kind, conf)
    return out


def _config_bucket(resources: Dict, name: str, extra: Any) -> None:
    extra = {k: _pascal(_json_doc(v) or {}) for k, v in (extra or {}).items()}
    logging = extra.get("BucketLoggingConfiguration", {})
    props: Dict[str, Any] = {
        # This is a live bucket, so a missing block really is a missing block.
        "PublicAccessBlockConfiguration": extra.get("PublicAccessBlockConfiguration", {}),
        "BucketEncryption": extra.get("ServerSideEncryptionConfiguration"),
        "VersioningConfiguration": extra.get("BucketVersioningConfiguration", {}),
    }
    if logging.get("DestinationBucketName"):
        props["LoggingConfiguration"] = logging
    resources[name] = {"Type": "AWS::S3::Bucket", "Properties": props}
    policy = _json_doc(extra.get("BucketPolicy", {}).get("PolicyText"))
    if policy:
        resources[f"{name} (bucket policy)"] = {
            "Type": "AWS::S3::BucketPolicy", "Properties": {"PolicyDocument": policy}}


def _config_iam(kind: str, conf: Dict) -> Dict:
    inline = [{"PolicyDocument": _json_doc(p.get("PolicyDocument"))}
              for key in ("RolePolicyList", "UserPolicyList", "GroupPolicyList")
              for p in conf.get(key) or []]
    return {
        "Type": "AWS::IAM::ManagedPolicy" if kind == "AWS::IAM::Policy" else kind,
        "Properties": {
            "PolicyDocument": [_json_doc(v.get("Document")) for v in conf.get("PolicyVersionList") or []
                               if v.get("IsDefaultVersion")],
            "AssumeRolePolicyDocument": _json_doc(conf.get("AssumeRolePolicyDocument")),
            "Policies": inline,
            "ManagedPolicyArns": [p.get("PolicyArn") for p in conf.get("AttachedManagedPolicies") or []],
        },
    }


# ── Terraform ─────────────────────────────────────────────────────────────────

def _tf_blocks(data: Dict, section: str) -> Iterator[Tuple[str, str, Dict]]:
    """Yield (type, name, attributes) for each `resource` or `data` block."""
    for block in as_list(data.get(section)):
        for rtype, named in (block.items() if isinstance(block, dict) else ()):
            for entry in as_list(named):
                for name, attrs in (entry.items() if isinstance(entry, dict) else ()):
                    for a in as_list(attrs):
                        if isinstance(a, dict):
                            yield rtype, name, a


def _nested(attrs: Dict, name: str) -> List[Dict]:
    """Nested blocks called `name`, including the content of dynamic blocks."""
    found = [b for b in as_list(attrs.get(name)) if isinstance(b, dict)]
    for dyn in as_list(attrs.get("dynamic")):
        for body in as_list(dyn.get(name)) if isinstance(dyn, dict) else []:
            found += [c for c in as_list(body.get("content")) if isinstance(c, dict)]
    return found


def _first(attrs: Dict, name: str) -> Dict:
    return (_nested(attrs, name) or [{}])[0]


class _TfPolicies:
    """Resolves policy attributes to policy documents, where that is possible offline."""

    def __init__(self, data: Dict, warnings: List[str]) -> None:
        self.warnings = warnings
        self.used: set = set()
        self.docs = {name: self._document(attrs) for rtype, name, attrs in _tf_blocks(data, "data")
                     if rtype == "aws_iam_policy_document"}

    @staticmethod
    def _document(attrs: Dict) -> Dict:
        statements = []
        for s in _nested(attrs, "statement"):
            stmt: Dict[str, Any] = {"Effect": s.get("effect", "Allow")}
            for tf_key, key in (("actions", "Action"), ("not_actions", "NotAction"),
                                ("resources", "Resource"), ("not_resources", "NotResource")):
                if tf_key in s:
                    # &{...} is how this data source writes an IAM policy variable
                    stmt[key] = [v.replace("&{", "${") if isinstance(v, str) else v
                                 for v in as_list(s[tf_key])]
            principals: Dict[str, List] = {}
            for p in _nested(s, "principals"):
                principals.setdefault(p.get("type", "AWS"), []).extend(as_list(p.get("identifiers")))
            if principals:
                stmt["Principal"] = "*" if "*" in principals else principals
            for c in _nested(s, "condition"):
                stmt.setdefault("Condition", {}).setdefault(c.get("test"), {})[c.get("variable")] = c.get("values")
            statements.append(stmt)
        return {"Statement": statements}

    def resolve(self, value: Any, address: str) -> Optional[Dict]:
        if value is None:
            return None
        doc = _json_doc(value)
        text = str(value)
        reference = re.search(r"data\.aws_iam_policy_document\.([\w-]+)", text)
        encoded = re.fullmatch(r"\$\{\s*jsonencode\((.*)\)\s*\}", text, re.DOTALL)
        if doc is None and reference and reference.group(1) in self.docs:
            self.used.add(reference.group(1))
            doc = self.docs[reference.group(1)]
        elif doc is None and encoded:
            from scanner.loader import _parse_hcl  # imported here to avoid a circular import
            try:
                doc = _parse_hcl(f"policy = {encoded.group(1)}")["policy"]
            except Exception:
                doc = None
        if not isinstance(doc, dict):
            self.warnings.append(f"{address}: policy could not be resolved offline and was not checked")
            return None
        return doc


def _tf_rule(rule: Dict) -> Dict[str, Any]:
    """A Terraform security group rule in `describe-security-groups` shape."""
    protocol = str(rule.get("protocol", rule.get("ip_protocol", "")))
    source = rule.get("source_security_group_id") or rule.get("referenced_security_group_id")
    return {
        "IpProtocol": "-1" if protocol == "all" else protocol,
        "FromPort": rule.get("from_port"),
        "ToPort": rule.get("to_port"),
        "IpRanges": [{"CidrIp": c} for c in as_list(rule.get("cidr_blocks")) + as_list(rule.get("cidr_ipv4"))],
        "Ipv6Ranges": [{"CidrIpv6": c} for c in as_list(rule.get("ipv6_cidr_blocks")) + as_list(rule.get("cidr_ipv6"))],
        "UserIdGroupPairs": [{"GroupId": g} for g in as_list(rule.get("security_groups")) + as_list(source)],
    }


def _tf_instance(a: Dict) -> Dict[str, Any]:
    """aws_instance / aws_launch_template attributes as CloudFormation properties."""
    props: Dict[str, Any] = {"UserData": a.get("user_data") or a.get("user_data_base64") or ""}
    metadata = _first(a, "metadata_options")
    if metadata:
        props["MetadataOptions"] = {"HttpTokens": metadata.get("http_tokens"),
                                    "HttpEndpoint": metadata.get("http_endpoint")}
    if _nested(a, "launch_template"):
        props["LaunchTemplate"] = _first(a, "launch_template")
    disks = _nested(a, "root_block_device") + _nested(a, "ebs_block_device")
    for mapping in _nested(a, "block_device_mappings"):
        disks += _nested(mapping, "ebs")
    props["BlockDeviceMappings"] = [{"Ebs": {"Encrypted": d.get("encrypted")}} for d in disks]
    return props


def _tf_bucket(name: str, a: Dict, related: List[Tuple[str, Dict]]) -> Dict[str, Any]:
    """Merge aws_s3_bucket with the separate resources used since AWS provider v4."""
    def find(suffix: str) -> Optional[Dict]:
        for rtype, attrs in related:
            if rtype == f"aws_s3_bucket_{suffix}":
                target = str(attrs.get("bucket"))
                ref = re.search(r"aws_s3_bucket\.([\w-]+)", target)
                if (ref and ref.group(1) == name) or (a.get("bucket") and target == a["bucket"]):
                    return attrs
        return None

    props: Dict[str, Any] = {}
    versioning = find("versioning")
    if versioning is not None:
        props["VersioningConfiguration"] = {
            "Status": _first(versioning, "versioning_configuration").get("status")}
    elif _first(a, "versioning"):  # provider v3 inline block
        on = str(_first(a, "versioning").get("enabled")).lower() == "true"
        props["VersioningConfiguration"] = {"Status": "Enabled" if on else "Suspended"}

    block = find("public_access_block")
    if block is not None:
        props["PublicAccessBlockConfiguration"] = {
            "BlockPublicAcls": block.get("block_public_acls", False),
            "IgnorePublicAcls": block.get("ignore_public_acls", False),
            "BlockPublicPolicy": block.get("block_public_policy", False),
            "RestrictPublicBuckets": block.get("restrict_public_buckets", False),
        }
    props["BucketEncryption"] = (find("server_side_encryption_configuration")
                                 or a.get("server_side_encryption_configuration"))
    log = find("logging") or _first(a, "logging")
    if log:
        props["LoggingConfiguration"] = {"DestinationBucketName": log.get("target_bucket")}
    return props


def _from_terraform(data: Dict[str, Any]) -> Dict[str, Any]:
    warnings: List[str] = []
    resources: Dict[str, Any] = {}
    groups: List[Dict] = []
    policies = _TfPolicies(data, warnings)
    blocks = list(_tf_blocks(data, "resource"))
    s3_related = [(rtype, attrs) for rtype, _, attrs in blocks if rtype.startswith("aws_s3_bucket_")]

    for rtype, name, a in blocks:
        address = f"{rtype}.{name}"

        def add(cfn_type: str, props: Dict, suffix: str = "") -> None:
            resources[address + suffix] = {"Type": cfn_type, "Properties": props}

        if rtype == "aws_s3_bucket":
            add("AWS::S3::Bucket", _tf_bucket(name, a, s3_related))
        if rtype == "aws_s3_bucket_policy" or (rtype == "aws_s3_bucket" and a.get("policy")):
            add("AWS::S3::BucketPolicy",
                {"PolicyDocument": policies.resolve(a.get("policy"), address)},
                " (inline policy)" if rtype == "aws_s3_bucket" else "")
        elif rtype in ("aws_security_group", "aws_default_security_group"):
            groups.append({"GroupId": address, "GroupName": address,
                           "IpPermissions": [_tf_rule(r) for r in _nested(a, "ingress")],
                           "IpPermissionsEgress": [_tf_rule(r) for r in _nested(a, "egress")]})
        elif rtype in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule",
                       "aws_vpc_security_group_egress_rule"):
            egress = a.get("type") == "egress" or rtype.endswith("egress_rule")
            groups.append({"GroupId": address, "GroupName": address,
                           "IpPermissionsEgress" if egress else "IpPermissions": [_tf_rule(a)]})
        elif rtype == "aws_instance":
            add("AWS::EC2::Instance", _tf_instance(a))
        elif rtype == "aws_launch_template":
            add("AWS::EC2::LaunchTemplate", {"LaunchTemplateData": _tf_instance(a)})
        elif rtype == "aws_ebs_volume":
            add("AWS::EC2::Volume", {"Encrypted": a.get("encrypted")})
        elif rtype == "aws_cloudtrail":
            add("AWS::CloudTrail::Trail", {
                "IsLogging": a.get("enable_logging", True),
                "EnableLogFileValidation": a.get("enable_log_file_validation"),
                "IsMultiRegionTrail": a.get("is_multi_region_trail"),
                "CloudWatchLogsLogGroupArn": a.get("cloud_watch_logs_group_arn"),
                "SnsTopicName": a.get("sns_topic_name"),
            })
        elif rtype == "aws_iam_policy":
            add("AWS::IAM::ManagedPolicy", {"PolicyDocument": policies.resolve(a.get("policy"), address)})
        elif rtype in ("aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
            add("AWS::IAM::Policy", {"PolicyDocument": policies.resolve(a.get("policy"), address)})
        elif rtype == "aws_iam_role":
            add("AWS::IAM::Role", {
                "AssumeRolePolicyDocument": policies.resolve(a.get("assume_role_policy"), address),
                "ManagedPolicyArns": as_list(a.get("managed_policy_arns")),
                "Policies": [{"PolicyDocument": policies.resolve(p.get("policy"), address)}
                             for p in _nested(a, "inline_policy") if p.get("policy")],
            })
        elif rtype.startswith("aws_iam_") and rtype.endswith("_policy_attachment"):
            add("Terraform::PolicyAttachment", {"ManagedPolicyArns": [a.get("policy_arn")]})

    for name, doc in policies.docs.items():
        if name not in policies.used:
            resources[f"data.aws_iam_policy_document.{name}"] = {
                "Type": "Terraform::PolicyDocument", "Properties": {"PolicyDocument": doc}}
    if data.get("module"):
        warnings.append("module blocks are not expanded: resources inside modules were not checked")

    out: Dict[str, Any] = {"Resources": resources, "_warnings": warnings}
    if groups:
        out["SecurityGroups"] = groups
    return out
