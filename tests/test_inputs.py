"""Regression tests: realistic input files, run end to end through the CLI."""

import json
from pathlib import Path

import pytest

from scanner.cli import run

EXAMPLES = Path(__file__).parent.parent / "examples"
STAR = {"Effect": "Allow", "Action": "*", "Resource": "*"}


@pytest.fixture
def scan(tmp_path, capsys):
    """Write `content` to a file, scan it, return (exit code, {title: severity})."""
    def _scan(content, name="input.json", *flags):
        path = tmp_path / name
        text = content if isinstance(content, str) else json.dumps(content)
        path.write_text(text, encoding="utf-8")
        capsys.readouterr()
        code = run(["--input", str(path), "--format", "json", *flags])
        captured = capsys.readouterr()
        _scan.stderr = captured.err
        _scan.report = json.loads(captured.out) if captured.out else None
        return code, {f["title"]: f["severity"] for f in (_scan.report or {"findings": []})["findings"]}
    return _scan


def has(titles, fragment):
    return any(fragment in t for t in titles)


# ── examples/ ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("path", sorted((EXAMPLES / "insecure").iterdir()), ids=lambda p: p.name)
def test_insecure_examples_fail(path):
    assert run(["--input", str(path)]) == 1


@pytest.mark.parametrize("path", sorted((EXAMPLES / "secure").iterdir()), ids=lambda p: p.name)
def test_secure_examples_are_clean(path, capsys):
    assert run(["--input", str(path), "--deep-scan", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []


# ── IAM policy shapes ─────────────────────────────────────────────────────────

def test_statement_as_single_object(scan):
    code, found = scan({"Version": "2012-10-17", "Statement": STAR})
    assert code == 1 and has(found, "Full Admin")


def test_get_policy_version_output(scan):
    _, found = scan({"PolicyVersion": {"Document": {"Statement": [STAR]}, "VersionId": "v1", "IsDefaultVersion": True}})
    assert has(found, "Full Admin")


def test_old_policy_version_is_ignored(scan):
    _, found = scan({"PolicyVersion": {"Document": {"Statement": [STAR]}, "VersionId": "v1", "IsDefaultVersion": False},
                     "AttachedPolicies": []})
    assert found == {}


@pytest.mark.parametrize("statement", [
    {"Action": "iam:*"},
    {"Action": ["s3:Delete*"]},
    {"NotAction": ["iam:*", "organizations:*"]},
])
def test_wildcards_and_notaction_reach_destructive_actions(scan, statement):
    code, found = scan({"Statement": [{"Effect": "Allow", "Resource": "*", **statement}]})
    assert code == 1 and has(found, "Destructive")


def test_deep_scan_expands_partial_wildcards(scan):
    _, found = scan({"Statement": [{"Effect": "Allow", "Action": "iam:Create*", "Resource": "*"}]}, "p.json", "--deep-scan")
    assert has(found, "Privilege Escalation")


@pytest.mark.parametrize("statement", [
    {"Action": "lambda:InvokeFunction", "Resource": "*"},
    {"Action": "iam:CreateAccessKey", "Resource": "arn:aws:iam::*:user/${aws:username}"},
])
def test_deep_scan_does_not_flag_harmless_policies(scan, statement):
    code, found = scan({"Statement": [{"Effect": "Allow", **statement}]}, "p.json", "--deep-scan")
    assert (code, found) == (0, {})


def test_deny_without_mfa_in_same_policy_is_accepted(scan):
    _, found = scan({"Statement": [
        {"Effect": "Allow", "Action": "ec2:*", "Resource": "*"},
        {"Effect": "Deny", "Action": "*", "Resource": "*",
         "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}},
    ]})
    assert found == {}


def test_condition_requiring_no_mfa_is_not_mfa_protection(scan):
    _, found = scan({"Statement": [{"Effect": "Allow", "Action": "ec2:*", "Resource": "*",
                                    "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}}}]})
    assert has(found, "Destructive")


def test_identity_policy_is_not_reported_as_a_bucket_policy(scan):
    _, found = scan({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::amzn-s3-demo-bucket/*"}]})
    assert found == {}


def test_admin_arn_inside_a_deny_policy_is_not_an_attachment(scan):
    _, found = scan({"Statement": [{"Effect": "Deny", "Action": "iam:AttachRolePolicy", "Resource": "*", "Condition": {
        "ArnEquals": {"iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess"}}}]})
    assert found == {}


# ── bucket policies ───────────────────────────────────────────────────────────

def bucket_policy(**extra):
    statement = {"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": "s3:Get*",
                 "Resource": "arn:aws:s3:::amzn-s3-demo-bucket/*", **extra}
    return {"Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})}


def test_get_bucket_policy_output(scan):
    code, found = scan(bucket_policy())
    assert code == 1 and has(found, "Public Read") and has(found, "HTTPS")
    assert "amzn-s3-demo-bucket" in scan.report["findings"][0]["description"]


@pytest.mark.parametrize("condition, public", [
    ({"StringEquals": {"aws:PrincipalOrgID": "o-exampleorgid"}}, False),
    ({"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}}, False),
    ({"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}, True),
    ({"StringLike": {"aws:Referer": "https://example.com/*"}}, True),
])
def test_conditions_decide_whether_a_bucket_is_public(scan, condition, public):
    _, found = scan(bucket_policy(Condition=condition))
    assert has(found, "Public Read") is public


def test_secure_transport_deny_must_be_false_not_true(scan):
    deny = {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "arn:aws:s3:::amzn-s3-demo-bucket/*",
            "Condition": {"Bool": {"aws:SecureTransport": "true"}}}
    _, found = scan({"Policy": json.dumps({"Statement": [deny]})})
    assert has(found, "HTTPS")


# ── security groups ───────────────────────────────────────────────────────────

def test_all_traffic_rule_is_one_finding(scan):
    _, found = scan({"SecurityGroups": [{"GroupId": "sg-0123456789abcdef0", "GroupName": "open", "IpPermissions": [
        {"IpProtocol": "-1", "IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]}]})
    assert len(found) == 1 and has(found, "ALL Inbound")


def test_udp_port_22_is_not_ssh(scan):
    _, found = scan({"SecurityGroups": [{"GroupId": "sg-0123456789abcdef0", "IpPermissions": [
        {"IpProtocol": "udp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]})
    assert found == {}


def test_parameterised_cidr_does_not_hide_other_rules(scan):
    """{"Ref": ...} as a CIDR used to crash the detector, which dropped every security group finding."""
    rule = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22}
    code, found = scan({"Resources": {"Group": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
        "GroupDescription": "d",
        "SecurityGroupIngress": [{**rule, "CidrIp": {"Ref": "Cidr"}}, {**rule, "CidrIp": "0.0.0.0/0"}]}}}})
    assert code == 1 and has(found, "SSH")


def test_standalone_cloudformation_ingress(scan):
    _, found = scan({"Resources": {"Rule": {"Type": "AWS::EC2::SecurityGroupIngress", "Properties": {
        "GroupId": "sg-0123456789abcdef0", "IpProtocol": "tcp", "FromPort": 0, "ToPort": 1024, "CidrIpv6": "::/0"}}}})
    assert has(found, "SSH")


# ── CloudTrail ────────────────────────────────────────────────────────────────

def test_get_trail_status_reports_only_logging_state(scan):
    _, found = scan({"IsLogging": False, "StopLoggingTime": "2026-01-01T00:00:00Z"})
    assert list(found.values()) == ["CRITICAL"]


def test_disabled_trail_in_template_is_reported_once(scan):
    _, found = scan({"Resources": {"Trail": {"Type": "AWS::CloudTrail::Trail", "Properties": {"IsLogging": False}}}})
    assert list(found.values()).count("CRITICAL") == 1


# ── EC2 ───────────────────────────────────────────────────────────────────────

def test_unset_http_tokens_is_medium_and_launch_template_is_followed(scan):
    _, found = scan({"Resources": {
        "Template": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {"LaunchTemplateData": {}}},
        "Server": {"Type": "AWS::EC2::Instance", "Properties": {"LaunchTemplate": {"LaunchTemplateId": {"Ref": "Template"}}}}}})
    assert found == {"EC2 Instance 'Template' Does Not Set HttpTokens (IMDSv2 Not Enforced)": "MEDIUM"}


def test_secret_value_is_not_printed(scan):
    # describe-instance-attribute returns base64; this is "#!/bin/bash\nDB_PASSWORD=correct-horse"
    _, found = scan({"InstanceId": "i-0123456789abcdef0",
                     "UserData": {"Value": "IyEvYmluL2Jhc2gKREJfUEFTU1dPUkQ9Y29ycmVjdC1ob3JzZQ=="}})
    assert has(found, "Potential Secret")
    assert "correct-horse" not in json.dumps(scan.report)
    assert "line 2" in scan.report["findings"][0]["evidence"]


@pytest.mark.parametrize("line", [
    "aws secretsmanager get-secret-value --secret-id arn:aws:secretsmanager:us-east-1:111122223333:secret:prod/db-AbCdEf",
    'DB_PASSWORD="${DbPassword}"',
    "password: '{{resolve:secretsmanager:prod/db}}'",
])
def test_secret_lookups_are_not_secrets(scan, line):
    _, found = scan({"InstanceId": "i-0123456789abcdef0", "UserData": {"Value": line}})
    assert found == {}


# ── Terraform ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("policy", [
    'jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })',
    '<<EOF\n{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}\nEOF',
    "data.aws_iam_policy_document.admin.json",
])
def test_terraform_policy_forms(scan, policy):
    code, found = scan(f'''
data "aws_iam_policy_document" "admin" {{
  statement {{
    actions   = ["{'*' if 'data.' in policy else 's3:GetObject'}"]
    resources = ["*"]
  }}
}}
resource "aws_iam_policy" "p" {{
  policy = {policy}
}}
''', "main.tf")
    assert code == 1 and has(found, "Full Admin")


def test_terraform_unresolvable_policy_warns(scan):
    scan('resource "aws_iam_policy" "p" {\n  policy = file("p.json")\n}\n', "main.tf")
    assert "aws_iam_policy.p" in scan.stderr


def test_terraform_v3_inline_bucket_settings(scan):
    _, found = scan('''
resource "aws_s3_bucket" "b" {
  versioning {
    enabled = true
  }
  logging {
    target_bucket = "amzn-s3-demo-logging-bucket"
  }
}
''', "main.tf")
    assert not has(found, "Versioning") and not has(found, "Logging")


def test_terraform_security_group_forms(scan):
    _, found = scan('''
resource "aws_security_group" "a" {
  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group" "b" {
  dynamic "ingress" {
    for_each = [1]
    content {
      from_port        = 22
      to_port          = 22
      protocol         = "tcp"
      ipv6_cidr_blocks = ["::/0"]
    }
  }
}
resource "aws_security_group_rule" "c" {
  type        = "ingress"
  from_port   = 3306
  to_port     = 3306
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
resource "aws_security_group" "d" {
  ingress {
    from_port   = var.port
    to_port     = var.port
    protocol    = "tcp"
    cidr_blocks = var.cidrs
  }
}
''', "main.tf")
    assert len(found) == 3
    assert has(found, "ALL Inbound") and has(found, "SSH") and has(found, "MySQL")


def test_terraform_instance(scan):
    _, found = scan('''
resource "aws_instance" "web" {
  user_data = <<-EOF
    #!/bin/bash
    export API_KEY=example-not-a-real-key
  EOF
  root_block_device {
    encrypted = false
  }
  metadata_options {
    http_tokens = "optional"
  }
}
''', "main.tf")
    assert has(found, "IMDSv1") and has(found, "Not Encrypted") and has(found, "Potential Secret")


# ── AWS Config snapshot ───────────────────────────────────────────────────────

def test_config_snapshot(scan):
    def item(rtype, name, configuration, **extra):
        return {"resourceType": rtype, "resourceId": name, "resourceName": name,
                "configurationItemStatus": "OK", "configuration": configuration, **extra}

    code, found = scan({"fileVersion": "1.0", "configSnapshotId": "example", "configurationItems": [
        item("AWS::EC2::SecurityGroup", "sg-0123456789abcdef0", {
            "groupId": "sg-0123456789abcdef0", "groupName": "web", "ipPermissionsEgress": [], "ipPermissions": [
                {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": ["0.0.0.0/0"],
                 "ipv4Ranges": [{"cidrIp": "0.0.0.0/0"}], "ipv6Ranges": [], "userIdGroupPairs": []}]}),
        item("AWS::EC2::Instance", "i-0123456789abcdef0", {
            "instanceId": "i-0123456789abcdef0", "metadataOptions": {"httpTokens": "optional", "httpEndpoint": "enabled"}}),
        item("AWS::EC2::Volume", "vol-0123456789abcdef0", {"volumeId": "vol-0123456789abcdef0", "encrypted": False}),
        item("AWS::CloudTrail::Trail", "main", {"name": "main", "isMultiRegionTrail": True, "logFileValidationEnabled": False}),
        item("AWS::IAM::Policy", "admin", {"policyName": "admin", "policyVersionList": [
            {"versionId": "v1", "isDefaultVersion": True,
             "document": "%7B%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22%2A%22%2C%22Resource%22%3A%22%2A%22%7D%7D"}]}),
        item("AWS::S3::Bucket", "amzn-s3-demo-bucket", {"name": "amzn-s3-demo-bucket"}, supplementaryConfiguration={
            "BucketVersioningConfiguration": {"status": "Enabled"},
            "BucketLoggingConfiguration": {"destinationBucketName": None},
            "BucketPolicy": {"policyText": bucket_policy()["Policy"]}}),
        item("AWS::EC2::Volume", "vol-deleted", None),
    ]})
    assert code == 1
    for title in ("SSH", "IMDSv1", "Not Encrypted", "Validation", "Full Admin", "Public Read",
                  "Block Public Access Not Fully", "Access Logging"):
        assert has(found, title), title
    assert not has(found, "Versioning")


# ── input handling and exit codes ─────────────────────────────────────────────

@pytest.mark.parametrize("name, content", [
    ("empty.json", ""),
    ("blank.yaml", "  \n"),
    ("broken.json", '{"Statement": ['),
    ("broken.yaml", "a: [1, 2"),
    ("broken.tf", 'resource "aws_s3_bucket" {{{'),
    ("notes.txt", "just some text"),
    ("unsupported.json", '{"Functions": []}'),
])
def test_input_that_was_not_scanned_is_an_error(scan, name, content):
    """These used to print "Risk Posture: Secure" and exit 0."""
    code, _ = scan(content, name)
    assert code == 2 and scan.report is None and "[!]" in scan.stderr


def test_missing_file_and_directory(tmp_path, capsys):
    assert run(["--input", str(tmp_path / "nope.json")]) == 2
    assert run(["--input", str(tmp_path)]) == 2


def test_live_flag_is_gone(capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--live"])
    assert exc.value.code == 2


def test_stdin(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO('{"trailList": []}'))
    assert run([]) == 1
    monkeypatch.setattr("sys.stdin", io.StringIO((EXAMPLES / "insecure" / "main.tf").read_text()))
    assert run([]) == 1


def test_powershell_utf16_redirect(tmp_path, capsys):
    path = tmp_path / "trails.json"
    path.write_bytes('{"trailList": []}'.encode("utf-16"))
    assert run(["--input", str(path)]) == 1


def test_list_from_cli_query(scan):
    code, _ = scan([{"VolumeId": "vol-0123456789abcdef0", "Encrypted": False}])
    assert code == 1


def test_severity_filter(scan):
    data = {"trailList": [{"Name": "main", "LogFileValidationEnabled": False, "IsMultiRegionTrail": True}]}
    code, found = scan(data, "t.json", "--severity", "high")
    assert code == 1 and set(found.values()) == {"HIGH"}
    code, found = scan(data, "t.json", "--severity", "LOW,MEDIUM")
    assert code == 0 and set(found.values()) == {"LOW", "MEDIUM"}
    assert scan.report["summary"]["risk_posture"] == "Needs Improvement"  # not "Secure"
    assert scan(data, "t.json", "--severity", "HGIH")[0] == 2


def test_output_file_has_no_colour_codes(tmp_path, capsys):
    report = tmp_path / "report.txt"
    assert run(["--input", str(EXAMPLES / "insecure" / "iam-policy.json"), "--output", str(report)]) == 1
    assert "Destructive" in report.read_text(encoding="utf-8")
    assert "\033" not in report.read_text(encoding="utf-8")
    assert run(["--input", str(EXAMPLES / "insecure" / "iam-policy.json"), "--output", str(tmp_path / "no" / "dir")]) == 2


def test_crashed_detector_is_not_a_pass(monkeypatch, capsys):
    def broken(data, deep_scan=False):
        raise RuntimeError("boom")
    monkeypatch.setattr("scanner.cli.get_all_checks", lambda: [broken])
    assert run(["--input", str(EXAMPLES / "secure" / "iam-policy.json")]) == 2
