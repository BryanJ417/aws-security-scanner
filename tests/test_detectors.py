"""Unit tests for security detectors.

Run: pytest tests/ -v
"""

import sys
import os

# Ensure the project root is on the path so `scanner` is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from scanner.detectors.iam import check_iam
from scanner.detectors.s3 import check_s3
from scanner.detectors.security_groups import check_security_groups
from scanner.detectors.cloudtrail import check_cloudtrail
from scanner.detectors.ec2 import check_ec2
from scanner.report import Finding


# ── helpers ───────────────────────────────────────────────────────────────────

def severities(findings):
    return [f.severity for f in findings]


def titles(findings):
    return [f.title for f in findings]


def has_severity(findings, severity):
    return any(f.severity == severity for f in findings)


# ═══════════════════════════════════════════════════════════════════════════════
# IAM detector tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestIAMWildcardPolicy:
    def test_detects_action_star_resource_star(self):
        data = {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "*", "Resource": "*"}
            ],
        }
        findings = check_iam(data)
        assert has_severity(findings, "CRITICAL")
        assert any("Action:*" in f.title or "Wildcard" in f.title or "Full Admin" in f.title
                   for f in findings)

    def test_no_finding_when_scoped_action(self):
        data = {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-bucket/*"}
            ],
        }
        findings = check_iam(data)
        wildcard_findings = [f for f in findings if "Action:*" in f.title or "Full Admin" in f.title]
        assert wildcard_findings == []

    def test_no_finding_for_deny_wildcard(self):
        """A Deny statement with Action:* is a restrictive baseline — not a risk."""
        data = {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Deny", "Action": "*", "Resource": "*"}
            ],
        }
        findings = check_iam(data)
        wildcard_findings = [f for f in findings if "Action:*" in f.title or "Full Admin" in f.title]
        assert wildcard_findings == []

    def test_detects_list_action_with_star(self):
        data = {
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:GetObject", "*"], "Resource": "*"}
            ]
        }
        findings = check_iam(data)
        assert has_severity(findings, "CRITICAL")

    def test_cloudformation_iam_policy_wildcard(self):
        data = {
            "Resources": {
                "DangerousPolicy": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyDocument": {
                            "Statement": [
                                {"Effect": "Allow", "Action": "*", "Resource": "*"}
                            ]
                        }
                    },
                }
            }
        }
        findings = check_iam(data)
        assert has_severity(findings, "CRITICAL")


class TestIAMAdministratorAccess:
    def test_detects_admin_policy_arn(self):
        data = {
            "AttachedPolicies": [
                {"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
            ]
        }
        findings = check_iam(data)
        assert has_severity(findings, "CRITICAL")
        assert any("AdministratorAccess" in f.title for f in findings)

    def test_no_finding_without_admin_arn(self):
        data = {
            "AttachedPolicies": [
                {"PolicyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"}
            ]
        }
        findings = check_iam(data)
        admin_findings = [f for f in findings if "AdministratorAccess" in f.title]
        assert admin_findings == []


class TestIAMRootAccessKeys:
    def test_detects_root_access_keys_in_summary_map(self):
        data = {
            "SummaryMap": {
                "AccountAccessKeysPresent": 1,
                "AccountMFAEnabled": 0,
            }
        }
        findings = check_iam(data)
        assert has_severity(findings, "CRITICAL")
        assert any("Root" in f.title for f in findings)

    def test_no_finding_when_no_root_keys(self):
        data = {
            "SummaryMap": {
                "AccountAccessKeysPresent": 0,
                "AccountMFAEnabled": 1,
            }
        }
        findings = check_iam(data)
        root_findings = [f for f in findings if "Root" in f.title and "Access Keys" in f.title]
        assert root_findings == []


class TestIAMAssumeRoleOpenPrincipal:
    def test_detects_star_principal_assume_role(self):
        data = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sts:AssumeRole",
                }
            ]
        }
        findings = check_iam(data)
        assert has_severity(findings, "HIGH")
        assert any("AssumeRole" in f.title for f in findings)

    def test_no_finding_with_condition_on_star_principal(self):
        data = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sts:AssumeRole",
                    "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                }
            ]
        }
        findings = check_iam(data)
        assume_findings = [f for f in findings if "AssumeRole" in f.title]
        assert assume_findings == []

    def test_no_finding_for_specific_account_principal(self):
        data = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": "sts:AssumeRole",
                }
            ]
        }
        findings = check_iam(data)
        assume_findings = [f for f in findings if "AssumeRole" in f.title]
        assert assume_findings == []


class TestIAMPrivilegeEscalation:
    def test_deep_scan_detects_create_policy_version(self):
        data = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
                    "Resource": "*",
                }
            ]
        }
        findings = check_iam(data, deep_scan=True)
        priv_esc = [f for f in findings if "Privilege Escalation" in f.title or "DEEP SCAN" in f.title]
        assert priv_esc != []
        assert priv_esc[0].severity == "CRITICAL"

    def test_deep_scan_detects_passrole_plus_runinstances(self):
        data = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["iam:PassRole", "ec2:RunInstances"],
                    "Resource": "*",
                }
            ]
        }
        findings = check_iam(data, deep_scan=True)
        priv_esc = [f for f in findings if "DEEP SCAN" in f.title]
        assert priv_esc != []
        # Evidence in remediation should mention PassRole + RunInstances path
        remediation_text = " ".join(priv_esc[0].remediation)
        assert "PassRole" in remediation_text or "RunInstances" in remediation_text

    def test_no_deep_scan_skips_priv_esc(self):
        data = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["iam:CreatePolicyVersion"],
                    "Resource": "*",
                }
            ]
        }
        findings = check_iam(data, deep_scan=False)
        priv_esc = [f for f in findings if "DEEP SCAN" in f.title]
        assert priv_esc == []


class TestIAMInlinePolicies:
    def test_detects_inline_policy_in_cfn(self):
        data = {
            "Resources": {
                "MyRole": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {
                        "Policies": [
                            {
                                "PolicyName": "Inline",
                                "PolicyDocument": {
                                    "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]
                                },
                            }
                        ]
                    },
                }
            }
        }
        findings = check_iam(data)
        inline = [f for f in findings if "Inline" in f.title]
        assert inline != []
        assert inline[0].severity == "MEDIUM"


# ═══════════════════════════════════════════════════════════════════════════════
# S3 detector tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestS3PublicRead:
    def test_detects_principal_star_getobject(self):
        data = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::my-bucket/*",
                }
            ]
        }
        findings = check_s3(data)
        assert has_severity(findings, "CRITICAL")
        assert any("Public Read" in f.title or "Principal:*" in f.title for f in findings)

    def test_no_finding_for_restricted_principal(self):
        data = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:role/app"},
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::my-bucket/*",
                }
            ]
        }
        findings = check_s3(data)
        public_findings = [f for f in findings if "Public Read" in f.title or "Principal:*" in f.title]
        assert public_findings == []

    def test_detects_star_action_star_principal(self):
        data = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": "*",
                }
            ]
        }
        findings = check_s3(data)
        assert has_severity(findings, "CRITICAL")

    def test_deny_star_principal_not_flagged(self):
        """Deny statements with * principal are expected in HTTPS enforcement policies."""
        data = {
            "Statement": [
                {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": "*",
                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                }
            ]
        }
        findings = check_s3(data)
        public_findings = [f for f in findings if "Public Read" in f.title or "Principal:*" in f.title]
        assert public_findings == []


class TestS3Encryption:
    def test_detects_missing_encryption_in_cfn(self):
        data = {
            "Resources": {
                "MyBucket": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {
                        "BucketName": "my-bucket",
                        # No BucketEncryption
                    },
                }
            }
        }
        findings = check_s3(data)
        enc_findings = [f for f in findings if "Encryption" in f.title or "encryption" in f.description.lower()]
        assert enc_findings != []
        # LOW, not HIGH: S3 has encrypted new objects by default since January 2023
        assert enc_findings[0].severity == "LOW"

    def test_no_finding_when_encryption_present(self):
        data = {
            "Resources": {
                "MyBucket": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {
                        "BucketEncryption": {
                            "ServerSideEncryptionConfiguration": [
                                {
                                    "ServerSideEncryptionByDefault": {
                                        "SSEAlgorithm": "aws:kms"
                                    }
                                }
                            ]
                        }
                    },
                }
            }
        }
        findings = check_s3(data)
        enc_findings = [f for f in findings if "Encryption" in f.title]
        assert enc_findings == []


class TestS3HTTPSEnforcement:
    def test_detects_missing_https_deny(self):
        # A bucket policy that grants access but has no SecureTransport deny
        data = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:role/app"},
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::my-bucket/*",
                }
            ]
        }
        findings = check_s3(data)
        https_findings = [f for f in findings if "HTTPS" in f.title or "SecureTransport" in f.title]
        assert https_findings != []
        assert https_findings[0].severity == "HIGH"

    def test_no_finding_when_secure_transport_deny_present(self):
        data = {
            "Statement": [
                {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": "*",
                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                }
            ]
        }
        findings = check_s3(data)
        https_findings = [f for f in findings if "HTTPS" in f.title or "SecureTransport" in f.title]
        assert https_findings == []


class TestS3Versioning:
    def test_detects_missing_versioning_in_cfn(self):
        data = {
            "Resources": {
                "MyBucket": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {},
                }
            }
        }
        findings = check_s3(data)
        ver_findings = [f for f in findings if "Versioning" in f.title]
        assert ver_findings != []
        assert ver_findings[0].severity == "MEDIUM"

    def test_no_finding_when_versioning_enabled(self):
        data = {
            "Resources": {
                "MyBucket": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {
                        "VersioningConfiguration": {"Status": "Enabled"}
                    },
                }
            }
        }
        findings = check_s3(data)
        ver_findings = [f for f in findings if "Versioning" in f.title]
        assert ver_findings == []


# ═══════════════════════════════════════════════════════════════════════════════
# Security Group detector tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestSecurityGroupSSHOpen:
    def test_detects_ssh_open_to_world(self):
        data = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-001",
                    "GroupName": "web-sg",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                    "IpPermissionsEgress": [],
                }
            ]
        }
        findings = check_security_groups(data)
        assert has_severity(findings, "CRITICAL")
        assert any("SSH" in f.title for f in findings)

    def test_detects_rdp_open_to_world(self):
        data = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-002",
                    "GroupName": "win-sg",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 3389,
                            "ToPort": 3389,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                    "IpPermissionsEgress": [],
                }
            ]
        }
        findings = check_security_groups(data)
        assert has_severity(findings, "CRITICAL")
        assert any("RDP" in f.title for f in findings)

    def test_no_finding_when_ssh_restricted_to_cidr(self):
        data = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-003",
                    "GroupName": "restricted-sg",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                        }
                    ],
                    "IpPermissionsEgress": [],
                }
            ]
        }
        findings = check_security_groups(data)
        ssh_findings = [f for f in findings if "SSH" in f.title]
        assert ssh_findings == []

    def test_detects_ipv6_ssh_open(self):
        data = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-004",
                    "GroupName": "ipv6-sg",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [],
                            "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                        }
                    ],
                    "IpPermissionsEgress": [],
                }
            ]
        }
        findings = check_security_groups(data)
        assert has_severity(findings, "CRITICAL")


class TestSecurityGroupAllTraffic:
    def test_detects_all_traffic_protocol_minus_one(self):
        data = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-005",
                    "GroupName": "open-sg",
                    "IpPermissions": [
                        {
                            "IpProtocol": "-1",
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                    "IpPermissionsEgress": [],
                }
            ]
        }
        findings = check_security_groups(data)
        all_traffic = [f for f in findings if "ALL" in f.title.upper() or "All Traffic" in f.title]
        assert all_traffic != []
        assert all_traffic[0].severity == "CRITICAL"

    def test_no_finding_for_restricted_all_traffic(self):
        data = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-006",
                    "GroupName": "internal-sg",
                    "IpPermissions": [
                        {
                            "IpProtocol": "-1",
                            "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                        }
                    ],
                    "IpPermissionsEgress": [],
                }
            ]
        }
        findings = check_security_groups(data)
        all_traffic = [f for f in findings if "ALL" in f.title.upper()]
        assert all_traffic == []


class TestSecurityGroupDatabasePorts:
    def test_detects_mysql_open(self):
        data = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-007",
                    "GroupName": "db-sg",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 3306,
                            "ToPort": 3306,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                    "IpPermissionsEgress": [],
                }
            ]
        }
        findings = check_security_groups(data)
        db_findings = [f for f in findings if "MySQL" in f.title or "3306" in f.title]
        assert db_findings != []
        assert db_findings[0].severity == "HIGH"

    def test_detects_postgres_open(self):
        data = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-008",
                    "GroupName": "pg-sg",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 5432,
                            "ToPort": 5432,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                    "IpPermissionsEgress": [],
                }
            ]
        }
        findings = check_security_groups(data)
        pg_findings = [f for f in findings if "PostgreSQL" in f.title or "5432" in f.title]
        assert pg_findings != []


class TestSecurityGroupCFN:
    def test_detects_ssh_open_in_cloudformation(self):
        data = {
            "Resources": {
                "WebSG": {
                    "Type": "AWS::EC2::SecurityGroup",
                    "Properties": {
                        "GroupDescription": "Web server security group",
                        "SecurityGroupIngress": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 22,
                                "ToPort": 22,
                                "CidrIp": "0.0.0.0/0",
                            }
                        ],
                    },
                }
            }
        }
        findings = check_security_groups(data)
        assert has_severity(findings, "CRITICAL")


# ═══════════════════════════════════════════════════════════════════════════════
# CloudTrail detector tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestCloudTrailDisabled:
    def test_detects_empty_trail_list(self):
        data = {"trailList": []}
        findings = check_cloudtrail(data)
        assert has_severity(findings, "CRITICAL")
        assert any("No Trails" in f.title or "CloudTrail Has No" in f.title for f in findings)

    def test_detects_is_logging_false(self):
        data = {
            "trailList": [
                {
                    "Name": "my-trail",
                    "TrailARN": "arn:aws:cloudtrail:us-east-1:123:trail/my-trail",
                    "IsLogging": False,
                    "LogFileValidationEnabled": True,
                    "IsMultiRegionTrail": True,
                    "CloudWatchLogsLogGroupArn": "arn:...",
                    "SnsTopicARN": "arn:...",
                }
            ]
        }
        findings = check_cloudtrail(data)
        disabled = [f for f in findings if "Not Logging" in f.title or "Disabled" in f.title]
        assert disabled != []
        assert disabled[0].severity == "CRITICAL"

    def test_no_finding_when_logging_enabled(self):
        data = {
            "trailList": [
                {
                    "Name": "my-trail",
                    "IsLogging": True,
                    "LogFileValidationEnabled": True,
                    "IsMultiRegionTrail": True,
                    "CloudWatchLogsLogGroupArn": "arn:aws:logs:us-east-1:123:log-group:ct",
                    "SnsTopicARN": "arn:aws:sns:us-east-1:123:ct-alerts",
                }
            ]
        }
        findings = check_cloudtrail(data)
        critical = [f for f in findings if f.severity == "CRITICAL"]
        assert critical == []


class TestCloudTrailLogValidation:
    def test_detects_validation_disabled(self):
        data = {
            "trailList": [
                {
                    "Name": "my-trail",
                    "LogFileValidationEnabled": False,
                    "IsMultiRegionTrail": True,
                    "CloudWatchLogsLogGroupArn": "arn:...",
                    "SnsTopicARN": "arn:...",
                }
            ]
        }
        findings = check_cloudtrail(data)
        val_findings = [f for f in findings if "Validation" in f.title or "validation" in f.description.lower()]
        assert val_findings != []
        assert val_findings[0].severity == "HIGH"

    def test_no_finding_when_validation_enabled(self):
        data = {
            "trailList": [
                {
                    "Name": "my-trail",
                    "LogFileValidationEnabled": True,
                    "IsMultiRegionTrail": True,
                    "CloudWatchLogsLogGroupArn": "arn:...",
                    "SnsTopicARN": "arn:...",
                }
            ]
        }
        findings = check_cloudtrail(data)
        val_findings = [f for f in findings if "Validation" in f.title]
        assert val_findings == []


class TestCloudTrailMultiRegion:
    def test_detects_single_region_only(self):
        data = {
            "trailList": [
                {
                    "Name": "my-trail",
                    "LogFileValidationEnabled": True,
                    "IsMultiRegionTrail": False,
                    "CloudWatchLogsLogGroupArn": "arn:...",
                    "SnsTopicARN": "arn:...",
                }
            ]
        }
        findings = check_cloudtrail(data)
        mr_findings = [f for f in findings if "Multi-Region" in f.title or "multi-region" in f.description.lower()]
        assert mr_findings != []
        assert mr_findings[0].severity == "MEDIUM"

    def test_no_finding_when_multi_region(self):
        data = {
            "trailList": [
                {
                    "Name": "my-trail",
                    "LogFileValidationEnabled": True,
                    "IsMultiRegionTrail": True,
                    "CloudWatchLogsLogGroupArn": "arn:...",
                    "SnsTopicARN": "arn:...",
                }
            ]
        }
        findings = check_cloudtrail(data)
        mr_findings = [f for f in findings if "Multi-Region" in f.title]
        assert mr_findings == []


# ═══════════════════════════════════════════════════════════════════════════════
# EC2 detector tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestEC2IMDSv1:
    def test_detects_imdsv1_in_cli_output(self):
        data = {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-abc123",
                            "MetadataOptions": {"HttpTokens": "optional"},
                        }
                    ]
                }
            ]
        }
        findings = check_ec2(data)
        imds_findings = [f for f in findings if "IMDSv1" in f.title or "IMDS" in f.title]
        assert imds_findings != []
        assert imds_findings[0].severity == "HIGH"

    def test_no_finding_when_imdsv2_required(self):
        data = {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-abc123",
                            "MetadataOptions": {"HttpTokens": "required"},
                        }
                    ]
                }
            ]
        }
        findings = check_ec2(data)
        imds_findings = [f for f in findings if "IMDSv1" in f.title]
        assert imds_findings == []

    def test_detects_imdsv1_in_cloudformation(self):
        data = {
            "Resources": {
                "MyInstance": {
                    "Type": "AWS::EC2::Instance",
                    "Properties": {
                        "ImageId": "ami-123",
                        # No MetadataOptions — defaults to optional (IMDSv1)
                    },
                }
            }
        }
        findings = check_ec2(data)
        imds_findings = [f for f in findings if "IMDSv1" in f.title or "IMDS" in f.title]
        assert imds_findings != []


class TestEC2UnencryptedVolumes:
    def test_detects_unencrypted_volume(self):
        data = {
            "Volumes": [
                {"VolumeId": "vol-001", "Encrypted": False, "Size": 100}
            ]
        }
        findings = check_ec2(data)
        enc_findings = [f for f in findings if "Encrypted" in f.title or "Encryption" in f.title]
        assert enc_findings != []
        assert enc_findings[0].severity == "HIGH"

    def test_no_finding_for_encrypted_volume(self):
        data = {
            "Volumes": [
                {"VolumeId": "vol-002", "Encrypted": True}
            ]
        }
        findings = check_ec2(data)
        enc_findings = [f for f in findings if "Encrypted" in f.title or "Unencrypted" in f.title]
        assert enc_findings == []


class TestEC2UserDataSecrets:
    def test_detects_aws_access_key_in_userdata(self):
        data = {
            "Resources": {
                "MyInstance": {
                    "Type": "AWS::EC2::Instance",
                    "Properties": {
                        "ImageId": "ami-123",
                        "MetadataOptions": {"HttpTokens": "required"},
                        "UserData": "#!/bin/bash\nexport AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
                    },
                }
            }
        }
        findings = check_ec2(data)
        ud_findings = [f for f in findings if "UserData" in f.title or "Secret" in f.title]
        assert ud_findings != []
        assert ud_findings[0].severity == "HIGH"

    def test_detects_password_pattern_in_userdata(self):
        data = {
            "Resources": {
                "MyInstance": {
                    "Type": "AWS::EC2::Instance",
                    "Properties": {
                        "MetadataOptions": {"HttpTokens": "required"},
                        "UserData": "#!/bin/bash\ndb_password=MyS3cr3tP@ss",
                    },
                }
            }
        }
        findings = check_ec2(data)
        ud_findings = [f for f in findings if "UserData" in f.title]
        assert ud_findings != []

    def test_no_finding_for_clean_userdata(self):
        data = {
            "Resources": {
                "MyInstance": {
                    "Type": "AWS::EC2::Instance",
                    "Properties": {
                        "MetadataOptions": {"HttpTokens": "required"},
                        "UserData": "#!/bin/bash\napt-get update -y\napt-get install -y nginx",
                    },
                }
            }
        }
        findings = check_ec2(data)
        ud_findings = [f for f in findings if "UserData" in f.title]
        assert ud_findings == []


# ═══════════════════════════════════════════════════════════════════════════════
# Report module tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestReportRendering:
    def _sample_findings(self):
        return [
            Finding(
                title="Test Critical",
                service="IAM",
                severity="CRITICAL",
                description="desc",
                impact="impact",
                evidence="evidence",
                remediation=["fix it"],
                reference="CIS 1.1",
            ),
            Finding(
                title="Test Medium",
                service="S3",
                severity="MEDIUM",
                description="desc",
                impact="impact",
                evidence="evidence",
                remediation=["fix it"],
                reference="CIS 2.1",
            ),
        ]

    def test_text_render_contains_findings(self):
        from scanner.report import render_text
        output = render_text(self._sample_findings())
        assert "Test Critical" in output
        assert "Test Medium" in output
        assert "CRITICAL" in output

    def test_json_render_is_valid_json(self):
        import json
        from scanner.report import render_json
        output = render_json(self._sample_findings())
        parsed = json.loads(output)
        assert parsed["summary"]["total_findings"] == 2
        assert parsed["summary"]["critical"] == 1
        assert parsed["summary"]["risk_posture"] == "High Risk"

    def test_severity_filter_excludes_medium(self):
        from scanner.report import render_json
        output = render_json(self._sample_findings(), severity_filter=["CRITICAL"])
        import json
        parsed = json.loads(output)
        assert parsed["summary"]["total_findings"] == 1
        assert all(f["severity"] == "CRITICAL" for f in parsed["findings"])

    def test_sorted_critical_before_medium(self):
        from scanner.report import render_text
        output = render_text(self._sample_findings())
        crit_pos = output.find("CRITICAL")
        med_pos = output.find("MEDIUM")
        assert crit_pos < med_pos

    def test_risk_posture_secure_when_no_findings(self):
        import json
        from scanner.report import render_json
        output = render_json([])
        parsed = json.loads(output)
        assert parsed["summary"]["risk_posture"] == "Secure"
        assert parsed["summary"]["total_findings"] == 0
