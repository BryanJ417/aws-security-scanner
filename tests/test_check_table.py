"""One row per check in the README tables: each must fire on a bad input and stay quiet on a good one."""

import copy

import pytest

from scanner.detectors import get_all_checks

STAR = {"Effect": "Allow", "Action": "*", "Resource": "*"}
OPEN = [{"CidrIp": "0.0.0.0/0"}]
OFFICE = [{"CidrIp": "192.0.2.0/24"}]
TRAIL = {
    "Name": "main", "TrailARN": "arn:aws:cloudtrail:us-east-1:111122223333:trail/main",
    "IsMultiRegionTrail": True, "LogFileValidationEnabled": True,
    "CloudWatchLogsLogGroupArn": "arn:aws:logs:us-east-1:111122223333:log-group:trail:*",
    "SnsTopicARN": "arn:aws:sns:us-east-1:111122223333:trail",
}
BPA = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
HTTPS_ONLY = {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "arn:aws:s3:::amzn-s3-demo-bucket/*",
              "Condition": {"Bool": {"aws:SecureTransport": "false"}}}


def policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def cfn(rtype, **props):
    return {"Resources": {"Thing": {"Type": rtype, "Properties": props}}}


def trail(**changes):
    return {"trailList": [{**TRAIL, **changes}]}


def instance(**attrs):
    return {"Reservations": [{"Instances": [{"InstanceId": "i-0123456789abcdef0", **attrs}]}]}


def ingress(port, ranges, protocol="tcp", **extra):
    rule = {"IpProtocol": protocol, "IpRanges": ranges, "Ipv6Ranges": [], **extra}
    if protocol != "-1":
        rule.update(FromPort=port, ToPort=port)
    return {"SecurityGroups": [{"GroupId": "sg-0123456789abcdef0", "GroupName": "app",
                                "IpPermissions": [rule], "IpPermissionsEgress": []}]}


def egress(ranges):
    data = ingress(None, ranges, "-1")
    group = data["SecurityGroups"][0]
    group["IpPermissionsEgress"], group["IpPermissions"] = group["IpPermissions"], []
    return data


def trust(**extra):
    return policy({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole", **extra})


def bucket_policy(principal, *more):
    return policy({"Effect": "Allow", "Principal": principal, "Action": "s3:GetObject",
                   "Resource": "arn:aws:s3:::amzn-s3-demo-bucket/*"}, *more)


GROUP_PAIR = {"UserIdGroupPairs": [{"GroupId": "sg-0fedcba9876543210"}]}
SELF_PAIR = {"UserIdGroupPairs": [{"GroupId": "sg-0123456789abcdef0"}]}
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"

# (title fragment, severity, bad input, good input)
CHECKS = [
    # IAM
    ("Full Admin Wildcard", "CRITICAL", policy(STAR), policy({**STAR, "Resource": "arn:aws:s3:::amzn-s3-demo-bucket"})),
    ("AdministratorAccess Managed", "CRITICAL", {"AttachedPolicies": [{"PolicyArn": ADMIN}]},
     {"AttachedPolicies": [{"PolicyArn": ADMIN + "-Amplify"}]}),
    ("Root Account", "CRITICAL", {"SummaryMap": {"AccountAccessKeysPresent": 1}},
     {"SummaryMap": {"AccountAccessKeysPresent": 0}}),
    ("sts:AssumeRole Permitted", "HIGH", trust(),
     trust(Condition={"StringEquals": {"sts:ExternalId": "example"}})),
    ("Destructive Actions", "HIGH", policy({"Effect": "Allow", "Action": "cloudtrail:StopLogging", "Resource": "*"}),
     policy({"Effect": "Allow", "Action": "cloudtrail:StopLogging", "Resource": "*",
             "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}})),
    ("Inline IAM Policies", "MEDIUM", cfn("AWS::IAM::Policy", PolicyDocument=policy()),
     cfn("AWS::IAM::ManagedPolicy", PolicyDocument=policy())),
    ("Privilege Escalation", "CRITICAL",
     policy({"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}),
     policy({"Effect": "Allow", "Action": ["ec2:RunInstances"], "Resource": "*"})),
    # S3
    ("Public Read", "CRITICAL", bucket_policy("*"), bucket_policy({"AWS": "arn:aws:iam::111122223333:root"})),
    ("Block Public Access", "HIGH", {"PublicAccessBlockConfiguration": {**BPA, "BlockPublicPolicy": False}},
     {"PublicAccessBlockConfiguration": BPA}),
    ("Enforce HTTPS", "HIGH", bucket_policy({"AWS": "111122223333"}), bucket_policy({"AWS": "111122223333"}, HTTPS_ONLY)),
    ("Versioning", "MEDIUM", cfn("AWS::S3::Bucket"),
     cfn("AWS::S3::Bucket", VersioningConfiguration={"Status": "Enabled"})),
    ("Access Logging", "MEDIUM", cfn("AWS::S3::Bucket"),
     cfn("AWS::S3::Bucket", LoggingConfiguration={"DestinationBucketName": "amzn-s3-demo-logging-bucket"})),
    ("No Explicit Encryption", "LOW", cfn("AWS::S3::Bucket"),
     cfn("AWS::S3::Bucket", BucketEncryption={"ServerSideEncryptionConfiguration": [{}]})),
    # EC2
    ("IMDSv1 Enabled", "HIGH", instance(MetadataOptions={"HttpTokens": "optional"}),
     instance(MetadataOptions={"HttpTokens": "required"})),
    ("Is Not Encrypted", "HIGH", {"Volumes": [{"VolumeId": "vol-0123456789abcdef0", "Encrypted": False}]},
     {"Volumes": [{"VolumeId": "vol-0123456789abcdef0", "Encrypted": True}]}),
    ("Potential Secret", "HIGH", cfn("AWS::EC2::Instance", UserData="DB_PASSWORD=correct-horse-battery"),
     cfn("AWS::EC2::Instance", UserData="DB_PASSWORD=$(aws secretsmanager get-secret-value --secret-id db)")),
    ("No Security Groups", "HIGH", instance(PublicIpAddress="203.0.113.10", SecurityGroups=[]),
     instance(PublicIpAddress="203.0.113.10", SecurityGroups=[{"GroupId": "sg-0123456789abcdef0"}])),
    ("Over-Privileged Instance Profile", "HIGH",
     instance(IamInstanceProfile={"Arn": "arn:aws:iam::111122223333:instance-profile/AdminProfile"}),
     instance(IamInstanceProfile={"Arn": "arn:aws:iam::111122223333:instance-profile/web"})),
    # CloudTrail
    ("No Trails", "CRITICAL", {"trailList": []}, trail()),
    ("Not Logging", "CRITICAL", {"IsLogging": False}, {"IsLogging": True}),
    ("Validation Disabled", "HIGH", trail(LogFileValidationEnabled=False), trail()),
    ("No Multi-Region", "MEDIUM", trail(IsMultiRegionTrail=False), trail()),
    ("CloudWatch Logs", "MEDIUM", trail(CloudWatchLogsLogGroupArn=None), trail()),
    ("No SNS", "LOW", trail(SnsTopicARN=None), trail()),
    # Security groups
    ("ALL Inbound", "CRITICAL", ingress(None, OPEN, "-1"), ingress(None, OFFICE, "-1")),
    ("Exposes SSH", "CRITICAL", ingress(22, OPEN), ingress(22, OFFICE)),
    ("Exposes PostgreSQL", "HIGH", ingress(5432, OPEN), ingress(5432, OFFICE)),
    ("Exposes WinRM", "HIGH", ingress(5985, OPEN), ingress(5985, OFFICE)),
    ("Unrestricted Outbound", "MEDIUM", egress(OPEN), egress(OFFICE)),
    ("from Another Security Group", "MEDIUM", ingress(None, [], "-1", **GROUP_PAIR), ingress(None, [], "-1", **SELF_PAIR)),
]


def scan(data):
    return [f for check in get_all_checks() for f in check(copy.deepcopy(data), deep_scan=True)]


@pytest.mark.parametrize("title, severity, bad, good", CHECKS, ids=[c[0] for c in CHECKS])
def test_check(title, severity, bad, good):
    assert severity in [f.severity for f in scan(bad) if title in f.title]
    assert [f.title for f in scan(good) if title in f.title] == []


def test_readme_check_count():
    """The README says 30 checks. Update both if a check is added."""
    assert len(CHECKS) == 30


@pytest.mark.parametrize("port", [3306, 5432, 1433, 1521, 27017, 6379, 9200, 9300, 5984, 22, 3389, 23, 5985, 5986])
def test_every_listed_port(port):
    assert len(scan(ingress(port, OPEN))) == 1
    assert scan(ingress(port, OFFICE)) == []
