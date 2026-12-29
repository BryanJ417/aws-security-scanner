"""CloudTrail security detector.

Checks
------
- No trails configured                                      CRITICAL
- Trail exists but is not logging                           CRITICAL
- Log file validation not enabled                           HIGH
- No multi-region trail                                     MEDIUM
- CloudWatch Logs integration missing                       MEDIUM
- No SNS notification configured                            LOW

`describe-trails` does not say whether a trail is logging. That comes from
`get-trail-status`, which in turn has none of the trail's settings.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from scanner.detectors import register
from scanner.helpers import cfn_resources, enabled
from scanner.report import Finding


def _snippet(obj: Any, max_len: int = 400) -> str:
    try:
        s = json.dumps(obj, indent=2)
    except Exception:
        s = str(obj)
    return s[:max_len] + ("…" if len(s) > max_len else "")


def _extract_trails(data: Dict) -> List[Dict]:
    """Extract trail records from various input shapes."""
    trails = []

    # aws cloudtrail describe-trails output
    for key in ("trailList", "TrailList"):
        if key in data and isinstance(data[key], list):
            trails.extend([t for t in data[key] if isinstance(t, dict)])

    # aws cloudtrail get-trail
    if isinstance(data.get("Trail"), dict):
        trails.append(data["Trail"])

    for name, props in cfn_resources(data, "AWS::CloudTrail::Trail"):
        trails.append({"_name": name, "_cfn": True, **props})

    return trails


# ── checks ────────────────────────────────────────────────────────────────────

def _check_no_trails(data: Dict, trails: List[Dict]) -> List[Finding]:
    # Only raise if input clearly represents a list of trails but the list is empty
    has_trail_list = any(k in data for k in ("trailList", "TrailList"))
    if has_trail_list and not trails:
        return [Finding(
            title="CloudTrail Has No Trails Configured",
            service="CloudTrail",
            severity="CRITICAL",
            description=(
                "No CloudTrail trails are configured in this account/region. "
                "All AWS API activity is going unlogged."
            ),
            impact=(
                "Attackers can create IAM users, escalate privileges, exfiltrate data, "
                "and destroy resources with no audit trail. Forensic investigation and "
                "incident response are impossible without API logs."
            ),
            evidence="trailList is empty",
            remediation=[
                "Create a multi-region trail: aws cloudtrail create-trail --name default "
                "--s3-bucket-name <logging-bucket> --is-multi-region-trail",
                "Enable the trail: aws cloudtrail start-logging --name default",
                "Enable log file validation: --enable-log-file-validation",
                "Integrate with CloudWatch Logs for real-time alerting.",
            ],
            reference="CIS AWS Foundations Benchmark v5.0.0 3.1; NIST SP 800-53 AU-2",
        )]
    return []


def _check_trail_disabled(trails: List[Dict]) -> List[Finding]:
    findings = []
    for trail in trails:
        if not trail.get("_cfn") and trail.get("IsLogging") is False:
            name = trail.get("Name", trail.get("TrailARN", "unknown (get-trail-status output)"))
            findings.append(Finding(
                title=f"CloudTrail Trail '{name}' Is Not Logging",
                service="CloudTrail",
                severity="CRITICAL",
                description=(
                    f"Trail '{name}' exists but logging is currently stopped (IsLogging=false). "
                    "AWS API calls in all regions covered by this trail are not being recorded."
                ),
                impact=(
                    "While the trail is stopped, all attacker activity is invisible. "
                    "This is commonly the first action taken by attackers after gaining "
                    "access to prevent forensic evidence."
                ),
                evidence=_snippet({"Name": name, "IsLogging": False}),
                remediation=[
                    f"Re-enable logging: aws cloudtrail start-logging --name {name}",
                    "Set up CloudWatch alarm on CloudTrail StopLogging API calls.",
                    "Enable AWS Config rule 'cloudtrail-enabled'.",
                    "Configure an EventBridge rule to alert on StopLogging events.",
                ],
                reference="CIS AWS Foundations Benchmark v5.0.0 3.1",
            ))

        # CloudFormation / Terraform
        if trail.get("_cfn"):
            if not enabled(trail.get("IsLogging", True)):
                name = trail.get("_name", trail.get("TrailName", "unknown"))
                findings.append(Finding(
                    title=f"Trail '{name}' Created With Logging Disabled",
                    service="CloudTrail",
                    severity="CRITICAL",
                    description=(
                        f"Template resource '{name}' deploys a CloudTrail trail with "
                        "IsLogging: false, meaning the trail will be created but immediately stopped."
                    ),
                    impact="Trail will exist but capture no events from the moment of deployment.",
                    evidence=_snippet({"TrailName": name, "IsLogging": False}),
                    remediation=[
                        "Set IsLogging: true on the AWS::CloudTrail::Trail resource.",
                    ],
                    reference="CIS AWS Foundations Benchmark v5.0.0 3.1",
                ))
    return findings


def _check_log_file_validation(trails: List[Dict]) -> List[Finding]:
    findings = []
    for trail in trails:
        setting = trail.get(
            "LogFileValidationEnabled",
            trail.get("EnableLogFileValidation", None),
        )
        if not enabled(setting) and (setting is not None or trail.get("_cfn")):
            name = trail.get("Name", trail.get("_name", trail.get("TrailARN", "unknown")))
            findings.append(Finding(
                title=f"CloudTrail Log File Validation Disabled for Trail '{name}'",
                service="CloudTrail",
                severity="HIGH",
                description=(
                    f"Trail '{name}' does not have log file validation enabled. "
                    "Log file validation uses SHA-256 hashing and RSA signing to detect "
                    "whether log files were modified or deleted after delivery to S3."
                ),
                impact=(
                    "An attacker with S3 write access can modify or delete CloudTrail logs "
                    "to cover their tracks. Without validation, tampered logs cannot be detected "
                    "during forensic investigation."
                ),
                evidence=_snippet({"Name": name, "LogFileValidationEnabled": setting}),
                remediation=[
                    f"Enable validation: aws cloudtrail update-trail --name {name} "
                    "--enable-log-file-validation",
                    "In CloudFormation, set EnableLogFileValidation: true on the trail.",
                    "Restrict S3 bucket permissions to prevent log deletion.",
                ],
                reference="CIS AWS Foundations Benchmark v5.0.0 3.2",
            ))
    return findings


def _check_multi_region(trails: List[Dict]) -> List[Finding]:
    findings = []
    any_multi_region = any(enabled(t.get("IsMultiRegionTrail")) for t in trails)
    if trails and not any_multi_region:
        findings.append(Finding(
            title="No Multi-Region CloudTrail Trail Configured",
            service="CloudTrail",
            severity="MEDIUM",
            description=(
                "None of the configured CloudTrail trails cover all AWS regions. "
                "API activity in regions without coverage is completely unlogged."
            ),
            impact=(
                "Attackers commonly pivot to unmonitored regions to avoid detection. "
                "Resource provisioning (EC2, IAM, Lambda) in unlogged regions leaves "
                "no audit trail."
            ),
            evidence=f"IsMultiRegionTrail=false for all {len(trails)} trail(s)",
            remediation=[
                "Create or update a trail to cover all regions: "
                "aws cloudtrail update-trail --name <name> --is-multi-region-trail",
                "In CloudFormation, set IsMultiRegionTrail: true.",
                "Enable AWS Config rule 'multi-region-cloudtrail-enabled'.",
            ],
            reference="CIS AWS Foundations Benchmark v5.0.0 3.1",
        ))
    return findings


def _check_cloudwatch_integration(trails: List[Dict]) -> List[Finding]:
    findings = []
    for trail in trails:
        cw_arn = trail.get("CloudWatchLogsLogGroupArn", "")
        if not cw_arn:
            name = trail.get("Name", trail.get("_name", trail.get("TrailARN", "unknown")))
            findings.append(Finding(
                title=f"CloudTrail Trail '{name}' Not Integrated With CloudWatch Logs",
                service="CloudTrail",
                severity="MEDIUM",
                description=(
                    f"Trail '{name}' delivers logs to S3 only and is not streaming to "
                    "CloudWatch Logs. Without CloudWatch integration, real-time alerting "
                    "on suspicious API calls is not possible."
                ),
                impact=(
                    "Security events (root login, IAM changes, console auth failures) cannot "
                    "trigger real-time alerts. Threat detection relies on delayed batch analysis "
                    "of S3 log files."
                ),
                evidence=_snippet({"Name": name, "CloudWatchLogsLogGroupArn": cw_arn or None}),
                remediation=[
                    f"Configure CloudWatch Logs integration: aws cloudtrail update-trail "
                    f"--name {name} --cloud-watch-logs-log-group-arn <arn> "
                    "--cloud-watch-logs-role-arn <role-arn>",
                    "Create metric filters for: root account usage, IAM policy changes, "
                    "console auth failures, and CloudTrail configuration changes.",
                    "Set CloudWatch alarms on these metric filters.",
                ],
                reference="CIS AWS Foundations Benchmark v1.4.0 3.4 (removed in later versions); AWS Security Hub CloudTrail.5",
            ))
    return findings


def _check_sns_notification(trails: List[Dict]) -> List[Finding]:
    findings = []
    for trail in trails:
        if not trail.get("SnsTopicARN") and not trail.get("SnsTopicName"):
            name = trail.get("Name", trail.get("_name", trail.get("TrailARN", "unknown")))
            findings.append(Finding(
                title=f"CloudTrail Trail '{name}' Has No SNS Notification Configured",
                service="CloudTrail",
                severity="LOW",
                description=(
                    f"Trail '{name}' does not publish notifications to an SNS topic when "
                    "new log files are delivered. SNS notifications enable near-real-time "
                    "alerting pipelines from CloudTrail delivery events."
                ),
                impact=(
                    "Downstream alerting systems that rely on SNS-triggered Lambda functions "
                    "or SQS queues for log analysis will not be notified of new log batches."
                ),
                evidence=_snippet({"Name": name, "SnsTopicARN": None}),
                remediation=[
                    "Add an SNS topic: aws cloudtrail update-trail --name <name> "
                    "--sns-topic-name <topic>",
                    "Subscribe a Lambda function to process and alert on critical API events.",
                ],
                reference="AWS CloudTrail Best Practices",
            ))
    return findings


# ── main registered check ─────────────────────────────────────────────────────

@register
def check_cloudtrail(data: Dict[str, Any], deep_scan: bool = False) -> List[Finding]:
    if "IsLogging" in data:  # aws cloudtrail get-trail-status: logging state only
        return _check_trail_disabled([data])

    trails = _extract_trails(data)
    if not trails and not any(k in data for k in ("trailList", "TrailList")):
        return []  # Input not CloudTrail data

    findings: List[Finding] = []
    findings += _check_no_trails(data, trails)
    findings += _check_trail_disabled(trails)
    findings += _check_log_file_validation(trails)
    findings += _check_multi_region(trails)
    findings += _check_cloudwatch_integration(trails)
    findings += _check_sns_notification(trails)
    return findings
