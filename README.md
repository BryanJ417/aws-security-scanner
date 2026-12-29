# AWS Security Scanner

A Python command-line tool that checks AWS configuration files for common security mistakes. It reads files or AWS CLI output only: it never connects to AWS and needs no credentials.

Give it an IAM policy, a CloudFormation template, a Terraform file, security group rules, CloudTrail settings or an AWS Config snapshot, and it prints the problems it finds, sorted by severity, each with the evidence, the fix and a reference.

- 30 checks across IAM, S3, EC2, CloudTrail and security groups
- Text or JSON output, severity filter, exit codes for use in CI
- Optional `--deep-scan` for privilege escalation paths, lateral movement and over-privileged instance profiles
- New detectors are picked up by dropping a file into `scanner/detectors/`

---

## Quickstart

Requires Python 3.10 or later.

```bash
git clone https://github.com/BryanJ417/aws-security-scanner.git
cd aws-security-scanner
pip install -r requirements.txt

# Try it on the included examples
python -m scanner.cli --input examples/insecure/template.yaml
python -m scanner.cli --input examples/secure/template.yaml

# JSON output, critical and high only
python -m scanner.cli --input template.yaml --format json --severity CRITICAL,HIGH

# Pipe from the AWS CLI
aws cloudtrail describe-trails | python -m scanner.cli

# A Terraform module split over several files
cat *.tf | python -m scanner.cli --deep-scan

# Write the report to a file
python -m scanner.cli --input sg-rules.json --format json --output report.json
```

---

## CLI Flags

| Flag | Description |
|---|---|
| `--input FILE` | File to scan. Reads from stdin if omitted. |
| `--format json\|text` | Output format (default: `text`) |
| `--severity LEVELS` | Comma-separated filter, e.g. `CRITICAL,HIGH`. Also limits which findings affect the exit code. |
| `--deep-scan` | Run the checks marked **[deep]** below |
| `--output FILE` | Write the report to a file instead of stdout |

| Exit code | Meaning |
|---|---|
| `0` | No CRITICAL or HIGH findings |
| `1` | At least one CRITICAL or HIGH finding |
| `2` | The scan was not completed: bad arguments, or input that is empty, malformed or of an unsupported type |

---

## Supported Input Types

| Input | Format | Source |
|---|---|---|
| IAM policy | JSON | A policy document, or `aws iam get-policy-version` / `get-role` / `get-account-authorization-details` |
| Attached policies, root access keys | JSON | `aws iam list-attached-role-policies`, `aws iam get-account-summary` |
| CloudFormation template | YAML / JSON | `template.yaml`, including `!Ref`, `!Sub`, `!GetAtt` |
| Terraform | HCL | `main.tf`, including the separate `aws_s3_bucket_*` resources used since AWS provider v4 |
| Security groups | JSON | `aws ec2 describe-security-groups` |
| Instances, volumes, user data | JSON | `aws ec2 describe-instances`, `describe-volumes`, `describe-instance-attribute --attribute userData` |
| S3 bucket settings | JSON | `aws s3api get-bucket-policy`, `get-public-access-block`, `get-bucket-encryption`, `get-bucket-versioning` |
| CloudTrail | JSON | `aws cloudtrail describe-trails`, `get-trail`, `get-trail-status` |
| AWS Config snapshot | JSON | Config delivery channel output |

Other AWS CLI output is rejected with exit code 2 rather than reported as clean.

---

## Checks

### IAM

| Check | Severity |
|---|---|
| `Action: *` on `Resource: *` (full admin wildcard) | CRITICAL |
| `AdministratorAccess` managed policy attached | CRITICAL |
| Root account access keys present | CRITICAL |
| `sts:AssumeRole` allowed for `Principal: *` without conditions | HIGH |
| Destructive actions (DeleteBucket, StopLogging, etc.) on `Resource: *` without an MFA condition | HIGH |
| Inline IAM policies in CloudFormation, Terraform or Config | MEDIUM |
| **[deep]** Privilege escalation paths | CRITICAL |

Wildcards (`iam:*`, `s3:Delete*`) and `NotAction` are expanded.

**Privilege escalation paths include:**
- `iam:CreatePolicyVersion` -> insert `Action:*` policy version -> instant admin
- `iam:AttachUserPolicy` / `iam:AttachRolePolicy` -> attach AdministratorAccess
- `iam:PassRole` + `ec2:RunInstances` -> launch EC2 with privileged role -> read its credentials via IMDS
- `iam:PassRole` + `lambda:CreateFunction` -> deploy Lambda with admin execution role
- `iam:CreateAccessKey` -> create keys for any existing high-privilege user

The full list is `_PRIV_ESC_PATHS` in `scanner/detectors/iam.py`.

### S3

| Check | Severity |
|---|---|
| Bucket policy allows `s3:GetObject` for `Principal: *` with no restricting condition | CRITICAL |
| Block Public Access partly or fully off (LOW if a template does not declare it, since new buckets have it on by default) | HIGH |
| Bucket policy without a deny on `aws:SecureTransport: false` | HIGH |
| No bucket versioning | MEDIUM |
| No server access logging | MEDIUM |
| No explicit encryption setting | LOW |

Missing encryption is LOW because [S3 has encrypted all new objects by default since January 2023](https://aws.amazon.com/about-aws/whats-new/2023/01/amazon-s3-automatically-encrypts-new-objects).

### EC2

| Check | Severity |
|---|---|
| IMDSv1 allowed: `HttpTokens: optional` (MEDIUM if a template does not set it, since the [default depends on the account and AMI](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html)) | HIGH |
| Unencrypted EBS volumes | HIGH |
| Secrets or credentials in UserData (regex scan; the value is not printed) | HIGH |
| Public IP with an empty security group list | HIGH |
| **[deep]** Over-privileged instance profile (`admin` or `full` in the ARN) | HIGH |

### CloudTrail

| Check | Severity |
|---|---|
| No trails configured | CRITICAL |
| Trail exists but `IsLogging: false` (needs `get-trail-status`; `describe-trails` does not report it) | CRITICAL |
| Log file validation disabled | HIGH |
| No multi-region trail | MEDIUM |
| CloudWatch Logs integration missing | MEDIUM |
| No SNS notification configured | LOW |

### Security Groups

| Check | Severity |
|---|---|
| All traffic (`-1`) inbound from `0.0.0.0/0` or `::/0` | CRITICAL |
| SSH (22) or RDP (3389) open to internet | CRITICAL |
| Database ports (MySQL, PostgreSQL, SQL Server, Oracle, MongoDB, Redis, Elasticsearch, CouchDB) open to internet | HIGH |
| WinRM (5985/5986) or Telnet (23) open to internet | HIGH |
| Unrestricted egress to `0.0.0.0/0` or `::/0` | MEDIUM |
| **[deep]** All-traffic rule sourced from another security group (lateral movement) | MEDIUM |

### References used in findings

CIS numbers refer to the **CIS AWS Foundations Benchmark v5.0.0**, checked against the [AWS Security Hub mapping](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html) and, for 1.15 and 1.17, which Security Hub does not map, the Tenable audit lists for v5.0.0. CIS has since published v7.0.0, and its numbering may differ. Checks with no matching CIS recommendation cite Security Hub controls, NIST SP 800-53, MITRE ATT&CK or AWS documentation instead. The one exception is CloudWatch Logs integration, which was 3.4 in CIS v1.4.0 and has been removed since.

---

## Example Output

`python -m scanner.cli --input examples/insecure/iam-policy.json --deep-scan`

```
========================================================================
  AWS SECURITY CONFIGURATION ANALYSIS REPORT
========================================================================

[01] CRITICAL  [DEEP SCAN] Privilege Escalation Path Detected via Dangerous IAM Actions
      Service     : IAM
      Description : The policy grants one or more IAM actions that can be chained to achieve administrative access without directly holding admin permissions. These are known privilege escalation vectors documented by Rhino Security Labs.
      Impact      : An attacker who compromises a principal holding these permissions can escalate to full account admin through multi-step API calls, bypassing alerts triggered by direct AdministratorAccess grants.
      Evidence    : Actions granted: iam:PassRole + ec2:RunInstances
      Reference   : MITRE ATT&CK T1078 (Valid Accounts); Rhino Security Labs 'AWS IAM Privilege Escalation Methods'
      Remediation :
        - Remove or restrict the actions listed in the evidence, or scope them to specific resources.
        - Apply IAM permission boundaries to cap the maximum permissions any role can grant.
        - Use AWS Organizations SCPs to restrict iam:PassRole and iam:CreatePolicyVersion org-wide.
        - Enable GuardDuty finding type: PrivilegeEscalation:IAMUser/AnomalousBehavior.
        - Escalation path: iam:PassRole + ec2:RunInstances -> launch EC2 with privileged role -> read its credentials via IMDS

[02] HIGH      Destructive Actions Allowed on * Resource Without MFA Condition
      Service     : IAM
      Description : Policy statements allow sensitive destructive actions (e.g., s3:DeleteBucket, cloudtrail:StopLogging, iam:DeleteUser) on all resources without requiring MFA. Stolen credentials are immediately usable for maximum damage.
      Impact      : A single compromised access key or session token is sufficient to delete infrastructure, disable audit logging, or exfiltrate data without a second factor.
      Evidence    : {
                      "Sid": "DeployEverything",
                      "Effect": "Allow",
                      "Action": [
                        "iam:PassRole",
                        "ec2:RunInstances",
                        "s3:*"
                      ],
                      "Resource": "*"
                    }
      Reference   : AWS IAM Best Practices (require MFA)
      Remediation :
        - Add Condition: {Bool: {'aws:MultiFactorAuthPresent': 'true'}} to sensitive statements.
        - Or add a Deny statement in the same policy with {BoolIfExists: {'aws:MultiFactorAuthPresent': 'false'}}.
        - Migrate human users to AWS IAM Identity Center with mandatory MFA.
        - Enable AWS Config rule 'mfa-enabled-for-iam-console-access'.

========================================================================
  SUMMARY
    Total findings  : 2
    Critical        : 1
    High            : 1
    Medium          : 0
    Low             : 0
    Critical + High : 2
    Risk Posture    : High Risk
========================================================================
```

**Risk Posture** is based on all findings, including any hidden by `--severity`:
- `High Risk`: any CRITICAL finding, or more than 3 HIGH
- `Needs Improvement`: at least one HIGH finding
- `Secure`: no CRITICAL or HIGH findings from these checks. It does not mean the account is secure.

### JSON

`python -m scanner.cli --input examples/insecure/iam-policy.json --format json` (long fields shortened here):

```json
{
  "summary": {
    "total_findings": 1,
    "critical": 0,
    "high": 1,
    "medium": 0,
    "low": 0,
    "critical_high_count": 1,
    "risk_posture": "Needs Improvement"
  },
  "findings": [
    {
      "title": "Destructive Actions Allowed on * Resource Without MFA Condition",
      "service": "IAM",
      "severity": "HIGH",
      "description": "...",
      "impact": "...",
      "evidence": "...",
      "remediation": [
        "..."
      ],
      "reference": "AWS IAM Best Practices (require MFA)"
    }
  ]
}
```

---

## Use in CI/CD

```yaml
# GitHub Actions example
- name: Scan CloudFormation template
  run: python -m scanner.cli --input infra/template.yaml --format json --output scan-results.json

- name: Upload scan results
  uses: actions/upload-artifact@v7
  if: always()
  with:
    name: security-scan
    path: scan-results.json
```

---

## Adding a New Detector

Any `.py` file in `scanner/detectors/` is loaded automatically. For example, `scanner/detectors/rds.py`:

```python
from scanner.detectors import register
from scanner.report import Finding

@register
def check_rds(data: dict, deep_scan: bool = False) -> list[Finding]:
    findings = []
    # inspect `data`, append Finding(...) for each issue found
    return findings
```

If it reads a new kind of input, also add its top-level key (e.g. `DBInstances`) to `_KNOWN_KEYS` in `scanner/normalize.py`, so that clean input is reported as clean and not as unsupported.

---

## Limitations

- One input at a time. Settings in another file, a Terraform module or another stack are not seen. Pipe `*.tf` together to scan a whole directory.
- Variables, parameters and `!If` conditions are not evaluated. A value that cannot be resolved is not reported. Terraform policies that cannot be resolved (for example `file("policy.json")`) produce a warning.
- IAM policies are read one statement at a time. Permission boundaries, SCPs and most Deny statements are not taken into account, and the privilege escalation check does not consider which resources an action is limited to.
- Not checked: bucket ACLs, public write access, prefix lists, network ACLs, and any service not listed above.
- CloudFormation security groups with no egress rules are not reported, although AWS then allows all outbound traffic.

---

## Project Structure

```
aws-security-scanner/
├── scanner/
│   ├── __init__.py          # version
│   ├── __main__.py          # python -m scanner entry point
│   ├── cli.py               # argument parsing, orchestration, exit codes
│   ├── loader.py            # reads JSON / YAML / HCL
│   ├── normalize.py         # converts Terraform, Config and CLI shapes for the detectors
│   ├── helpers.py           # policy and value helpers shared by the detectors
│   ├── report.py            # Finding dataclass, text and JSON renderers
│   └── detectors/
│       ├── __init__.py      # plugin registry
│       ├── iam.py
│       ├── s3.py
│       ├── ec2.py
│       ├── cloudtrail.py
│       └── security_groups.py
├── examples/                # insecure and secure versions of the same inputs
├── tests/
├── scanner.py               # earlier live-scanning version, does not run (see below)
├── requirements.txt
└── README.md
```

`scanner.py` is the original version of this project, which scanned a live account with boto3. It imports `checks/` and `reports/` modules that are not in this repository, so it does not run. It is kept for reference only. `import scanner` and `python -m scanner` use the `scanner/` package.

---

## Running Tests

```bash
python -m pytest tests/
```

The tests run offline. They check every row in the tables above against one bad and one good input, and run realistic files of each input type through the command line. The inputs are written by hand from AWS and Terraform documentation, not exported from a live account. GitHub Actions runs them on Python 3.10 to 3.14.

---

## References

- [CIS AWS Foundations Benchmark](https://www.cisecurity.org/benchmark/amazon_web_services)
- [AWS Security Best Practices](https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html)
- [OWASP Cloud Security](https://owasp.org/www-project-cloud-native-application-security-top-10/)
- [MITRE ATT&CK Cloud Matrix](https://attack.mitre.org/matrices/enterprise/cloud/)
- [Rhino Security Labs — AWS IAM Privilege Escalation Methods](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/)

---

## Author

**Bryan Jorge**
[github.com/BryanJ417](https://github.com/BryanJ417)

## License

MIT License. See [LICENSE](LICENSE).
