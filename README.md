# AWS Security Scanner

A Python CLI tool that analyzes AWS configurations for security misconfigurations and outputs prioritized remediation reports — no live AWS connection required.

Feed it IAM policies, CloudFormation templates, Terraform configs, security group rules, CloudTrail output, or any AWS CLI JSON and get a structured report sorted by severity with step-by-step remediation guidance and CIS Benchmark references.

---

## Features

- **Static analysis** — scans config files and AWS CLI output without making real API calls
- **5 detector modules** — IAM, S3, EC2, CloudTrail, Security Groups (30+ individual checks)
- **Deep scan mode** — attack path analysis: privilege escalation chains, cross-service exploit scenarios
- **Multiple input formats** — JSON, YAML, HCL/Terraform, plaintext
- **Multiple output formats** — human-readable text or structured JSON
- **Severity filtering** — focus on what matters: `--severity CRITICAL,HIGH`
- **CI/CD friendly** — exits with code `1` if CRITICAL or HIGH findings are present
- **Plugin registry** — add new detectors by dropping a single file into `scanner/detectors/`

---

## Quickstart

```bash
# Clone and install dependencies
git clone https://github.com/BryanJ417/aws-security-scanner.git
cd aws-security-scanner
pip install -r requirements.txt

# Scan an IAM policy file
python -m scanner.cli --input policy.json

# Scan a CloudFormation template, output JSON, filter to critical/high only
python -m scanner.cli --input template.yaml --format json --severity CRITICAL,HIGH

# Pipe from the AWS CLI
aws cloudtrail describe-trails | python -m scanner.cli

# Run attack path analysis
python -m scanner.cli --input infra.tf --deep-scan

# Write report to file
python -m scanner.cli --input sg-rules.json --output report.json
```

---

## CLI Flags

| Flag | Description |
|---|---|
| `--input FILE` | Path to config file to scan. Reads from stdin if omitted. |
| `--format json\|text` | Output format (default: `text`) |
| `--severity LEVELS` | Comma-separated filter, e.g. `CRITICAL,HIGH` |
| `--deep-scan` | Enable attack path analysis: privilege escalation chains, cross-service exploit scenarios |
| `--output FILE` | Write report to file instead of stdout |
| `--live` | *(Not yet implemented)* Live scanning via boto3 |

---

## Supported Input Types

| Input Type | Format | Example Source |
|---|---|---|
| IAM policy document | JSON | `aws iam get-policy-version` |
| CloudFormation template | JSON / YAML | `template.yaml` |
| Terraform configuration | HCL | `main.tf` |
| Security group rules | JSON | `aws ec2 describe-security-groups` |
| S3 bucket policy | JSON | `aws s3api get-bucket-policy` |
| CloudTrail trail list | JSON | `aws cloudtrail describe-trails` |
| AWS Config snapshots | JSON | Config delivery channel output |
| AWS CLI output (any shape) | JSON | Any `aws ... list-*` / `describe-*` command |

---

## Detectors

### IAM

| Check | Severity |
|---|---|
| `Action: *` on `Resource: *` (full admin wildcard) | CRITICAL |
| `AdministratorAccess` managed policy attached | CRITICAL |
| Root account access keys present | CRITICAL |
| `sts:AssumeRole` allowed for `Principal: *` without conditions | HIGH |
| Destructive actions (DeleteBucket, StopLogging, etc.) without MFA condition | HIGH |
| Inline IAM policies in CloudFormation | MEDIUM |
| **[deep]** Privilege escalation action chains | CRITICAL |

**Deep scan privilege escalation paths detected:**
- `iam:CreatePolicyVersion` -> insert `Action:*` policy version -> instant admin
- `iam:AttachUserPolicy` / `iam:AttachRolePolicy` -> attach AdministratorAccess
- `iam:PassRole` + `ec2:RunInstances` -> launch EC2 with privileged role -> exfiltrate credentials via IMDS
- `iam:PassRole` + `lambda:CreateFunction` -> deploy Lambda with admin execution role
- `iam:CreateAccessKey` -> create keys for any existing high-privilege user

### S3

| Check | Severity |
|---|---|
| Bucket policy allows `s3:GetObject` for `Principal: *` (public read) | CRITICAL |
| Block Public Access not fully enabled | HIGH |
| No server-side encryption (SSE-S3 or SSE-KMS) | HIGH |
| HTTPS not enforced (`aws:SecureTransport` deny missing) | HIGH |
| No bucket versioning | MEDIUM |
| No server access logging | MEDIUM |

### EC2

| Check | Severity |
|---|---|
| IMDSv1 enabled (`HttpTokens: optional`) | HIGH |
| Unencrypted EBS volumes | HIGH |
| Secrets or credentials in UserData (regex scan) | HIGH |
| Public IP with no security groups attached | HIGH |
| **[deep]** Over-privileged instance profile (admin/full in ARN) | HIGH |

### CloudTrail

| Check | Severity |
|---|---|
| No trails configured | CRITICAL |
| Trail exists but `IsLogging: false` | CRITICAL |
| Log file validation disabled | HIGH |
| No multi-region trail | MEDIUM |
| CloudWatch Logs integration missing | MEDIUM |
| No SNS notification configured | LOW |

### Security Groups

| Check | Severity |
|---|---|
| All traffic (`-1`) inbound from `0.0.0.0/0` or `::/0` | CRITICAL |
| SSH (22) or RDP (3389) open to internet | CRITICAL |
| Database ports (MySQL, PostgreSQL, MSSQL, MongoDB, Redis, Elasticsearch) open to internet | HIGH |
| WinRM (5985/5986) or Telnet (23) open to internet | HIGH |
| Unrestricted egress to `0.0.0.0/0` | MEDIUM |
| **[deep]** All-traffic rule sourced from another security group (lateral movement) | MEDIUM |

---

## Output Format

Each finding includes:

```
[01] CRITICAL  IAM Policy Grants Action:* on Resource:* (Full Admin Wildcard)
      Service     : IAM
      Description : A policy statement uses Action:'*' and Resource:'*' with Effect:Allow...
      Impact      : Any principal with this policy attached has complete account control...
      Evidence    : {"Effect": "Allow", "Action": "*", "Resource": "*"}
      Reference   : CIS AWS Foundations Benchmark v1.4 §1.16; AWS Well-Architected SEC 03
      Remediation :
        - Replace wildcard permissions with the minimum actions required for the task.
        - Use IAM Access Analyzer to auto-generate least-privilege policies from CloudTrail activity.
        ...
```

End-of-report summary:

```
SUMMARY
    Total findings  : 6
    Critical        : 3
    High            : 3
    Medium          : 0
    Low             : 0
    Critical + High : 6
    Risk Posture    : High Risk
```

**Risk Posture:**
- `High Risk` — any CRITICAL finding, or more than 3 CRITICAL+HIGH combined
- `Needs Improvement` — at least one HIGH finding
- `Secure` — no CRITICAL or HIGH findings

---

## JSON Output

```bash
python -m scanner.cli --input policy.json --format json
```

```json
{
  "summary": {
    "total_findings": 6,
    "critical": 3,
    "high": 3,
    "medium": 0,
    "low": 0,
    "critical_high_count": 6,
    "risk_posture": "High Risk"
  },
  "findings": [
    {
      "title": "IAM Policy Grants Action:* on Resource:* (Full Admin Wildcard)",
      "service": "IAM",
      "severity": "CRITICAL",
      "description": "...",
      "impact": "...",
      "evidence": "...",
      "remediation": ["..."],
      "reference": "CIS AWS Foundations Benchmark v1.4 §1.16; AWS Well-Architected SEC 03"
    }
  ]
}
```

---

## Use in CI/CD

The scanner exits with code `1` if any CRITICAL or HIGH findings are present, making it easy to fail a pipeline on dangerous configs.

```yaml
# GitHub Actions example
- name: Scan CloudFormation templates
  run: |
    python -m scanner.cli --input infra/template.yaml --severity CRITICAL,HIGH --format json --output scan-results.json

- name: Upload scan results
  uses: actions/upload-artifact@v3
  if: always()
  with:
    name: security-scan
    path: scan-results.json
```

---

## Adding a New Detector

The plugin registry auto-discovers any `.py` file in `scanner/detectors/`. To add a new check:

1. Create `scanner/detectors/lambda.py`
2. Import the registry and decorate your function:

```python
from scanner.detectors import register
from scanner.report import Finding

@register
def check_lambda(data: dict, deep_scan: bool = False) -> list[Finding]:
    findings = []
    # inspect `data`, append Finding(...) for each issue found
    return findings
```

That's it. The function is called automatically on every scan.

---

## Project Structure

```
aws-security-scanner/
├── scanner/
│   ├── __init__.py          # version
│   ├── __main__.py          # python -m scanner entry point
│   ├── cli.py               # argument parsing + orchestration
│   ├── loader.py            # JSON / YAML / HCL / plaintext input
│   ├── report.py            # Finding dataclass + text and JSON renderers
│   └── detectors/
│       ├── __init__.py      # plugin registry (auto-discovers modules)
│       ├── iam.py
│       ├── s3.py
│       ├── ec2.py
│       ├── cloudtrail.py
│       └── security_groups.py
├── tests/
│   └── test_detectors.py    # 55 unit tests
├── scanner.py               # Legacy: live AWS scanning via boto3 (requires .env)
├── requirements.txt
└── README.md
```

---

## Running Tests

```bash
pip install pytest
pytest tests/ -v
```

All 55 tests cover both positive detection (finding is raised) and negative cases (no false positives on safe configs), across all five detector modules plus the report renderer.

---

## Live Scanning (Legacy)

The original `scanner.py` performs live scanning against a real AWS account using boto3. It requires valid credentials in a `.env` file:

```
AWS_ACCESS_KEY_ID=your_access_key
AWS_SECRET_ACCESS_KEY=your_secret_key
AWS_DEFAULT_REGION=us-east-1
```

```bash
pip install boto3 python-dotenv tabulate
python scanner.py
```

**Never commit your `.env` file.** It is listed in `.gitignore`.

---

## References

- [CIS AWS Foundations Benchmark v1.4](https://www.cisecurity.org/benchmark/amazon_web_services)
- [AWS Security Best Practices](https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html)
- [OWASP Cloud Security](https://owasp.org/www-project-cloud-native-application-security-top-10/)
- [MITRE ATT&CK Cloud Matrix](https://attack.mitre.org/matrices/enterprise/cloud/)
- [Rhino Security Labs — AWS IAM Privilege Escalation Methods](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/)

---

## Author

**Bryan Jorge**
[github.com/BryanJ417](https://github.com/BryanJ417)
