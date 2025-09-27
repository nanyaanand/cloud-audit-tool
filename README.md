# Cloud Audit Tool

This is a simple cloud security audit tool for AWS environments.  
It checks for common misconfigurations such as:

- Root account without MFA
- Public S3 buckets (ACL or bucket policy)
- IAM policies with wildcard permissions

## Installation

```bash
git clone https://github.com/yourusername/cloud-audit-tool.git
cd cloud-audit-tool
pip install -r requirements.txt
```

## Usage

```bash
python audit.py
```

Ensure your AWS CLI is configured (credentials & region).

## Output

Findings are saved to `cloud_audit_report.json`. Example:

```json
{
  "root_mfa": { "root_mfa_enabled": true },
  "s3_findings": [ { "bucket": "test-bucket", "issue": "Public ACL found" } ],
  "iam_findings": [ { "policy": "arn:aws:iam::123456789:policy/BadPolicy", "issue": "Wildcard in policy" } ]
}
```

## Disclaimer

This tool is for **educational purposes only**.  
Do not use it on accounts you do not own or have explicit permission to test.
