import boto3
import json

def check_root_mfa(iam_client):
    try:
        response = iam_client.get_account_summary()
        mfa_enabled = response['SummaryMap'].get('AccountMFAEnabled', 0)
        return {"root_mfa_enabled": bool(mfa_enabled)}
    except Exception as e:
        return {"error": str(e)}

def check_s3_buckets(s3_client):
    findings = []
    try:
        for bucket in s3_client.list_buckets().get('Buckets', []):
            bucket_name = bucket['Name']
            try:
                acl = s3_client.get_bucket_acl(Bucket=bucket_name)
                for grant in acl.get('Grants', []):
                    grantee = grant.get('Grantee', {})
                    if grantee.get('URI') == 'http://acs.amazonaws.com/groups/global/AllUsers':
                        findings.append({
                            "bucket": bucket_name,
                            "issue": "Public ACL found"
                        })
                # Check public access block
                pab = s3_client.get_bucket_policy_status(Bucket=bucket_name)
                if pab['PolicyStatus']['IsPublic']:
                    findings.append({
                        "bucket": bucket_name,
                        "issue": "Bucket policy allows public access"
                    })
            except Exception as e:
                findings.append({"bucket": bucket_name, "error": str(e)})
    except Exception as e:
        findings.append({"error": str(e)})
    return findings

def check_iam_policies(iam_client):
    findings = []
    try:
        paginator = iam_client.get_paginator('list_policies')
        for page in paginator.paginate(Scope='Local'):
            for policy in page['Policies']:
                arn = policy['Arn']
                version = iam_client.get_policy(PolicyArn=arn)['Policy']['DefaultVersionId']
                document = iam_client.get_policy_version(
                    PolicyArn=arn, VersionId=version
                )['PolicyVersion']['Document']
                for stmt in document.get('Statement', []):
                    actions = stmt.get('Action', [])
                    resources = stmt.get('Resource', [])
                    if isinstance(actions, str): actions = [actions]
                    if isinstance(resources, str): resources = [resources]
                    if '*' in actions or '*' in resources:
                        findings.append({
                            "policy": arn,
                            "issue": "Wildcard in policy",
                            "statement": stmt
                        })
    except Exception as e:
        findings.append({"error": str(e)})
    return findings

def main():
    iam_client = boto3.client('iam')
    s3_client = boto3.client('s3')
    report = {
        "root_mfa": check_root_mfa(iam_client),
        "s3_findings": check_s3_buckets(s3_client),
        "iam_findings": check_iam_policies(iam_client)
    }
    with open("cloud_audit_report.json", "w") as f:
        json.dump(report, f, indent=2)
    print("Audit complete. Results written to cloud_audit_report.json")

if __name__ == "__main__":
    main()
