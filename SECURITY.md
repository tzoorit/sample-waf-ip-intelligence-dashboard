# Security

## Reporting a security issue in this repository

If you discover a potential security issue in this project, please report it privately via GitHub's
[security advisories](../../security/advisories/new) for this repository. Please do **not** create a public
GitHub issue. Include the file, what an attacker could do, and steps to reproduce.

This is a personal sample project maintained on a best-effort basis. There is no response-time commitment.

## Reporting a security issue in an AWS service

If you believe you found a security issue in AWS WAF, Amazon CloudWatch or another AWS service, report it to AWS
directly: https://aws.amazon.com/security/vulnerability-reporting/

## Design notes

- The template does not change web ACLs, rules or logging configuration.
- The coverage widget's Lambda role can only list and read web ACLs and their logging configuration
  (`wafv2:ListWebACLs`, `wafv2:GetWebACL`, `wafv2:GetLoggingConfiguration`), plus write its own log group. It
  HTML-escapes every value it renders.
- The optional alert's role can only list CloudWatch metrics, read and write its own DynamoDB table, publish to
  its own SNS topic and write its own log group.
- No credentials, account IDs or secrets are stored in the template.
