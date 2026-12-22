# AWS WAF IP intelligence dashboard

> ⚠ **Unofficial.** A personal sample project, not affiliated with or endorsed by AWS. Provided as is under
> [MIT-0](LICENSE), without warranty. See [Disclaimers](#disclaimers) before you deploy it.

A CloudFormation template that turns the IP intelligence AWS WAF already attaches to every request into a
per-web-ACL view you can act on: **how much traffic from proxies, VPNs, cloud networks and known-bad IPs
reaches your origin, and which of your protections handled it.**

It reads the label metrics AWS WAF publishes in CloudWatch (`AWS/WAFV2`), so it needs no logging and shows
history from the first load. Optional parts show each web ACL's live protection setup, drill into WAF logs and
notify you when a new proxy/VPN provider shows up.

![Dashboard with illustrative data](docs/img/dashboard-illustrative.png)
*The screenshot uses illustrative data for fictional web ACLs.*

## What it shows

**Metrics dashboard** (default name `WAF-IP-Source-Posture`, default range 14 days)
- **Coverage table** (optional, on by default): read live from each web ACL's configuration when the dashboard
  loads. It shows the default action; whether the Amazon IP reputation list, Anonymous IP list and Bot Control
  rule groups are present, active or Count only, with rule overrides and scope-down; which custom rules act on
  IP-source labels and with what action; and where logs go.
- **Share allowed (%)**: for each label, the share of labeled requests that reached your origin (allowed).
  Blocked, challenged and CAPTCHA count as stopped.
- **Labeled requests**: volume per label over the selected range.
- **Share of all requests (% per day)** and **allowed requests per day**, for the IP category labels and the
  AWS IP lists.
- **Tables by web ACL and label**: allowed, and stopped (by action), including every proxy/VPN provider name;
  cloud networks seen by Bot Control, by action.
- A **Reading it** panel with suggested next steps.

Labels covered:

| Signal | Labels | Needs |
|---|---|---|
| IP category and provider labels | `awswaf:clientip:network:category:{residential_proxy, datacenter_proxy, mobile_proxy, vpn, darknet, proxy}`, `awswaf:clientip:network:provider:<name>` | Nothing. AWS WAF adds them to every request before rules run. |
| Amazon IP reputation list | `awswaf:managed:aws:amazon-ip-list:{AWSManagedIPReputationList, AWSManagedReconnaissanceList, AWSManagedIPDDoSList}` | The `AWSManagedRulesAmazonIpReputationList` rule group in the web ACL. |
| Anonymous IP list | `awswaf:managed:aws:anonymous-ip-list:{AnonymousIPList, HostingProviderIPList}` | The `AWSManagedRulesAnonymousIpList` rule group in the web ACL. |
| Bot Control cloud provider signal | `awswaf:managed:aws:bot-control:signal:cloud_service_provider:<csp>` | The Bot Control rule group (common level is enough). |

**Log drill-down dashboard** (optional, `<DashboardName>-Logs`, default range 7 days), when you provide the WAF
log groups: the hosts and paths that allowed, labeled requests reached; which rule decided (`Default_Action` =
no rule matched); proxy/VPN providers with % allowed; top client IPs, countries and ASNs.

**First-seen alert** (optional): an SNS notification the first time a new IP category, proxy/VPN provider or Bot
Control cloud provider label appears on a covered web ACL.

## How it works

```mermaid
flowchart LR
  ACL[AWS WAF web ACLs] -->|label metrics per web ACL, label, action| M[(CloudWatch AWS/WAFV2)]
  ACL -->|JSON logs, optional| LG[CloudWatch Logs aws-waf-logs-*]
  M -->|SEARCH + metric math| D1[Metrics dashboard]
  CFG[Web ACL configuration] -->|read-only, on load| CW[Coverage widget Lambda]
  CW --> D1
  LG -->|Logs Insights, on load| D2[Drill-down dashboard]
  EB[EventBridge schedule] --> FN[First-seen Lambda, optional]
  FN -->|ListMetrics| M
  FN <--> DB[(DynamoDB)]
  FN -->|new label| SNS[SNS topic]
```

- **Share allowed** = `AllowedRequests / (Allowed + Blocked + Challenge + Captcha)` per label, from the label
  metrics.
- SEARCH expressions pin the exact metric schema (`{AWS/WAFV2,LabelName,LabelNamespace,WebACL}`, plus `Region`
  for regional web ACLs). AWS WAF also publishes per-resource and `Context` copies of label metrics, and an
  unpinned search would count them twice.
- The coverage widget's role can only call `wafv2:ListWebACLs`, `wafv2:GetWebACL` and
  `wafv2:GetLoggingConfiguration`. The template never changes web ACLs or rules.

## Prerequisites

- AWS WAF web ACLs with CloudWatch metrics enabled (`VisibilityConfig.CloudWatchMetricsEnabled`, the console
  default). Label metrics appear once labeled traffic arrives.
- For the drill-down only: WAF logging to CloudWatch Logs (log group names start with `aws-waf-logs-`).
- Permission to create CloudFormation stacks. With the coverage table or alert on, the stack creates IAM roles
  (`CAPABILITY_IAM`).

## Deploy

**Console**: CloudFormation > Create stack > Upload `template.yaml`, fill in the parameters, and acknowledge
that the stack creates IAM resources.

**CLI**, all CloudFront web ACLs in the account (CloudFront web ACL metrics are in us-east-1):

```bash
aws cloudformation deploy --region us-east-1 --stack-name waf-ip-intelligence \
  --template-file template.yaml --capabilities CAPABILITY_IAM
```

One web ACL, with the log drill-down:

```bash
aws cloudformation deploy --region us-east-1 --stack-name waf-ip-intelligence \
  --template-file template.yaml --capabilities CAPABILITY_IAM \
  --parameter-overrides WebAclMetricNames=my-web-acl WafLogGroupNames=aws-waf-logs-my-site
```

`WebAclMetricNames` takes the web ACL's CloudWatch metric name, which is often but not always its name:

```bash
aws wafv2 get-web-acl --scope CLOUDFRONT --region us-east-1 --name my-web-acl --id <id> \
  --query WebACL.VisibilityConfig.MetricName --output text
```

For regional web ACLs (ALB, API Gateway, AppSync, Cognito, App Runner, Verified Access), deploy in their Region
with `Scope=REGIONAL`. To cover CloudFront and regional web ACLs, deploy one stack per scope with different
`DashboardName` values: dashboard names are unique per account, not per Region.

The `DashboardUrl` output opens the dashboard. The first time, the console asks you to allow the coverage widget
to run its Lambda function.

| Parameter | Default | Meaning |
|---|---|---|
| `Scope` | `CLOUDFRONT` | `CLOUDFRONT` (the stack can run in any Region and reads us-east-1) or `REGIONAL` (reads the stack's Region). |
| `WebAclMetricNames` | empty = all | Web ACL CloudWatch metric names, comma separated, no spaces. Empty also covers web ACLs added later. |
| `DashboardName` | `WAF-IP-Source-Posture` | The drill-down dashboard gets the suffix `-Logs`. |
| `IncludeConfigCoverage` | `true` | Coverage table (read-only Lambda function). |
| `WafLogGroupNames` | empty | Log groups for the drill-down dashboard. Empty = no drill-down. |
| `EnableFirstSeenAlert` | `false` | First-seen alert (Lambda function, DynamoDB table, SNS topic). |
| `AlertEmail` | empty | Optional email subscriber. Or subscribe other endpoints to the `FirstSeenTopicArn` output. |
| `CheckEveryMinutes` | `60` | Alert check interval, 5 to 180. |

## Who can view it

Viewers need CloudWatch read access (`cloudwatch:GetDashboard`, `cloudwatch:GetMetricData`,
`cloudwatch:ListMetrics`). Custom widgets run as the viewer, so viewers of the coverage table also need
`lambda:InvokeFunction` on the function in the `CoverageFunctionArn` output. The drill-down needs
`logs:StartQuery`, `logs:GetQueryResults` and `logs:StopQuery` on the log groups.

The coverage table shows web ACL configuration (rule names, overrides, logging destinations) to anyone who can
invoke its function. Grant that permission accordingly.

## Reading it

- **IP reputation or reconnaissance allowed above 0%**: these rules block by default, so the rule group is in
  Count or a rule is overridden. The **DDoS list** rule is Count by default; 100% allowed is normal unless you
  override it to Block.
- **Residential/datacenter proxy, VPN or darknet allowed**: normal on content pages, worth a closer look on
  sign-in, sign-up, checkout and APIs. Use the drill-down to see what they reached. Act with a rule (label match
  plus a path scope-down, action Challenge or CAPTCHA), a rate-based rule scoped to the labels, or Fraud Control
  (ATP/ACFP) for sign-in and sign-up.
- **Hosting provider allowed**: few real users browse from hosting networks. Consider Challenge on browser paths
  after allowing known partners and monitors. This list excludes AWS IP addresses; the Bot Control cloud
  networks table covers AWS.
- **0% or No data** can mean no such traffic, or that the rule group that adds the label is not in the web ACL.
  The coverage table tells you which.
- A label describes the client IP, not intent. Don't block on a label alone; combine it with path, rate and
  other signals, and start new rules in Count.

## Cost

- CloudWatch dashboards: standard dashboard pricing (the first 3 per account are free, then a monthly fee each).
- Coverage and alert Lambda functions, the DynamoDB on-demand table and SNS: typically cents per month.
- The drill-down widgets run CloudWatch Logs Insights queries over the selected range every time the dashboard
  opens or refreshes, billed per GB scanned. Keep the range short on busy web ACLs. The metrics dashboard has no
  such cost.

## Limits and caveats

- Label metrics are only published when nonzero, so a label with no traffic shows "No data".
- SEARCH expressions find metrics that reported in the last two weeks. On longer ranges, labels with no recent
  traffic drop out of the graphs.
- AWS WAF counts at most 100 labels per request in metrics. Labels from Count rules in rule groups you don't own
  are counted under the request's final action.
- A request can carry several category labels (for example `proxy` plus `residential_proxy`), so the category
  lines are not additive.
- The coverage table checks the three managed rule groups and custom label-match rules. It doesn't evaluate rule
  order, rate-based rules or other managed rule groups.
- The alert sees labels that reported in the last 3 hours at each check. Its first run records what is already
  there and sends nothing. To re-arm a name, delete its item from the DynamoDB table; delete `meta:seeded` too to
  start over.
- IP category labels are available in all Regions where AWS WAF is available except Middle East (Bahrain).

## Tested

Tested in December 2026 in one AWS account with 13 CloudFront web ACLs and 1 regional web ACL:
- every metric widget evaluated through GetMetricData and rendered through GetMetricWidgetImage; the numbers
  matched the WAF logs of the same web ACL;
- every drill-down query run against real WAF logs;
- the coverage widget invoked for all web ACLs, for one filtered web ACL, for a regional web ACL, and from a
  stack in another Region with `Scope=CLOUDFRONT`;
- the alert function: first run (silent), repeat run (nothing new), and a removed name detected again and
  published.

The regional dashboards deployed and resolved correctly, but the test account had no recent regional label
traffic, so regional numbers were not compared against logs.

## Teardown

```bash
aws cloudformation delete-stack --region us-east-1 --stack-name waf-ip-intelligence
```

This removes the dashboards, functions, table and topic. WAF metrics, logs and web ACLs are not touched.

## Repository layout

- `template.yaml`: the CloudFormation template. Deploy this file. It is generated; don't edit it by hand.
- `src/`: the sources it is generated from: `gen.py` (dashboard layout), `skeleton.yaml` (template skeleton),
  `coverage.py` and `firstseen.py` (Lambda code, inlined into the template).

To change the template, edit `src/` and regenerate:

```bash
cd src && python3 gen.py skeleton.yaml coverage.py firstseen.py > ../template.yaml
```

Keep `template.yaml` under 51,200 bytes so `aws cloudformation deploy` works without an S3 bucket.

## Disclaimers

- **Not an official AWS project.** This repository is a personal sample by an AWS employee. It is not endorsed,
  maintained or supported by Amazon Web Services, and it does not represent an AWS service, product or
  recommendation. Opinions are the author's own.
- **No warranty.** The software is provided "as is", without warranty of any kind, under the MIT-0 license.
  The author and copyright holders are not liable for any claim, damages or other liability arising from its use.
- **Your account, your responsibility.** Deploying the template creates AWS resources (CloudWatch dashboards,
  Lambda functions, IAM roles, and optionally a DynamoDB table, SNS topic and EventBridge rule) in your account.
  You are responsible for reviewing it, for testing it outside production first, for the charges it incurs,
  and for who you grant access to the dashboards and functions.
- **Not security advice.** The dashboard and its "Reading it" guidance are a starting point. They don't replace
  your own threat model, testing or a security review. Changes to your web ACLs are your decision; test any
  rule in Count before you enforce it.
- **Illustrative data.** Screenshots and numbers in this repository use illustrative data for fictional web
  ACLs. They don't describe any real customer or account.
- **AWS features change.** The template relies on AWS WAF label names and metric dimensions as documented in
  December 2026. Check the [AWS WAF Developer Guide](https://docs.aws.amazon.com/waf/latest/developerguide/) if
  something no longer matches.
- **Trademarks.** Amazon Web Services, AWS, AWS WAF, Amazon CloudFront and Amazon CloudWatch are trademarks of
  Amazon.com, Inc. or its affiliates.

## Security

See [SECURITY.md](SECURITY.md) to report a security issue in this repository.

## License

This project is licensed under the [MIT No Attribution (MIT-0) license](LICENSE).
