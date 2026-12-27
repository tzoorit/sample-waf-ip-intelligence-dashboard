# AWS WAF IP intelligence dashboard

> ⚠ **Unofficial.** A personal sample project, not affiliated with or endorsed by AWS. Provided as is under
> [MIT-0](LICENSE), without warranty. See [Disclaimers](#disclaimers) before you deploy it.

A CloudFormation template that turns the IP intelligence AWS WAF already attaches to every request into a
per-web-ACL view you can act on: **how much traffic from proxies, VPNs, cloud networks and known-bad IPs
reaches your origin, and which of your protections handled it.**

It reads the label metrics AWS WAF publishes in CloudWatch (`AWS/WAFV2`), so it needs no logging and shows
history from the first load.

**Blog post:** [Know who is knocking at your door with AWS WAF](https://builder.aws.com/content/3O3xDFMURZ2Ivk9Tsw6Bj6m50mY/know-who-is-knocking-at-your-door-with-aws-waf)
explains why this matters now, how to read the dashboard and what to do about what it shows.

**Most accounts need only the dashboard:** deploy the template with its defaults (see [Quick start](#quick-start)).
The log drill-down, the first-seen alert and the test tools are optional extras for advanced use.

![Dashboard with illustrative data](docs/img/dashboard-illustrative.png)
*Illustrative data for fictional web ACLs. The image shows the default install from the top through the cloud
network charts; the per-day graphs, tables and Reading it panel follow below them.*

## Quick start

Deploy the template with its defaults. You get the dashboard for all CloudFront web ACLs in the account,
including the coverage table. It needs no logging, and nothing runs on a schedule.

```bash
aws cloudformation deploy --region us-east-1 --stack-name waf-ip-intelligence \
  --template-file template.yaml --capabilities CAPABILITY_IAM
```

Open the `DashboardUrl` output. The first time, the console asks you to allow the coverage widget to run its
Lambda function. For regional web ACLs, deploy in their Region and add `--parameter-overrides Scope=REGIONAL`.

The rest of this README covers options and extras; you don't need them to use the dashboard.

## What it shows

**The dashboard** (default install; name `WAF-IP-Source-Posture`, default range 14 days)
- **Coverage table** (on by default; `IncludeConfigCoverage=false` leaves it out): read live from each web
  ACL's configuration when the dashboard loads. It shows the default action; whether the Amazon IP reputation
  list, Anonymous IP list and Bot Control rule groups are present, active or Count only, with rule overrides and
  scope-down; which custom rules act on IP-source labels and with what action; and where logs go.
- **Requests and share allowed**, one pair of rows for the IP category labels and one for the AWS IP lists. The
  first row is the number of requests that carried each label over the selected range (all actions). The row
  under it is the share of those requests that reached your origin (allowed), in the same column. Blocked,
  challenged and CAPTCHA count as stopped. A label has the same color in every widget of its group. Under each
  pair, the full AWS WAF label names in the same order, to copy into a label match rule.
- **Bot Control cloud networks**: a pie of requests labeled as a cloud network vs all other requests, and a pie
  of their share by provider (AWS, Google Cloud, Azure, Oracle Cloud, Cloudflare, DigitalOcean, Alibaba Cloud,
  and Other for any other provider), all actions, with their label names.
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

### Optional extras for advanced use

**Log drill-down dashboard** (`<DashboardName>-Logs`, default range 7 days), when you provide the WAF
log groups: the hosts and paths that allowed, labeled requests reached; which rule decided (`Default_Action` =
no rule matched); proxy/VPN providers with % allowed; top client IPs, countries and ASNs.

**First-seen alert**: an SNS notification the first time a new IP category, proxy/VPN provider or Bot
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

## Deploy options

The [Quick start](#quick-start) covers most accounts. Use the parameters below to limit the dashboard to some web
ACLs, cover regional web ACLs, or add the extras.

**Console**: CloudFormation > Create stack > Upload `template.yaml`, fill in the parameters, and acknowledge
that the stack creates IAM resources.

**CLI**: the Quick start command covers all CloudFront web ACLs in the account (CloudFront web ACL metrics are in
us-east-1). One web ACL, with the log drill-down extra:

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
| `WebAclMetricNames` | empty = all | Web ACL CloudWatch **metric** names, comma separated, no spaces. Not the web ACL names: they often differ (for example `my-web-acl` vs `MyWebACL`), and an entry that matches no metric name leaves the dashboard empty. Empty also covers web ACLs added later. |
| `DashboardName` | `WAF-IP-Source-Posture` | The drill-down dashboard gets the suffix `-Logs`. |
| `IncludeConfigCoverage` | `true` | Coverage table (read-only Lambda function). |
| `WafLogGroupNames` | empty | Extra: log groups for the drill-down dashboard. Empty = no drill-down. |
| `EnableFirstSeenAlert` | `false` | Extra: first-seen alert (Lambda function, DynamoDB table, SNS topic). |
| `AlertEmail` | empty | Alert only: optional email subscriber. Or subscribe other endpoints to the `FirstSeenTopicArn` output. |
| `CheckEveryMinutes` | `60` | Alert only: check interval, 5 to 180. |

## Who can view it

Viewers need CloudWatch read access (`cloudwatch:GetDashboard`, `cloudwatch:GetMetricData`,
`cloudwatch:ListMetrics`). Custom widgets run as the viewer, so viewers of the coverage table also need
`lambda:InvokeFunction` on the function in the `CoverageFunctionArn` output. The drill-down needs
`logs:StartQuery`, `logs:GetQueryResults` and `logs:StopQuery` on the log groups.

The coverage table shows web ACL configuration (rule names, overrides, logging destinations) to anyone who can
invoke its function. Grant that permission accordingly.

## Reading it

- **IP reputation or Recon list allowed above 0%**: these rules block by default, so the rule group is in
  Count or a rule is overridden. The **DDoS list** rule is Count by default; 100% allowed is normal unless you
  override it to Block.
- **Residential/datacenter proxy, VPN or darknet allowed**: normal on content pages, worth a closer look on
  sign-in, sign-up, checkout and APIs. Use the drill-down to see what they reached. Act with a rule (label match
  plus a path scope-down, action Challenge or CAPTCHA), a rate-based rule scoped to the labels, or Fraud Control
  (ATP/ACFP) for sign-in and sign-up.
- **Hosting IPs allowed**: few real users browse from hosting networks. Consider Challenge on browser paths
  after allowing known partners and monitors. This list excludes AWS IP addresses; the Bot Control cloud
  network charts and table include AWS.
- **Cloud networks**: Bot Control labels only the requests it evaluates. Requests on web ACLs without Bot Control,
  outside its scope-down, or stopped by an earlier rule count as not labeled, so read the cloud share as a minimum.
- **0% or No data** can mean no such traffic, or that the rule group that adds the label is not in the web ACL.
  The coverage table tells you which.
- A label describes the client IP, not intent. Don't block on a label alone; combine it with path, rate and
  other signals, and start new rules in Count.

## Cost

- CloudWatch dashboards: standard dashboard pricing (the first 3 per account are free, then a monthly fee each).
  The default install creates one dashboard; the drill-down adds a second.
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
- The cloud network provider pie names seven providers; any other provider Bot Control reports is summed as
  Other. The Bot Control table at the bottom of the dashboard lists every provider by name.
- The coverage table checks the three managed rule groups and custom label-match rules. It doesn't evaluate rule
  order, rate-based rules or other managed rule groups.
- The alert sees labels that reported in the last 3 hours at each check. Its first run records what is already
  there and sends nothing. To re-arm a name, delete its item from the DynamoDB table; delete `meta:seeded` too to
  start over.
- IP category labels are available in all Regions where AWS WAF is available except Middle East (Bahrain).

## Test your deployment (optional)

You don't need this to use the dashboard. `tests/verify_dashboard.py` checks a deployed stack against
independent sources and changes nothing:

```bash
python3 tests/verify_dashboard.py --stack-name waf-ip-intelligence --region us-east-1 [--profile P] [--logs]
```

It needs Python 3 with boto3 and read access to CloudFormation, CloudWatch, AWS WAF, CloudFront, Lambda
(invoke the coverage function) and, with `--logs`, CloudWatch Logs Insights. It checks:

1. **Web ACL filter**: every `WebAclMetricNames` entry is a metric name. A web ACL name gets a FAIL that shows
   the right metric name.
2. **Metrics exist**: each covered web ACL has request totals and label metrics in the schema the dashboard reads.
3. **Dashboard values**: every metric widget is evaluated with the dashboard's own expressions and compared with
   values computed from explicitly listed metrics (no SEARCH, no metric math). The request totals behind the
   share-of-traffic graphs are checked the same way.
4. **Per-resource copy**: label metrics per web ACL agree with AWS WAF's per-resource copy of the same metrics.
5. **Logs** (`--logs`, billed per GB scanned): label counts per action in the WAF logs match the label metrics.
6. **Coverage widget**: the function runs and returns one row per covered web ACL, without errors.

The script exits with 1 if a check fails. WARN lines are expected when a web ACL simply had no labeled traffic.
Add `--redact` to replace web ACL names before you share the output.

`tests/regional-lab.yaml` creates a small regional test target: an IAM-authorized API Gateway REST API (unsigned
callers get 403), a regional web ACL with the IP reputation, Anonymous IP and Bot Control (common) rule groups and
logging, and a Lambda function that sends test requests. Use it to try the `REGIONAL` scope, then delete it. Its
traffic comes from AWS IP addresses, so it produces Bot Control cloud provider labels but no IP category labels.

## If the dashboard shows no data

The usual causes are below. If you can run Python, `tests/verify_dashboard.py` points to the cause.

- **`WebAclMetricNames` lists web ACL names instead of metric names.** Every widget comes up empty. The coverage
  table shows a red "No data for" line naming the right metric name.
- **Wrong Region for `REGIONAL`.** Regional web ACLs publish metrics in their own Region; deploy the stack there.
- **The web ACL has CloudWatch metrics turned off** (`VisibilityConfig.CloudWatchMetricsEnabled = false`).
- **No such traffic.** Label metrics are only published when nonzero, so a label nobody sent shows "No data".
  Traffic from AWS addresses, for example, gets no IP category labels and no hosting-provider label.
- **The rule group that adds the label isn't in the web ACL.** IP reputation and Anonymous IP labels need those
  rule groups; the cloud provider signal needs Bot Control. The coverage table shows what is missing.
- **Nothing in the last two weeks.** SEARCH only finds metrics that reported in the last two weeks.
- **The drill-down is empty.** It needs logging to CloudWatch Logs; logs sent to S3 or Firehose can't be queried.

## Tested

Tested in December 2026 in one AWS account with 13 CloudFront web ACLs and 1 regional test web ACL, using
`tests/verify_dashboard.py`:
- CloudFront scope, all web ACLs, one web ACL, and a filter given a web ACL name instead of a metric name;
- REGIONAL scope with live traffic from `tests/regional-lab.yaml`;
- every metric widget and the request totals matched explicitly listed metrics; label metrics matched the
  per-resource copy and the WAF logs of every web ACL that logs to CloudWatch Logs;
- the coverage widget for all web ACLs, one web ACL, a regional web ACL, a mistaken filter, and from a stack in
  another Region with `Scope=CLOUDFRONT`;
- the alert function: first run (silent), repeat run (nothing new), and a removed name detected again and
  published.

## Teardown

```bash
aws cloudformation delete-stack --region us-east-1 --stack-name waf-ip-intelligence
```

This removes the dashboards, functions, table and topic. WAF metrics, logs and web ACLs are not touched.

## Repository layout

- `template.yaml`: the CloudFormation template. Deploy this file. It is generated; don't edit it by hand.
- `src/`: the sources it is generated from: `gen.py` (dashboard layout), `skeleton.yaml` (template skeleton),
  `coverage.py` and `firstseen.py` (Lambda code, inlined into the template).
- `tests/verify_dashboard.py`: checks a deployed stack (see [Test your deployment](#test-your-deployment-optional)).
- `tests/regional-lab.yaml`: a temporary regional test target.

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
