"""Builds infra/template.yaml: dashboard bodies are generated here so the JSON is valid and consistent."""
import json, sys, textwrap

CAT = "awswaf:clientip:network:category"
PROV = "awswaf:clientip:network:provider"
AIL = "awswaf:managed:aws:amazon-ip-list"
ANON = "awswaf:managed:aws:anonymous-ip-list"
CSP = "awswaf:managed:aws:bot-control:signal:cloud_service_provider"
CATS = [(CAT, "residential_proxy", "Residential proxy"), (CAT, "datacenter_proxy", "Datacenter proxy"),
        (CAT, "mobile_proxy", "Mobile proxy"), (CAT, "vpn", "VPN"), (CAT, "darknet", "Darknet (Tor etc.)"),
        (CAT, "proxy", "Any proxy (broad)")]
LISTS = [(AIL, "AWSManagedIPReputationList", "IP reputation"), (AIL, "AWSManagedReconnaissanceList", "Recon list"),
         (AIL, "AWSManagedIPDDoSList", "DDoS list"), (ANON, "AnonymousIPList", "Anonymous IP"),
         (ANON, "HostingProviderIPList", "Hosting IPs")]
# Bot Control cloud providers charted by name; any other provider is summed as "Other".
CSPS = [(CSP, "aws", "AWS"), (CSP, "gcp", "Google Cloud"), (CSP, "azure", "Azure"), (CSP, "oracle", "Oracle Cloud"),
        (CSP, "cloudflare", "Cloudflare"), (CSP, "digital_ocean", "DigitalOcean"), (CSP, "alibaba", "Alibaba Cloud")]
ALLOW = 'MetricName="AllowedRequests"'
STOP = 'MetricName=("BlockedRequests" OR "ChallengeRequests" OR "CaptchaRequests")'
ANY = 'MetricName=("AllowedRequests" OR "BlockedRequests" OR "ChallengeRequests" OR "CaptchaRequests")'
R = "${MR}"  # metrics Region: us-east-1 for CloudFront web ACLs, else the stack Region
# One color per label position, so a label has the same color in every widget of its group.
COLORS = ["#1f77b4", "#ff7f0e", "#2ca02c", "#d62728", "#9467bd", "#8c564b", "#e377c2"]
GRAY = "#7f7f7f"  # "not labeled" and "other" slices


def s(ns, name, metric):
    # ${L} = label-metric schema + Region/web ACL filters, filled in by Fn::Sub
    return "SEARCH('${L} LabelNamespace=\"%s\" LabelName=\"%s\" %s', 'Sum')" % (ns, name, metric)


def hidden(expr, i):
    return [{"expression": expr, "id": i, "visible": False}]


def shown(expr, i, label, color=None):
    e = {"expression": expr, "id": i, "label": label}
    if color:
        e["color"] = color
    return [e]


def metric(x, y, w, h, title, metrics, view="timeSeries", **extra):
    p = {"title": title, "region": R, "view": view, "stat": "Sum", "period": 86400, "metrics": metrics}
    p.update(extra)
    return {"type": "metric", "x": x, "y": y, "width": w, "height": h, "properties": p}


def share_allowed(labels, y, title):
    m = []
    for i, (ns, name, label) in enumerate(labels):
        m += [hidden(s(ns, name, ALLOW), "a%d" % i), hidden(s(ns, name, ANY), "t%d" % i),
              shown("100*SUM(a%d)/SUM(t%d)" % (i, i), "p%d" % i, label + " %", COLORS[i])]
    # Metric math results have no unit, so the number widget can't show "%" itself; the label carries it.
    # Height 5 holds two rows of values: in narrower windows, 6 values wrap to a second row.
    return metric(0, y, 24, 5, title, m, view="singleValue", setPeriodToTimeRange=True, sparkline=False)


def volume(labels, y, title):
    m = []
    for i, (ns, name, label) in enumerate(labels):
        m += [hidden(s(ns, name, ANY), "t%d" % i), shown("SUM(t%d)" % i, "n%d" % i, label, COLORS[i])]
    return metric(0, y, 24, 5, title, m, view="singleValue", setPeriodToTimeRange=True, sparkline=False)


def label_names(labels, y, group):
    # A number widget's label is one short line, too narrow for full label names, so they get their own text widget.
    items = "\n".join("- %s: `%s:%s`" % (label, ns, name) for ns, name, label in labels)
    md = "**%s: AWS WAF label names**, to copy into a label match rule\n\n%s" % (group, items)
    # Height 4 fits 6 lines.
    h = 4 if len(labels) <= 6 else 5
    return {"type": "text", "x": 0, "y": y, "width": 24, "height": h, "properties": {"markdown": md}}


def cloud_share(x, y, title):
    # Only requests Bot Control evaluated can carry the label, so "not labeled" includes unevaluated traffic.
    m = [hidden("SEARCH('${T} %s', 'Sum')" % ANY, "r"),
         hidden("SEARCH('${L} LabelNamespace=\"%s\" %s', 'Sum')" % (CSP, ANY), "c"),
         shown("SUM(c)", "cl", "Labeled as a cloud network", COLORS[0]),
         shown("SUM(r)-SUM(c)", "ot", "Not labeled as a cloud network", GRAY)]
    return metric(x, y, 12, 7, title, m, view="pie", setPeriodToTimeRange=True, labels={"visible": True})


def cloud_providers(x, y, title):
    m = []
    for i, (ns, name, label) in enumerate(CSPS):
        m += [hidden(s(ns, name, ANY), "t%d" % i), shown("SUM(t%d)" % i, "n%d" % i, label, COLORS[i])]
    names = " OR ".join('"%s"' % name for _, name, _ in CSPS)
    m += [hidden("SEARCH('${L} LabelNamespace=\"%s\" %s NOT LabelName=(%s)', 'Sum')" % (CSP, ANY, names), "o"),
          shown("SUM(o)", "no", "Other", GRAY)]
    # A pie, not a bar: CloudWatch bars show no values, while pie labels show each provider's share.
    return metric(x, y, 12, 7, title, m, view="pie", setPeriodToTimeRange=True, labels={"visible": True})


def share_of_traffic(labels, x, y, title):
    m = [hidden("SEARCH('${T} %s', 'Sum')" % ANY, "r"), hidden("SUM(r)", "total")]
    for i, (ns, name, label) in enumerate(labels):
        m += [hidden(s(ns, name, ANY), "t%d" % i), shown("100*SUM(t%d)/total" % i, "p%d" % i, label, COLORS[i])]
    return metric(x, y, 12, 6, title, m, stacked=False, yAxis={"left": {"min": 0, "label": "%", "showUnits": False}})


def allowed_trend(labels, x, y, title):
    m = []
    for i, (ns, name, label) in enumerate(labels):
        m += [hidden(s(ns, name, ALLOW), "a%d" % i), shown("SUM(a%d)" % i, "s%d" % i, label, COLORS[i])]
    return metric(x, y, 12, 6, title, m, stacked=False, yAxis={"left": {"min": 0, "showUnits": False}})


def table(x, y, w, h, title, expr, label):
    return metric(x, y, w, h, title, [shown(expr, "q", label)], view="table", setPeriodToTimeRange=True,
                  table={"summaryColumns": ["SUM"], "showTimeSeriesData": False})


NS4 = 'LabelNamespace=("%s" OR "%s" OR "%s" OR "%s")' % (CAT, PROV, AIL, ANON)
ACL_LABEL = "${!PROP('Dim.WebACL')} / ${!PROP('Dim.LabelName')}"
GUIDE = """## Reading it
- **Requests** and **% allowed** go together: how many requests carried each label, and how many of those reached your origin. Blocked, challenged and CAPTCHA count as stopped. Read the % next to its volume: 100% of 5 requests matters less than 20% of 50,000.
- **IP reputation or Recon list allowed above 0%**: these rules block by default, so the rule group is in Count or the rule is overridden. **DDoS list** is Count by default: 100% allowed is normal unless you override it.
- **Residential or datacenter proxy, VPN, darknet allowed**: normal for content sites, risky on login, sign-up, checkout and APIs. Act on the labels with a rule (label match + path scope-down, action Challenge or CAPTCHA) or use ATP/ACFP for login and sign-up.
- **Hosting IPs allowed**: real users rarely come from hosting networks. Consider Challenge on browser paths; allow known partners first. This list excludes AWS IP addresses; the Bot Control cloud network charts include AWS.
- **Cloud networks** come from Bot Control, which labels only the requests it evaluates. Requests on web ACLs without Bot Control, outside its scope-down, or stopped by an earlier rule count as not labeled: read the cloud share as a minimum.
- **0 or No data** can mean no such traffic, or that the rule group that adds the label is not in the web ACL. Check the coverage table.
- Volumes describe the client IP, not intent. Compare against total traffic before acting."""


def main_body():
    w = []
    w.append({"type": "text", "x": 0, "y": 0, "width": 24, "height": 3, "properties": {"markdown":
        "# AWS WAF: traffic from proxies, VPNs, hosting networks and known-bad IPs\n"
        "How much traffic carries each IP-source label and how much of it **reached your origin**. "
        "Source: AWS WAF label metrics (`AWS/WAFV2`) for ${ScopeText} in " + R + "${AclText}. "
        "No logging needed; history goes back as far as the metrics (up to 15 months). "
        "Default range 14 days; set a longer range in the time picker. ${LogsLink}"}})
    y = 3
    w.append("${CoverageWidget}")
    # Per group: request volume first, then the share of those requests that was allowed, in the same columns,
    # then the full label names in the same order.
    for labels, group in ((CATS, "IP category labels"), (LISTS, "AWS IP lists")):
        w.append(volume(labels, y, group + ": requests with each label, all actions, selected range"))
        w.append(share_allowed(labels, y + 5, group + ": % of those requests allowed (reached origin)"))
        w.append(label_names(labels, y + 10, group))
        y += 14
    w.append(cloud_share(0, y, "Bot Control cloud networks: share of all requests, selected range"))
    w.append(cloud_providers(12, y, "Bot Control cloud networks: share by provider, selected range"))
    w.append(label_names(CSPS, y + 7, "Bot Control cloud networks"))
    y += 12
    w.append(share_of_traffic(CATS, 0, y, "IP category labels: share of all requests (% per day)"))
    w.append(share_of_traffic(LISTS, 12, y, "AWS IP lists: share of all requests (% per day)"))
    y += 6
    w.append(allowed_trend(CATS, 0, y, "IP category labels: allowed requests per day"))
    w.append(allowed_trend(LISTS, 12, y, "AWS IP lists: allowed requests per day"))
    y += 6
    # Tables with more rows than fit scroll.
    w.append(table(0, y, 12, 14, "Allowed (reached origin) by web ACL and label, incl. proxy/VPN providers",
                   "SEARCH('${L} %s %s', 'Sum')" % (NS4, ALLOW), ACL_LABEL))
    w.append(table(12, y, 12, 14, "Stopped (blocked, challenged, CAPTCHA) by web ACL and label",
                   "SEARCH('${L} %s %s', 'Sum')" % (NS4, STOP), ACL_LABEL + " / ${!PROP('MetricName')}"))
    y += 14
    # Height 12, so the Reading it text fits in narrower windows.
    w.append(table(0, y, 12, 12, "Cloud networks seen by Bot Control, by web ACL and action",
                   "SEARCH('${L} LabelNamespace=\"%s\" %s', 'Sum')" % (CSP, ANY), ACL_LABEL + " / ${!PROP('MetricName')}"))
    w.append({"type": "text", "x": 12, "y": y, "width": 12, "height": 12, "properties": {"markdown": GUIDE}})
    return w


RISKY = 'filter @message like /"name":"awswaf:(clientip:network:(category|provider)|managed:aws:(amazon-ip-list|anonymous-ip-list)):/'


def logs(x, y, w, h, title, query):
    return {"type": "log", "x": x, "y": y, "width": w, "height": h,
            "properties": {"title": title, "region": R, "view": "table", "query": "${SRC} | " + query}}


def logs_body():
    w = [{"type": "text", "x": 0, "y": 0, "width": 24, "height": 3, "properties": {"markdown":
          "# AWS WAF IP-source drill-down (WAF logs)\n"
          "**IP-source labeled** = any IP category or proxy/VPN provider label, or an AWS IP reputation or anonymous IP list label. "
          "Each widget runs a CloudWatch Logs Insights query over the selected range when the dashboard opens or refreshes, "
          "billed per GB scanned: keep the range short on busy web ACLs. Default range 7 days. "
          "[Back to the metrics dashboard](https://" + R + ".console.aws.amazon.com/cloudwatch/home?region=" + R +
          "#dashboards/dashboard/${DashboardName})"}}]
    w.append(logs(0, 3, 24, 8, "Allowed IP-source labeled requests: what they reached (host and path)",
                  RISKY + " | filter action = 'ALLOW' | parse @message /\"name\":\"(?i:host)\",\"value\":\"(?<host>[^\"]+)\"/"
                  " | stats count(*) as requests, count_distinct(httpRequest.clientIp) as clientIps by host, httpRequest.uri"
                  " | sort requests desc | limit 50"))
    w.append(logs(0, 11, 12, 7, "Which rule decided (Default_Action = no rule matched)",
                  RISKY + " | parse webaclId /webacl\\/(?<webAcl>[^\\/]+)\\// | stats count(*) as requests,"
                  " count_distinct(httpRequest.clientIp) as clientIps by webAcl, action, terminatingRuleId"
                  " | sort requests desc | limit 50"))
    w.append(logs(12, 11, 12, 7, "Proxy/VPN providers: requests, client IPs, % allowed",
                  "filter @message like '\"name\":\"awswaf:clientip:network:provider:'"
                  " | parse @message /\"name\":\"awswaf:clientip:network:provider:(?<provider>[^\"]+)\"/"
                  " | stats count(*) as requests, count_distinct(httpRequest.clientIp) as clientIps,"
                  " sum(strcontains(action, 'ALLOW')) * 100 / count(*) as allowedPct by provider"
                  " | sort requests desc | limit 50"))
    w.append(logs(0, 18, 12, 8, "Top client IPs among allowed IP-source labeled requests",
                  RISKY + " | filter action = 'ALLOW' | stats count(*) as requests, count_distinct(httpRequest.uri) as paths,"
                  " latest(httpRequest.uri) as lastPath, latest(httpRequest.country) as country, latest(clientAsn) as asn"
                  " by httpRequest.clientIp | sort requests desc | limit 25"))
    w.append(logs(12, 18, 12, 8, "Countries and ASNs of allowed IP-source labeled requests",
                  RISKY + " | filter action = 'ALLOW' | stats count(*) as requests,"
                  " count_distinct(httpRequest.clientIp) as clientIps by httpRequest.country, clientAsn"
                  " | sort requests desc | limit 25"))
    return w


SHORT = [  # long SEARCH terms -> Fn::Sub variables defined in the template (keeps it under 51,200 bytes)
    ('LabelNamespace=\\"%s\\"' % CAT, "${NC}"), ('LabelNamespace=\\"%s\\"' % AIL, "${NI}"),
    ('LabelNamespace=\\"%s\\"' % ANON, "${NA}"), ('LabelNamespace=\\"%s\\"' % CSP, "${NB}"), (json.dumps(ALLOW)[1:-1], "${MA}"), (json.dumps(ANY)[1:-1], "${MX}")]


def body(widgets, start):
    parts = []
    for x in widgets:
        if x == "${CoverageWidget}":
            parts.append(x)  # optional widget, carries its own trailing comma
        else:
            x = {k: v for k, v in x.items() if k not in ("x", "y")}  # flow layout, so the optional widget fits
            j = json.dumps(x, separators=(",", ":"))
            for long, short in SHORT:
                j = j.replace(long, short)
            parts.append(j + ",")
    parts[-1] = parts[-1].rstrip(",")
    return '{"start": "%s", "periodOverride": "inherit", "widgets": [\n%s\n]}' % (start, "\n".join(parts))


def block(text, indent):
    return textwrap.indent(text, " " * indent)


tpl = open(sys.argv[1]).read()
tpl = tpl.replace("@@MAIN_BODY@@", block(body(main_body(), "-P14D"), 10).lstrip())
tpl = tpl.replace("@@LOGS_BODY@@", block(body(logs_body(), "-P7D"), 10).lstrip())
tpl = tpl.replace("@@COVERAGE_CODE@@", block(open(sys.argv[2]).read(), 10).lstrip())
tpl = tpl.replace("@@FIRSTSEEN_CODE@@", block(open(sys.argv[3]).read(), 10).lstrip())
sys.stdout.write(tpl)
