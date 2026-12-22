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
LISTS = [(AIL, "AWSManagedIPReputationList", "IP reputation"), (AIL, "AWSManagedReconnaissanceList", "Reconnaissance"),
         (AIL, "AWSManagedIPDDoSList", "DDoS list"), (ANON, "AnonymousIPList", "Anonymous IP"),
         (ANON, "HostingProviderIPList", "Hosting provider")]
ALLOW = 'MetricName="AllowedRequests"'
STOP = 'MetricName=("BlockedRequests" OR "ChallengeRequests" OR "CaptchaRequests")'
ANY = 'MetricName=("AllowedRequests" OR "BlockedRequests" OR "ChallengeRequests" OR "CaptchaRequests")'
R = "${MR}"  # metrics Region: us-east-1 for CloudFront web ACLs, else the stack Region


def s(ns, name, metric):
    # ${L} = label-metric schema + Region/web ACL filters, filled in by Fn::Sub
    return "SEARCH('${L} LabelNamespace=\"%s\" LabelName=\"%s\" %s', 'Sum')" % (ns, name, metric)


def hidden(expr, i):
    return [{"expression": expr, "id": i, "visible": False}]


def shown(expr, i, label):
    return [{"expression": expr, "id": i, "label": label}]


def metric(x, y, w, h, title, metrics, view="timeSeries", **extra):
    p = {"title": title, "region": R, "view": view, "stat": "Sum", "period": 86400, "metrics": metrics}
    p.update(extra)
    return {"type": "metric", "x": x, "y": y, "width": w, "height": h, "properties": p}


def share_allowed(labels, y, title):
    m = []
    for i, (ns, name, label) in enumerate(labels):
        m += [hidden(s(ns, name, ALLOW), "a%d" % i), hidden(s(ns, name, ANY), "t%d" % i),
              shown("100*SUM(a%d)/SUM(t%d)" % (i, i), "p%d" % i, label)]
    return metric(0, y, 24, 3, title, m, view="singleValue", setPeriodToTimeRange=True, sparkline=False)


def volume(labels, y, title):
    m = []
    for i, (ns, name, label) in enumerate(labels):
        m += [hidden(s(ns, name, ANY), "t%d" % i), shown("SUM(t%d)" % i, "n%d" % i, label)]
    return metric(0, y, 24, 3, title, m, view="singleValue", setPeriodToTimeRange=True, sparkline=False)


def share_of_traffic(labels, x, y, title):
    m = [hidden("SEARCH('${T} %s', 'Sum')" % ANY, "r"), hidden("SUM(r)", "total")]
    for i, (ns, name, label) in enumerate(labels):
        m += [hidden(s(ns, name, ANY), "t%d" % i), shown("100*SUM(t%d)/total" % i, "p%d" % i, label)]
    return metric(x, y, 12, 6, title, m, stacked=False, yAxis={"left": {"min": 0, "label": "%", "showUnits": False}})


def allowed_trend(labels, x, y, title):
    m = []
    for i, (ns, name, label) in enumerate(labels):
        m += [hidden(s(ns, name, ALLOW), "a%d" % i), shown("SUM(a%d)" % i, "s%d" % i, label)]
    return metric(x, y, 12, 6, title, m, stacked=False, yAxis={"left": {"min": 0, "showUnits": False}})


def table(x, y, w, h, title, expr, label):
    return metric(x, y, w, h, title, [shown(expr, "q", label)], view="table", setPeriodToTimeRange=True,
                  table={"summaryColumns": ["SUM"], "showTimeSeriesData": False})


NS4 = 'LabelNamespace=("%s" OR "%s" OR "%s" OR "%s")' % (CAT, PROV, AIL, ANON)
ACL_LABEL = "${!PROP('Dim.WebACL')} / ${!PROP('Dim.LabelName')}"
GUIDE = """## Reading it
- **Share allowed** is the posture number: of the requests that carried a label, how many reached your origin. Blocked, challenged and CAPTCHA count as stopped.
- **IP reputation or Reconnaissance allowed above 0%**: these rules block by default, so the rule group is in Count or the rule is overridden. **DDoS list** is Count by default: 100% allowed is normal unless you override it.
- **Residential or datacenter proxy, VPN, darknet allowed**: normal for content sites, risky on login, sign-up, checkout and APIs. Act on the labels with a rule (label match + path scope-down, action Challenge or CAPTCHA) or use ATP/ACFP for login and sign-up.
- **Hosting provider allowed**: real users rarely come from hosting networks. Consider Challenge on browser paths; allow known partners first. This list excludes AWS IP addresses; the Bot Control cloud networks table covers AWS.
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
    w.append(share_allowed(CATS + LISTS, y, "Share allowed (reached origin), % of labeled requests, selected range"))
    w.append(volume(CATS + LISTS, y + 3, "Labeled requests, all actions, selected range"))
    y += 6
    w.append(share_of_traffic(CATS, 0, y, "IP category labels: share of all requests (% per day)"))
    w.append(share_of_traffic(LISTS, 12, y, "AWS IP lists: share of all requests (% per day)"))
    y += 6
    w.append(allowed_trend(CATS, 0, y, "IP category labels: allowed requests per day"))
    w.append(allowed_trend(LISTS, 12, y, "AWS IP lists: allowed requests per day"))
    y += 6
    w.append(table(0, y, 12, 9, "Allowed (reached origin) by web ACL and label, incl. proxy/VPN providers",
                   "SEARCH('${L} %s %s', 'Sum')" % (NS4, ALLOW), ACL_LABEL))
    w.append(table(12, y, 12, 9, "Stopped (blocked, challenged, CAPTCHA) by web ACL and label",
                   "SEARCH('${L} %s %s', 'Sum')" % (NS4, STOP), ACL_LABEL + " / ${!PROP('MetricName')}"))
    y += 9
    w.append(table(0, y, 12, 8, "Cloud networks seen by Bot Control, by web ACL and action",
                   "SEARCH('${L} LabelNamespace=\"%s\" %s', 'Sum')" % (CSP, ANY), ACL_LABEL + " / ${!PROP('MetricName')}"))
    w.append({"type": "text", "x": 12, "y": y, "width": 12, "height": 8, "properties": {"markdown": GUIDE}})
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
    ('LabelNamespace=\\"%s\\"' % ANON, "${NA}"), (json.dumps(ALLOW)[1:-1], "${MA}"), (json.dumps(ANY)[1:-1], "${MX}")]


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
