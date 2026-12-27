"""CloudWatch custom widget: read-only IP-source protection coverage of each web ACL."""
import html, os, re
import boto3

SCOPE = os.environ["SCOPE"]
ACLS = [a for a in os.environ.get("ACLS", "").split(",") if a]
W = boto3.client("wafv2", region_name="us-east-1" if SCOPE == "CLOUDFRONT" else None)
GROUPS = [("AWSManagedRulesAmazonIpReputationList", "IP reputation list"),
          ("AWSManagedRulesAnonymousIpList", "Anonymous IP list"),
          ("AWSManagedRulesBotControlRuleSet", "Bot Control")]
PREFIXES = ("awswaf:clientip:network:", "awswaf:managed:aws:amazon-ip-list:",
            "awswaf:managed:aws:anonymous-ip-list:",
            "awswaf:managed:aws:bot-control:signal:cloud_service_provider")
E = html.escape


def soft(s):
    """Escaped name with line-break hints after : and _ and between camelCase words, for narrow columns."""
    return re.sub(r"([a-z])([A-Z])", r"\1<wbr>\2", E(s)).replace(":", ":<wbr>").replace("_", "_<wbr>")


def walk(st, out, neg=False):
    """Collect (kind, value, negated) for label matches and managed rule groups in a statement tree."""
    for k, v in (st or {}).items():
        if k == "LabelMatchStatement":
            out.append(("label", v.get("Key", ""), neg))
        elif k == "NotStatement":
            walk(v.get("Statement"), out, not neg)
        elif k in ("AndStatement", "OrStatement"):
            for s in v.get("Statements", []):
                walk(s, out, neg)
        elif k == "RateBasedStatement":
            walk(v.get("ScopeDownStatement"), out, neg)
        elif k == "ManagedRuleGroupStatement":
            out.append(("group", v, neg))


def rule_action(r):
    if r.get("Action"):
        return next(iter(r["Action"]))
    return "Count" if "Count" in r.get("OverrideAction", {}) else "rule actions"


def group_cell(found):
    if not found:
        return '<span style="color:#d13212">not in web ACL</span>'
    parts = []
    for r, g in found:
        if "Count" in r.get("OverrideAction", {}):
            s = '<span style="color:#d13212">Count only (labels, no action)</span>'
        else:
            s = '<span style="color:#1d8102">active</span>'
        over = ["%s&rarr;<wbr>%s" % (soft(o["Name"]), E(next(iter(o["ActionToUse"]))))
                for o in g.get("RuleActionOverrides", [])]
        if over:
            s += "<br>overrides: " + ", ".join(over)
        if g.get("ScopeDownStatement"):
            s += "<br>scoped down"
        for c in g.get("ManagedRuleGroupConfigs", []):
            lvl = c.get("AWSManagedRulesBotControlRuleSet", {}).get("InspectionLevel")
            if lvl:
                s += "<br>level: " + E(lvl)
        parts.append(s + "<br><small>rule: " + soft(r["Name"]) + "</small>")
    return "<hr>".join(parts)


def logging_cell(arn):
    try:
        cfg = W.get_logging_configuration(ResourceArn=arn)["LoggingConfiguration"]
    except W.exceptions.WAFNonexistentItemException:
        return '<span style="color:#d13212">off</span>'
    dest = cfg["LogDestinationConfigs"][0]
    kind = {"logs": "CloudWatch Logs", "s3": "S3", "firehose": "Firehose"}.get(dest.split(":")[2], "?")
    name = dest.split("log-group:", 1)[1].split(":")[0] if ":log-group:" in dest else dest.split(":")[-1]
    return E(kind) + '<br><small style="overflow-wrap:anywhere">' + E(name) + "</small>"


def acl_row(acl):
    metric = acl["VisibilityConfig"]["MetricName"]
    if ACLS and metric not in ACLS:
        return None
    rules = list(acl.get("Rules", []))
    for key in ("PreProcessFirewallManagerRuleGroups", "PostProcessFirewallManagerRuleGroups"):
        for g in acl.get(key, []):
            rules.append({"Name": "FMS " + g["Name"], "OverrideAction": g.get("OverrideAction", {}),
                          "Statement": g.get("FirewallManagerStatement", {})})
    found = {name: [] for name, _ in GROUPS}
    label_rules = []
    for r in rules:
        items = []
        walk(r.get("Statement"), items)
        for kind, v, neg in items:
            if kind == "group" and v.get("VendorName") == "AWS" and v.get("Name") in found:
                found[v["Name"]].append((r, v))
        keys = sorted({("NOT " if neg else "") + v for kind, v, neg in items
                       if kind == "label" and v.startswith(PREFIXES)})
        if keys:
            label_rules.append("<b>%s</b> (%s): %s" % (E(r["Name"]), E(rule_action(r)), soft(", ".join(keys))))
    cells = [E(acl["Name"]) + ("" if metric == acl["Name"] else "<br><small>metric: " + E(metric) + "</small>"),
             E(next(iter(acl["DefaultAction"])))]
    cells += [group_cell(found[name]) for name, _ in GROUPS]
    cells.append("<br>".join(label_rules) or '<span style="color:#d13212">none</span>')
    cells.append(logging_cell(acl["ARN"]))
    # Rule-group and label-rule cells hold long names with no break points; let only those break anywhere,
    # so the table fits narrow widgets without splitting short words in the other columns.
    wrap = ['<td style="overflow-wrap:anywhere">' if 1 < i < len(cells) - 1 else "<td>" for i in range(len(cells))]
    return "<tr>" + "".join("%s%s</td>" % (t, c) for t, c in zip(wrap, cells)) + "</tr>"


def handler(event, context):
    if event.get("describe"):
        return "Shows which IP-source protections each AWS WAF web ACL has. Read-only."
    rows, marker, metrics = [], None, {}
    while True:
        kw = {"Scope": SCOPE, "Limit": 100}
        if marker:
            kw["NextMarker"] = marker
        page = W.list_web_acls(**kw)
        for s in page.get("WebACLs", []):
            try:
                acl = W.get_web_acl(Name=s["Name"], Scope=SCOPE, Id=s["Id"])["WebACL"]
                metrics[acl["VisibilityConfig"]["MetricName"]] = acl["Name"]
                row = acl_row(acl)
            except Exception as e:  # show the error in the table instead of failing the widget
                row = "<tr><td>%s</td><td colspan=6>error: %s</td></tr>" % (E(s["Name"]), E(str(e)))
            if row:
                rows.append(row)
        marker = page.get("NextMarker")
        if not marker or not page.get("WebACLs"):
            break
    # Filter entries that match no web ACL metric name make the whole dashboard silently empty: say so.
    warn = ""
    missing = [a for a in ACLS if a not in metrics]
    if missing:
        names = {v: k for k, v in metrics.items()}
        items = []
        for a in missing:
            if a in names:
                items.append("<b>%s</b> is a web ACL name; its CloudWatch metric name is <b>%s</b>" % (E(a), E(names[a])))
            else:
                items.append("<b>%s</b> matches no %s web ACL metric name" % (E(a), E(SCOPE)))
        warn = ('<p style="color:#d13212"><b>No data for: </b>%s. Update the stack parameter WebAclMetricNames '
                '(it takes metric names, not web ACL names); the other widgets read the same filter.</p>') % "; ".join(items)
    # The console styles headers nowrap; let them wrap so the table fits narrow widgets.
    head = "".join('<th style="white-space:normal">%s</th>' % h for h in
                   ["Web ACL", "Default action"] + [label for _, label in GROUPS] +
                   ["Rules acting on IP-source labels", "Logging"])
    if not rows:
        return warn + "<p>No web ACLs found for this scope and filter.</p>"
    return warn + ("<table style=\"width:100%%\"><tr>%s</tr>%s</table><p><small>Read from the AWS WAF configuration when the widget loads. "
            "Count only: the rule group adds labels but does not block. Rules acting on IP-source labels: custom rules "
            "with a label match on IP category/provider, IP reputation, anonymous IP or cloud provider labels "
            "(their action is shown). The automatic IP category labels do nothing unless such a rule exists."
            "</small></p>") % (head, "".join(rows))
