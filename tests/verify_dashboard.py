#!/usr/bin/env python3
"""Verify a deployed AWS WAF IP intelligence dashboard against independent sources.

Run it against the stack you deployed. It only reads (CloudFormation, CloudWatch, AWS WAF, CloudFront, and
optionally Lambda and CloudWatch Logs Insights) and changes nothing.

Checks
  1. Web ACL filter   Every WebAclMetricNames entry is a web ACL CloudWatch metric name (not just a web ACL name).
  2. Metrics exist    Each covered web ACL has request totals and label metrics in the schema the dashboard reads.
  3. Dashboard values Every metric widget is evaluated the way the console does (GetMetricData on the dashboard's
                      own expressions) and compared with values computed from explicitly listed metrics (ListMetrics
                      + MetricStat, no SEARCH, no metric math).
  4. Per-resource     Label metrics per web ACL are compared with AWS WAF's per-resource copy of the same metrics.
  5. Logs (--logs)    Label counts per action from the WAF logs are compared with the label metrics.
  6. Coverage widget  The custom widget function runs and returns one row per covered web ACL, without errors.

Usage
  python3 tests/verify_dashboard.py --stack-name waf-ip-intelligence --region us-east-1 [--profile P]
         [--days 14] [--logs] [--redact]

Exit code 0 when no check fails. Use --redact to replace web ACL names before sharing the output.
"""
import argparse, collections, datetime as dt, json, re, sys, time

import boto3

LABEL_SCHEMA = {"CLOUDFRONT": ("LabelName", "LabelNamespace", "WebACL"),
                "REGIONAL": ("LabelName", "LabelNamespace", "Region", "WebACL")}
TOTAL_SCHEMA = {"CLOUDFRONT": ("Rule", "WebACL"), "REGIONAL": ("Region", "Rule", "WebACL")}
CHARTED = ("awswaf:clientip:network:category", "awswaf:clientip:network:provider",
           "awswaf:managed:aws:amazon-ip-list", "awswaf:managed:aws:anonymous-ip-list",
           "awswaf:managed:aws:bot-control:signal:cloud_service_provider")
ACTIONS = {"AllowedRequests": "ALLOW", "BlockedRequests": "BLOCK", "ChallengeRequests": "CHALLENGE",
           "CaptchaRequests": "CAPTCHA"}
REGIONAL_TYPES = ("APPLICATION_LOAD_BALANCER", "API_GATEWAY", "APPSYNC", "COGNITO_USER_POOL",
                  "APP_RUNNER_SERVICE", "VERIFIED_ACCESS_INSTANCE", "AMPLIFY")


class Report:
    def __init__(self, redact):
        self.redact, self.names, self.fails, self.warns = redact, {}, 0, 0

    def n(self, acl):
        if not self.redact:
            return acl
        return self.names.setdefault(acl, "acl-%d" % (len(self.names) + 1))

    def section(self, title):
        print("\n== " + title)

    def ok(self, msg):
        print("  PASS  " + msg)

    def warn(self, msg):
        self.warns += 1
        print("  WARN  " + msg)

    def fail(self, msg):
        self.fails += 1
        print("  FAIL  " + msg)

    def info(self, msg):
        print("        " + msg)


def get_metric_values(cw, queries, start, end):
    """GetMetricData in batches; returns {id: {timestamp: value}} and messages."""
    out, msgs = {}, []
    for i in range(0, len(queries), 400):
        kw = {"MetricDataQueries": queries[i:i + 400], "StartTime": start, "EndTime": end}
        while True:
            r = cw.get_metric_data(**kw)
            for x in r["MetricDataResults"]:
                d = out.setdefault(x["Id"], {})
                for t, v in zip(x["Timestamps"], x["Values"]):
                    d[t] = d.get(t, 0) + v
                if x.get("Messages"):
                    msgs += [(x["Id"], m["Value"]) for m in x["Messages"]]
            msgs += [(None, m["Value"]) for m in r.get("Messages", [])]
            if not r.get("NextToken"):
                break
            kw["NextToken"] = r["NextToken"]
    return out, msgs


# --- SEARCH emulation: exact schema, exact quoted terms, as used by the template -----------------------------

TERM = re.compile(r'(NOT )?(\w+)=(?:"([^"]*)"|\(([^)]*)\))')


def parse_search(expr):
    m = re.match(r"SEARCH\('\{([^}]*)\}(.*)',\s*'(\w+)'\)$", expr.strip())
    if not m:
        return None
    parts = [p.strip() for p in m.group(1).split(",")]
    terms = {}
    for neg, k, single, multi in TERM.findall(m.group(2)):  # NOT k=... is stored as "NOT k"
        terms[neg + k] = {single} if single else set(re.findall(r'"([^"]*)"', multi))
    return parts[0], tuple(sorted(parts[1:])), terms, m.group(3)


def resolve(inventory, namespace, schema, terms):
    hits = []
    for name, dims in inventory:
        if tuple(sorted(dims)) != schema:
            continue
        if "MetricName" in terms and name not in terms["MetricName"]:
            continue
        if all((dims.get(k[4:]) not in v) if k.startswith("NOT ") else (dims.get(k) in v)
               for k, v in terms.items() if k != "MetricName"):
            hits.append((name, dims))
    return hits


class Series(dict):
    """Timestamp -> value."""


def sum_series(series_list):
    out = Series()
    for x in series_list:
        for t, v in x.items():
            out[t] = out.get(t, 0) + v
    return out


def apply(x, op, y):
    f = {"*": lambda a, b: a * b, "/": lambda a, b: a / b if b else None,
         "+": lambda a, b: a + b, "-": lambda a, b: a - b}[op]
    if isinstance(x, Series) and isinstance(y, Series):
        r = {t: f(v, y[t]) for t, v in x.items() if t in y}
    elif isinstance(x, Series):
        r = {t: f(v, y) for t, v in x.items()}
    elif isinstance(y, Series):
        r = {t: f(x, v) for t, v in y.items()}
    else:
        return f(x, y)
    return Series({t: v for t, v in r.items() if v is not None})


def evaluate(expr, arrays, scalars):
    """Evaluates the metric math the template uses: numbers, ids, SUM(id), * / + - (left to right)."""
    value, op = None, None
    for tok in re.findall(r"SUM\(\w+\)|\d+(?:\.\d+)?|\w+|[*/+-]", expr):
        if tok in "*/+-":
            op = tok
            continue
        if tok.startswith("SUM("):
            v = sum_series(arrays.get(tok[4:-1], [scalars.get(tok[4:-1], Series())]))
        elif re.fullmatch(r"\d+(?:\.\d+)?", tok):
            v = float(tok)
        else:
            v = scalars[tok]
        value = v if value is None else apply(value, op, v)
    return value


def expected_widget(widget, inventory, cw, start, end, period):
    """Evaluates a widget from explicitly listed metrics (ListMetrics + MetricStat). Returns {label: Series}."""
    arrays, queries, keys = {}, [], {}
    for m in widget["metrics"]:
        e = m[0]
        p = parse_search(e["expression"])
        if not p:
            continue
        ns, schema, terms, stat = p
        ids = []
        for name, dims in resolve(inventory, ns, schema, terms):
            qid = "m%d" % len(queries)
            queries.append({"Id": qid, "MetricStat": {"Metric": {"Namespace": ns, "MetricName": name,
                            "Dimensions": [{"Name": k, "Value": v} for k, v in dims.items()]},
                            "Period": period, "Stat": stat}, "ReturnData": True})
            ids.append(qid)
            keys[qid] = (name, dims)
        arrays[e["id"]] = ids
    vals, _ = get_metric_values(cw, queries, start, end) if queries else ({}, [])
    series = {k: [Series(vals.get(q, {})) for q in ids] for k, ids in arrays.items()}
    scalars, results = {}, {}
    for m in widget["metrics"]:
        e = m[0]
        if e["id"] in arrays:
            if e.get("visible", True):  # a visible SEARCH (tables): one row per matching metric
                for q in arrays[e["id"]]:
                    name, dims = keys[q]
                    label = (e.get("label", "").replace("${PROP('Dim.WebACL')}", dims.get("WebACL", ""))
                             .replace("${PROP('Dim.LabelName')}", dims.get("LabelName", ""))
                             .replace("${PROP('MetricName')}", name))
                    results[label] = Series(vals.get(q, {}))
            continue
        val = evaluate(e["expression"], series, scalars)
        scalars[e["id"]] = val if isinstance(val, Series) else Series()
        if e.get("visible", True):
            results[e.get("label", e["id"])] = scalars[e["id"]]
    return results


def actual_widget(widget, cw, start, end, period):
    queries = []
    for m in widget["metrics"]:
        e = dict(m[0])
        q = {"Id": e["id"], "Expression": e["expression"], "ReturnData": e.get("visible", True), "Period": period}
        if "label" in e:
            q["Label"] = e["label"].replace("${!", "${")
        queries.append(q)
    out, msgs = {}, []
    kw = {"MetricDataQueries": queries, "StartTime": start, "EndTime": end}
    while True:
        r = cw.get_metric_data(**kw)
        for x in r["MetricDataResults"]:
            s = out.setdefault(x["Label"], Series())
            for t, v in zip(x["Timestamps"], x["Values"]):
                s[t] = s.get(t, 0) + v
            msgs += [m["Value"] for m in x.get("Messages", [])]
        msgs += [m["Value"] for m in r.get("Messages", [])]
        if not r.get("NextToken"):
            break
        kw["NextToken"] = r["NextToken"]
    return out, msgs


def close(a, b):
    return abs(a - b) <= max(0.01, 0.005 * max(abs(a), abs(b)))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stack-name", required=True)
    ap.add_argument("--region", help="stack Region (default: profile Region)")
    ap.add_argument("--profile")
    ap.add_argument("--days", type=int, default=14)
    ap.add_argument("--logs", action="store_true", help="also compare with WAF logs (Logs Insights, billed per GB)")
    ap.add_argument("--redact", action="store_true", help="replace web ACL names in the output")
    a = ap.parse_args()
    rep = Report(a.redact)
    s = boto3.Session(profile_name=a.profile, region_name=a.region)
    stack_region = s.region_name

    st = s.client("cloudformation").describe_stacks(StackName=a.stack_name)["Stacks"][0]
    params = {p["ParameterKey"]: p.get("ParameterValue", "") for p in st.get("Parameters", [])}
    outputs = {o["OutputKey"]: o["OutputValue"] for o in st.get("Outputs", [])}
    scope = params.get("Scope", "CLOUDFRONT")
    mregion = "us-east-1" if scope == "CLOUDFRONT" else stack_region
    flt = [x for x in params.get("WebAclMetricNames", "").split(",") if x]
    cw, waf = s.client("cloudwatch", region_name=mregion), s.client("wafv2", region_name=mregion)
    now = dt.datetime.now(dt.timezone.utc)
    # End at the next full hour, like the console's "now", so the latest traffic is included.
    end = now.replace(minute=0, second=0, microsecond=0) + dt.timedelta(hours=1)
    start = end - dt.timedelta(days=a.days)
    print("Stack %s (%s), status %s, scope %s, metrics Region %s, window %s to %s UTC"
          % (a.stack_name, stack_region, st["StackStatus"], scope, mregion, start.strftime("%Y-%m-%d %H:%M"),
             end.strftime("%Y-%m-%d %H:%M")))

    # 1. Web ACL inventory and filter -------------------------------------------------------------------------
    rep.section("1. Web ACL filter")
    acls, marker = [], None
    while True:
        kw = {"Scope": scope, "Limit": 100, **({"NextMarker": marker} if marker else {})}
        page = waf.list_web_acls(**kw)
        for x in page.get("WebACLs", []):
            w = waf.get_web_acl(Name=x["Name"], Scope=scope, Id=x["Id"])["WebACL"]
            acls.append({"name": w["Name"], "arn": w["ARN"], "metric": w["VisibilityConfig"]["MetricName"],
                         "cw": w["VisibilityConfig"]["CloudWatchMetricsEnabled"]})
        marker = page.get("NextMarker")
        if not marker or not page.get("WebACLs"):
            break
    by_metric = {x["metric"]: x for x in acls}
    if flt:
        for f in flt:
            if f in by_metric:
                rep.ok("filter entry %s matches web ACL metric name" % rep.n(f))
            else:
                byname = [x for x in acls if x["name"] == f]
                if byname:
                    rep.fail("filter entry %s is a web ACL name; its CloudWatch metric name is %s. Use the metric "
                             "name in WebAclMetricNames." % (rep.n(f), byname[0]["metric"]))
                else:
                    rep.fail("filter entry %s matches no %s web ACL in %s" % (rep.n(f), scope, mregion))
        covered = [by_metric[f] for f in flt if f in by_metric]
    else:
        covered = acls
        rep.ok("no filter: %d %s web ACLs in %s are covered" % (len(acls), scope, mregion))
    for x in covered:
        if not x["cw"]:
            rep.fail("%s has CloudWatch metrics disabled on the web ACL (VisibilityConfig); it publishes no metrics"
                     % rep.n(x["name"]))

    # 2. Metric inventory --------------------------------------------------------------------------------------
    rep.section("2. Metrics exist in the schema the dashboard reads")
    inventory = []
    for page in cw.get_paginator("list_metrics").paginate(Namespace="AWS/WAFV2"):
        for m in page["Metrics"]:
            dims = {d["Name"]: d["Value"] for d in m["Dimensions"]}
            if scope == "REGIONAL" and dims.get("Region", stack_region) != stack_region:
                continue
            inventory.append((m["MetricName"], dims))
    lschema, tschema = tuple(sorted(LABEL_SCHEMA[scope])), tuple(sorted(TOTAL_SCHEMA[scope]))
    sets = collections.Counter(tuple(sorted(d)) for n, d in inventory if "LabelNamespace" in d)
    rep.info("label metric dimension sets in this account/Region: "
             + "; ".join("%s (%d)" % (",".join(k), v) for k, v in sets.most_common()) if sets else "none")
    if inventory and lschema not in sets:
        rep.fail("no label metrics use the dashboard schema {%s}" % ",".join(lschema))
    for x in covered:
        m = x["metric"]
        totals = [n for n, d in inventory if tuple(sorted(d)) == tschema and d.get("WebACL") == m and d.get("Rule") == "ALL"]
        labels = collections.Counter(d["LabelNamespace"] for n, d in inventory
                                     if tuple(sorted(d)) == lschema and d.get("WebACL") == m and d["LabelNamespace"] in CHARTED)
        other = collections.Counter(tuple(sorted(d)) for n, d in inventory
                                    if d.get("WebACL") == m and "LabelNamespace" in d and tuple(sorted(d)) != lschema)
        line = "%s: totals %s; charted label namespaces %s" % (
            rep.n(x["name"]), ",".join(sorted(totals)) or "none",
            ", ".join("%s(%d)" % (k.split(":")[-1], v) for k, v in sorted(labels.items())) or "none")
        if not totals:
            rep.warn(line + " -> no request totals in the last 2 weeks (no traffic, or metrics disabled)")
        elif not labels:
            rep.warn(line + " -> traffic but no charted labels (expected if no labeled traffic arrived)")
        else:
            rep.ok(line)
        for k, v in other.items():
            if "Resource" not in k and "Context" not in k:
                rep.warn("%s also has label metrics with dimensions {%s} (%d), which the dashboard doesn't read"
                         % (rep.n(x["name"]), ",".join(k), v))

    # 3. Dashboard values vs explicit metrics ---------------------------------------------------------------------
    rep.section("3. Dashboard values vs explicitly listed metrics")
    dname = params.get("DashboardName", "")
    body = json.loads(cw.get_dashboard(DashboardName=dname)["DashboardBody"])
    if body.get("start") is None:
        rep.warn("dashboard has no default time range (opens on 3 hours)")
    for w in body["widgets"]:
        if w["type"] != "metric":
            continue
        p = w["properties"]
        if p.get("region") != mregion:
            rep.fail("widget '%s' reads Region %s, metrics are in %s" % (p["title"], p.get("region"), mregion))
            continue
        period = int((end - start).total_seconds()) if p.get("setPeriodToTimeRange") else p.get("period", 300)
        exp = expected_widget(p, inventory, cw, start, end, period)
        act, msgs = actual_widget(p, cw, start, end, period)
        bad, nonzero = [], 0
        for label in sorted(set(exp) | set(act)):
            e, g = exp.get(label, Series()), act.get(label, Series())
            for t in sorted(set(e) | set(g)):
                ev, gv = e.get(t), g.get(t)
                if ev is None and gv in (None, 0) or gv is None and ev == 0:
                    continue
                if ev is None or gv is None or not close(ev, gv):
                    bad.append("%s @%s expected %s, dashboard %s" % (label, t.strftime("%m-%d"), ev, gv))
                elif gv:
                    nonzero += 1
        title = p["title"]
        if msgs:
            rep.warn("'%s': CloudWatch messages: %s" % (title, "; ".join(sorted(set(msgs)))[:300]))
        if bad:
            rep.fail("'%s': %d mismatches, e.g. %s" % (title, len(bad), "; ".join(bad[:3])))
        elif nonzero:
            rep.ok("'%s': matches (%d nonzero values)" % (title, nonzero))
        else:
            rep.warn("'%s': matches, but all values are empty or zero" % title)

    # 3b. Request totals used as the denominator of the share-of-traffic graphs.
    texprs = sorted({m[0]["expression"] for w in body["widgets"] if w["type"] == "metric"
                     for m in w["properties"]["metrics"] if 'Rule=\\"ALL\\"' in m[0]["expression"]
                     or 'Rule="ALL"' in m[0]["expression"]})
    for texpr in texprs:
        fake = {"metrics": [[{"expression": texpr, "id": "r", "visible": False}],
                            [{"expression": "SUM(r)", "id": "total", "label": "total"}]]}
        e = expected_widget(fake, inventory, cw, start, end, int((end - start).total_seconds()))
        g, _ = actual_widget(fake, cw, start, end, int((end - start).total_seconds()))
        ev, gv = sum(e.get("total", {}).values()), sum(g.get("total", {}).values())
        if not close(ev, gv):
            rep.fail("request totals: expected %d, dashboard expression returns %d" % (ev, gv))
        elif gv:
            rep.ok("request totals (denominator of the share graphs): %d requests, matches" % gv)
        else:
            rep.warn("request totals are empty: the share-of-traffic graphs can't show anything")

    # 4. Per-resource copy ----------------------------------------------------------------------------------------
    rep.section("4. Per-web-ACL label metrics vs AWS WAF's per-resource copy")
    res_to_acl = {}
    if scope == "CLOUDFRONT":
        cf = s.client("cloudfront")
        for page in cf.get_paginator("list_distributions").paginate():
            for d in page.get("DistributionList", {}).get("Items", []):
                acl = next((x for x in acls if x["arn"] == d.get("WebACLId")), None)
                if acl:
                    res_to_acl[d["ARN"]] = acl["metric"]
    else:
        for x in covered:
            for rt in REGIONAL_TYPES:
                try:
                    for r in waf.list_resources_for_web_acl(WebACLArn=x["arn"], ResourceType=rt)["ResourceArns"]:
                        res_to_acl[r] = x["metric"]
                except Exception:
                    pass
    cov_metrics = {x["metric"] for x in covered}
    pairs = collections.defaultdict(lambda: [[], []])  # (acl, ns, name, metric) -> [webacl metrics, resource metrics]
    for n, d in inventory:
        if n not in ACTIONS or d.get("LabelNamespace") not in CHARTED:
            continue
        k = tuple(sorted(d))
        if k == lschema and d["WebACL"] in cov_metrics:
            pairs[(d["WebACL"], d["LabelNamespace"], d["LabelName"], n)][0].append(d)
        elif set(k) == {"LabelName", "LabelNamespace", "Resource", "ResourceType"} and res_to_acl.get(d["Resource"]) in cov_metrics:
            pairs[(res_to_acl[d["Resource"]], d["LabelNamespace"], d["LabelName"], n)][1].append(d)
    queries, idx = [], {}
    for key, (wl, rl) in pairs.items():
        if not rl:
            continue
        for side, lst in ((0, wl), (1, rl)):
            for d in lst:
                qid = "q%d" % len(queries)
                queries.append({"Id": qid, "MetricStat": {"Metric": {"Namespace": "AWS/WAFV2", "MetricName": key[3],
                                "Dimensions": [{"Name": k, "Value": v} for k, v in d.items()]},
                                "Period": int((end - start).total_seconds()), "Stat": "Sum"}})
                idx[qid] = (key, side)
    vals, _ = get_metric_values(cw, queries, start, end) if queries else ({}, [])
    sums = collections.defaultdict(lambda: [0.0, 0.0])
    for qid, (key, side) in idx.items():
        sums[key][side] += sum(vals.get(qid, {}).values())
    only_acl = sorted({k[1] for k, (wl, rl) in pairs.items() if wl and not rl})
    diffs = [(k, v) for k, v in sums.items() if not close(v[0], v[1])]
    if not sums:
        rep.warn("no per-resource label metrics to compare (no resources mapped, or no labeled traffic)")
    elif diffs:
        for k, v in diffs[:10]:
            rep.warn("%s %s:%s %s per web ACL %d, per resource %d (resources can move between web ACLs)"
                     % (rep.n(k[0]), k[1].split(":")[-1], k[2], k[3], v[0], v[1]))
    else:
        rep.ok("%d label/action pairs agree between the per-web-ACL and per-resource copies" % len(sums))
    if only_acl:
        rep.info("published only per web ACL (no per-resource copy): " + ", ".join(only_acl))

    # 5. Logs -----------------------------------------------------------------------------------------------------
    if a.logs:
        rep.section("5. Label metrics vs WAF logs")
        logs = s.client("logs", region_name=mregion)
        for x in covered:
          try:
            try:
                cfg = waf.get_logging_configuration(ResourceArn=x["arn"])["LoggingConfiguration"]
            except waf.exceptions.WAFNonexistentItemException:
                rep.info("%s: logging off, skipped" % rep.n(x["name"]))
                continue
            dest = cfg["LogDestinationConfigs"][0]
            if ":log-group:" not in dest:
                rep.info("%s: logs go to %s, not CloudWatch Logs, skipped" % (rep.n(x["name"]), dest.split(":")[2]))
                continue
            if cfg.get("LoggingFilter"):
                rep.warn("%s: logging filter configured; logs may not contain every request" % rep.n(x["name"]))
            lg = dest.split("log-group:", 1)[1].split(":")[0]
            created = dt.datetime.fromtimestamp(logs.describe_log_groups(logGroupNamePrefix=lg)["logGroups"][0]
                                                ["creationTime"] / 1000, dt.timezone.utc)
            # Leave 10 minutes for log delivery. Short windows use 1-minute buckets so both sides cover the same span.
            lend = (now - dt.timedelta(minutes=10)).replace(second=0, microsecond=0)
            lstart = max(lend - dt.timedelta(days=min(a.days, 7)), created + dt.timedelta(minutes=1))
            if lend - lstart <= dt.timedelta(days=2):
                lstart, lperiod = lstart.replace(second=0, microsecond=0), 60
            else:
                lend, lstart, lperiod = (lend.replace(minute=0), lstart.replace(minute=0) + dt.timedelta(hours=1), 3600)
            if lend <= lstart:
                rep.info("%s: log group too new to compare, skipped" % rep.n(x["name"]))
                continue
            names = sorted({(d["LabelNamespace"], d["LabelName"]) for n, d in inventory if tuple(sorted(d)) == lschema
                            and d["WebACL"] == x["metric"] and d["LabelNamespace"] in CHARTED})
            if not names:
                continue
            fields = ", ".join("sum(strcontains(@message, '\"name\":\"%s:%s\"')) as c%d" % (ns, nm, i)
                               for i, (ns, nm) in enumerate(names))
            q = logs.start_query(logGroupName=lg, startTime=int(lstart.timestamp()), endTime=int(lend.timestamp()),
                                 queryString="stats %s by action" % fields)["queryId"]
            for _ in range(120):
                r = logs.get_query_results(queryId=q)
                if r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"):
                    break
                time.sleep(2)
            if r["status"] != "Complete":
                rep.warn("%s: Logs Insights query %s" % (rep.n(x["name"]), r["status"]))
                continue
            from_logs = collections.Counter()
            for row in r["results"]:
                f = {c["field"]: c["value"] for c in row}
                for i, key in enumerate(names):
                    from_logs[(key, f.get("action"))] += float(f.get("c%d" % i, 0) or 0)
            queries, idx = [], {}
            for key in names:
                for metric, action in ACTIONS.items():
                    for n, d in inventory:
                        if n == metric and tuple(sorted(d)) == lschema and d["WebACL"] == x["metric"] \
                                and (d["LabelNamespace"], d["LabelName"]) == key:
                            qid = "l%d" % len(queries)
                            queries.append({"Id": qid, "MetricStat": {"Metric": {"Namespace": "AWS/WAFV2",
                                            "MetricName": n, "Dimensions": [{"Name": k, "Value": v} for k, v in d.items()]},
                                            "Period": lperiod, "Stat": "Sum"}})
                            idx[qid] = (key, action)
            vals, _ = get_metric_values(cw, queries, lstart, lend) if queries else ({}, [])
            from_metrics = collections.Counter()
            for qid, k in idx.items():
                from_metrics[k] += sum(vals.get(qid, {}).values())
            off = []
            for k in set(from_logs) | set(from_metrics):
                lv, mv = from_logs.get(k, 0), from_metrics.get(k, 0)
                if abs(lv - mv) > max(3, 0.03 * max(lv, mv)):
                    off.append("%s %s: logs %d, metrics %d" % (k[0][1], k[1], lv, mv))
            if off:
                rep.warn("%s: %d label/action counts differ by more than 3%%: %s" % (rep.n(x["name"]), len(off), "; ".join(off[:5])))
            else:
                rep.ok("%s: %d label/action counts match the logs (%s)" % (
                    rep.n(x["name"]), sum(1 for k in from_metrics if from_metrics[k]), lg if not a.redact else "log group"))
          except Exception as e:  # one web ACL's log check must not stop the run
            rep.warn("%s: log comparison failed: %s" % (rep.n(x["name"]), str(e)[:200]))

    # 6. Coverage widget ------------------------------------------------------------------------------------------
    rep.section("6. Coverage widget")
    fn = outputs.get("CoverageFunctionArn")
    if not fn:
        rep.info("coverage widget not deployed (IncludeConfigCoverage=false)")
    else:
        r = s.client("lambda", region_name=stack_region).invoke(FunctionName=fn, Payload=json.dumps({"widgetContext": {}}))
        payload = json.loads(r["Payload"].read() or "null")
        if r.get("FunctionError"):
            rep.fail("function error: %s" % str(payload)[:300])
        else:
            rows = re.findall(r"<tr><td>", payload or "")
            errors = re.findall(r"error: ([^<]*)", payload or "")
            if errors:
                rep.fail("%d web ACLs returned errors, e.g. %s" % (len(errors), errors[0][:200]))
            if len(rows) != len(covered):
                rep.fail("table has %d rows, expected %d covered web ACLs" % (len(rows), len(covered)))
            elif not errors:
                rep.ok("table has one row per covered web ACL (%d)" % len(rows))

    print("\nResult: %d failed, %d warnings" % (rep.fails, rep.warns))
    sys.exit(1 if rep.fails else 0)


if __name__ == "__main__":
    main()
