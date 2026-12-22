"""Email (SNS) the first time a new IP category, proxy/VPN provider or cloud provider label shows up."""
import os
import boto3

T, TOPIC, SCOPE, URL = os.environ["TABLE"], os.environ["TOPIC"], os.environ["SCOPE"], os.environ["DASHBOARD_URL"]
REGION = os.environ["AWS_REGION"]
# CloudFront web ACLs publish their metrics in us-east-1, wherever this function runs.
CW = boto3.client("cloudwatch", region_name="us-east-1" if SCOPE == "CLOUDFRONT" else REGION)
D, S = boto3.client("dynamodb"), boto3.client("sns")
ACLS = [a for a in os.environ.get("ACLS", "").split(",") if a]
KINDS = {"awswaf:clientip:network:category": "IP category",
         "awswaf:clientip:network:provider": "Proxy/VPN provider",
         "awswaf:managed:aws:bot-control:signal:cloud_service_provider": "Cloud provider (Bot Control)"}
DIMS = {"CLOUDFRONT": {"LabelNamespace", "LabelName", "WebACL"},
        "REGIONAL": {"LabelNamespace", "LabelName", "WebACL", "Region"}}[SCOPE]


def seen(ns, recent):
    """Label name -> web ACLs, from AWS/WAFV2 label metrics (last 3 hours, or last 2 weeks when seeding)."""
    kw = {"Namespace": "AWS/WAFV2",
          "Dimensions": [{"Name": "LabelNamespace", "Value": ns}, {"Name": "LabelName"}, {"Name": "WebACL"}]}
    if recent:
        kw["RecentlyActive"] = "PT3H"
    out = {}
    for page in CW.get_paginator("list_metrics").paginate(**kw):
        for m in page["Metrics"]:
            d = {x["Name"]: x["Value"] for x in m["Dimensions"]}
            if set(d) != DIMS or (SCOPE == "REGIONAL" and d["Region"] != REGION):
                continue
            if ACLS and d["WebACL"] not in ACLS:
                continue
            out.setdefault(d["LabelName"], set()).add(d["WebACL"])
    return out


def handler(event, context):
    seeded = "Item" in D.get_item(TableName=T, Key={"id": {"S": "meta:seeded"}}, ConsistentRead=True)
    new = []
    for ns, kind in KINDS.items():
        for name, acls in sorted(seen(ns, recent=seeded).items()):
            try:
                D.put_item(TableName=T, ConditionExpression="attribute_not_exists(id)",
                           Item={"id": {"S": ns + ":" + name}, "webAcls": {"S": ",".join(sorted(acls))}})
                new.append("%s: %s (web ACL: %s)" % (kind, name, ", ".join(sorted(acls))))
            except D.exceptions.ConditionalCheckFailedException:
                pass
    if not seeded:
        D.put_item(TableName=T, Item={"id": {"S": "meta:seeded"}})
    elif new:
        S.publish(TopicArn=TOPIC, Subject="AWS WAF: new IP source label seen",
                  Message="First time seen in the AWS WAF label metrics:\n" + "\n".join(new) + "\n\nDashboard: " + URL)
    return {"seeded": seeded, "new": new}
