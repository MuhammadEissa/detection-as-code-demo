"""Deploy every detection to Microsoft Sentinel as a Scheduled analytics rule.

Creates the rule if it does not exist and updates it if it does (the detection's
id is the Sentinel rule ID). Needs an Azure login and these environment
variables: AZURE_SUBSCRIPTION_ID, SENTINEL_RG, SENTINEL_WORKSPACE.

Run bin/generate.py first to inspect exactly what will be sent.
"""
import argparse
import os
import sys

from sentinel import PIPELINES, build_payload, rule_files

API_VERSION = "2025-09-01"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pipeline", choices=sorted(PIPELINES),
                        default=os.environ.get("SIGMA_PIPELINE") or "azure_monitor")
    args = parser.parse_args()

    import requests
    from azure.identity import DefaultAzureCredential

    base = (
        f"https://management.azure.com/subscriptions/{os.environ['AZURE_SUBSCRIPTION_ID']}"
        f"/resourceGroups/{os.environ['SENTINEL_RG']}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{os.environ['SENTINEL_WORKSPACE']}"
        f"/providers/Microsoft.SecurityInsights/alertRules"
    )
    token = DefaultAzureCredential().get_token("https://management.azure.com/.default").token
    headers = {"Authorization": f"Bearer {token}"}

    rows, failed = [], 0
    for path in rule_files():
        try:
            rule_id, body = build_payload(path, args.pipeline)
        except Exception as exc:  # one bad detection must not hide the others
            print(f"CONVERT FAILED  {path}: {exc}")
            rows.append((str(path), "-", "convert failed"))
            failed += 1
            continue
        props = body["properties"]
        resp = requests.put(f"{base}/{rule_id}", params={"api-version": API_VERSION},
                            headers=headers, json=body, timeout=60)
        if resp.ok:
            print(f"DEPLOYED  {props['displayName']}")
            rows.append((props["displayName"], props["severity"], "deployed"))
        else:
            print(f"DEPLOY FAILED  {path}: {resp.status_code} {resp.text}")
            rows.append((props["displayName"], props["severity"], f"failed ({resp.status_code})"))
            failed += 1

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("### Deployment to Microsoft Sentinel\n\n| Detection | Severity | Result |\n|---|---|---|\n")
            for row in rows:
                fh.write("| " + " | ".join(row) + " |\n")
            fh.write("\n")
    print(f"\n{len(rows) - failed} detection(s) deployed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
