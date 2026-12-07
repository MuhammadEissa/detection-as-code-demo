"""Convert every Sigma rule and deploy it to Microsoft Sentinel as a Scheduled analytics rule.

  python scripts/deploy.py --dry-run     build payloads into build/, no Azure access needed
  python scripts/deploy.py               create or update the rules in the workspace
"""
import argparse
import json
import os
import pathlib
import sys

from sentinel import PIPELINES, build_payload, rule_files

API_VERSION = "2025-09-01"
BUILD_DIR = pathlib.Path("build")


def write_summary(results):
    """Add a readable table to the GitHub Actions run page."""
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary:
        return
    with open(summary, "a", encoding="utf-8") as fh:
        fh.write("### Detection rules\n\n| Rule | Severity | Tactics | Result |\n|---|---|---|---|\n")
        for title, severity, tactics, result in results:
            fh.write(f"| {title} | {severity} | {', '.join(tactics)} | {result} |\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pipeline", choices=sorted(PIPELINES),
                        default=os.environ.get("SIGMA_PIPELINE") or "azure_monitor")
    args = parser.parse_args()

    payloads, results, failed = [], [], 0
    for path in rule_files():
        try:
            rule_id, body = build_payload(path, args.pipeline)
            payloads.append((path, rule_id, body))
        except Exception as exc:  # one bad rule must not hide the others
            print(f"CONVERT FAILED  {path}: {exc}")
            results.append((str(path), "-", [], "convert failed"))
            failed += 1

    if args.dry_run:
        BUILD_DIR.mkdir(exist_ok=True)
        for path, rule_id, body in payloads:
            (BUILD_DIR / f"{path.stem}.json").write_text(json.dumps(body, indent=2), encoding="utf-8")
            (BUILD_DIR / f"{path.stem}.kql").write_text(body["properties"]["query"] + "\n", encoding="utf-8")
            props = body["properties"]
            print(f"BUILT  {props['displayName']}\n{props['query']}\n")
            results.append((props["displayName"], props["severity"], props["tactics"], "built"))
    else:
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
        for path, rule_id, body in payloads:
            props = body["properties"]
            resp = requests.put(f"{base}/{rule_id}", params={"api-version": API_VERSION},
                                headers=headers, json=body, timeout=60)
            if resp.ok:
                print(f"DEPLOYED  {props['displayName']}")
                results.append((props["displayName"], props["severity"], props["tactics"], "deployed"))
            else:
                print(f"DEPLOY FAILED  {path}: {resp.status_code} {resp.text}")
                results.append((props["displayName"], props["severity"], props["tactics"],
                                f"failed ({resp.status_code})"))
                failed += 1

    write_summary(results)
    print(f"{len(payloads) - (0 if args.dry_run else failed)} rule(s) processed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
