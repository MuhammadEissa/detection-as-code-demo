"""Live check: run every converted query in the workspace over the past days.

Catches, before a rule is deployed, what the offline tests cannot:
  - a query the workspace rejects (KQL error, missing table or column), and
  - a rule that would flood the SOC queue (optional limit on hits per day).

Skipped unless SENTINEL_WORKSPACE_ID (the workspace GUID) is set. Needs an Azure
login that may query the workspace.

  VOLUME_LOOKBACK_DAYS   days of history to search (default 7)
  VOLUME_MAX_PER_DAY     fail a rule that averages more hits per day than this
                         (unset: report the numbers only)
"""
import os
import sys

from sentinel import PIPELINES, load_yaml, rule_files, to_kql

QUERY_API = "https://api.loganalytics.azure.com"


def main():
    workspace_id = os.environ.get("SENTINEL_WORKSPACE_ID")
    if not workspace_id:
        print("SENTINEL_WORKSPACE_ID is not set: skipping the live query and volume check")
        return 0
    days = int(os.environ.get("VOLUME_LOOKBACK_DAYS") or 7)
    limit = os.environ.get("VOLUME_MAX_PER_DAY")
    limit = float(limit) if limit else None
    pipeline = os.environ.get("SIGMA_PIPELINE") or "azure_monitor"
    if pipeline not in PIPELINES:
        print(f"SIGMA_PIPELINE must be one of {sorted(PIPELINES)}")
        return 1

    import requests
    from azure.identity import DefaultAzureCredential

    token = DefaultAzureCredential().get_token(f"{QUERY_API}/.default").token
    headers = {"Authorization": f"Bearer {token}"}
    rows, failed = [], 0
    for path in rule_files():
        title = load_yaml(path)["title"]
        try:
            query = to_kql(path, pipeline)
        except Exception as exc:
            print(f"CONVERT FAILED  {path}: {exc}")
            rows.append((title, "-", "-", "convert failed"))
            failed += 1
            continue
        resp = requests.post(f"{QUERY_API}/v1/workspaces/{workspace_id}/query", headers=headers,
                             json={"query": f"{query}\n| count", "timespan": f"P{days}D"}, timeout=180)
        if not resp.ok:
            print(f"QUERY FAILED  {path}: {resp.status_code} {resp.text}")
            rows.append((title, "-", "-", f"query failed ({resp.status_code})"))
            failed += 1
            continue
        hits = resp.json()["tables"][0]["rows"][0][0]
        per_day = hits / days
        too_noisy = limit is not None and per_day > limit
        result = f"over limit of {limit:g}/day" if too_noisy else "ok"
        print(f"{'NOISY' if too_noisy else 'OK   '}  {title}: {hits} hits in {days} days ({per_day:.1f}/day)")
        rows.append((title, hits, f"{per_day:.1f}", result))
        failed += too_noisy

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(f"### Alert volume over the past {days} days\n\n| Detection | Hits | Per day | Result |\n|---|---|---|---|\n")
            for row in rows:
                fh.write("| " + " | ".join(str(cell) for cell in row) + " |\n")
            fh.write("\n")
    print(f"\n{len(rows) - failed}/{len(rows)} detections passed the live check")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
