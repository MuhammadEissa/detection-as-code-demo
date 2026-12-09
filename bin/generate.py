"""Generate the deployable package from the detections, stories and deployments.

  python bin/generate.py                    write to package/
  python bin/generate.py --output build     write somewhere else

Writes, per detection, the converted KQL query and the Microsoft Sentinel rule
payload, plus two inventory files:
  coverage.md                    stories, ATT&CK coverage, schedule load, data sources
  attack_navigator_layer.json    open at https://mitre-attack.github.io/attack-navigator/

Needs no Azure access. bin/deploy.py sends the same payloads to Sentinel.
"""
import argparse
import collections
import json
import os
import pathlib
import sys

from sentinel import (MAX_ENABLED_RULES, PIPELINES, attack_fields, build_payload, deployment_files,
                      detection_stories, duration_minutes, load_yaml, rule_files, rule_settings,
                      story_files, technique_ids)


def inventory(rules, deployments):
    """Return (markdown report, ATT&CK Navigator layer)."""
    by_story = collections.defaultdict(list)
    by_tactic = collections.Counter()
    by_technique = collections.defaultdict(list)
    by_source = collections.Counter()
    by_schedule = collections.Counter()
    enabled = runs_per_day = 0

    for rule in rules:
        for story in detection_stories(rule):
            by_story[story].append(rule["title"])
        by_tactic.update(attack_fields(rule.get("tags"))[0])
        for technique in technique_ids(rule.get("tags")):
            by_technique[technique].append(rule["title"])
        logsource = rule.get("logsource", {})
        by_source[f"{logsource.get('product')} / {logsource.get('category')}"] += 1
        settings, source = rule_settings(rule, deployments)
        if settings["enabled"]:
            enabled += 1
            by_schedule[(settings["query_frequency"], settings["query_period"], source["query_frequency"])] += 1
            runs_per_day += 1440 // duration_minutes(settings["query_frequency"])

    lines = ["## Detection inventory", "",
             f"- Detections: {len(rules)} ({enabled} enabled, {len(rules) - enabled} disabled)",
             f"- Analytic stories: {len(story_files())}",
             f"- Enabled detections against the Sentinel workspace limit: {enabled} of {MAX_ENABLED_RULES}",
             f"- Scheduled query runs per day: {runs_per_day}",
             f"- ATT&CK techniques covered: {len(by_technique)}", "",
             "### Analytic stories", "", "| Story | Detections | Titles |", "|---|---|---|"]
    lines += [f"| {story} | {len(titles)} | {'; '.join(sorted(titles))} |" for story, titles in sorted(by_story.items())]
    lines += ["", "### Coverage by tactic", "", "| Tactic | Detections |", "|---|---|"]
    lines += [f"| {tactic} | {count} |" for tactic, count in sorted(by_tactic.items())]
    lines += ["", "### Coverage by technique", "", "| Technique | Detections | Titles |", "|---|---|---|"]
    lines += [f"| {technique} | {len(titles)} | {'; '.join(sorted(titles))} |"
              for technique, titles in sorted(by_technique.items())]
    lines += ["", "### Schedule load", "", "| Runs every | Looks back | Set by deployment | Enabled detections |", "|---|---|---|---|"]
    lines += [f"| {frequency} | {period} | {source} | {count} |"
              for (frequency, period, source), count in sorted(by_schedule.items(), key=lambda item: duration_minutes(item[0][0]))]
    lines += ["", "### Data source dependencies", "", "| Log source | Detections |", "|---|---|"]
    lines += [f"| {source} | {count} |" for source, count in sorted(by_source.items())]

    layer = {
        "name": "Detection coverage",
        "versions": {"layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Generated from the detections in this repository. Score is the number of detections per technique.",
        "techniques": [{"techniqueID": technique, "score": len(titles), "comment": "; ".join(sorted(titles))}
                       for technique, titles in sorted(by_technique.items())],
        "gradient": {"colors": ["#ffffff", "#35a899"], "minValue": 0,
                     "maxValue": max((len(titles) for titles in by_technique.values()), default=1)},
    }
    return "\n".join(lines) + "\n", layer


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="package", help="folder to write to (default: package)")
    parser.add_argument("--pipeline", choices=sorted(PIPELINES),
                        default=os.environ.get("SIGMA_PIPELINE") or "azure_monitor")
    parser.add_argument("--verbose", action="store_true", help="print each converted query")
    args = parser.parse_args()

    output = pathlib.Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    rows, failed = [], 0
    for path in rule_files():
        try:
            _, body = build_payload(path, args.pipeline)
        except Exception as exc:  # one bad detection must not hide the others
            print(f"CONVERT FAILED  {path}: {exc}")
            rows.append((str(path), "-", "-", "convert failed"))
            failed += 1
            continue
        props = body["properties"]
        (output / f"{path.stem}.json").write_text(json.dumps(body, indent=2), encoding="utf-8")
        (output / f"{path.stem}.kql").write_text(props["query"] + "\n", encoding="utf-8")
        print(f"BUILT  {props['displayName']}")
        if args.verbose:
            print(f"{props['query']}\n")
        rows.append((props["displayName"], props["severity"], props["queryFrequency"], "built"))

    deployments = [(path, load_yaml(path)) for path in deployment_files()]
    report, layer = inventory([load_yaml(path) for path in rule_files()], deployments)
    (output / "coverage.md").write_text(report, encoding="utf-8")
    (output / "attack_navigator_layer.json").write_text(json.dumps(layer, indent=2), encoding="utf-8")

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("### Generated Sentinel rules\n\n| Detection | Severity | Runs every | Result |\n|---|---|---|---|\n")
            for row in rows:
                fh.write("| " + " | ".join(row) + " |\n")
            fh.write("\n" + report + "\n")
    print(f"\n{len(rows) - failed} detection(s) generated into {output}/, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
