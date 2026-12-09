"""Build the detection inventory: ATT&CK coverage, schedule load and data sources.

Writes build/coverage.md and build/attack_navigator_layer.json (open the layer at
https://mitre-attack.github.io/attack-navigator/ to see the coverage heat map),
and adds the report to the GitHub Actions run page.

Fails if the enabled rules would exceed the Sentinel limit for a workspace.
"""
import collections
import json
import os
import pathlib
import sys

from sentinel import (MAX_ENABLED_RULES, attack_fields, duration_minutes, load_yaml,
                      rule_files, rule_settings, technique_ids)

BUILD_DIR = pathlib.Path("build")


def main():
    by_tactic = collections.defaultdict(list)
    by_technique = collections.defaultdict(list)
    by_source = collections.Counter()
    by_schedule = collections.Counter()
    enabled = runs_per_day = 0
    rules = [load_yaml(path) for path in rule_files()]

    for rule in rules:
        tactics, _, _ = attack_fields(rule.get("tags"))
        for tactic in tactics:
            by_tactic[tactic].append(rule["title"])
        for technique in technique_ids(rule.get("tags")):
            by_technique[technique].append(rule["title"])
        logsource = rule.get("logsource", {})
        by_source[f"{logsource.get('product')} / {logsource.get('category')}"] += 1
        settings = rule_settings(rule)
        if settings["enabled"]:
            enabled += 1
            by_schedule[(settings["query_frequency"], settings["query_period"])] += 1
            runs_per_day += 1440 // duration_minutes(settings["query_frequency"])

    lines = ["## Detection inventory", "",
             f"- Rules: {len(rules)} ({enabled} enabled, {len(rules) - enabled} disabled)",
             f"- Enabled rules against the Sentinel workspace limit: {enabled} of {MAX_ENABLED_RULES}",
             f"- Scheduled query runs per day: {runs_per_day}",
             f"- ATT&CK techniques covered: {len(by_technique)}", "",
             "### Coverage by tactic", "", "| Tactic | Rules |", "|---|---|"]
    lines += [f"| {tactic} | {len(titles)} |" for tactic, titles in sorted(by_tactic.items())]
    lines += ["", "### Coverage by technique", "", "| Technique | Rules | Detections |", "|---|---|---|"]
    lines += [f"| {technique} | {len(titles)} | {'; '.join(sorted(titles))} |"
              for technique, titles in sorted(by_technique.items())]
    lines += ["", "### Schedule load", "", "| Runs every | Looks back | Enabled rules |", "|---|---|---|"]
    lines += [f"| {frequency} | {period} | {count} |"
              for (frequency, period), count in sorted(by_schedule.items(), key=lambda item: duration_minutes(item[0][0]))]
    lines += ["", "### Data source dependencies", "", "| Log source | Rules |", "|---|---|"]
    lines += [f"| {source} | {count} |" for source, count in sorted(by_source.items())]
    report = "\n".join(lines) + "\n"

    layer = {
        "name": "Detection coverage",
        "versions": {"layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Generated from the Sigma rules in this repository. Score is the number of rules per technique.",
        "techniques": [{"techniqueID": technique, "score": len(titles), "comment": "; ".join(sorted(titles))}
                       for technique, titles in sorted(by_technique.items())],
        "gradient": {"colors": ["#ffffff", "#35a899"], "minValue": 0,
                     "maxValue": max((len(t) for t in by_technique.values()), default=1)},
    }

    BUILD_DIR.mkdir(exist_ok=True)
    (BUILD_DIR / "coverage.md").write_text(report, encoding="utf-8")
    (BUILD_DIR / "attack_navigator_layer.json").write_text(json.dumps(layer, indent=2), encoding="utf-8")
    print(report)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(report + "\n")

    if enabled > MAX_ENABLED_RULES:
        print(f"FAIL  {enabled} enabled rules exceed the Sentinel limit of {MAX_ENABLED_RULES} per workspace")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
