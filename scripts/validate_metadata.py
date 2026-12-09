"""CI gate: every rule must carry the metadata the SOC needs and Sentinel accepts.

Checks required fields, value types, naming conventions, ATT&CK tags and the
optional `sentinel:` block (schedule and trigger settings).
"""
import datetime
import re
import sys
import uuid

from sentinel import (DEFAULT_SETTINGS, MAX_SCHEDULE_MINUTES, MIN_SCHEDULE_MINUTES, RULES_DIR,
                      SEVERITY, attack_fields, duration_minutes, load_yaml, rule_files, rule_settings)

REQUIRED = ["title", "id", "status", "description", "author", "date",
            "tags", "logsource", "detection", "falsepositives", "level"]
LIST_FIELDS = ["tags", "falsepositives", "references"]
STATUSES = {"experimental", "test", "stable", "deprecated", "unsupported"}
FILE_NAME = re.compile(r"^[a-z0-9]+(_[a-z0-9]+)*\.yml$")
# File name prefix each log source category must use.
CATEGORY_PREFIX = {"process_creation": "proc_creation_"}


def check_naming(path, rule):
    errors = []
    logsource = rule.get("logsource") or {}
    if not FILE_NAME.match(path.name):
        errors.append("file name must be lowercase words joined by underscores, ending in .yml")
    prefix = CATEGORY_PREFIX.get(logsource.get("category"))
    if prefix and not path.name.startswith(prefix):
        errors.append(f"file name must start with '{prefix}' for category '{logsource['category']}'")
    folder = path.relative_to(RULES_DIR).parts[0]
    if logsource.get("product") and folder != logsource["product"]:
        errors.append(f"rule is in rules/{folder}/ but its logsource product is '{logsource['product']}'")
    return errors


def check_settings(rule):
    """Validate the optional `sentinel:` block against Sentinel's scheduling limits."""
    errors = []
    block = rule.get("sentinel")
    if block is None:
        return errors
    if not isinstance(block, dict):
        return ["'sentinel' must be a mapping"]
    for key in sorted(set(block) - set(DEFAULT_SETTINGS)):
        errors.append(f"unknown sentinel setting '{key}' (allowed: {sorted(DEFAULT_SETTINGS)})")
    settings = rule_settings(rule)
    if not isinstance(settings["enabled"], bool):
        errors.append("sentinel.enabled must be true or false")
    threshold = settings["trigger_threshold"]
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 0:
        errors.append("sentinel.trigger_threshold must be a whole number, 0 or greater")
    minutes = {}
    for key in ("query_frequency", "query_period"):
        minutes[key] = duration_minutes(settings[key])
        if minutes[key] is None:
            errors.append(f"sentinel.{key} must be an ISO 8601 duration such as PT15M, PT1H or P1D")
        elif not MIN_SCHEDULE_MINUTES <= minutes[key] <= MAX_SCHEDULE_MINUTES:
            errors.append(f"sentinel.{key} must be between 5 minutes and 14 days")
    if None not in minutes.values() and minutes["query_frequency"] > minutes["query_period"]:
        errors.append("sentinel.query_period must be at least query_frequency, or events between runs are never searched")
    return errors


def check(path, seen_ids, seen_titles):
    errors = []
    rule = load_yaml(path)
    if not isinstance(rule, dict):
        return ["file is not a YAML mapping"]
    for field in REQUIRED:
        if not rule.get(field):
            errors.append(f"missing field '{field}'")
    for field in LIST_FIELDS:
        if field in rule and not isinstance(rule[field], list):
            errors.append(f"'{field}' must be a list")

    rule_id = str(rule.get("id", ""))
    try:
        uuid.UUID(rule_id)
    except ValueError:
        errors.append("id is not a valid UUID")
    if rule_id in seen_ids:
        errors.append(f"id duplicates {seen_ids[rule_id]}")
    seen_ids.setdefault(rule_id, path)

    # Sentinel requires rule names to be unique in a workspace.
    title = str(rule.get("title", "")).strip().lower()
    if title and title in seen_titles:
        errors.append(f"title duplicates {seen_titles[title]}")
    seen_titles.setdefault(title, path)

    if rule.get("status") and rule["status"] not in STATUSES:
        errors.append(f"status must be one of {sorted(STATUSES)}")
    if rule.get("date"):
        try:
            datetime.date.fromisoformat(str(rule["date"]))
        except ValueError:
            errors.append("date must be YYYY-MM-DD")
    if rule.get("level") not in SEVERITY:
        errors.append(f"level must be one of {sorted(SEVERITY)}")

    tactics, techniques, unknown = attack_fields(rule.get("tags") if isinstance(rule.get("tags"), list) else [])
    if not tactics:
        errors.append("no ATT&CK tactic tag (e.g. attack.execution)")
    if not techniques:
        errors.append("no ATT&CK technique tag (e.g. attack.t1059.001)")
    for tag in unknown:
        errors.append(f"tag '{tag}' is not a tactic Sentinel accepts")

    errors += check_naming(path, rule)
    errors += check_settings(rule)
    return errors


def main():
    files = rule_files()
    if not files:
        print("No rules found under rules/")
        return 1
    seen_ids, seen_titles, failed = {}, {}, 0
    for path in files:
        errors = check(path, seen_ids, seen_titles)
        print(f"{'FAIL' if errors else 'OK  '}  {path}")
        for error in errors:
            print(f"        - {error}")
        failed += bool(errors)
    print(f"\n{len(files) - failed}/{len(files)} rules passed metadata checks")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
