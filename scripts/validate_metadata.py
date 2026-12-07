"""CI gate: every rule must carry the metadata the SOC needs and Sentinel accepts."""
import sys
import uuid

from sentinel import SEVERITY, attack_fields, load_yaml, rule_files

REQUIRED = ["title", "id", "status", "description", "author", "date",
            "tags", "logsource", "detection", "falsepositives", "level"]


def check(path, seen_ids):
    errors = []
    rule = load_yaml(path)
    for field in REQUIRED:
        if not rule.get(field):
            errors.append(f"missing field '{field}'")
    rule_id = str(rule.get("id", ""))
    try:
        uuid.UUID(rule_id)
    except ValueError:
        errors.append("id is not a valid UUID")
    if rule_id in seen_ids:
        errors.append(f"id duplicates {seen_ids[rule_id]}")
    seen_ids.setdefault(rule_id, path)
    if rule.get("level") not in SEVERITY:
        errors.append(f"level must be one of {sorted(SEVERITY)}")
    tactics, techniques, unknown = attack_fields(rule.get("tags"))
    if not tactics:
        errors.append("no ATT&CK tactic tag (e.g. attack.execution)")
    if not techniques:
        errors.append("no ATT&CK technique tag (e.g. attack.t1059.001)")
    for tag in unknown:
        errors.append(f"tag '{tag}' is not a tactic Sentinel accepts")
    return errors


def main():
    files = rule_files()
    if not files:
        print("No rules found under rules/")
        return 1
    seen_ids, failed = {}, 0
    for path in files:
        errors = check(path, seen_ids)
        print(f"{'FAIL' if errors else 'OK  '}  {path}")
        for error in errors:
            print(f"        - {error}")
        failed += bool(errors)
    print(f"\n{len(files) - failed}/{len(files)} rules passed metadata checks")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
