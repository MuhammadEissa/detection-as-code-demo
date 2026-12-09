"""CI gate: rules and test logs may only use fields the log source really has.

A rule that filters on a field the data source does not log converts cleanly and
then never fires. A test log with a misspelled field is worse: a "no_match" event
passes for the wrong reason. This check compares both against the field schema
for the rule's log source under schemas/.
"""
import json
import sys

from sentinel import RULES_DIR, SCHEMAS_DIR, load_yaml, rule_fields, rule_files
from test_rules import TESTS_DIR


def load_schemas():
    schemas = {}
    for path in sorted(SCHEMAS_DIR.glob("*.yml")):
        schema = load_yaml(path)
        schemas[(schema["product"], schema["category"])] = set(schema["fields"])
    return schemas


def check(rule_path, schemas):
    errors = []
    rule = load_yaml(rule_path)
    logsource = rule.get("logsource") or {}
    key = (logsource.get("product"), logsource.get("category"))
    allowed = schemas.get(key)
    if allowed is None:
        return [f"no field schema under schemas/ for product '{key[0]}', category '{key[1]}'"]

    used = rule_fields(rule)
    for field in sorted(used - allowed):
        errors.append(f"rule uses field '{field}', which is not in the log source schema")

    log_path = TESTS_DIR / rule_path.relative_to(RULES_DIR).with_suffix(".jsonl")
    if not log_path.exists():
        return errors   # test_rules.py reports the missing log
    logged = set()
    for number, line in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        event_fields = set(json.loads(line)) - {"_expect"}
        logged |= event_fields
        for field in sorted(event_fields - allowed):
            errors.append(f"test log line {number}: field '{field}' is not in the log source schema")
    for field in sorted((used & allowed) - logged):
        errors.append(f"rule uses field '{field}', but no test event contains it")
    return errors


def main():
    schemas = load_schemas()
    files, failed = rule_files(), 0
    for path in files:
        errors = check(path, schemas)
        print(f"{'FAIL' if errors else 'OK  '}  {path}")
        for error in errors:
            print(f"        - {error}")
        failed += bool(errors)
    print(f"\n{len(files) - failed}/{len(files)} rules passed field checks")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
