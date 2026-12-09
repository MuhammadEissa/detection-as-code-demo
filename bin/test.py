"""Run every detection against its sample logs.

Each detection detections/<dir>/<name>.yml needs a log file tests/<dir>/<name>.jsonl with one
JSON event per line. Every event carries "_expect": "match" (the rule must fire)
or "no_match" (a benign look-alike the rule must ignore).

This evaluates the Sigma logic itself with a small matcher, so it needs no SIEM.
It supports the field modifiers contains, startswith, endswith and all, and the
condition keywords and, or, not, "1 of" and "all of". A rule that uses anything
else fails with a clear message instead of being silently skipped.
"""
import fnmatch
import json
import os
import re
import sys

from sentinel import DETECTIONS_DIR, TESTS_DIR, load_yaml, rule_files

SUPPORTED = {"contains", "startswith", "endswith", "all"}


def value_matches(actual, expected, modifiers):
    if actual is None:
        return False
    actual, expected = str(actual).lower(), str(expected).lower()
    if "contains" in modifiers:
        return expected in actual
    if "startswith" in modifiers:
        return actual.startswith(expected)
    if "endswith" in modifiers:
        return actual.endswith(expected)
    return fnmatch.fnmatchcase(actual, expected)   # plain value, * and ? wildcards


def field_matches(event, key, expected):
    field, *modifiers = key.split("|")
    unsupported = set(modifiers) - SUPPORTED
    if unsupported:
        raise ValueError(f"modifier(s) {sorted(unsupported)} not supported by the test matcher")
    values = expected if isinstance(expected, list) else [expected]
    combine = all if "all" in modifiers else any
    return combine(value_matches(event.get(field), value, modifiers) for value in values)


def selection_matches(event, selection):
    if isinstance(selection, list):        # list of maps: any map may match
        return any(selection_matches(event, item) for item in selection)
    if not isinstance(selection, dict):
        raise ValueError("keyword-list selections are not supported by the test matcher")
    return all(field_matches(event, key, value) for key, value in selection.items())


class Condition:
    """Recursive-descent evaluator for a Sigma condition string."""

    def __init__(self, text, results):
        self.tokens = re.findall(r"\(|\)|[^\s()]+", text)
        self.results = results             # selection name -> bool
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        token = self.peek()
        self.pos += 1
        return token

    def evaluate(self):
        value = self.parse_or()
        if self.peek() is not None:
            raise ValueError(f"unexpected '{self.peek()}' in condition")
        return value

    def parse_or(self):
        value = self.parse_and()
        while self.peek() == "or":
            self.take()
            value = self.parse_and() or value
        return value

    def parse_and(self):
        value = self.parse_not()
        while self.peek() == "and":
            self.take()
            value = self.parse_not() and value
        return value

    def parse_not(self):
        if self.peek() == "not":
            self.take()
            return not self.parse_not()
        return self.parse_term()

    def parse_term(self):
        token = self.take()
        if token == "(":
            value = self.parse_or()
            if self.take() != ")":
                raise ValueError("missing ')' in condition")
            return value
        if token in ("1", "any", "all") and self.peek() == "of":
            self.take()
            pattern = self.take()
            names = list(self.results) if pattern == "them" else fnmatch.filter(self.results, pattern)
            if not names:
                raise ValueError(f"'{pattern}' matches no selection")
            return (all if token == "all" else any)(self.results[name] for name in names)
        if token not in self.results:
            raise ValueError(f"unknown selection '{token}' in condition")
        return self.results[token]


def rule_fires(rule, event):
    detection = rule["detection"]
    results = {name: selection_matches(event, body)
               for name, body in detection.items() if name != "condition"}
    return Condition(detection["condition"], results).evaluate()


def test_rule(rule_path):
    """Return (events tested, list of problems)."""
    log_path = TESTS_DIR / rule_path.relative_to(DETECTIONS_DIR).with_suffix(".jsonl")
    if not log_path.exists():
        return 0, [f"no test log at {log_path}"]
    rule = load_yaml(rule_path)
    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    problems = []
    expectations = {event.get("_expect") for event in events}
    for needed in ("match", "no_match"):
        if needed not in expectations:
            problems.append(f"log has no '{needed}' event")
    for number, event in enumerate(events, start=1):
        expect = event.get("_expect")
        if expect not in ("match", "no_match"):
            problems.append(f"line {number}: _expect must be 'match' or 'no_match'")
            continue
        try:
            fired = rule_fires(rule, event)
        except ValueError as exc:
            return len(events), [str(exc)]
        if fired and expect == "no_match":
            problems.append(f"line {number}: false positive on: {event.get('CommandLine')}")
        if not fired and expect == "match":
            problems.append(f"line {number}: missed detection on: {event.get('CommandLine')}")
    return len(events), problems


def main():
    rows, failed, total_events = [], 0, 0
    for rule_path in rule_files():
        count, problems = test_rule(rule_path)
        total_events += count
        failed += bool(problems)
        rows.append((rule_path.stem, count, problems))
        print(f"{'FAIL' if problems else 'PASS'}  {rule_path.stem}  ({count} events)")
        for problem in problems:
            print(f"        - {problem}")

    orphans = [p for p in sorted(TESTS_DIR.rglob("*.jsonl"))
               if not (DETECTIONS_DIR / p.relative_to(TESTS_DIR).with_suffix(".yml")).exists()]
    for orphan in orphans:
        print(f"FAIL  {orphan} has no matching detection")

    print(f"\n{len(rows) - failed}/{len(rows)} detections passed, {total_events} events tested")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(f"### Detection tests: {len(rows) - failed}/{len(rows)} passed, {total_events} events\n\n")
            fh.write("| Detection | Events | Result |\n|---|---|---|\n")
            for stem, count, problems in rows:
                fh.write(f"| {stem} | {count} | {'FAIL: ' + '; '.join(problems) if problems else 'pass'} |\n")
            fh.write("\n")
    return 1 if failed or orphans else 0


if __name__ == "__main__":
    sys.exit(main())
