"""Validate every detection, story and deployment against the specifications in spec/.

  python bin/validate.py             print failures and a summary
  python bin/validate.py --verbose   also print every file that passed

Checks required fields and value types, naming conventions, ATT&CK tags, the
fields used by detections and test logs, the links between detections, stories
and deployments, and the schedule each detection ends up with.
"""
import argparse
import datetime
import json
import re
import sys
import uuid

import yaml

from sentinel import (DETECTIONS_DIR, MAX_ENABLED_RULES, MAX_SCHEDULE_MINUTES, MIN_SCHEDULE_MINUTES,
                      SETTINGS, SEVERITY, SPEC_DIR, TESTS_DIR, attack_fields, deployment_files,
                      detection_stories, duration_minutes, load_yaml, rule_fields, rule_files,
                      rule_settings, story_files)

FILE_NAME = re.compile(r"^[a-z0-9]+(_[a-z0-9]+)*\.yml$")
DEPLOYMENT_FILE_NAME = re.compile(r"^\d{2}_[a-z0-9]+(_[a-z0-9]+)*\.yml$")


def load(path):
    """Load a content file; a file that is not valid YAML becomes a reported failure, not a crash."""
    try:
        data = load_yaml(path)
    except yaml.YAMLError as exc:
        return None, [f"not valid YAML: {' '.join(str(exc).split())}"]
    if not isinstance(data, dict):
        return None, ["file is not a YAML mapping"]
    return data, []


def name_to_file(name):
    return str(name).lower().replace(" ", "_") + ".yml"


def check_common(item, spec, seen_ids, path):
    """Checks shared by all three content types: required fields, lists, id, date."""
    errors = []
    for field in spec["required"]:
        if item.get(field) in (None, "", [], {}):
            errors.append(f"missing field '{field}'")
    for field in spec.get("lists", []):
        if field in item and not isinstance(item[field], list):
            errors.append(f"'{field}' must be a list")
    item_id = str(item.get("id", ""))
    try:
        uuid.UUID(item_id)
    except ValueError:
        errors.append("id is not a valid UUID")
    if item_id in seen_ids:
        errors.append(f"id duplicates {seen_ids[item_id]}")
    seen_ids.setdefault(item_id, path)
    if item.get("date"):
        try:
            datetime.date.fromisoformat(str(item["date"]))
        except ValueError:
            errors.append("date must be YYYY-MM-DD")
    return errors


def check_story(path, story, spec, seen_ids):
    errors = check_common(story, spec, seen_ids, path)
    if story.get("name") and path.name != name_to_file(story["name"]):
        errors.append(f"file name must be '{name_to_file(story['name'])}' to match the story name")
    return errors


def check_deployment(path, deployment, spec, seen_ids, story_names):
    errors = check_common(deployment, spec, seen_ids, path)
    if not DEPLOYMENT_FILE_NAME.match(path.name):
        errors.append("file name must be a two-digit number, an underscore and lowercase words, ending in .yml")
    for block in ("scheduling", "rule", "tags"):
        value = deployment.get(block)
        if value is None:
            continue
        if not isinstance(value, dict):
            errors.append(f"'{block}' must be a mapping")
            continue
        for key in sorted(set(value) - set(spec[block])):
            errors.append(f"unknown {block} setting '{key}' (allowed: {spec[block]})")
    if not deployment.get("scheduling") and not deployment.get("rule"):
        errors.append("deployment sets nothing: add a 'scheduling' or 'rule' block")
    story = (deployment.get("tags") or {}).get("analytic_story") if isinstance(deployment.get("tags"), dict) else None
    if story and story not in story_names:
        errors.append(f"analytic_story '{story}' has no file under stories/")
    return errors


def check_settings(settings):
    """Check the settings a detection resolves to against Sentinel's scheduling limits."""
    errors = []
    for key in SETTINGS:
        if key not in settings:
            errors.append(f"no deployment sets '{key}' for this detection")
    if errors:
        return errors
    if not isinstance(settings["enabled"], bool):
        errors.append("enabled must be true or false")
    threshold = settings["trigger_threshold"]
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 0:
        errors.append("trigger_threshold must be a whole number, 0 or greater")
    minutes = {}
    for key in ("query_frequency", "query_period"):
        minutes[key] = duration_minutes(settings[key])
        if minutes[key] is None:
            errors.append(f"{key} must be an ISO 8601 duration such as PT15M, PT1H or P1D")
        elif not MIN_SCHEDULE_MINUTES <= minutes[key] <= MAX_SCHEDULE_MINUTES:
            errors.append(f"{key} must be between 5 minutes and 14 days")
    if None not in minutes.values() and minutes["query_frequency"] > minutes["query_period"]:
        errors.append("query_period must be at least query_frequency, or events between runs are never searched")
    return errors


def check_fields(path, rule, logsources):
    """Detections and test logs may only use fields the log source really has."""
    errors = []
    logsource = rule.get("logsource") or {}
    key = (logsource.get("product"), logsource.get("category"))
    allowed = logsources.get(key)
    if allowed is None:
        return [f"no field specification under spec/logsources/ for product '{key[0]}', category '{key[1]}'"]
    used = rule_fields(rule)
    for field in sorted(used - allowed):
        errors.append(f"detection uses field '{field}', which is not in the log source specification")
    log_path = TESTS_DIR / path.relative_to(DETECTIONS_DIR).with_suffix(".jsonl")
    if not log_path.exists():
        return errors + [f"no test log at {log_path}"]
    logged = set()
    for number, line in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        event_fields = set(json.loads(line)) - {"_expect"}
        logged |= event_fields
        for field in sorted(event_fields - allowed):
            errors.append(f"test log line {number}: field '{field}' is not in the log source specification")
    for field in sorted((used & allowed) - logged):
        errors.append(f"detection uses field '{field}', but no test event contains it")
    return errors


def check_detection(path, rule, spec, seen_ids, seen_titles, story_names, deployments, logsources):
    errors = check_common(rule, spec, seen_ids, path)

    # Sentinel requires rule names to be unique in a workspace.
    title = str(rule.get("title", "")).strip().lower()
    if title and title in seen_titles:
        errors.append(f"title duplicates {seen_titles[title]}")
    seen_titles.setdefault(title, path)

    if rule.get("status") and rule["status"] not in spec["status"]:
        errors.append(f"status must be one of {spec['status']}")
    if rule.get("level") not in SEVERITY:
        errors.append(f"level must be one of {sorted(SEVERITY)}")

    tactics, techniques, unknown = attack_fields(rule.get("tags") if isinstance(rule.get("tags"), list) else [])
    if not tactics:
        errors.append("no ATT&CK tactic tag (e.g. attack.execution)")
    if not techniques:
        errors.append("no ATT&CK technique tag (e.g. attack.t1059.001)")
    for tag in unknown:
        errors.append(f"tag '{tag}' is not a tactic Sentinel accepts")

    logsource = rule.get("logsource") or {}
    if not FILE_NAME.match(path.name):
        errors.append("file name must be lowercase words joined by underscores, ending in .yml")
    prefix = spec["file_prefix"].get(logsource.get("category"))
    if prefix and not path.name.startswith(prefix):
        errors.append(f"file name must start with '{prefix}' for category '{logsource['category']}'")
    folder = path.relative_to(DETECTIONS_DIR).parts[0]
    if logsource.get("product") and folder != logsource["product"]:
        errors.append(f"detection is in detections/{folder}/ but its logsource product is '{logsource['product']}'")

    for story in detection_stories(rule):
        if story not in story_names:
            errors.append(f"analytic_story '{story}' has no file under stories/")
    if "sentinel" in rule:
        errors.append("'sentinel' block is no longer used: set the schedule in a file under deployments/")

    errors += check_fields(path, rule, logsources)
    errors += check_settings(rule_settings(rule, deployments)[0])
    return errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--verbose", action="store_true", help="also print files that passed")
    args = parser.parse_args()

    specs = {name: load_yaml(SPEC_DIR / f"{name}.yml") for name in ("detection", "story", "deployment")}
    logsources = {}
    for path in sorted((SPEC_DIR / "logsources").glob("*.yml")):
        spec = load_yaml(path)
        logsources[(spec["product"], spec["category"])] = set(spec["fields"])

    results = []          # (path, errors)
    seen_ids, seen_titles = {}, {}

    stories = []
    for path in story_files():
        story, errors = load(path)
        if story is None:
            results.append((path, errors))
        else:
            stories.append((path, story))
    story_names = {story.get("name") for _, story in stories}
    for path, story in stories:
        results.append((path, check_story(path, story, specs["story"], seen_ids)))

    deployments = []
    for path in deployment_files():
        deployment, errors = load(path)
        if deployment is None:
            results.append((path, errors))
        else:
            deployments.append((path, deployment))
    for path, deployment in deployments:
        results.append((path, check_deployment(path, deployment, specs["deployment"], seen_ids, story_names)))

    used_stories, enabled = set(), 0
    detections = rule_files()
    for path in detections:
        rule, errors = load(path)
        if rule is None:
            results.append((path, errors))
            continue
        results.append((path, check_detection(path, rule, specs["detection"], seen_ids, seen_titles,
                                              story_names, deployments, logsources)))
        used_stories.update(detection_stories(rule))
        enabled += rule_settings(rule, deployments)[0].get("enabled") is True

    failed = 0
    for path, errors in results:
        if errors or args.verbose:
            print(f"{'FAIL' if errors else 'OK  '}  {path}")
        for error in errors:
            print(f"        - {error}")
        failed += bool(errors)

    problems = []
    if not detections:
        problems.append("no detections found under detections/")
    for path, story in stories:
        if story.get("name") not in used_stories:
            problems.append(f"{path}: no detection is linked to this story")
    if enabled > MAX_ENABLED_RULES:
        problems.append(f"{enabled} enabled detections exceed the Sentinel limit of {MAX_ENABLED_RULES} per workspace")
    for problem in problems:
        print(f"FAIL  {problem}")

    print(f"\n{len(detections)} detections, {len(stories)} stories, {len(deployments)} deployments: "
          f"{len(results) - failed}/{len(results)} files passed validation")
    return 1 if failed or problems else 0


if __name__ == "__main__":
    sys.exit(main())
