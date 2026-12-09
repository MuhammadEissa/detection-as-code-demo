"""Shared logic: load Sigma rules, convert them to KQL, build Sentinel rule payloads."""
import pathlib
import re

import yaml
from sigma.backends.kusto import KustoBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.azuremonitor import azure_monitor_pipeline
from sigma.pipelines.sentinelasim import sentinel_asim_pipeline

RULES_DIR = pathlib.Path("rules")
SCHEMAS_DIR = pathlib.Path("schemas")

PIPELINES = {
    "azure_monitor": azure_monitor_pipeline,   # native tables, e.g. SecurityEvent
    "sentinel_asim": sentinel_asim_pipeline,   # ASIM parsers, e.g. imProcessCreate
}

SEVERITY = {
    "informational": "Informational",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "High",   # Sentinel has no Critical severity
}

# Tactic values the Sentinel alert rules API accepts.
SENTINEL_TACTICS = {
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution",
    "Persistence", "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess",
    "Discovery", "LateralMovement", "Collection", "Exfiltration",
    "CommandAndControl", "Impact",
}

TECHNIQUE = re.compile(r"^t\d{4}(\.\d{3})?$")
GROUP_OR_SOFTWARE = re.compile(r"^[gs]\d{4}$")

# Per-rule operational settings. A rule overrides any of them in an optional
# top-level `sentinel:` block; everything else about the rule stays plain Sigma.
DEFAULT_SETTINGS = {
    "enabled": True,
    "query_frequency": "PT1H",   # how often the rule runs
    "query_period": "PT1H",      # how far back each run looks
    "trigger_threshold": 0,      # alert when the result count is greater than this
}

# Limits from the Microsoft Sentinel documentation (scheduled analytics rules).
MIN_SCHEDULE_MINUTES = 5
MAX_SCHEDULE_MINUTES = 14 * 24 * 60
MAX_ENABLED_RULES = 512

DURATION = re.compile(r"^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?$")


def rule_files():
    return sorted(RULES_DIR.rglob("*.yml"))


def load_yaml(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def duration_minutes(value):
    """Minutes in an ISO 8601 duration such as PT15M, PT1H or P1D; None if it is not one."""
    match = DURATION.match(str(value))
    if not match or not any(match.groups()):
        return None
    days, hours, minutes = (int(part or 0) for part in match.groups())
    return days * 1440 + hours * 60 + minutes


def rule_settings(rule):
    """Operational settings for a rule: the defaults plus its `sentinel:` overrides."""
    return {**DEFAULT_SETTINGS, **(rule.get("sentinel") or {})}


def rule_fields(rule):
    """Every log field the detection logic of a rule filters on."""
    fields = set()

    def walk(selection):
        if isinstance(selection, dict):
            fields.update(key.split("|")[0] for key in selection)
        elif isinstance(selection, list):
            for item in selection:
                walk(item)

    for name, body in rule.get("detection", {}).items():
        if name != "condition":
            walk(body)
    return fields


def technique_ids(tags):
    """Full ATT&CK technique IDs from Sigma tags, sub-techniques kept (T1059.001)."""
    return sorted({tag.split(".", 1)[1].upper() for tag in tags or []
                   if tag.startswith("attack.") and TECHNIQUE.match(tag.split(".", 1)[1].lower())})


def attack_fields(tags):
    """Split Sigma attack.* tags into Sentinel tactics and techniques."""
    tactics, techniques, unknown = [], set(), []
    for tag in tags or []:
        if not tag.startswith("attack."):
            continue
        name = tag.split(".", 1)[1].lower()
        if TECHNIQUE.match(name):
            techniques.add(name.split(".")[0].upper())
        elif GROUP_OR_SOFTWARE.match(name):
            continue
        else:
            tactic = "".join(part.capitalize() for part in re.split(r"[-_]", name))
            if tactic in SENTINEL_TACTICS:
                if tactic not in tactics:
                    tactics.append(tactic)
            else:
                unknown.append(tag)
    return tactics, sorted(techniques), unknown


def to_kql(path, pipeline):
    backend = KustoBackend(processing_pipeline=PIPELINES[pipeline]())
    queries = backend.convert(SigmaCollection.from_yaml(path.read_text(encoding="utf-8")))
    if len(queries) != 1:
        raise ValueError(f"expected one query, got {len(queries)}")
    return queries[0]


def build_payload(path, pipeline):
    """Return (rule_id, request body) for the Sentinel alertRules API."""
    rule = load_yaml(path)
    settings = rule_settings(rule)
    tactics, techniques, _ = attack_fields(rule.get("tags"))
    body = {
        "kind": "Scheduled",
        "properties": {
            "displayName": rule["title"],
            "description": rule.get("description", ""),
            "severity": SEVERITY[rule["level"]],
            "enabled": settings["enabled"],
            "query": to_kql(path, pipeline),
            "queryFrequency": settings["query_frequency"],
            "queryPeriod": settings["query_period"],
            "triggerOperator": "GreaterThan",
            "triggerThreshold": settings["trigger_threshold"],
            "suppressionEnabled": False,
            "suppressionDuration": "PT1H",
            "tactics": tactics,
            "techniques": techniques,
        },
    }
    return rule["id"], body
