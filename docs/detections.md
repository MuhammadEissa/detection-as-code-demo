# Detections

A detection is one [Sigma](https://sigmahq.io/) rule in `detections/<product>/`,
plus one extra field, `analytic_story`. The specification is `spec/detection.yml`.

```yaml
title: Certutil Used To Download A File
id: 7b2e9d14-0c5f-4a68-b3d7-1a4c8e6f2d59
status: experimental
description: Detects certutil.exe run with URL retrieval arguments.
references:
  - https://attack.mitre.org/techniques/T1105/
author: Muhammad Eissa
date: 2026-12-07
tags:
  - attack.command-and-control
  - attack.t1105
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\certutil.exe'
  selection_cli:
    CommandLine|contains: 'urlcache'
  condition: all of selection_*
falsepositives:
  - Rare legitimate certificate revocation list retrieval by administrators
level: high
analytic_story:
  - Ingress Tool Transfer
```

## Fields

| Field | Rule |
|---|---|
| `title` | Unique across the repository. It becomes the Sentinel rule name. |
| `id` | A new UUID (`python -c "import uuid; print(uuid.uuid4())"`). It becomes the Sentinel rule ID, so later edits update the same rule. Never reuse or change it. |
| `status` | `experimental`, `test`, `stable`, `deprecated` or `unsupported`. |
| `date` | `YYYY-MM-DD`. |
| `tags` | At least one ATT&CK tactic (`attack.execution`) and one technique (`attack.t1059.001`). |
| `logsource` | Must have a field specification under `spec/logsources/`. |
| `level` | `informational`, `low`, `medium`, `high` or `critical`. Sentinel has no Critical severity, so `critical` deploys as High. |
| `analytic_story` | A list of one or more story names from `stories/`. See [stories.md](stories.md). |

The schedule is not set in the detection. It comes from `deployments/`; see
[deployments.md](deployments.md).

## Naming

- File names are lowercase words joined by underscores.
- Process-creation detections start with `proc_creation_`.
- The folder under `detections/` matches `logsource.product`.

## Fields a detection may use

`spec/logsources/` lists the fields each log source provides. Validation fails a
detection that filters on a field outside that list. To support a new log
source, add a file there with its `product`, `category` and `fields`.

## Add a detection

1. Create a branch and add the Sigma file under `detections/<product>/`.
2. Link it to a story with `analytic_story`. Add a new story file if none fits.
3. Add a test log at the same path under `tests/`. See [tests.md](tests.md).
4. Run `python bin/validate.py` and `python bin/test.py`.
5. Open a pull request. CI must pass before merge.
