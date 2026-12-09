# Analytic stories

A story groups the detections that cover one use case or threat, so the SOC can
see coverage and triage related alerts together. Stories live in `stories/`.
The specification is `spec/story.yml`.

```yaml
name: Ransomware Recovery Inhibition
id: 5c1d2e3f-0a4b-4c6d-8e7f-9a0b1c2d3e4f
version: 1
date: '2026-12-09'
author: Muhammad Eissa
description: >-
  One sentence on what the story detects.
narrative: >-
  Why attackers do this, when in an attack it happens, and what that means for triage.
references:
  - https://attack.mitre.org/techniques/T1490/
```

## Rules

- The file name is the story name in lowercase with spaces as underscores:
  `Ransomware Recovery Inhibition` is `ransomware_recovery_inhibition.yml`.
- A detection joins a story by listing the story name under `analytic_story`.
  A detection may be in more than one story.
- Every story must have at least one detection, and every story a detection
  names must exist. Validation fails otherwise.
- Increase `version` when the description or narrative changes.

A story is also the unit a deployment targets: see [deployments.md](deployments.md).
The generated `coverage.md` lists each story with its detections.
