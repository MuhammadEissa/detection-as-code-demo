# Deployments

A deployment sets how detections run in Microsoft Sentinel: the schedule, the
lookback, whether the rule is enabled and its alert threshold. Deployments live
in `deployments/`. The specification is `spec/deployment.yml`.

Keeping this out of the detection means the detection logic and the operational
settings change, and are reviewed, separately.

```yaml
name: Ransomware Recovery Inhibition
id: 0b9c8d7e-6f5a-4b3c-9d2e-1f0a9b8c7d6e
date: '2026-12-09'
author: Muhammad Eissa
description: >-
  Why these detections need different settings from the default.
scheduling:
  query_frequency: PT15M   # how often the rule runs
  query_period: PT15M      # how far back each run looks
rule:
  enabled: true            # false deploys the rule switched off
  trigger_threshold: 0     # alert when the result count is greater than this
tags:
  analytic_story: Ransomware Recovery Inhibition
```

## How settings are resolved

1. Files apply in alphabetical order, so each file name starts with a two-digit
   number.
2. A deployment with no `tags.analytic_story` applies to every detection.
   `00_default.yml` is that file and must set all four settings.
3. A deployment with `tags.analytic_story` applies only to detections in that story.
4. A later file overrides an earlier one, setting by setting. A file only needs
   to list the settings it changes.

If a detection is in two stories that both have a deployment, the file that
sorts later wins.

## Limits checked by validation

These are Microsoft Sentinel limits for scheduled analytics rules:

- `query_frequency` and `query_period` are ISO 8601 durations (`PT15M`, `PT1H`,
  `P1D`) between 5 minutes and 14 days.
- `query_period` is at least `query_frequency`, otherwise events between runs
  are never searched.
- No more than 512 detections are enabled for one workspace.

## Change a schedule

Add a file numbered after the default, for example
`20_credential_dumping.yml`, with a `scheduling` block and the story tag. The
generated `coverage.md` shows which deployment file set each schedule.
