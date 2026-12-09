# Detection-as-Code Demo: Sigma to Microsoft Sentinel

A demo CI/CD pipeline for detection content. Detections are written once in
[Sigma](https://sigmahq.io/), grouped into analytic stories, validated and
tested on every pull request, and deployed to Microsoft Sentinel as Scheduled
analytics rules when merged to `main`.

The repository is laid out like Splunk's
[security_content](https://github.com/splunk/security_content) project, adapted
from Splunk to Sigma and Sentinel.

## Repository layout

```
detections/      Sigma rules, one file per detection, grouped by product
stories/         Analytic stories: groups of detections for one use case
deployments/     Schedule and rule settings, applied by story
tests/           Sample logs, one .jsonl file per detection
spec/            Specifications each content type is validated against
spec/logsources/ Fields each log source provides
bin/             validate.py, test.py, generate.py, deploy.py, simulate_volume.py
docs/            One page per content type
package/         Generated output (not committed): KQL, Sentinel payloads, coverage
.github/         CI and CD workflows, code owners, Dependabot
.pre-commit-config.yaml   Checks that run before each commit
```

| Content | Folder | Documentation |
|---|---|---|
| Detections | `detections/` | [docs/detections.md](docs/detections.md) |
| Analytic stories | `stories/` | [docs/stories.md](docs/stories.md) |
| Deployments | `deployments/` | [docs/deployments.md](docs/deployments.md) |
| Tests | `tests/` | [docs/tests.md](docs/tests.md) |

A detection names its story in `analytic_story`. A deployment names the story
it applies to in `tags.analytic_story`. That link is how a schedule reaches a
detection without being written into it.

## How it maps to security_content

| security_content | Here | Note |
|---|---|---|
| `detections/` | `detections/` | Sigma rules instead of Splunk searches |
| `stories/` | `stories/` | Same purpose and link by story name |
| `deployments/` | `deployments/` | Sentinel schedule settings instead of cron and alert actions |
| `tests/` | `tests/` | Sample logs evaluated offline instead of Attack Range |
| `bin/validate.py`, `bin/generate.py` | `bin/validate.py`, `bin/generate.py` | Same two steps |
| `spec/`, `docs/` | `spec/`, `docs/` | Same purpose |
| `package/` | `package/` | Generated KQL and Sentinel payloads instead of a Splunk app; not committed |
| `.pre-commit-config.yaml` | `.pre-commit-config.yaml` | Same purpose |
| `.dependabot/` | `.github/dependabot.yml` | Current Dependabot location |
| `.circleci/` | `.github/workflows/` | GitHub Actions instead of CircleCI |
| `macros/`, `lookups/`, `baselines/`, `responses/`, `response_tasks/`, `dashboards/` | Not present | No detection here uses them yet. The Sentinel equivalents are saved functions, watchlists and playbooks |

## How it works

```
 Pull request ──► Detection CI ──► review + merge ──► Detection CD
                  lint YAML                           validate, test, generate
                  check Sigma syntax                  (approval gate)
                  validate against spec/              live query and volume check
                  test against sample logs            deploy to Sentinel
                  generate package/                   notify on failure
```

| Stage | Workflow | Trigger | What it does |
|---|---|---|---|
| CI | `.github/workflows/ci.yml` | Pull request | Lints, validates, tests, generates the package and attaches it as an artifact |
| CD build | `.github/workflows/cd.yml` | Push to `main` | Validates, tests and regenerates the package from the merged content |
| CD deploy | `.github/workflows/cd.yml` | Push to `main`, once enabled | Logs in to Azure with OIDC, optionally runs each query in the workspace, then creates or updates each rule |
| Notify | `.github/workflows/cd.yml` | CD failure, once enabled | Posts the failed run to Slack |

The deploy job is **skipped by default**, so the demo runs without an Azure
subscription. Enable it with the steps under [Connect to Sentinel](#connect-to-sentinel).

## Run locally

```bash
pip install -r requirements.txt
yamllint detections/ stories/ deployments/ spec/
sigma check --fail-on-issues -x attacktag -x d3_fendtag detections/
python bin/validate.py --verbose
python bin/test.py
python bin/generate.py --output package
```

`validate.py` checks required fields, naming, ATT&CK tags, fields used by
detections and test logs, the links between detections, stories and
deployments, and the schedule each detection ends up with.

`generate.py` writes one `.kql` and one `.json` (Sentinel payload) per
detection, plus:

- `coverage.md`: stories, rules per ATT&CK tactic and technique, schedule load
  and the log sources the detections depend on.
- `attack_navigator_layer.json`: open it in the
  [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) for a
  coverage heat map.

To run the checks automatically before each commit:

```bash
pip install pre-commit
pre-commit install
```

## Connect to Sentinel

1. In Microsoft Entra ID, create an App Registration and add a **federated
   credential** for this repository with entity type *Environment* and the
   name `production`.
2. Give the app the **Microsoft Sentinel Contributor** role on the resource
   group that holds the Sentinel workspace.
3. In the repository settings, add these **secrets**: `AZURE_CLIENT_ID`,
   `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `SENTINEL_RG`, `SENTINEL_WORKSPACE`.
4. Add the repository **variable** `SENTINEL_DEPLOY` with the value `true`.
5. Optional: create the `production` environment with a required reviewer to
   add a manual approval before each deployment.

Use a test workspace first. The deploy path has been built to the Sentinel
REST API specification but has not been run against a live workspace.

### Live query and volume check (optional)

Before deploying, the pipeline can run every converted query in the workspace
over the past days. This catches a query the workspace rejects (KQL error,
missing table or column) and shows how many alerts each detection would have raised.

1. Add the secret `SENTINEL_WORKSPACE_ID` with the workspace GUID (the
   *Workspace ID* on the Log Analytics workspace overview page).
2. Optional: set the variable `VOLUME_MAX_PER_DAY` to fail any detection that
   averages more hits per day than that number. Without it the check only reports.
3. Optional: set `VOLUME_LOOKBACK_DAYS` (default 7).

The app registration must be allowed to query the workspace; if the step
returns 403, give it the **Log Analytics Reader** role. Like the deploy path,
this check has not been run against a live workspace.

### Failure notifications (optional)

Add the secret `SLACK_WEBHOOK_URL` with a Slack incoming-webhook URL. A failed
CD run then posts a link to the run in that channel.

## Configuration

| Setting | Where | Default | Purpose |
|---|---|---|---|
| `SIGMA_PIPELINE` | Repository variable | `azure_monitor` | `azure_monitor` targets native tables such as `SecurityEvent`; `sentinel_asim` targets ASIM parsers such as `imProcessCreate` |
| Schedule | `deployments/` | Every 1 hour, 1 hour lookback | See [docs/deployments.md](docs/deployments.md) |
| `VOLUME_MAX_PER_DAY` | Repository variable | Not set (report only) | Fails the live check for a detection above this many hits per day |
| `VOLUME_LOOKBACK_DAYS` | Repository variable | `7` | Days of history the live check searches |
| API version | `bin/deploy.py` | `2025-09-01` | Sentinel alert rules API |

## Known limits

- Both conversion pipelines are pre-release in the Kusto backend, so some
  Sigma rules will need field fixes. CI shows the failure before merge.
- The `azure_monitor` conversion does not add an `EventID == 4688` filter to
  process-creation rules; add one if the query needs to be narrower.
- Deleting a detection file does not delete the rule from Sentinel.
- pySigma, its Kusto backend and sigma-cli are pinned as a set in
  `requirements.txt`. Newer pySigma releases are incompatible with the Kusto
  backend, so Dependabot is told to leave those three alone.

## Controls this pipeline gives you

- **Change record:** Git history shows who changed each detection, who approved it and when it shipped.
- **Segregation of duties:** CODEOWNERS review plus branch protection on `main`.
- **No stored credentials:** Azure login uses OIDC federation.
- **Rollback:** revert the commit and the pipeline redeploys the previous version.
