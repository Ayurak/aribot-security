<img src="https://raw.githubusercontent.com/Ayurak/aribot-go/Master/aribot-logo.png" alt="Aribot" width="96">

# Aribot Security for GitHub Actions

Aribot builds a threat model from your code, checks code and cloud against it, finds the AI in use, stops risky changes and opens the fixes as pull requests.

| Command | What it does | What is sent to Aribot |
|---|---|---|
| `gate` | Pipeline Security: checks a change against your signed security rules | File paths, line numbers, commit number |
| `model` | Threat Modeling: builds a threat model from Terraform, Bicep, CloudFormation, Kubernetes and docker-compose files | A diagram of component types and how they connect |
| `scan` | Code Security: scans the code and traces threats to requirements and code | **Your code**: the tracked files of the checked-out commit, without key and credential files, images, video, fonts, programs, packed files and installed packages |
| `workbench` | Threat Workbench: reads the threats, open risks, requirements and controls of a threat model | The threat model id |
| `cloud` | Cloud Security: lists your connected AWS, Azure and Google Cloud accounts, or scans one | The account number |
| `ai` | Shadow AI Discovery: finds AI models, services and agents in your code and connected sources | **Your code**, as for `scan` |
| `heal` | Autonomous Remediation (Self-Healing): opens fix pull requests for open threats | The scan and threat ids, and the branch name |

## Set it up

Store your API key as the secret `ARIBOT_API_KEY`, then add:

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  aribot:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: ayurak/aribot-security@v1
        with:
          api-key: ${{ secrets.ARIBOT_API_KEY }}
          command: gate
          gate-config: 12
```

The gate checks the code that is checked out. If that is not the pull request's commit (for example a `pull_request_target` workflow, or a checkout of `main`), the gate stops with an error. Deleted files and the old paths of renamed files count as changed in full.

Scan the main branch and open fixes:

```yaml
      - id: code
        uses: ayurak/aribot-security@v1
        with:
          api-key: ${{ secrets.ARIBOT_API_KEY }}
          command: scan
          diagram: <threat model id>
          fail-on: none
      - uses: ayurak/aribot-security@v1
        with:
          api-key: ${{ secrets.ARIBOT_API_KEY }}
          command: heal
          scan: ${{ steps.code.outputs.scan }}
```

## Threat model from code

The build machine reads your infrastructure files and draws the component types. Resource names, values and secrets stay there. Every run creates a new threat model, so run it when the architecture changes and keep the id it returns. Aribot asks a person to confirm any component it does not know.

## Cloud accounts

Connect accounts inside Aribot with its keyless setup. Cloud credentials never go through your pipeline.

If your company enforces agent governance in Aribot, cloud scans are started in Aribot; listing the accounts still works.

## Autonomous Remediation (Self-Healing)

Aribot writes the fix again on the server and applies your approval rules. It opens a pull request only when an owner has allowed this for the repository in Aribot, and only on the repository and branch that were scanned. If a file on that branch is no longer the version that was scanned, nothing is pushed: scan again first. This works for repositories on GitHub and GitLab. Set `auto-merge: true` to turn on GitHub's auto-merge for those fixes: GitHub merges them after your required reviews and checks pass. Aribot turns it on only when the branch requires a review, so no fix is merged unread. Aribot never merges by itself.

## Results

A run fails when a finding reaches your severity limit, when the gate blocks, or when Aribot does not answer. A scan that read nothing also fails. When you set a severity limit, a scan also fails if threats at that level could not be checked. `ai` warns when a use in this repository has no decision yet or is not approved; with `strict` it fails.

Each run writes a report to the run summary, and marks up to ten findings on the lines of code. In a public repository anyone can read a run, so there it shows the result without the findings; set `public-details: true` to show them. The full result is saved as a JSON report on the build machine; it can contain parts of your code.

## Licences

Aribot checks your company's licence before a command sends any path, code or diagram, and the run fails if the licence is missing.

| Command | Licence |
|---|---|
| `gate` | Pipeline Security |
| `model`, `workbench` | Threat Modeling |
| `scan`, `ai`, `heal` | Code Security |
| `cloud` | Cloud Security or Pipeline Security |

## Before you start

You need an Aribot account and an API key from https://aribot.ayurak.com. Some scans use credit. Check out the full history for the gate. Pull requests from forks do not receive secrets, so the run fails there. Build agents behind a proxy are not supported yet.

Help: support@ayurak.com
