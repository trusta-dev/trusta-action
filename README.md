# Trusta Trust Signal

GitHub Action that scans your repository and reports trust signals to [Trusta](https://trusta.dev), keeping your public trust profile up to date.

## Usage

```yaml
- name: Run Trusta
  uses: trusta-dev/trusta-action@v1
  with:
    collector_secret: ${{ secrets.TRUSTA_COLLECTOR_SECRET }}
```

### Full workflow example

```yaml
name: Trusta Trust Signal

on:
  push:
    branches: [main]
  schedule:
    - cron: '0 */6 * * *'

jobs:
  trusta:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Trusta
        uses: trusta-dev/trusta-action@v1
        with:
          collector_secret: ${{ secrets.TRUSTA_COLLECTOR_SECRET }}
```

## Setup

1. Create a collector in your [Trusta dashboard](https://app.trusta.dev)
2. Copy the collector secret
3. Add it as `TRUSTA_COLLECTOR_SECRET` in your repository secrets (**Settings → Secrets and variables → Actions**)

## What it does

- Sends a heartbeat to confirm your collector is active
- Scans your repository for security signals (hardcoded secrets, header config, JWT usage, SSRF risks, and more)
- Reports results to Trusta so your trust controls stay current

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `collector_secret` | Yes | — | Your Trusta collector secret |
| `api_url` | No | `https://api.trusta.dev` | Trusta API base URL |
