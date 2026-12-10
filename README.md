![tests](https://github.com/LOGICAL09/finguard/actions/workflows/tests.yml/badge.svg)

# FinGuard

**Security and fraud detection for a payment company: catch an account takeover
before the money leaves.**

FinGuard is an independent, educational project. It protects a fictional
payment company, PayFlow Europe, using only synthetic data. It is not affiliated
with any real company.

## The problem

An attacker steals a merchant's password, logs in from a new device, changes MFA,
swaps the payout bank account (IBAN) to a mule account and requests a payout.
Each step alone can look normal. Together, in order, within a few hours, it is
fraud. FinGuard links those signals into one incident, explains why it is
suspicious and holds the payout before money leaves.

## How it works

```
events ──► detection rules ──► correlation ──► risk score ──► response playbook
           (alerts)            (incidents)     (0-100 + why)   (with human approval)
```

| Module | What it does |
| --- | --- |
| `event_pipeline` | Standard event schema (Pydantic) |
| `attack_simulator` | Synthetic normal activity and attack scenarios |
| `detection_engine` | Rules that turn events into alerts |
| `correlation_engine` | Groups related alerts into incidents |
| `risk_engine` | Scores incidents and explains the score |
| `incident_response` | Playbooks with approval steps and an audit log |

## Quick start

```bash
python -m venv venv
# Windows: .\venv\Scripts\Activate.ps1    macOS/Linux: source venv/bin/activate
pip install -e ".[dev]"
pytest
python examples/try_playbook.py
```

## Status

V1 is in progress. See the build plan for the V1 → V3 roadmap.

- [x] Event schema, synthetic scenarios, rules, correlation, risk score, playbook, 22 tests, CI
- [x] Week 1: packaging, lint, security scans, secret scanning
- [ ] PayFlow lab app with real logs
- [ ] Labelled evaluation and published metrics
- [ ] Evasion-resistant web detection and payout fraud rules
- [ ] Entity correlation, response actions, dashboard

## Measuring the detection

Run the evaluation to see recall, precision and false positives on a labelled dataset
(normal traffic + known attacks). It writes `docs/metrics.md`:

```bash
python -m evaluation.evaluate
```

## Dashboard (preview)

After generating some events, see the incidents FinGuard finds in a simple web UI:

```bash
python -m attack_simulator.replay takeover          # make some data
python -m uvicorn finguard_dashboard.app:app --port 8050
# open http://localhost:8050
```

## Safety

Synthetic data only. Never point FinGuard at systems you do not own.
See [SECURITY.md](SECURITY.md).
