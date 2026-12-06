# resilience-monitor

Keep a deployed AI decision system trustworthy after launch: notice when its
input data shifts, and keep a record of its decisions and of human oversight
that cannot be quietly rewritten.

Two command-line tools and a Python API. No dependencies beyond Python.

| Tool | What it does |
|---|---|
| `driftwatch` | Compares production data with reference data per feature (Population Stability Index, Kolmogorov-Smirnov test) and raises an alert status |
| `auditchain` | Hash-chained, tamper-evident log of model decisions, explanations and human reviews or overrides |

## Install

```
pip install git+https://github.com/mohaiminulhasanSFC/resilience-monitor
```

## driftwatch

```
driftwatch --reference examples/reference.csv --current examples/current.csv --fail-on-drift
```

```
overall: DRIFT

feature                  PSI      KS   p-value      ref mean      cur mean  status
login_anomaly_score   0.8377   0.383    0.0000      -0.02816        0.9428  drift
invoice_amount        0.0239   0.049    0.2557     1.181e+04     1.219e+04  ok
days_overdue          0.0073   0.035    0.6626         20.38         20.87  ok
```

PSI below 0.10 is reported as `ok`, 0.10 to 0.25 as `warn`, above 0.25 as
`drift` (a common rule of thumb; change it with `--warn` and `--alert`).
`--fail-on-drift` returns exit status 1 so a scheduled job can raise an alert.
A sudden shift in one input can mean a broken upstream feed, a changed
population, or someone manipulating inputs; each deserves a look before the
model's outputs are trusted. (The example files are synthetic.)

## auditchain

```
auditchain log --file decisions.jsonl --model credit-v3 --decision deny \
           --input-file case.json --explanation "days_overdue raised risk"
auditchain log --file decisions.jsonl --model credit-v3 --decision deny \
           --reviewer a.khan --override approve --note "documents verified"
auditchain verify  --file decisions.jsonl
auditchain summary --file decisions.jsonl
```

```
OK: 2 entries, chain intact
head hash: 0553c122877bfb58d8a82555b72f1bf47f6866c32d4056fd38a07df49ea3bb0e
credit-v3: 2 decisions, 1 reviewed by a human, 1 overridden
```

If any past entry is edited, removed or reordered, `verify` reports where:

```
FAILED: 2 problem(s)
  entry 0: content does not match its hash (modified, or wrong key)
```

- Only a SHA-256 fingerprint of the model input is stored, never the input
  itself, so the log holds no personal or confidential data.
- An override must name the reviewer who made it.
- Set the environment variable `AUDITCHAIN_KEY` to chain with HMAC-SHA256.
  Then nobody without the key can alter the log and recompute valid hashes.

```python
from resiliencemonitor import log_decision, verify

log_decision("decisions.jsonl", "credit-v3", "deny", model_input=features,
             explanation="days_overdue raised risk", key=key)
assert verify("decisions.jsonl", key=key)["ok"]
```

## Limits

- Without a key, the chain detects accidental or casual changes only; anyone
  who can rewrite the whole file can also recompute plain hashes.
- Removing the newest entries cannot be detected from the file alone. Copy the
  `head hash` printed by `verify` to another system from time to time.
- Drift statistics look at one feature at a time and do not see changes in the
  relationship between features.

## Research context

Part of the author's research on cyber-resilient, accountable AI for
enterprise and cloud-based decision environments. The log is meant to hold
the explanations produced by [xai-lens](https://github.com/mohaiminulhasanSFC/xai-lens) and to supply the
monitoring and oversight evidence for [compliance-kit](https://github.com/mohaiminulhasanSFC/compliance-kit)
model cards.

## Development

```
pip install -e . pytest
pytest
```

MIT License.
