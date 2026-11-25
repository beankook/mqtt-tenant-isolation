# Tenants That Leak Through Time (mqtt-tenant-isolation)

A defensive-security Harbor task for the Collinear AI take-home (MTS Research, Cybersecurity), by Srinidhi Sudarsan.

A multi-tenant Mosquitto 2.0.18 broker must be locked down per tenant while keeping the persisted state that legitimately belongs to the platform (retained configs, queued commands, sessions) across deploys and identity changes.

**Full write-up: [RUN_REPORT.md](RUN_REPORT.md)**

## Results

Claude Opus 5.5 (high effort), 4 runs per version:

| Version | Result | Target |
|---|---|---|
| Baseline | 4 of 4 | at least 3 of 4 |
| Hardened | 0 of 4 | at most 1 of 4 |
| Hardened + hint | 3 of 4 | at least 3 of 4 |

The oracle passes and nop fails in both versions.

## What's here

| Path | Contents |
|---|---|
| `RUN_REPORT.md` | How the task was designed, probed, hardened and validated; every run's result and the failure analysis |
| `figures/` | Diagrams used in the report |
| `mqtt-tenant-isolation-baseline/` | Baseline task (tag `v1.4-baseline`) |
| `mqtt-tenant-isolation-hardened/` | Hardened task (tag `v6-hardened`), including `hint.md` |

Each task folder has `instruction.md`, `task.toml`, `environment/`, `solution/` (the oracle) and `tests/`. The verifier code in `tests/` is the same in both versions.

## Running it

```bash
harbor run -p ./mqtt-tenant-isolation-hardened --agent oracle --verifier-timeout-multiplier 3
harbor run -p ./mqtt-tenant-isolation-hardened --agent claude-code --model openrouter/anthropic/claude-opus-5.5 \
  --base-url https://openrouter.ai/api --api-key-name OPENROUTER_API_KEY --effort high -k 4 -n 1 \
  --agent-setup-timeout-multiplier 4 --verifier-timeout-multiplier 3
```

The API key is read from the `OPENROUTER_API_KEY` environment variable and is never stored in this repo. All credentials in the task worlds are fake.

Run logs, transcripts and helper scripts are kept in my working repo and are available on request.
