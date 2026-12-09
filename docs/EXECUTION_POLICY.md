# Offline Daily Execution & Escalation Policy

Wire the daily schedule via local systemd timer or cron (`0 2 * * *`) with strict promotion rules so autonomous healing never introduces silent regressions.

| Finding Severity | Patch Gate Outcome | Automated Harness Action |
|---|---|---|
| Low / Medium | `verify_patch()` PASS | Commit patch to `heal/daily-YYYYMMDD` branch; update `.stackalign/baseline.json`. |
| High / Critical | `verify_patch()` PASS | Commit patch to `heal/daily-YYYYMMDD` branch, flag for priority human sign-off, emit SARIF alert. |
| Any Severity | `verify_patch()` FAIL | Discard patch immediately; log raw VerifiedFinding + failure reason into `open_risks` in DAILY_DIGEST. |
| Harness Fault | Schema / Timeout Error | Exit with code 2; preserve previous day's `baseline.json` untouched. |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Clean — no blocking findings |
| 1 | Blocking (Critical / High) findings confirmed |
| 2 | Harness / schema / runtime fault |

## Recommended systemd unit sketch

```ini
[Unit]
Description=Shift-Left Proactive Security daily proactive security scan

[Service]
Type=oneshot
WorkingDirectory=/path/to/target/repo
ExecStart=/usr/bin/python -m stackalign.cli scan /path/to/target/repo --verify-cmd "pytest -q"
```

```ini
[Unit]
Description=Shift-Left Proactive Security daily timer

[Timer]
OnCalendar=*-*-* 02:00:00
Persistent=true

[Install]
WantedBy=timers.target
```
