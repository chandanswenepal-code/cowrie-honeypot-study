# Cowrie Honeypot Detection Lab

**In one minute:** I ran an SSH honeypot in my own lab, simulated an attack against it, and wrote Python rules that detect each stage and map it to MITRE ATT&CK.

> The attack data is **simulated by me**, not from real attackers. Nothing was exposed to the internet.

```mermaid
flowchart LR
    A[Simulated attacker] --> B[Cowrie honeypot] --> C[JSON log] --> D[Python rules] --> E[Alerts and dashboard]
```

| Rule | Detects | Trigger | ATT&CK |
| --- | --- | --- | --- |
| R1 | Password guessing | 5 failures from one address in 60 s | T1110.001 |
| R2 | Success after failures | success after 3 failures in 5 min | T1110 |
| R3 | System discovery | 3 different discovery items from one address in 5 min | T1082 / T1033 |
| R4 | Tool download attempt | wget, curl, tftp or ftpget | T1105 |
| R5 | Slow password guessing | 5 failures from one address in 1 hour | T1110.001 |
| R6 | Same password from many sources | 3 addresses in 10 min | T1110.003 |

**[How well do the rules work?](EVALUATION.md)** Measured on labelled synthetic cases, including where they fail.

**More:** [Tuning](docs/tuning.md) · [Sigma rules](detections)

**Run it:** `bash tools/run.sh` · **Report:** [REPORT.md](REPORT.md) · **Alerts:** [alerts.json](results/alerts.json)

Built with help from an AI assistant.
