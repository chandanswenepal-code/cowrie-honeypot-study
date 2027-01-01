# Cowrie Honeypot Study

Collecting attacker behaviour safely, turning it into tested detection rules and reporting what I learn.

**Status:** Day 1 complete (local test). No public deployment and no real attack data yet.

## Planned design
```mermaid
flowchart LR
    A[Internet visitors] --> B[Isolated cloud server<br/>Cowrie honeypot]
    B --> C[JSON logs]
    C --> D[Python analyser]
    D --> E[Detection rules]
    E --> F[Report and dashboard]
```

## Progress
- [x] Local Cowrie setup and first log evidence
- [ ] Python log analyser with tests
- [ ] Secure server deployment
- [ ] Detection rules mapped to MITRE ATT&CK
- [ ] Dashboard and final report

## Documentation
- [Local setup](docs/setup.md)
- [Day 1 log](logs/day-01.md)
- [Day 1 evidence](logs/day-01-local-test.jsonl) (my own test, not a real attack)

## Safety
No public honeypot from home. Keys and secrets stay out of Git. Attacker files are never run, and real IP addresses will be masked.

Built with guidance from an AI assistant.
