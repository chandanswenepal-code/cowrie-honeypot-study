# Rule evaluation

Small, hand-written synthetic cases. This shows behaviour and limits, not real-world accuracy.

| Case | Malicious | Alerts | Outcome |
| --- | --- | --- | --- |
| Fast guessing | Yes | R1 | TP |
| Slow guessing, every 2 min | Yes | R5 | TP |
| Spraying from 4 addresses | Yes | R6 | TP |
| Recon after login | Yes | R3 | TP |
| Script download | Yes | R4 | TP |
| Very slow guessing, every 20 min | Yes | none | FN |
| Download with another tool | Yes | none | FN |
| One typo then success | No | none | TN |
| Normal admin commands | No | none | TN |
| Admin checking a server | No | R3 | FP |
| Admin downloading an update | No | R4 | FP |

**Precision:** 71% (5 of 7 flagged cases were malicious). **Recall:** 71% (5 of 7 malicious cases were flagged).

TP: correctly flagged. FP: false alarm. TN: correctly quiet. FN: missed.
