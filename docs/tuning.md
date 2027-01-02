# Tuning and false positives

Change thresholds in `rules.json`, then run `python3 analysis/evaluate.py`.

- Lower values catch more attacks and raise more false alarms.
- R3 can flag an administrator checking a server.
- R4 can flag a normal update download.
- Very slow guessing and other download tools are still missed.
