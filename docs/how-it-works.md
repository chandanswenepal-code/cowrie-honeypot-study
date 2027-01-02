# How it works
`tools/simulate.sh` makes the traffic, Cowrie records it, and `analysis/detect.py` keeps only the needed fields, applies the rules and writes `results/`. Keys are never copied from the log.
