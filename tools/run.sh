#!/bin/bash
# Starts a clean Cowrie log, simulates the attack, then runs tests and detections.
set -e
cd "$(dirname "$0")/.."
REPO=$PWD
command -v sshpass >/dev/null || sudo apt install -y sshpass
cd ~/my-honeypot && source cowrie-env/bin/activate
cowrie stop >/dev/null 2>&1 || true
sleep 2; rm -f var/log/cowrie/cowrie.json
cowrie start >/dev/null 2>&1; sleep 8
bash "$REPO/tools/simulate.sh"; sleep 3
cowrie stop >/dev/null 2>&1
cd "$REPO"
mkdir -p results
python3 -m unittest discover -s analysis
python3 analysis/detect.py ~/my-honeypot/var/log/cowrie/cowrie.json
