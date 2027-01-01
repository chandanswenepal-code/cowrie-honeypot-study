# Local setup (Kali)

    mkdir -p ~/my-honeypot && cd ~/my-honeypot
    python3 -m venv cowrie-env
    source cowrie-env/bin/activate
    pip install cowrie
    cowrie init
    cowrie start
    ssh -p 2222 -o PubkeyAuthentication=no root@127.0.0.1
    cowrie stop

Tested with Cowrie 3.1.14. Logs are written to var/log/cowrie/cowrie.json.
