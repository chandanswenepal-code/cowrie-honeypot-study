# Incident report: simulated SSH intrusion

## Summary
One source guessed passwords for `root`, got in, looked around the system and tried to download a script. The rules flagged each stage.

## Timeline
1. Repeated failed logins (R1).
2. A successful login after the failures (R2).
3. Discovery commands such as `whoami` and `uname -a`. They ran in separate sessions, so R3 groups them by source address (R3). My first version grouped by session and missed them; live testing exposed this.
4. A `wget` download attempt (R4).

## Response on a real system
Block the source, change the password, disable password login for root, use SSH keys and check for downloaded files.

## Limits
Simulated data from one local address. Guessing slower than five tries an hour evades R1 and R5. R3 misses discovery spread over more than five minutes. R4 can flag legitimate downloads. A honeypot is not a real server.
