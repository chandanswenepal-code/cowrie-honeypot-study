import json

lines = open("logs/day-01-local-test.jsonl").readlines()

failed = 0
success = 0

for line in lines:
    event = json.loads(line)["eventid"]
    if event == "cowrie.login.failed":
        failed = failed + 1
    if event == "cowrie.login.success":
        success = success + 1

print("Failed logins:", failed)
print("Successful logins:", success)
