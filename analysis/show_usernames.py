import json

lines = open("logs/day-01-local-test.jsonl").readlines()

for line in lines:
    print(json.loads(line)["username"])
