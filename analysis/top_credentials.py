import json
from collections import Counter

lines = open("logs/day-01-local-test.jsonl").readlines()
users = Counter()
passwords = Counter()

for line in lines:
    record = json.loads(line)
    users[record["username"]] += 1
    passwords[record["password"]] += 1

print("Usernames:", users.most_common())
print("Passwords:", passwords.most_common())
