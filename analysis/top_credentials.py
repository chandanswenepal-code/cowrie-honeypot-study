import json
from collections import Counter


def count_credentials(lines):
    users = Counter()
    passwords = Counter()
    for line in lines:
        record = json.loads(line)
        if "password" in record:
            users[record["username"]] += 1
            passwords[record["password"]] += 1
    return users, passwords


if __name__ == "__main__":
    with open("logs/day-01-local-test.jsonl") as logfile:
        users, passwords = count_credentials(logfile)
    print("Usernames:", users.most_common())
    print("Passwords:", passwords.most_common())
