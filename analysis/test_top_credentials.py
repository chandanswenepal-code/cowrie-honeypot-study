import unittest
from top_credentials import count_credentials


class CountTest(unittest.TestCase):
    def test_counts_and_skips_other_events(self):
        lines = [
            '{"username": "root", "password": "a"}',
            '{"username": "root", "password": "b"}',
            '{"eventid": "cowrie.session.closed"}',
        ]
        users, passwords = count_credentials(lines)
        self.assertEqual(users["root"], 2)
        self.assertEqual(passwords["a"], 1)
        self.assertEqual(sum(passwords.values()), 2)


if __name__ == "__main__":
    unittest.main()
