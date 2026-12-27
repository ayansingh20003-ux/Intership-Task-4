import unittest
from vulntriage.versions import compare

class SixRequiredVersionChecks(unittest.TestCase):
    def test_six_pairs(self):
        cases = [
            ("jsreg", "1.10.0", "1.9.3", 1),
            ("jsreg", "2.0.0-rc.1", "2.0.0", -1),
            ("pyreg", "1.10", "1.9.3", 1),
            ("pyreg", "2.0", "2.0.0", 0),
            ("osdeb", "1.2.13-2+deb12u2", "1.2.13-2+deb12u1", 1),
            ("osdeb", "2.6.0~rc1-1", "2.6.0-1", -1),
        ]
        for eco, a, b, expected in cases:
            with self.subTest(eco=eco, a=a, b=b):
                self.assertEqual(compare(eco, a, b), expected)

if __name__ == "__main__":
    unittest.main()
