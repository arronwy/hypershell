import unittest

from smoke import launch_failure_passed


class WindowsPublicContractTests(unittest.TestCase):
    def test_process_launch_failure_is_platform_independent(self):
        self.assertTrue(launch_failure_passed(125, b"", b"CreateProcessW failed"))
        self.assertTrue(launch_failure_passed(125, b"", "Windows workload could not start"))
        self.assertFalse(launch_failure_passed(1, b"", b"valid diagnostic"))
        self.assertFalse(launch_failure_passed(125, b"workload output", b"valid diagnostic"))
        self.assertFalse(launch_failure_passed(125, b"", b" \r\n"))


if __name__ == "__main__":
    unittest.main()
