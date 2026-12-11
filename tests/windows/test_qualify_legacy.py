import unittest

from qualify_legacy import no_psec, verified_selection


class LegacyAcceptanceGateTests(unittest.TestCase):
    def test_only_explicit_false_from_real_baseline_counts(self):
        for value, expected in [(False, True), (True, False), (0, False), (None, False)]:
            with self.subTest(value=value):
                self.assertIs(no_psec({
                    "backend": "windows.mxc",
                    "probe": {"details": {"psec_api_present": value}},
                }), expected)
        self.assertFalse(no_psec({"backend": "windows.legacy", "probe": {
            "details": {"psec_api_present": False},
        }}))
        self.assertFalse(no_psec({"backend": "windows.mxc", "probe": None}))

    def test_requires_full_legacy_policy_with_no_workload_launched(self):
        for backend, network, executed, compiled, expected in [
            ("windows.legacy", "equivalent", False, True, True),
            ("windows.mxc", "native", False, True, False),
            ("windows.legacy", "unsupported", False, True, False),
            ("windows.legacy", "native", True, True, False),
            ("windows.legacy", "native", False, False, False),
        ]:
            with self.subTest(backend=backend, network=network, executed=executed, compiled=compiled):
                self.assertIs(verified_selection({
                    "execution_enforcement": {"backend": backend, "controls": {
                        "identity": "native", "filesystem": "equivalent", "network": network,
                    }},
                    "workload_executed": executed,
                    "execution_policy_compiled": compiled,
                }), expected)


if __name__ == "__main__":
    unittest.main()
