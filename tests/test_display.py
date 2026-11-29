import unittest
from task_display import display

class StatusEvidence(unittest.TestCase):
    def task(self, status, verified=False):
        return display({"name":"demo_task","status":status,"verified":verified,
                        "start_time":100,"end_time":120}, now=130)
    def test_return_without_verification_is_not_done(self):
        self.assertEqual(self.task("COMPLETED")["status_label"], "Returned · unverified")
    def test_verified_completion_is_done(self):
        self.assertEqual(self.task("COMPLETED",True)["status_label"], "Done")
    def test_approval_is_distinct_from_running(self):
        self.assertEqual(self.task("AWAITING_APPROVAL")["section"], "approval")
        self.assertFalse(self.task("AWAITING_APPROVAL")["can_stop"])
    def test_failure_and_cancellation_are_distinct(self):
        self.assertEqual(self.task("FAILED")["status_label"], "Failed")
        self.assertEqual(self.task("CANCELLED")["status_label"], "Stopped")

if __name__ == "__main__": unittest.main()
