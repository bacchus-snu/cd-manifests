import contextlib
import datetime
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import gpu_idle  # noqa: E402

T0 = 1_800_000_000
HOUR = 3600
CONFIG = {"mode": "enforce", "idle_minutes": 60, "busy_percent": 5, "grace_minutes": 60, "exempt_accounts": []}


def date(seconds):
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+0000")


class FakeState:
    def __init__(self):
        self.cut, self.saves = {}, 0

    def save(self):
        self.saves += 1


class Cloud:
    """Instance "a" with a 36 hour lease from T0, and what Prometheus says about it."""

    def __init__(self, config=CONFIG):
        self.config, self.state, self.calls = dict(config), FakeState(), []
        self.vms = {"a": {"id": "a", "account": "hong", "name": "vm", "leaseexpirydate": date(T0 + 36 * HOUR), "leasehours": 36,
                          "leaseexpiryaction": "STOP"}}
        self.idle, self.percent = {"a"}, {"a": 0.0}

    def set_lease(self, i, end):
        self.calls.append((i, end))
        self.vms[i]["leaseexpirydate"] = date(end)

    def run(self, now, set_lease=None):
        out = io.StringIO()
        with mock.patch.object(gpu_idle, "idle_instances", lambda config: set(self.idle)), \
                mock.patch.object(gpu_idle, "busiest", lambda minutes: dict(self.percent)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            self.failed = gpu_idle.run(self.config, self.state, now, self.vms, set_lease or self.set_lease)
        return out.getvalue()

    def end(self):
        return gpu_idle.lease_end(self.vms["a"])


class RunTest(unittest.TestCase):
    NOW = T0 + 5 * HOUR

    def test_idle_is_cut_once(self):
        c = Cloud()
        c.run(self.NOW)
        c.run(self.NOW + 300)
        self.assertEqual(c.calls, [("a", self.NOW + HOUR)])

    def test_used_again_gets_the_old_end_back(self):
        c = Cloud()
        c.run(self.NOW)
        c.idle, c.percent = set(), {"a": 80.0}
        c.run(self.NOW + 300)
        self.assertEqual(c.end(), T0 + 36 * HOUR)
        self.assertEqual(c.state.cut, {})

    def test_no_metrics_gets_the_old_end_back(self):
        c = Cloud()
        c.run(self.NOW)
        c.idle, c.percent = set(), {}
        c.run(self.NOW + 300)
        self.assertEqual(c.end(), T0 + 36 * HOUR)

    def test_renewal_is_kept_and_restarts_the_count(self):
        c = Cloud()
        c.run(self.NOW)
        renewed = self.NOW + 600
        c.vms["a"]["leaseexpirydate"] = date(renewed + 36 * HOUR)
        c.run(renewed + 60)
        c.run(renewed + 59 * 60)
        self.assertEqual(c.end(), renewed + 36 * HOUR)
        c.run(renewed + 61 * 60)
        self.assertEqual(c.end(), renewed + 121 * 60)

    def test_just_started_is_left_alone(self):
        c = Cloud()
        c.run(T0 + 59 * 60)
        self.assertEqual(c.calls, [])

    def test_staff_extension_is_left_alone(self):
        c = Cloud()
        c.vms["a"]["leaseexpirydate"] = date(self.NOW + 100 * HOUR)
        c.run(self.NOW)
        self.assertEqual(c.calls, [])

    def test_staff_extension_after_the_cut_is_left_alone(self):
        c = Cloud()
        c.run(self.NOW)
        c.vms["a"]["leaseexpirydate"] = date(self.NOW + 100 * HOUR)
        c.run(self.NOW + 300)
        self.assertEqual(c.end(), self.NOW + 100 * HOUR)
        self.assertEqual(c.state.cut, {})

    def test_exempt_accounts_are_left_alone(self):
        c = Cloud({**CONFIG, "exempt_accounts": ["hong"]})
        c.vms["b"] = dict(c.vms["a"], id="b", account="hongs")
        c.vms["p"] = {k: v for k, v in c.vms["a"].items() if k != "account"} | {"id": "p", "project": "hong"}
        c.idle |= {"b", "p"}
        c.run(self.NOW)
        self.assertEqual(c.calls, [("b", self.NOW + HOUR), ("p", self.NOW + HOUR)])

    def test_exempted_after_the_cut_gets_the_old_end_back(self):
        c = Cloud()
        c.run(self.NOW)
        c.config["exempt_accounts"] = ["hong"]
        c.run(self.NOW + 300)
        c.run(self.NOW + 600)
        self.assertEqual(c.end(), T0 + 36 * HOUR)
        self.assertEqual(c.state.cut, {})

    def test_sooner_end_is_left_alone(self):
        c = Cloud()
        c.run(T0 + 35 * HOUR + 600)
        self.assertEqual(c.calls, [])

    def test_only_leases_that_stop(self):
        for change in ({"leaseexpiryaction": "DESTROY"}, {"leaseexpiryaction": None}, {"leasehours": None}):
            c = Cloud()
            c.vms["a"].update(change)
            c.run(self.NOW)
            self.assertEqual(c.calls, [], change)

    def test_stopped_is_forgotten(self):
        c = Cloud()
        c.run(self.NOW)
        c.vms = {}
        c.run(self.NOW + HOUR)
        self.assertEqual(c.state.cut, {})

    def test_report_never_sets_a_lease(self):
        c = Cloud({**CONFIG, "mode": "report"})
        self.assertIn("would be stopped at", c.run(self.NOW))
        self.assertNotIn("would", c.run(self.NOW + 300))  # said once
        self.assertIn("would have been stopped now", c.run(self.NOW + HOUR))
        self.assertNotIn("would", c.run(self.NOW + HOUR + 300))
        c.idle, c.percent = set(), {"a": 50.0}
        self.assertIn("in use again after the stop", c.run(self.NOW + 2 * HOUR))
        self.assertEqual((c.calls, c.state.cut), ([], {}))

    def test_switching_to_enforce_gives_the_full_warning(self):
        c = Cloud({**CONFIG, "mode": "report"})
        c.run(self.NOW)
        c.config["mode"] = "enforce"
        c.run(self.NOW + 2 * HOUR)
        self.assertEqual(c.calls, [("a", self.NOW + 3 * HOUR)])

    def test_switching_to_report_gives_the_old_ends_back(self):
        c = Cloud()
        c.run(self.NOW)
        c.config["mode"] = "report"
        c.run(self.NOW + 300)
        self.assertEqual(c.end(), T0 + 36 * HOUR)

    def test_the_old_end_is_saved_before_the_cut(self):
        c = Cloud()

        def fails(i, end):
            self.assertEqual(c.state.cut["a"]["old"], T0 + 36 * HOUR)
            self.assertEqual(c.state.saves, 1)
            raise OSError("no answer")
        c.run(self.NOW, fails)
        self.assertEqual(c.failed, ["a"])
        c.run(self.NOW + 300)  # it had not been cut: decided anew
        self.assertEqual(c.end(), self.NOW + 300 + HOUR)

    def test_a_cut_whose_answer_was_lost_can_be_given_back(self):
        c = Cloud()

        def lost(i, end):
            c.set_lease(i, end)
            raise OSError("timed out")
        c.run(self.NOW, lost)
        c.idle, c.percent = set(), {"a": 80.0}
        c.run(self.NOW + 300)
        self.assertEqual(c.end(), T0 + 36 * HOUR)

    def test_one_failure_does_not_hold_up_the_others(self):
        c = Cloud()
        c.vms["b"] = dict(c.vms["a"], id="b")
        c.idle.add("b")

        def fails_for_a(i, end):
            if i == "a":
                raise OSError("no")
            c.set_lease(i, end)
        c.run(self.NOW, fails_for_a)
        self.assertEqual((c.failed, c.calls), (["a"], [("b", self.NOW + HOUR)]))


class IdleTest(unittest.TestCase):
    def test_needs_low_use_and_complete_data(self):
        percent = {"idle": 5.0, "busy": 6.0, "gap": 0.0}
        samples = {"idle": 116.0, "busy": 120.0, "gap": 100.0}
        with mock.patch.object(gpu_idle, "prometheus", lambda q: samples if "count_over_time" in q else percent):
            self.assertEqual(gpu_idle.idle_instances(CONFIG), {"idle"})


class InstancesTest(unittest.TestCase):
    def test_running_gpu_instances_with_a_lease(self):
        vm = {"state": "Running", "gpucount": 1, "leaseexpirydate": date(T0)}
        own = [dict(vm, id="a"), dict(vm, id="cpu", gpucount=0), dict(vm, id="off", state="Stopped"), {**vm, "id": "free", "leaseexpirydate": None}]

        def cloudstack(command, **params):
            return {"virtualmachine": [dict(vm, id="p")] if "projectid" in params else own}
        with mock.patch.object(gpu_idle, "cloudstack", cloudstack):
            self.assertEqual(set(gpu_idle.gpu_instances()), {"a", "p"})


class ConfigTest(unittest.TestCase):
    def load(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".toml") as f:
            f.write(text)
            f.flush()
            return gpu_idle.load_config(f.name)

    def test_the_file_in_the_repo(self):
        self.assertEqual(gpu_idle.load_config(os.path.join(HERE, "gpu-idle.toml")), {**CONFIG, "mode": "report"})

    def test_refuses_mistakes(self):
        good = {"mode": '"enforce"', "idle_minutes": "60", "busy_percent": "5", "grace_minutes": "60", "exempt_accounts": '["hong"]'}
        self.load("\n".join(f"{k} = {v}" for k, v in good.items()))
        for change in ({"mode": '"on"'}, {"idle_minutes": "6"}, {"grace_minutes": "0"}, {"busy_percent": "90"}, {"idle_minutes": '"60"'},
                       {"idle_minute": "60"}, {"exempt_accounts": '"hong"'}, {"exempt_accounts": "[1]"}, {"exempt_accounts": '["hong "]'}):
            with self.assertRaises(ValueError, msg=change):
                self.load("\n".join(f"{k} = {v}" for k, v in {**good, **change}.items()))


if __name__ == "__main__":
    unittest.main()
