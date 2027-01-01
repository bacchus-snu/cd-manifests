import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import vmauth_config  # noqa: E402

A = "4f6c2a1e-8b3d-4c5f-9a7e-123456789abc"
B = "6f1c2a9e-0b4d-4e8a-9c3f-2d7e5b1a8c04"
SECRET = "test-secret"
TOKEN_A = "jfNjbdzoTOEnYfryA0syOjQbtHUAMjNO3RaABVFNrzQ"  # the management server's test vector
RELAY = "http://relay:8429"


class VmauthConfigTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.path = os.path.join(tmp.name, "auth.json")
        self.vms = {"own": [{"id": A, "state": "Running"}], "projects": [{"id": B, "state": "Stopped"}]}
        self.calls = []

    def cloudstack(self, command, **params):
        self.calls.append((command, params))
        found = self.vms["projects" if params.get("projectid") == -1 else "own"]
        if callable(found):
            found = found()
        if isinstance(found, Exception):
            raise found
        start = (params["page"] - 1) * params["pagesize"]
        return {"virtualmachine": found[start:start + params["pagesize"]]}

    def update(self, secret=SECRET):
        out = io.StringIO()
        with mock.patch.object(vmauth_config, "cloudstack", self.cloudstack), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            self.ok = vmauth_config.update(self.path, secret, RELAY)
        return out.getvalue()

    def users(self):
        with open(self.path) as f:
            config = json.load(f)
        self.assertEqual(list(config), ["users"])
        return {u["name"]: u for u in config["users"]}

    def test_token_vector(self):
        self.assertEqual(vmauth_config.token(SECRET, A), TOKEN_A)

    def test_one_entry_per_instance_projects_and_stopped_included(self):
        self.update()
        self.assertTrue(self.ok)
        self.assertEqual(self.users(), {
            i: {"name": i, "bearer_token": token, "max_concurrent_requests": 4, "url_map": [
                {"src_paths": ["/api/v1/write"], "url_prefix": f"{RELAY}/?extra_label=instance_id={i}"}]}
            for i, token in ((A, TOKEN_A), (B, vmauth_config.token(SECRET, B)))})
        self.assertEqual({p.get("projectid") for _, p in self.calls}, {None, -1})
        self.assertTrue(all("state" not in p and p["listall"] == "true" for _, p in self.calls))

    def test_an_instance_listed_twice_has_one_entry(self):
        # vmauth refuses a file with a repeated token, and prints the token
        self.vms["projects"] = [{"id": A}]
        self.update()
        with open(self.path) as f:
            self.assertEqual(len(json.load(f)["users"]), 1)

    def test_every_page_is_read(self):
        self.vms["own"] = [{"id": f"i-{n}"} for n in range(vmauth_config.LIST_PAGE_SIZE + 1)]
        self.update()
        self.assertEqual(len(self.users()), vmauth_config.LIST_PAGE_SIZE + 2)

    def pages(self):
        return [(p.get("projectid"), p["page"]) for _, p in self.calls]

    def test_a_listing_of_one_page_is_read_once(self):
        self.update()
        self.assertEqual(self.pages(), [(None, 1), (-1, 1)])

    def test_a_longer_listing_is_read_twice(self):
        self.vms["own"] = [{"id": f"i-{n}"} for n in range(vmauth_config.LIST_PAGE_SIZE + 1)]
        self.update()
        self.assertTrue(self.ok)
        self.assertEqual(self.pages(), [(None, 1), (None, 2), (None, 1), (None, 2), (-1, 1)])

    def test_a_listing_that_changes_between_its_pages_is_a_failed_one(self):
        everyone = [{"id": f"i-{n}"} for n in range(600)]
        self.vms["own"] = everyone
        self.update()
        with open(self.path) as f:
            before = f.read()
        # i-0 goes after the first page: i-500 moves to that page and no page shows it
        self.calls = []
        self.vms["own"] = lambda: everyone if len(self.calls) == 1 else everyone[1:]
        out = self.update()
        self.assertFalse(self.ok)
        self.assertIn("changed", out)
        with open(self.path) as f:
            self.assertEqual(f.read(), before)
        self.update()
        self.assertTrue(self.ok)
        self.assertNotIn("i-0", self.users())
        self.assertIn("i-500", self.users())

    def test_keeps_trying_however_often_it_fails(self):
        made = []

        def update(*args):
            made.append(args)
            if len(made) == 100:
                raise KeyboardInterrupt
            return False

        env = {"GUEST_METRICS_TOKEN_SECRET": SECRET, "RELAY_URL": f"{RELAY}/", "VMAUTH_CONFIG": self.path}
        with mock.patch.dict(os.environ, env), mock.patch.object(vmauth_config, "update", update), \
                mock.patch.object(vmauth_config, "metrics_secret", lambda: SECRET), \
                mock.patch.object(vmauth_config.time, "sleep"), self.assertRaises(KeyboardInterrupt):
            vmauth_config.main()
        self.assertEqual(made, [(self.path, SECRET, RELAY)] * 100)

    def test_an_instance_that_is_gone_loses_its_entry(self):
        self.update()
        self.vms["own"] = []
        self.update()
        self.assertEqual(list(self.users()), [B])

    def test_a_failed_listing_keeps_the_last_file(self):
        self.update()
        with open(self.path) as f:
            before = f.read()
        for part in ("own", "projects"):
            good, self.vms[part] = self.vms[part], OSError("connection refused")
            out = self.update()
            self.assertFalse(self.ok)
            self.assertIn("connection refused", out)
            with open(self.path) as f:
                self.assertEqual(f.read(), before)
            self.vms[part] = good

    def test_a_first_failure_writes_no_file(self):
        self.vms["own"] = OSError("connection refused")
        self.update()
        self.assertEqual(os.listdir(self.dir), [])

    def test_the_file_is_replaced_whole_and_private(self):
        self.update()
        first = os.stat(self.path)
        self.assertEqual(first.st_mode & 0o777, 0o600)
        self.assertEqual(self.update(), "", "nothing to say about an unchanged file")
        self.assertEqual(os.stat(self.path).st_ino, first.st_ino)
        self.vms["own"].append({"id": "i-new"})
        self.update()
        self.assertNotEqual(os.stat(self.path).st_ino, first.st_ino)
        self.assertEqual(os.listdir(self.dir), ["auth.json"])

    def test_neither_the_secret_nor_a_token_is_printed(self):
        out = self.update()
        self.vms["own"] = ValueError(f"unknown url type: x?{SECRET}{TOKEN_A}")
        out += self.update()
        self.assertIn("2 instances", out)
        self.assertIn("ValueError", out)
        for hidden in (SECRET, TOKEN_A, vmauth_config.token(SECRET, B)):
            self.assertNotIn(hidden, out)

    def test_the_secret_is_the_one_the_management_server_keeps(self):
        # CloudStack trims a setting's value
        self.assertEqual(vmauth_config.metrics_secret({"GUEST_METRICS_TOKEN_SECRET": f" {SECRET}\n"}), SECRET)
        for env in ({}, {"GUEST_METRICS_TOKEN_SECRET": " \n"}):
            with self.assertRaisesRegex(ValueError, "GUEST_METRICS_TOKEN_SECRET"):
                vmauth_config.metrics_secret(env)
