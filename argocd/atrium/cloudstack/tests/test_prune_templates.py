from datetime import datetime, timezone
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import prune_templates as pt


def gpu_tmpl(
    tid,
    profile,
    run,
    attempt=1,
    *,
    created="2026-11-01T00:00:00+0000",
    public=False,
    featured=False,
    account="admin",
    templatetype="USER",
    vmagent=True,
):
    tags = [{"key": "vmagent", "value": "true"}] if vmagent else []
    return {
        "id": tid,
        "name": f"ubuntu-26.04-{profile}-{run}-{attempt}",
        "templatetype": templatetype,
        "ispublic": public,
        "isfeatured": featured,
        "account": account,
        "created": created,
        "tags": tags,
    }


class SelectObsoleteTemplatesTest(unittest.TestCase):
    NOW = datetime(2026, 12, 25, 0, 0, tzinfo=timezone.utc)

    def test_keeps_newest_three_hidden_and_respects_catalog_age_and_refs(self):
        templates = [
            gpu_tmpl("t-cur", "a100", 105, public=True, featured=True),
            gpu_tmpl("t-104", "a100", 104),
            gpu_tmpl("t-103", "a100", 103),
            gpu_tmpl("t-102", "a100", 102),
            gpu_tmpl("t-101-old", "a100", 101),
            gpu_tmpl("t-100-vm", "a100", 100),
            gpu_tmpl("t-99-vol", "a100", 99),
            gpu_tmpl("t-98-young", "a100", 98, created="2026-12-20T00:00:00+0000"),
            gpu_tmpl("t-97-no-tag", "a100", 97, vmagent=False),
            gpu_tmpl("t-96-user", "a100", 96, account="alice"),
            gpu_tmpl("t-95-sys", "a100", 95, templatetype="SYSTEM"),
            gpu_tmpl("t-94-public", "a100", 94, public=True),
            gpu_tmpl("t-1000-num", "a100", 1000),
            {
                "id": "t-stock",
                "name": "debian-13-20260914",
                "templatetype": "USER",
                "ispublic": False,
                "isfeatured": False,
                "account": "admin",
                "created": "2026-09-14T00:00:00+0000",
                "tags": [],
            },
            gpu_tmpl("t-g-4", "gtx1080", 4),
            gpu_tmpl("t-g-3", "gtx1080", 3),
            gpu_tmpl("t-g-2", "gtx1080", 2),
            gpu_tmpl("t-g-1", "gtx1080", 1),
        ]
        catalog = {"ubuntu-26.04-a100-105-1", "ubuntu-26.04-a100-1000-1"}
        refs = pt.referenced_template_ids(
            [{"templateid": "t-100-vm"}],
            [{"templateid": "t-99-vol"}],
        )
        selected = pt.select_obsolete_templates(
            templates, catalog, refs, keep_hidden=3, min_age_days=14, now=self.NOW
        )
        self.assertEqual(
            [tmpl["id"] for _, tmpl in selected],
            ["t-101-old", "t-g-1"],
        )

    def test_numeric_sort_distinguishes_999_and_1000(self):
        templates = [
            gpu_tmpl("t-1002", "a100", 1002),
            gpu_tmpl("t-1001", "a100", 1001),
            gpu_tmpl("t-1000", "a100", 1000),
            gpu_tmpl("t-999", "a100", 999),
        ]
        selected = pt.select_obsolete_templates(
            templates, set(), set(), keep_hidden=3, min_age_days=14, now=self.NOW
        )
        self.assertEqual([tmpl["id"] for _, tmpl in selected], ["t-999"])


if __name__ == "__main__":
    unittest.main()
