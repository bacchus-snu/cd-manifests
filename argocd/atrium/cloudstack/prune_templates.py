#!/usr/bin/env python3
"""Delete retired, unreferenced GPU templates from CloudStack secondary storage.

Targets only hidden admin-owned USER templates produced by cloudstack-image
(name matching ubuntu-26.04-<profile>-<run_id>-<run_attempt> and tagged
vmagent=true) that are no longer in the local or remote catalog, keeping the
newest templates per profile and skipping any template still referenced by a
VM or volume or created within the grace window.
"""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
import re
import time
import tomllib
import urllib.parse
import urllib.request

LIST_PAGE_SIZE = 500
MANAGED_GPU_RE = re.compile(
    r"^ubuntu-26\.04-(?P<profile>[a-z0-9-]+)-(?P<run>\d+)-(?P<attempt>\d+)$"
)
VMAGENT_TAG = ("vmagent", "true")


def cloudstack(command, **params):
    api_url = os.environ["CLOUDSTACK_API_URL"]
    api_key = os.environ["CLOUDSTACK_API_KEY"].strip()
    secret_key = os.environ["CLOUDSTACK_SECRET_KEY"].strip()
    params.update(command=command, response="json", apikey=api_key)
    query = "&".join(
        f"{k}={urllib.parse.quote(str(v), safe='-_.*')}"
        for k, v in sorted(params.items(), key=lambda kv: kv[0].lower())
    )
    digest = hmac.new(
        secret_key.encode(), query.lower().encode(), hashlib.sha1
    ).digest()
    signature = urllib.parse.quote(base64.b64encode(digest).decode(), safe="")
    with urllib.request.urlopen(
        f"{api_url}?{query}&signature={signature}", timeout=30
    ) as resp:
        body = json.load(resp)
    return body[f"{command.lower()}response"]


def cloudstack_list(command, key, **params):
    items, page = [], 1
    while True:
        batch = cloudstack(
            command, page=page, pagesize=LIST_PAGE_SIZE, **params
        ).get(key, [])
        items += batch
        if len(batch) < LIST_PAGE_SIZE:
            return items
        page += 1


def wait_for_job(jobid, timeout=300, interval=2):
    deadline = time.monotonic() + timeout
    while True:
        result = cloudstack("queryAsyncJobResult", jobid=jobid)
        if result.get("jobstatus") == 1:
            return result
        if result.get("jobstatus") == 2:
            err = (result.get("jobresult") or {}).get("errortext")
            raise RuntimeError(f"job {jobid} failed: {err}")
        if time.monotonic() > deadline:
            raise RuntimeError(f"job {jobid} still running after {timeout}s")
        time.sleep(interval)


def load_catalog_names(catalog_path, catalog_url):
    names = set()
    with open(catalog_path, "rb") as f:
        for entry in tomllib.load(f).get("template", []):
            if entry.get("name"):
                names.add(entry["name"])
    if not catalog_url:
        raise ValueError("TEMPLATE_CATALOG_URL must be set")
    with urllib.request.urlopen(catalog_url, timeout=15) as resp:
        entries = tomllib.loads(resp.read().decode("utf-8")).get("template", [])
    if not entries:
        raise ValueError(f"Remote catalog {catalog_url} contains no templates")
    for entry in entries:
        if entry.get("name"):
            names.add(entry["name"])
    return names


def parse_created(value):
    if not value:
        return None
    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S%z")
    except ValueError:
        return None
    return dt.astimezone(timezone.utc)


def has_vmagent_tag(template):
    return any(
        (tag.get("key"), tag.get("value")) == VMAGENT_TAG
        for tag in template.get("tags", [])
    )


def referenced_template_ids(vms, volumes):
    refs = set()
    for item in vms:
        if item.get("templateid"):
            refs.add(item["templateid"])
    for item in volumes:
        if item.get("templateid"):
            refs.add(item["templateid"])
    return refs


def select_obsolete_templates(
    templates,
    catalog_names,
    referenced_ids,
    keep_hidden=3,
    min_age_days=14,
    now=None,
):
    if keep_hidden < 1:
        raise ValueError(f"keep_hidden must be >= 1, got {keep_hidden}")
    if min_age_days < 0:
        raise ValueError(f"min_age_days must be >= 0, got {min_age_days}")
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=min_age_days)

    by_profile = {}
    for tmpl in templates:
        if tmpl.get("templatetype") != "USER":
            continue
        if tmpl.get("ispublic") or tmpl.get("isfeatured"):
            continue
        if tmpl.get("account") != "admin":
            continue
        name = tmpl.get("name", "")
        if name in catalog_names:
            continue
        if not has_vmagent_tag(tmpl):
            continue
        match = MANAGED_GPU_RE.fullmatch(name)
        if match is None:
            continue
        version = (int(match["run"]), int(match["attempt"]))
        by_profile.setdefault(match["profile"], []).append((version, tmpl))

    selected = []
    for profile, entries in sorted(by_profile.items()):
        entries.sort(key=lambda item: item[0], reverse=True)
        for _, tmpl in entries[keep_hidden:]:
            if tmpl.get("id") in referenced_ids:
                continue
            created = parse_created(tmpl.get("created"))
            if created is None or created > cutoff:
                continue
            selected.append((profile, tmpl))
    return selected


def prune(apply=False, keep_hidden=3, min_age_days=14, max_deletes=10):
    catalog_path = os.environ.get("TEMPLATE_CATALOG", "/opt/sync/templates.toml")
    catalog_url = os.environ.get("TEMPLATE_CATALOG_URL")
    catalog_names = load_catalog_names(catalog_path, catalog_url)

    templates = cloudstack_list(
        "listTemplates", "template", templatefilter="all", listall="true"
    )
    vms = cloudstack_list(
        "listVirtualMachines", "virtualmachine", listall="true"
    )
    vms += cloudstack_list(
        "listVirtualMachines", "virtualmachine", listall="true", projectid=-1
    )
    volumes = cloudstack_list("listVolumes", "volume", listall="true")
    volumes += cloudstack_list(
        "listVolumes", "volume", listall="true", projectid=-1
    )
    refs = referenced_template_ids(vms, volumes)

    obsolete = select_obsolete_templates(
        templates,
        catalog_names,
        refs,
        keep_hidden=keep_hidden,
        min_age_days=min_age_days,
    )
    to_delete = obsolete[:max_deletes]
    print(
        f"Found {len(obsolete)} obsolete GPU templates "
        f"(keep_hidden={keep_hidden}, min_age_days={min_age_days}); "
        f"acting on {len(to_delete)}."
    )
    for profile, tmpl in to_delete:
        name = tmpl["name"]
        tid = tmpl["id"]
        if not apply:
            print(f"would delete [{profile}] {name} ({tid})")
            continue
        resp = cloudstack("deleteTemplate", id=tid)
        if resp.get("jobid"):
            wait_for_job(resp["jobid"])
        print(f"deleted [{profile}] {name} ({tid})")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    parser.add_argument(
        "--keep-hidden",
        type=int,
        default=int(os.environ.get("TEMPLATE_KEEP_HIDDEN", "3")),
    )
    parser.add_argument(
        "--min-age-days",
        type=int,
        default=int(os.environ.get("TEMPLATE_MIN_AGE_DAYS", "14")),
    )
    parser.add_argument("--max-deletes", type=int, default=10)
    args = parser.parse_args()
    prune(
        apply=args.apply,
        keep_hidden=args.keep_hidden,
        min_age_days=args.min_age_days,
        max_deletes=args.max_deletes,
    )


if __name__ == "__main__":
    main()
