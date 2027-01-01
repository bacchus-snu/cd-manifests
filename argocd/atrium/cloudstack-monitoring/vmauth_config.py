"""Keeps vmauth's configuration at the instances CloudStack has: one entry per
instance, whatever its state, that takes the instance's metrics token and
forwards to the relay with the instance's own ID as the label instance_id.

The token is the one the management server writes on the instance's config
drive: base64url without padding of HMAC-SHA256, the secret as the key and the
instance's UUID as the message. An instance that is gone loses its entry. The
file is replaced whole and only when it changes; when CloudStack does not
answer, the last one stays and the next round tries again. Neither the secret
nor a token is ever printed."""

import base64
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.parse
import urllib.request

LIST_PAGE_SIZE = 500  # default.page.size, the largest page the server accepts
# pushes of one instance at a time; vmauth lets more wait and then answers 429,
# after which vmagent sends them again
MAX_CONCURRENT_PUSHES = 4


class ListingChanged(Exception):
    pass


def cloudstack(command, **params):
    """A signed GET of one API command (cloudstack/exporter.py's)."""
    params.update(command=command, response="json", apikey=os.environ["CLOUDSTACK_API_KEY"].strip())
    query = "&".join(f"{k}={urllib.parse.quote(str(v), safe='-_.*')}"
                     for k, v in sorted(params.items(), key=lambda kv: kv[0].lower()))
    digest = hmac.new(os.environ["CLOUDSTACK_SECRET_KEY"].strip().encode(), query.lower().encode(), hashlib.sha1).digest()
    signature = urllib.parse.quote(base64.b64encode(digest).decode(), safe="")
    with urllib.request.urlopen(f"{os.environ['CLOUDSTACK_API_URL']}?{query}&signature={signature}", timeout=20) as resp:
        return json.load(resp)[f"{command.lower()}response"]


def listing(scope):
    """The IDs a scope lists, and how many pages that took."""
    found, page = set(), 1
    while True:
        batch = cloudstack("listVirtualMachines", listall="true", details="min", page=page, pagesize=LIST_PAGE_SIZE,
                           **scope).get("virtualmachine", [])
        found.update(vm["id"] for vm in batch)
        if len(batch) < LIST_PAGE_SIZE:
            return found, page
        page += 1


def instances():
    """The IDs of every instance, project-owned ones included (they are only listed when asked for). An instance that
    goes while the pages are read moves another one across a page's edge, where no page shows it: a listing of more
    than one page counts only if a second reading gives the same."""
    found = set()
    for scope in ({}, {"projectid": -1}):
        ids, pages = listing(scope)
        if pages > 1 and listing(scope)[0] != ids:
            raise ListingChanged("the instances changed while they were listed")
        found |= ids
    return sorted(found)


def metrics_secret(env=os.environ):
    """The secret as the management server has it, which trims the values of its settings."""
    secret = env.get("GUEST_METRICS_TOKEN_SECRET", "").strip()
    if not secret:
        raise ValueError("GUEST_METRICS_TOKEN_SECRET is not set or blank")
    return secret


def token(secret, instance_id):
    digest = hmac.new(secret.encode(), instance_id.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def render(secret, relay, ids):
    """JSON, which is YAML to vmauth. The name is what vmauth's log and metrics call the entry."""
    users = [{"name": i, "bearer_token": token(secret, i), "max_concurrent_requests": MAX_CONCURRENT_PUSHES, "url_map": [
        {"src_paths": ["/api/v1/write"], "url_prefix": f"{relay}/?extra_label=instance_id={urllib.parse.quote(i, safe='')}"}]}
        for i in ids]
    return json.dumps({"users": users}, indent=1)


def update(path, secret, relay):
    """Brings the file up to date; False when it could not be."""
    try:
        ids = instances()
        text = render(secret, relay, ids)
        try:
            with open(path) as f:
                if f.read() == text:
                    return True
        except FileNotFoundError:
            pass
        with open(os.open(f"{path}.new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(text)
        os.replace(f"{path}.new", path)
        print(f"{len(ids)} instances")
        return True
    except Exception as e:
        # only these say what it was: another error's text could hold the request, which is signed
        why = f": {e}" if isinstance(e, (OSError, ListingChanged)) else ""
        print(f"error: the last configuration stays: {type(e).__name__}{why}", file=sys.stderr)
        return False


def main():
    secret, relay = metrics_secret(), os.environ["RELAY_URL"].rstrip("/")
    path, interval = os.environ["VMAUTH_CONFIG"], int(os.environ.get("INTERVAL_SECONDS", "30"))
    while True:
        update(path, secret, relay)
        time.sleep(interval)


if __name__ == "__main__":
    main()
