"""Ends the lease of running instances whose GPUs are idle early, so that
CloudStack warns the owner and stops them. One run decides once for every
instance; gpu-idle.toml has the limits.

- Idle for idle_minutes: the lease is set to end grace_minutes from now.
- A GPU is used again, or its metrics stop: the lease gets its old end back.
  An instance is only ever cut short on data that says it is idle.
- The owner renews the lease, staff move it, or the instance restarts: the
  lease is not what this job set any more, so it is left as it is. The idle
  time then counts from the renewal or start.
- Left alone: the accounts in exempt_accounts, a lease that ends sooner anyway, one that staff extended beyond
  the offering's hours, and one that does not end in a stop.

The leases it cut short, with their old ends, are kept in a ConfigMap. In
report mode it keeps the same record and logs the same decisions without
touching any lease."""

import base64
import datetime
import hashlib
import hmac
import json
import os
import ssl
import sys
import time
import tomllib
import urllib.parse
import urllib.request

CONFIG_PATH = os.environ.get("GPU_IDLE_CONFIG", "/opt/gpu-idle/gpu-idle.toml")
STATE_CONFIGMAP = "gpu-idle-state"
SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"
METRIC = 'DCGM_FI_DEV_GPU_UTIL{job="dcgm-exporter"}'
SAMPLES_PER_MINUTE = 2  # the guests' vmagent scrapes every 30s
COMPLETE = 0.96  # of the samples: an idle hour with gaps is not known to be idle
MISSING_MINUTES = 10  # no sample for this long: not known to be idle any more
LIST_PAGE_SIZE = 500
DATE = "%Y-%m-%dT%H:%M:%S%z"


def load_config(path=CONFIG_PATH):
    with open(path, "rb") as f:
        config = tomllib.load(f)
    numbers = ("idle_minutes", "busy_percent", "grace_minutes")
    if set(config) != {"mode", *numbers, "exempt_accounts"}:
        raise ValueError(f"gpu-idle.toml must set exactly mode, {', '.join(numbers)}, exempt_accounts")
    if config["mode"] not in ("report", "enforce"):
        raise ValueError(f"mode is \"report\" or \"enforce\", not {config['mode']!r}")
    for name in numbers:
        if type(config[name]) is not int:
            raise ValueError(f"{name} must be a whole number, not {config[name]!r}")
    # a slip such as 6 for 60 must not stop everyone's instances
    if config["idle_minutes"] < 30 or config["grace_minutes"] < 30:
        raise ValueError("idle_minutes and grace_minutes must be 30 or more")
    if not 0 <= config["busy_percent"] <= 50:
        raise ValueError("busy_percent must be between 0 and 50")
    exempt = config["exempt_accounts"]
    if type(exempt) is not list or not all(type(name) is str and name and name == name.strip() for name in exempt):
        raise ValueError(f"exempt_accounts must be a list of account names, not {exempt!r}")
    return config


def cloudstack(command, **params):
    """A signed GET of one API command (cloudstack/exporter.py's)."""
    params.update(command=command, response="json", apikey=os.environ["CLOUDSTACK_API_KEY"].strip())
    query = "&".join(f"{k}={urllib.parse.quote(str(v), safe='-_.*')}"
                     for k, v in sorted(params.items(), key=lambda kv: kv[0].lower()))
    digest = hmac.new(os.environ["CLOUDSTACK_SECRET_KEY"].strip().encode(), query.lower().encode(), hashlib.sha1).digest()
    signature = urllib.parse.quote(base64.b64encode(digest).decode(), safe="")
    with urllib.request.urlopen(f"{os.environ['CLOUDSTACK_API_URL']}?{query}&signature={signature}", timeout=20) as resp:
        return json.load(resp)[f"{command.lower()}response"]


def gpu_instances():
    """The running GPU instances with a lease, by id, project-owned ones included."""
    found = {}
    for scope in ({}, {"projectid": -1}):
        page = 1
        while True:
            batch = cloudstack("listVirtualMachines", listall="true", state="Running", page=page, pagesize=LIST_PAGE_SIZE,
                               **scope).get("virtualmachine", [])
            found.update((vm["id"], vm) for vm in batch)
            if len(batch) < LIST_PAGE_SIZE:
                break
            page += 1
    return {i: vm for i, vm in found.items()
            if vm.get("state") == "Running" and int(vm.get("gpucount") or 0) > 0 and vm.get("leaseexpirydate")}


def set_lease(instance_id, end):
    when = datetime.datetime.fromtimestamp(end, datetime.timezone.utc).strftime(DATE)
    cloudstack("setVirtualMachineLease", id=instance_id, expiry=when)


def prometheus(query):
    """instance_id -> value of an instant query."""
    url = f"{os.environ['PROMETHEUS_URL']}/api/v1/query?{urllib.parse.urlencode({'query': query})}"
    with urllib.request.urlopen(url, timeout=20) as resp:
        body = json.load(resp)
    if body.get("status") != "success" or body.get("warnings"):
        raise RuntimeError(f"Prometheus: {body.get('error') or body.get('warnings')}")
    return {r["metric"]["instance_id"]: float(r["value"][1]) for r in body["data"]["result"]}


def busiest(minutes):
    """instance_id -> the highest utilization any of its GPUs had."""
    return prometheus(f"max by (instance_id) (max_over_time({METRIC}[{minutes}m]))")


def idle_instances(config):
    minutes = config["idle_minutes"]
    samples = prometheus(f"min by (instance_id) (count_over_time({METRIC}[{minutes}m]))")
    return {i for i, percent in busiest(minutes).items()
            if percent <= config["busy_percent"] and samples.get(i, 0) >= minutes * SAMPLES_PER_MINUTE * COMPLETE}


def kube(method, body=None):
    """The state ConfigMap, read or written back."""
    with open(f"{SA_DIR}/token") as f:
        token = f.read()
    with open(f"{SA_DIR}/namespace") as f:
        path = f"/api/v1/namespaces/{f.read()}/configmaps/{STATE_CONFIGMAP}"
    req = urllib.request.Request(
        f"https://{os.environ['KUBERNETES_SERVICE_HOST']}:{os.environ['KUBERNETES_SERVICE_PORT']}{path}", method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ssl.create_default_context(cafile=f"{SA_DIR}/ca.crt"), timeout=20) as resp:
        return json.load(resp)


class State:
    """instance_id -> {"old": the end the lease had, "end": the end it was cut to, "at": when, "applied": whether the
    lease was really changed}, saved at every change."""

    def __init__(self):
        self.configmap = kube("GET")
        self.cut = json.loads((self.configmap.get("data") or {}).get("cut", "{}"))

    def save(self):
        self.configmap["data"] = {"cut": json.dumps(self.cut, sort_keys=True)}
        self.configmap = kube("PUT", self.configmap)


def lease_end(vm):
    return int(datetime.datetime.strptime(vm["leaseexpirydate"], DATE).timestamp())


def clock(seconds):
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def is_exempt(vm, config):
    return vm.get("account") in config["exempt_accounts"]


def check_cut(vm, entry, config, now, set_lease):
    """One instance whose lease was cut before. Returns whether the record stays."""
    enforce = config["mode"] == "enforce"
    name, end = describe(vm), lease_end(vm)
    if end != (entry["end"] if entry["applied"] else entry["old"]):
        print(f"{name}: lease changed by someone else or restarted, ends {clock(end)}; left as it is")
        return False
    if enforce and not entry["applied"]:
        return False  # only reported so far: decided anew, with the full warning time
    reason = None
    if entry["applied"] and not enforce:
        reason = "report mode"
    elif is_exempt(vm, config):
        reason = "exempt account"
    else:
        # at least the last minutes, so that a cut a moment ago finds samples
        percent = busiest(max(MISSING_MINUTES, (now - entry["at"]) // 60)).get(vm["id"])
        recent = busiest(MISSING_MINUTES).get(vm["id"])
        if recent is None:
            reason = "no metrics"
        elif percent > config["busy_percent"]:
            reason = f"GPU used again ({percent:.0f}%)"
    if reason is None:
        if not entry["applied"] and now >= entry["end"] and not entry.get("over"):
            print(f"{name}: would have been stopped now")
            entry["over"] = True
        return True
    if entry["applied"]:
        set_lease(vm["id"], entry["old"])
        print(f"{name}: {reason}, lease ends {clock(entry['old'])} again")
    else:
        print(f"{name}: {reason}, " + ("in use again after the stop it would have had" if entry.get("over") else "would get its old end back"))
    return False


def check_idle(vm, config, now):
    """The end to cut an idle instance's lease to, or None to leave it."""
    end, cut = lease_end(vm), now + config["grace_minutes"] * 60
    if vm.get("leaseexpiryaction") != "STOP" or not vm.get("leasehours"):
        return None
    full = int(vm["leasehours"]) * 3600
    if end > now + full + 60:  # staff extended it
        return None
    if now - (end - full) < config["idle_minutes"] * 60:  # started or renewed since
        return None
    return cut if end > cut else None


def describe(vm):
    return f"{vm.get('account') or vm.get('project')}/{vm.get('displayname') or vm.get('name')} ({vm['id']})"


def run(config, state, now, instances, set_lease=set_lease):
    """Returns the instances that failed; the others are done regardless."""
    enforce, failed = config["mode"] == "enforce", []
    for i in sorted(set(state.cut) - set(instances)):
        print(f"{i}: not running any more")
        del state.cut[i]
        state.save()
    for i in sorted(state.cut):
        before = dict(state.cut[i])
        try:
            keep = check_cut(instances[i], state.cut[i], config, now, set_lease)
        except Exception as e:  # noqa: BLE001 - one instance must not hold up the others
            print(f"error: {describe(instances[i])}: {type(e).__name__}: {e}", file=sys.stderr)
            failed.append(i)
            continue
        if not keep:
            del state.cut[i]
        if not keep or state.cut[i] != before:
            state.save()
    for i in sorted(idle_instances(config) & set(instances) - set(state.cut) - set(failed)):
        vm = instances[i]
        if is_exempt(vm, config):
            continue
        end = check_idle(vm, config, now)
        if end is None:
            continue
        # recorded first: a lease cut without its old end on record could not be given back
        state.cut[i] = {"old": lease_end(vm), "end": end, "at": now, "applied": enforce}
        state.save()
        if enforce:
            try:
                set_lease(i, end)
            except Exception as e:  # noqa: BLE001
                # the record stays: if the lease was cut after all, the next run knows its old end
                print(f"error: {describe(vm)}: {type(e).__name__}: {e}", file=sys.stderr)
                failed.append(i)
                continue
        print(f"{describe(vm)}: idle for {config['idle_minutes']} minutes, " + (
            f"lease ends {clock(end)}" if enforce else f"would be stopped at {clock(end)}") + f" instead of {clock(lease_end(vm))}")
    return failed


def main():
    config = load_config()
    instances = gpu_instances()
    failed = run(config, State(), int(time.time()), instances)
    print(f"{config['mode']}: {len(instances)} running GPU instances checked, "
          f"{sum(is_exempt(vm, config) for vm in instances.values())} of them exempt")
    if failed:
        sys.exit(f"failed for {', '.join(failed)}")


if __name__ == "__main__":
    main()
