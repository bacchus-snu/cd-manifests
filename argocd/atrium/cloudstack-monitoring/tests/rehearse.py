#!/usr/bin/env python3
"""Rehearses the authenticated path of the guests' metrics in local containers:
nginx, vmauth, the relay and Prometheus, with this directory's configuration,
the arguments and versions of its manifests, its scrape configs and rules, and
a guest that runs the boot hook of cloudstack/sync.py. Run it before any of those versions changes. Needs
docker. Exits non-zero when anything deviates, and removes its containers."""

import contextlib
import http.client
import http.server
import json
import os
import re
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
sys.path[:0] = [HERE, os.path.join(os.path.dirname(HERE), "cloudstack")]
os.environ.update(CLOUDSTACK_API_URL="http://127.0.0.1:18999/client/api", CLOUDSTACK_API_KEY="k", CLOUDSTACK_SECRET_KEY="s")
import sync  # noqa: E402
import vmauth_config  # noqa: E402

INTERVAL = 15  # seconds, of relay-aggregate.yml
PREFIX = "auth-rehearsal-"
NETWORK = PREFIX + "net"
SUBNET = "10.244.77.0/24"  # of the range nginx.conf trusts to name the client's address
GATEWAY = "10.244.77.1"
NAMES = ["prometheus", "relay", "vmauth", "nginx", "guest"]
REHEARSED_SERIES = 20000  # the relay's limit of series in an hour here: the manifest's would need more memory
A, B = "4f6c2a1e-8b3d-4c5f-9a7e-123456789abc", "6f1c2a9e-0b4d-4e8a-9c3f-2d7e5b1a8c04"
NO_TOKEN = "0d9c3b7a-5e21-4f68-8a4b-9c8d7e6f5a41"  # an instance that never uses its token
SECRET = "test-secret"
HOST = "147.46.240.204"  # a host that nginx.conf allows
PROMETHEUS, VMAUTH, NGINX = "http://127.0.0.1:19090", "http://127.0.0.1:18427", "http://127.0.0.1:18080"
failures = []


def read(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


def image(name):
    """The image that kustomization.yaml puts in place of a name."""
    entry = re.search(rf"  - name: {name}\n(?:    newName: (\S+)\n)?    newTag: (\S+)", read("kustomization.yaml"))
    return f"{entry[1] or name}:{entry[2]}"


def manifest_args(name):
    return re.findall(r"^            - (-\S+)", read(name), re.M)


def docker(*args, check=True):
    return subprocess.run(["docker", *args], check=check, capture_output=True, text=True)


def start(name, img, *args, options=(), alias=None):
    made = docker("run", "-d", "--memory", "256m", "--name", PREFIX + name, "--network", NETWORK,
                  *(["--network-alias", alias] if alias else []), *options, img, *args, check=False)
    if made.returncode:
        raise RuntimeError(f"{name}: {made.stderr.strip()}")


def clean():
    docker("rm", "-f", *(PREFIX + n for n in [*NAMES, "refuser", "promtool", "unready"]), check=False)
    docker("network", "rm", NETWORK, check=False)


def fake_cloudstack(instances):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            ids = instances["projects" if query.get("projectid") == ["-1"] else "own"]
            body = json.dumps({"listvirtualmachinesresponse": {"virtualmachine": [{"id": i} for i in ids]}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 18999), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def varint(n):
    out = b""
    while n > 127:
        out, n = out + bytes([n & 127 | 128]), n >> 7
    return out + bytes([n])


def field(number, data):
    return varint(number << 3 | 2) + varint(len(data)) + data


def body_limit():
    """nginx's limit of a request body, in bytes."""
    return int(re.search(r"client_max_body_size (\d+)m;", read("nginx.conf"))[1]) << 20


STALE = struct.unpack("<d", struct.pack("<Q", 0x7ff0000000000002))[0]  # Prometheus's staleness marker


def unpacked(series):
    """A remote write message of (labels, value, the sample's age in seconds). Labels given as pairs rather than a
    dict are sent as they are."""
    now, message = time.time(), b""
    for labels, value, *age in series:
        pairs = labels if isinstance(labels, list) else sorted(labels.items())
        when = int((now - (age[0] if age else 0)) * 1000)
        text = b"".join(field(1, field(1, k.encode()) + field(2, v.encode())) for k, v in pairs)
        message += field(1, text + field(2, b"\x09" + struct.pack("<d", value) + b"\x10" + varint(when)))
    return message


def write_request(series):
    """The message, in snappy's format but not compressed."""
    message = unpacked(series)
    chunks = [message[i:i + 60] for i in range(0, len(message), 60)]
    return varint(len(message)) + b"".join(bytes([len(c) - 1 << 2]) + c for c in chunks)


def push(series, token=None, url=VMAUTH, target="/api/v1/write", client=None):
    headers = {"Content-Type": "application/x-protobuf", "Content-Encoding": "snappy",
               "X-Prometheus-Remote-Write-Version": "0.1.0"}
    headers.update({"Authorization": f"Bearer {token}"} if token else {}, **({"X-Forwarded-For": client} if client else {}))
    connection = http.client.HTTPConnection(urllib.parse.urlparse(url).netloc, timeout=10)
    with contextlib.closing(connection):
        connection.request("POST", target, write_request(series), headers)
        return connection.getresponse().status


def series(run, *names, **labels):
    return [({"__name__": n, "run": run, **labels}, 42.0) for n in names]


def stored(selector):
    """The series a selector finds, as sorted text."""
    url = f"{PROMETHEUS}/api/v1/query?{urllib.parse.urlencode({'query': selector})}"
    with urllib.request.urlopen(url, timeout=10) as resp:
        found = json.load(resp)["data"]["result"]
    return sorted(json.dumps(r["metric"], sort_keys=True) for r in found)


def refused_by_length(size):
    """nginx's answer to a push that announces a body of this size."""
    connection = http.client.HTTPConnection(urllib.parse.urlparse(NGINX).netloc, timeout=10)
    with contextlib.closing(connection):
        connection.putrequest("POST", "/api/v1/write")
        for name, value in (("Content-Length", str(size)), ("X-Forwarded-For", HOST), ("Authorization", "Bearer x")):
            connection.putheader(name, value)
        connection.endheaders()
        return connection.getresponse().status


def samples(selector, seconds=600):
    """The (time, value) of every sample of the one series a selector finds."""
    url = f"{PROMETHEUS}/api/v1/query?{urllib.parse.urlencode({'query': f'{selector}[{seconds}s]'})}"
    with urllib.request.urlopen(url, timeout=10) as resp:
        found = json.load(resp)["data"]["result"]
    return [(float(t), float(v)) for t, v in found[0]["values"]] if len(found) == 1 else []


def relay_counter(name, container="relay"):
    """The sum of a counter that the relay, or the guest's vmagent, exposes."""
    text = docker("exec", PREFIX + container, "wget", "-qO-", "http://127.0.0.1:8429/metrics").stdout
    return sum(float(line.rsplit(" ", 1)[1]) for line in text.splitlines() if re.match(rf"{name}(\{{| )", line))


def unpacked_scrape(pages):
    """The size of one message with everything that the pages show."""
    series = []
    for job, page in pages.items():
        for name, labels in re.findall(r"^(\w+)(?:\{(.*)\})? \S+$", page, re.M):
            series.append(({"__name__": name, "job": job, "instance": "localhost:9100", **dict(re.findall(r'(\w+)="([^"]*)"', labels))}, 1.5))
    return len(unpacked(series))


def missing_routes():
    """How many requests with a valid token vmauth has refused for their path."""
    with urllib.request.urlopen(f"{VMAUTH}/metrics", timeout=5) as resp:
        return int(re.search(r'reason="missing_route"\} (\d+)', resp.read().decode())[1])


# what Prometheus refuses a whole request for
REFUSED = re.compile("out of order|out-of-order|duplicate sample|out of bounds|too old|too far", re.I)


def prometheus_refusals():
    """What Prometheus logs of refused write requests."""
    logs = docker("logs", PREFIX + "prometheus")
    return [line for line in (logs.stdout + logs.stderr).splitlines() if "component=web" in line and REFUSED.search(line)]


def early_in_interval():
    """Waits until the relay's interval has just begun, so that what is pushed next meets in one write request."""
    time.sleep(-(time.time() - 1) % INTERVAL)


def metric(name, **labels):
    return json.dumps({"__name__": name, **labels}, sort_keys=True)


def check(what, got, want):
    good = got == want
    print(f"{'ok  ' if good else 'FAIL'} {what}: {got}" + ("" if good else f"\n     expected {want}"), flush=True)
    if not good:
        failures.append(what)


def until(condition, seconds=60):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        with contextlib.suppress(OSError):
            if condition():
                return True
        time.sleep(0.5)
    return False


def answers(url):
    with urllib.request.urlopen(url, timeout=5) as resp:
        return resp.status == 200


def largest_guest():
    """What the exporters of the image show on an instance of 96 vCPUs and 8 GPUs with 16 processes on each, 40
    network interfaces, 8 disks and 12 file systems, and metrics that the relay does not keep: {job: text}."""
    gpus = [f'gpu="{g}",UUID="GPU-5fd4f087-86f3-7a43-b711-4771313afc5{g}",pci_bus_id="00000000:0{g}:00.0",device="nvidia{g}",'
            'modelName="NVIDIA A100-SXM4-80GB",Hostname="a-host-name-chosen-by-its-user",DCGM_FI_DRIVER_VERSION="620.70.10"'
            for g in range(8)]
    dcgm = [f"DCGM_FI_DEV_A_FIELD_NAME_OF_USUAL_LENGTH_{n}{{{g}}} {n}" for n in range(40) for g in gpus]
    node = [f'node_cpu_seconds_total{{cpu="{c}",mode="{m}"}} 12345.67' for c in range(96)
            for m in ("idle", "iowait", "irq", "nice", "softirq", "steal", "system", "user")]
    node += [f'node_cpu_guest_seconds_total{{cpu="{c}",mode="{m}"}} 0' for c in range(96) for m in ("nice", "user")]
    node += [f"node_memory_A_field_{n}_bytes 1234567890" for n in range(55)]
    node += [f'node_network_a_counter_{n}_total{{device="veth{d:07x}"}} 1234567' for n in range(16) for d in range(40)]
    node += [f'node_disk_a_counter_{n}_total{{device="vd{d}"}} 1234567' for n in range(20) for d in range(8)]
    node += [f'node_filesystem_field_{n}{{device="/dev/vd{d}",device_error="",fstype="ext4",mountpoint="/a/mount/point/{d}"}} 1'
             for n in range(7) for d in range(12)]
    node += [f"node_processes_field_{n} 1" for n in range(12)]
    node += [f'nvidia_gpu_process_field_{n}{{gpu="{g}",pid="{g}{p:05}",name="{"a-process-name" * 4}"}} 1'
             for n in range(5) for g in range(8) for p in range(16)]
    other = [f"go_something_{n} 1" for n in range(60)]
    return {job: "".join(line + "\n" for line in lines + other) for job, lines in (("dcgm-exporter", dcgm), ("node", node))}


def serve(address, pages):
    """Serves the pages by path."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = pages[self.path[1:]].encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(address, Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def prometheus_config():
    """The scrapes of scrape.yaml whose targets run here, and the time window of prometheus.yaml."""
    window = re.search(r"^  tsdb:\n    outOfOrderTimeWindow: (\S+)$", read("prometheus.yaml"), re.M)
    jobs = re.findall(r"  jobName: (metrics-\S+)\n  staticConfigs:\n    - targets:\n        - (\S+)\n", read("scrape.yaml"))
    return ("global: {scrape_interval: 5s, evaluation_interval: 5s}\nrule_files: [rules.yml]\n"
            + (f"storage: {{tsdb: {{out_of_order_time_window: {window[1]}}}}}\n" if window else "") + "scrape_configs:\n"
            + "".join(f"- job_name: {job}\n  static_configs: [{{targets: ['{target}']}}]\n" for job, target in jobs))


def prometheus_rules():
    """The rules of rules.yaml, without their wait: an alert that would wait fires."""
    spec = read("rules.yaml").split("\nspec:\n")[1]
    return re.sub(r"^ +for: .*\n", "", re.sub(r"^  ", "", spec, flags=re.M), flags=re.M)


def alerts():
    """The names of the firing alerts about the receiver."""
    with urllib.request.urlopen(f"{PROMETHEUS}/api/v1/alerts", timeout=10) as resp:
        names = {a["labels"]["alertname"] for a in json.load(resp)["data"]["alerts"] if a["state"] == "firing"}
    return sorted(n for n in names if n in ("GuestMetricsDropped", "GuestMetricsSeriesLimit", "GuestMetricsTokensRefused",
                                            "GuestMetricsReceiverDown"))


def poison(token_a, token_b):
    """A pushes what Prometheus refuses a request for, B an honest sample in the same interval."""
    def load(run, value, age=0, **labels):
        return ({"__name__": "node_load1", "run": run, **labels}, value, age)

    def spelled(run, value, *extra, first=False):
        pairs = [("__name__", "node_load1"), ("job", "node"), ("run", run)]
        return ([*extra, *pairs] if first else [*reversed(pairs), *extra], value)

    cases = {
        "a sample 3 h old": lambda r: [[load(r, 1, 3 * 3600)]],
        "a sample 9 minutes ahead": lambda r: [[load(r, 1, -540)]],
        "a sample an hour ahead": lambda r: [[load(r, 1, -3600)]],
        "one time, two values, one request": lambda r: [[load(r, 1, 5), load(r, 2, 5)]],
        "one time, two values, two requests": lambda r: [[load(r, 1, 5)], [load(r, 2, 5)]],
        "labels in another order": lambda r: [[spelled(r, 1)], [([("run", r), ("__name__", "node_load1"), ("job", "node")], 2)]],
        "a label without a value": lambda r: [[spelled(r, 1)], [spelled(r, 2, ("x", ""))]],
        "a label that begins with __": lambda r: [[spelled(r, 1)], [spelled(r, 2, ("__x", "y"))]],
        "job twice": lambda r: [[spelled(r, 1), spelled(r, 2, ("job", "node")), spelled(r, 3, ("job", "other"), first=True)]],
        "two names": lambda r: [[spelled(r, 1), spelled(r, 2, ("__name__", "cloudstack_vm"))]],
        "an empty instance_id": lambda r: [[spelled(r, 1)], [spelled(r, 2, ("instance_id", ""))]],
    }
    spellings = ("labels in another order", "a label without a value", "a label that begins with __", "an empty instance_id")
    delays, before = [], relay_counter("vmagent_remotewrite_packets_dropped_total")
    forwarded = "vm_streamaggr_output_samples_total"
    early_in_interval()
    count = relay_counter(forwarded)
    early_in_interval()
    guests = relay_counter(forwarded) - count  # what the guest alone makes of an interval
    for n, (what, requests) in enumerate(cases.items()):
        run = f"poison{n}"
        early_in_interval()
        sent, count, statuses = time.time(), relay_counter(forwarded), []
        for n_request, request in enumerate(requests(run)):
            # apart, or a relay that passes them on would send them in one block, where Prometheus drops the second in silence
            time.sleep(2 if n_request else 0)
            statuses.append(push(request, token_a))
        statuses.append(push([load(f"{run}b", n)], token_b))
        selector = f'node_load1{{run="{run}b"}}'
        until(lambda: samples(selector), INTERVAL + 8)
        kept = samples(selector)
        delays += [(time.time() - sent, t - sent) for t, _ in kept]
        check(f"poison, {what}: statuses, B's samples", (statuses, [v for _, v in kept]), ([204] * len(statuses), [n]))
        check(f"poison, {what}: blocks dropped, refusals logged",
              (relay_counter("vmagent_remotewrite_packets_dropped_total") - before, prometheus_refusals()), (0, []))
        if what in spellings:
            check(f"poison, {what}: samples the relay made of A's two, A's stored",
                  (relay_counter(forwarded) - count - guests - 1, [v for _, v in samples(f'node_load1{{run="{run}"}}')]), (1, [2]))
        print(f"     stored of A: {[(round(t - sent, 1), v) for t, v in samples(f'node_load1{{run={json.dumps(run)},instance_id={json.dumps(A)}}}')]}")
    print(f"     B's samples: stored up to {max(d[0] for d in delays):.1f} s after the push,"
          f" stamped {min(d[1] for d in delays):.1f} to {max(d[1] for d in delays):.1f} s after it")

    # someone without a token claims to be B and sends one of B's series ahead of its time
    early_in_interval()
    statuses = [push([load("open", 9, -540, instance_id=B)], None, NGINX, client=HOST), push([load("open-b", 1)], token_b)]
    early_in_interval()
    statuses += [push([load("open", 2)], token_b), push([load("open-a", 3)], token_a)]
    until(lambda: samples('node_load1{run="open-a"}'), INTERVAL + 8)
    check("poison without a token, 9 minutes ahead under B's ID: statuses, stored",
          (statuses, [[v for _, v in samples(f'node_load1{{run="{r}"}}')] for r in ("open", "open-b", "open-a")]),
          ([204] * 4, [[9, 2], [1], [3]]))
    check("poison without a token: blocks dropped, refusals logged",
          (relay_counter("vmagent_remotewrite_packets_dropped_total") - before, prometheus_refusals()), (0, []))

    # an honest guest whose samples' times go backwards, one each interval
    for value, age in enumerate((0, 60, 120, 600)):
        early_in_interval()
        push([load("backwards", value, age)], token_a)
        push([load("backwards-b", value)], token_b)
    until(lambda: len(samples('node_load1{run="backwards-b"}')) == 4, INTERVAL + 8)
    check("times going backwards: A's and B's samples", [[v for _, v in samples(f'node_load1{{run="{r}"}}')]
                                                         for r in ("backwards", "backwards-b")], [[0, 1, 2, 3]] * 2)
    # a queue that a guest sends at once after the receiver was away
    early_in_interval()
    push([load("backlog", v, 300 - 30 * v) for v in range(10)], token_a)
    until(lambda: samples('node_load1{run="backlog"}'), INTERVAL + 8)
    check("a backlog of 10 samples becomes", [v for _, v in samples('node_load1{run="backlog"}')], [9])
    nans = relay_counter("vm_streamaggr_ignored_samples_total")
    early_in_interval()
    push([load("backlog", STALE)], token_a)
    time.sleep(INTERVAL + 3)
    check("a staleness marker: ignored, the series still there",
          (relay_counter("vm_streamaggr_ignored_samples_total") - nans >= 1, len(stored('{run="backlog"}'))), (True, 1))
    check("blocks dropped, refusals logged",
          (relay_counter("vmagent_remotewrite_packets_dropped_total") - before, prometheus_refusals()), (0, []))


def outage(token_a, token_b):
    """Prometheus is away for a minute while guests go on pushing."""
    def both(value):
        early_in_interval()
        return [push([({"__name__": "node_load1", "run": "outage"}, value)], t) for t in (token_a, token_b)]

    dropped = relay_counter("vmagent_remotewrite_packets_dropped_total")
    both(0)
    early_in_interval()
    docker("stop", PREFIX + "prometheus")
    begin = time.monotonic()
    statuses = [s for value in range(1, 5) for s in both(value)]
    docker("start", PREFIX + "prometheus")
    print(f"     Prometheus was away for {time.monotonic() - begin:.0f} s")
    statuses += both(5)
    check("Prometheus away: statuses", statuses, [204] * 10)

    def values():
        return [[v for _, v in samples(f'node_load1{{run="outage",instance_id="{i}"}}')] for i in (A, B)]

    begin = time.monotonic()
    until(lambda: all(len(v) == 6 for v in values()), 180)
    check("Prometheus back: A's and B's samples", values(), [[0, 1, 2, 3, 4, 5]] * 2)
    print(f"     all there {time.monotonic() - begin:.0f} s after the last push")
    check("Prometheus back: blocks dropped, refusals logged",
          (relay_counter("vmagent_remotewrite_packets_dropped_total") - dropped, prometheus_refusals()), (0, []))


def pair(run, value, *tokens):
    """One sample of each instance in the relay's next interval."""
    early_in_interval()
    return [push([({"__name__": "node_load1", "run": run}, value)], t) for t in tokens]


def both_values(run):
    return [[v for _, v in samples(f'node_load1{{run="{run}",instance_id="{i}"}}')] for i in (A, B)]


def late_samples(token_a, token_b):
    """The relay's own times come late: after its restart, and when it starts beside samples that are ahead of it."""
    refused = len(prometheus_refusals())
    pair("restart", 0, token_a, token_b)
    early_in_interval()
    docker("stop", PREFIX + "prometheus")
    for value in (1, 2, 3):
        pair("restart", value, token_a, token_b)
    early_in_interval()
    docker("restart", PREFIX + "relay")
    until(lambda: relay_counter("vm_app_uptime_seconds") > 0)
    pair("restart", 4, token_a, token_b)
    docker("start", PREFIX + "prometheus")
    pair("restart", 5, token_a, token_b)
    until(lambda: all(len(v) == 6 for v in both_values("restart")), 120)
    check("the relay restarts with a queue: A's and B's samples", both_values("restart"), [[0, 1, 2, 3, 4, 5]] * 2)

    check("B's stored samples are ahead: status",
          push([({"__name__": "node_load1", "run": "ahead", "instance_id": B}, 9.0, -540)], url=PROMETHEUS), 204)
    pair("ahead", 1, token_a, token_b)
    until(lambda: all(both_values("ahead")), INTERVAL + 8)
    check("B's stored samples are ahead: A's and B's relayed samples", both_values("ahead"), [[1], [1]])
    check("late samples: blocks dropped, refusals logged",
          (relay_counter("vmagent_remotewrite_packets_dropped_total"), prometheus_refusals()[refused:]), (0, []))


def older_than_the_in_order_limit(token_a, token_b, work, prometheus):
    """Prometheus takes in order only what is newer than its newest block: one that ends 50 minutes from now makes
    what the relay has queued as late as an outage of that length would."""
    dropped, refused = relay_counter("vmagent_remotewrite_packets_dropped_total"), len(prometheus_refusals())
    early_in_interval()
    docker("stop", PREFIX + "prometheus")
    for value in (1, 2):
        pair("old", value, token_a, token_b)
    with open(f"{work}/future.txt", "w") as f:
        f.write(f"# TYPE a_block gauge\na_block 1 {int(time.time()) + 3000}\n# EOF\n")
    docker("run", "--rm", "--name", PREFIX + "promtool", "--memory", "256m", "--volumes-from", PREFIX + "prometheus",
           "-v", f"{work}/future.txt:/future.txt:ro", "--entrypoint", "promtool", prometheus,
           "tsdb", "create-blocks-from", "openmetrics", "/future.txt", "/prometheus")
    docker("start", PREFIX + "prometheus")
    pair("old", 3, token_a, token_b)
    until(lambda: all(len(v) == 3 for v in both_values("old")), 120)
    check("a queue older than the in-order limit: A's and B's samples", both_values("old"), [[1, 2, 3]] * 2)
    check("a queue older than the in-order limit: blocks dropped, refusals logged",
          (relay_counter("vmagent_remotewrite_packets_dropped_total") - dropped, prometheus_refusals()[refused:]), (0, []))


def too_much(token_a, token_b):
    """Requests, series and labels beyond the limits."""
    limit = body_limit()
    check("nginx, a body over the limit: status", refused_by_length(limit + 1), 413)
    big = [({"__name__": "node_load1", "run": "big", "n": str(n), "x": "x" * 200}, 1.0) for n in range(18000)]
    check("the relay, a request over its size: refused", push(big, token_a) // 100 == 2, False)
    long = {"__name__": "node_load1", "run": "long"}
    push([({**long, "x": "x" * 300}, 1.0), ({**long, **{f"l{n}": "x" for n in range(30)}}, 1.0), (long, 1.0)], token_a)

    def resident():
        with urllib.request.urlopen(f"{PROMETHEUS}/metrics", timeout=10) as resp:
            text = resp.read().decode()
        return [float(re.search(rf"^{n} (\S+)$", text, re.M)[1]) for n in ("process_resident_memory_bytes", "prometheus_tsdb_head_series")]

    pair("flood-b", 0, token_b)
    before, n = resident(), 0
    while not relay_counter("vmagent_hourly_series_limit_rows_dropped_total") and n < 20:
        push([({"__name__": "node_load1", "run": "flood", "n": f"{n}-{i}"}, 1.0) for i in range(4000)], token_a)
        n += 1
    check("the flood has met the limit of series", relay_counter("vmagent_hourly_series_limit_rows_dropped_total") > 0, True)
    for value in (1, 2):
        pair("flood-b", value, token_b)
    pair("flood-new", 1, token_b)
    until(lambda: "GuestMetricsSeriesLimit" in alerts(), 60)
    until(lambda: len(both_values("flood-b")[1]) == 3, INTERVAL + 8)
    after = resident()
    check("the flood: B's samples of a series seen before", both_values("flood-b")[1], [0, 1, 2])
    check("the flood: B's new series", both_values("flood-new")[1], [])
    check("the flood: GuestMetricsSeriesLimit fires", "GuestMetricsSeriesLimit" in alerts(), True)
    url = f"{PROMETHEUS}/api/v1/query?{urllib.parse.urlencode({'query': 'topk(1, count by (instance_id) ({instance_id!=\"\"}))'})}"
    with urllib.request.urlopen(url, timeout=30) as resp:
        (top,) = json.load(resp)["data"]["result"]
    check("the flood: the instance that the alert's query names", top["metric"]["instance_id"], A)
    print(f"     series of it: {top['value'][1]}; Prometheus: {before[1]:.0f} to {after[1]:.0f} series,"
          f" {before[0] / 2**20:.0f} to {after[0] / 2**20:.0f} MiB, {(after[0] - before[0]) / (after[1] - before[1]) / 1024:.1f} KiB each")
    relay = docker("stats", "--no-stream", "--format", "{{.MemUsage}}", PREFIX + "relay").stdout.strip()
    print(f"     the relay's memory: {relay}")
    check("labels over the limits: stored", stored('{run="long"}'), [metric("node_load1", instance_id=A, run="long")])
    check("a request over the relay's size: stored", stored('{run="big"}'), [])
    docker("restart", PREFIX + "relay")  # starts a new hour of series
    until(lambda: relay_counter("vm_app_uptime_seconds") > 0)


def alerts_of_the_receiver(token_a, work, nginx):
    """Prometheus refuses a block, then vmauth is down."""
    with open(f"{work}/refuse.conf", "w") as f:
        f.write("pid /var/cache/nginx/p; events {} http { client_max_body_size 0; server { listen 9090; return 400; } }\n")
    docker("stop", PREFIX + "prometheus")
    start("refuser", nginx, "nginx", "-c", "/refuse.conf", "-g", "daemon off;", alias="cloudstack-prometheus",
          options=["-v", f"{work}/refuse.conf:/refuse.conf:ro"])
    pair("dropped", 1, token_a)
    until(lambda: relay_counter("vmagent_remotewrite_packets_dropped_total") > 0)
    docker("rm", "-f", PREFIX + "refuser")
    docker("start", PREFIX + "prometheus")
    until(lambda: "GuestMetricsDropped" in alerts(), 90)
    check("a refused block: GuestMetricsDropped, GuestMetricsReceiverDown fire",
          [n in alerts() for n in ("GuestMetricsDropped", "GuestMetricsReceiverDown")], [True, False])
    docker("stop", PREFIX + "vmauth")
    until(lambda: "GuestMetricsReceiverDown" in alerts(), 60)
    check("vmauth stopped: GuestMetricsReceiverDown fires", "GuestMetricsReceiverDown" in alerts(), True)
    docker("start", PREFIX + "vmauth")
    until(lambda: answers(f"{VMAUTH}/health"))


def seen_by_the_rules(token_a):
    """What the alerts and the list of VMs without a token see."""
    vm = {"__name__": "cloudstack_vm", "vmagent": "true", "state": "Running", "gpu": "true", "account": "x"}
    direct = [({**vm, "instance_id": i}, 1.0) for i in (A, B, NO_TOKEN)]
    push([({"__name__": "up", "job": "dcgm-exporter", "instance_id": NO_TOKEN, "run": "open"}, 1.0)], None, NGINX, client=HOST)

    def without_token():
        push(direct, url=PROMETHEUS)  # what the exporter reports
        push(series("rules", "node_load1"), token_a)
        return sorted(json.loads(m)["instance_id"] for m in stored("cloudstack_vm:metrics_without_token"))

    until(lambda: without_token() == [NO_TOKEN], 90)
    check("the VMs that push without a token", without_token(), [NO_TOKEN])
    counted = {json.loads(m)["username"] for m in stored("vmauth_user_requests_total")}
    check("vmauth counts pushes by", sorted(counted), sorted([A, B, NO_TOKEN]))
    until(lambda: push(series("g", "node_load1"), "wrong") and alerts() == ["GuestMetricsTokensRefused"], 60)
    check("firing alerts about the receiver, tokens being refused", alerts(), ["GuestMetricsTokensRefused"])


# with the arguments of the image's vmagent unit
GUEST = r"""
set -e
ln -s /vmagent-prod /usr/local/bin/vmagent
adduser -S -D -H vmagent
mkdir -p /stubs /var/lib/vmagent && chown vmagent /var/lib/vmagent
printf '#!/bin/sh\necho '"'"'/dev/sr0: LABEL="config-2"'"'"'\n' > /stubs/blkid
printf '#!/bin/sh\ncp -r /guest/drive/. "$4"\n' > /stubs/mount
printf '#!/bin/sh\nrm -r "$1"/*\n' > /stubs/umount
chmod 755 /stubs/*
PATH=/stubs:$PATH sh /guest/hook.sh
. /etc/default/vmagent
exec su -s /bin/sh vmagent -c "exec /usr/local/bin/vmagent -promscrape.config=/guest/scrape.yml -remoteWrite.tmpDataPath=/var/lib/vmagent -remoteWrite.disableOnDiskQueue -remoteWrite.dropSamplesOnOverload -remoteWrite.queues=1 -httpListenAddr=127.0.0.1:8429 $VMAGENT_ARGS"
"""


def rehearse(work):
    instances = {"own": [A, NO_TOKEN], "projects": [B]}
    fake_cloudstack(instances)
    token_a, token_b = vmauth_config.token(SECRET, A), vmauth_config.token(SECRET, B)
    os.mkdir(f"{work}/auth")
    config = f"{work}/auth/auth.json"

    def generate():
        if not vmauth_config.update(config, SECRET, "http://metrics-relay:8429"):
            raise RuntimeError("no configuration generated")

    generate()
    os.makedirs(f"{work}/guest/drive/cloudstack/metadata")
    pages = largest_guest()
    jobs = "".join(f"- job_name: {j}\n  metrics_path: /{j}\n  static_configs: [{{targets: ['{GATEWAY}:18998']}}]\n" for j in pages)
    for name, text in {"guest/drive/cloudstack/metadata/metrics-token.txt": token_a,
                       "guest/hook.sh": "#!/bin/sh\n" + sync.render_metrics_hook("http://metrics-auth:8427/api/v1/write"),
                       "guest/run.sh": GUEST, "guest/scrape.yml": f"global: {{scrape_interval: 5s}}\nscrape_configs:\n{jobs}",
                       "prometheus.yml": prometheus_config(), "rules.yml": prometheus_rules()}.items():
        with open(f"{work}/{name}", "w") as f:
            f.write(text)

    version = re.search(r"^  version: (\S+)$", read("prometheus.yaml"), re.M)[1]
    images = {"prometheus": f"prom/prometheus:{version}", "vmauth": image("vmauth"), "relay": image("vmagent"), "nginx": image("nginx")}
    print("images:", ", ".join(images.values()), flush=True)
    docker("network", "create", "--subnet", SUBNET, "--gateway", GATEWAY, NETWORK)
    serve((GATEWAY, 18998), pages)
    # as in the manifests: no capability, nothing writable but the volumes
    user = f"{os.getuid()}:{os.getgid()}"
    bare = ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
    start("prometheus", images["prometheus"], "--config.file=/etc/prometheus/prometheus.yml", "--web.enable-remote-write-receiver",
          "--storage.tsdb.path=/prometheus",
          alias="cloudstack-prometheus", options=["-p", "127.0.0.1:19090:9090", "-v", f"{work}/prometheus.yml:/etc/prometheus/prometheus.yml:ro",
                                                  "-v", f"{work}/rules.yml:/etc/prometheus/rules.yml:ro"])
    os.mkdir(f"{work}/data")
    relay_args = [re.sub(r"^(-remoteWrite.maxHourlySeries=).*", rf"\g<1>{REHEARSED_SERIES}", a) for a in manifest_args("relay.yaml")]
    start("relay", images["relay"], *relay_args, alias="metrics-relay",
          options=[*bare, "--user", user, "-v", f"{work}/data:/data",
                   *(part for name in ("relay-relabel.yml", "relay-aggregate.yml")
                     for part in ("-v", f"{HERE}/{name}:/etc/metrics-relay/{name}:ro"))])
    vmauth_args = manifest_args("vmauth.yaml")
    start("vmauth", images["vmauth"], *vmauth_args, alias="metrics-auth",
          options=[*bare, "--user", user, "-p", "127.0.0.1:18427:8427", "-v", f"{work}/auth:/config:ro"])
    made = docker("run", "--rm", "--memory", "256m", "--name", PREFIX + "unready", images["vmauth"], *vmauth_args, check=False)
    check("vmauth without a configuration ends before it listens", made.returncode != 0 and "started server" not in made.stderr, True)
    start("nginx", images["nginx"], "nginx", "-c", "/etc/nginx/receiver/nginx.conf", "-g", "daemon off;",
          options=[*bare, "--user", "101:101", "--tmpfs", "/var/cache/nginx:uid=101", "-p", "127.0.0.1:18080:8080",
                   "-v", f"{HERE}/nginx.conf:/etc/nginx/receiver/nginx.conf:ro"])
    start("guest", images["relay"], "/guest/run.sh", options=["--entrypoint", "sh", "-e", f"INSTANCE_ID={A}", "-v", f"{work}/guest:/guest:ro"])
    log = docker("logs", PREFIX + "relay")
    check("the relay's warnings about its arguments", re.findall(r"\twarn\t.*", log.stdout + log.stderr), [])
    for url in (f"{PROMETHEUS}/-/ready", f"{VMAUTH}/health", f"{NGINX}/healthz"):
        if not until(lambda: answers(url)):
            raise RuntimeError(f"{url} does not answer")

    every = ("cloudstack_vm", "ALERTS", "DCGM_FI_DEV_GPU_UTIL", "node_load1")
    check("(a) A's token, no instance_id: status", push(series("a", *every), token_a), 204)
    check("(b) A's token, claims B: status", push(series("b", *every, instance_id=B), token_a), 204)
    check("(c) A's token, claims B in the query: status",
          push(series("c", *every), token_a, target=f"/api/v1/write?extra_label=instance_id={B}"), 204)
    check("(c) A's token, claims B in payload and query: status",
          push(series("c2", *every, instance_id=B), token_a,
               target=f"/api/v1/write?extra_label=instance_id={B}&extra_label=x=y"), 204)
    for path in ("/api/v1/import/prometheus", "/prometheus/api/v1/write", "/api/v1/write/", "/api/v1/targets"):
        check(f"a valid token at {path}: status", push(series("path", *every), token_a, target=path), 400)
    check("(d) one request, a forged series between honest ones: status",
          push(series("d", "node_load1") + series("d", "node_load5", instance_id=B) + series("d", "node_load15"), token_a), 204)
    check("(e) up of three jobs: status", push([({"__name__": "up", "run": "e", "job": j}, 1.0)
                                                for j in ("node", "dcgm-exporter", "cloudstack-exporter")]
                                               + series("e", "up", "node_uname_info"), token_a), 204)
    check("(g) a wrong token: status", push(series("g", *every), "wrong"), 401)
    check("(g) no token: status", push(series("g", *every)), 401)
    check("nginx, allowed host, A's token: status", push(series("n1", *every), token_a, NGINX, client=HOST), 204)
    check("nginx, allowed host, a wrong token: status", push(series("n2", *every), "wrong", NGINX, client=HOST), 401)
    check("nginx, allowed host, no credentials: status", push(series("n3", *every, instance_id=B), None, NGINX, client=HOST), 204)
    check("nginx, another address, A's token: status", push(series("n4", *every), token_a, NGINX, client="192.0.2.1"), 403)
    # nginx finds the location by the cleaned path; vmauth must not see the path the client sent
    routes = missing_routes()
    for n, target in enumerate((f"/api/v1/write?extra_label=instance_id={B}", "/api/v1/write#/../../import/prometheus",
                                "/api/v1/import/../write", "//api/v1/write?a=#b")):
        check(f"nginx, A's token at {target}: status",
              push(series(f"target{n}", "node_load1"), token_a, NGINX, target, client=HOST), 204)
    check("nginx, pushes that reached vmauth at another path", missing_routes() - routes, 0)
    check("nginx, no credentials, a query: status", push(series("n5", "node_load1", instance_id=B), None, NGINX,
                                                         "/api/v1/write?extra_label=x=y", client=HOST), 204)

    # what comes last has arrived, and so has what was sent before it
    early_in_interval()
    push(series("last", "node_load1"), token_a)
    until(lambda: stored('{run="last"}'))
    kept = {job: re.findall(r"^(?:DCGM_|node_|nvidia_gpu_process).*$", page, re.M) for job, page in pages.items()}
    until(lambda: len(stored(f'{{instance_id="{A}",job="node",run=""}}')) > len(kept["node"]), 90)
    time.sleep(5)
    as_a = {n: [metric(m, instance_id=A, run=n) for m in ("DCGM_FI_DEV_GPU_UTIL", "node_load1")] for n in ("a", "c", "n1")}
    check("(a) stored", stored('{run="a"}'), as_a["a"])
    check("(b) stored", stored('{run="b"}'), [])
    check("(c) stored, claim in the query", stored('{run="c"}'), as_a["c"])
    check("(c) stored, claim in payload and query", stored('{run="c2"}'), [])
    check("(d) stored", stored('{run="d"}'), [metric(m, instance_id=A, run="d") for m in ("node_load1", "node_load15")])
    check("(e) stored", stored('{run="e"}'), sorted([metric("node_uname_info", instance_id=A, run="e")] + [
        metric("up", instance_id=A, job=j, run="e") for j in ("dcgm-exporter", "node")]))
    check("(e) control series, pushed with or without a token",
          stored('{__name__=~"cloudstack_vm|ALERTS",alertname=""}') + stored('up{job="cloudstack-exporter"}'), [])
    check("(g) stored", stored('{run="g"}'), [])
    check("stored by another path", stored('{run="path"}'), [])
    check("nginx, stored with A's token at other targets", stored('{run=~"target.*"}'),
          [metric("node_load1", instance_id=A, run=f"target{n}") for n in range(4)])
    check("nginx, stored without credentials at another target", stored('{run="n5"}'),
          [metric("node_load1", instance_id=B, run="n5")])
    check("nginx, stored with A's token", stored('{run="n1"}'), as_a["n1"])
    check("nginx, stored with a wrong token or from another address", stored('{run=~"n2|n4"}'), [])
    check("nginx, stored without credentials, as claimed", stored('{run="n3"}'),
          [metric(m, instance_id=B, run="n3") for m in ("DCGM_FI_DEV_GPU_UTIL", "node_load1")])
    check("stored as B on the authenticated path", stored(f'{{instance_id="{B}",run!~"n3|n5"}}'), [])

    guest = {(r["__name__"], r["job"], r.get("instance_id"))
             for r in map(json.loads, stored('{job=~"dcgm-exporter|node",run=""}'))}
    check("(f) the guest's instance IDs", sorted({g[2] for g in guest}), [A])
    check("(f) the guest's up", sorted(g[1] for g in guest if g[0] == "up"), ["dcgm-exporter", "node"])
    others = [g for g in guest if g[0] != "up" and not g[0].startswith("scrape_")]
    check("(f) other metrics than the image's", [g[0] for g in others if not re.match("DCGM_|node_|nvidia_gpu_process", g[0])], [])
    found = {job: len([m for m in stored(f'{{job="{job}",run="",instance_id="{A}",__name__!~"up|scrape_.*"}}')]) for job in pages}
    check("(f) every series of the largest guest", found, {job: len(lines) for job, lines in kept.items()})
    block, sent = unpacked_scrape(pages), [relay_counter(f"vmagent_remotewrite_{n}_sent_total", "guest") for n in ("bytes", "blocks")]
    check("(f) a push of everything fits nginx's limit even unpacked", block < body_limit(), True)
    print(f"     {sum(found.values())} series; {block / 1000:.0f} kB unpacked; {sent[0] / sent[1] / 1000:.0f} kB a block as sent, on average")
    check("(f) scrape_* metrics", len({g[0] for g in guest if g[0].startswith("scrape_")}) > 0, True)
    env = docker("exec", PREFIX + "guest", "cat", "/etc/default/vmagent").stdout.splitlines()[-1]
    check("(f) the hook's arguments", env, 'VMAGENT_ARGS="-remoteWrite.url=http://metrics-auth:8427/api/v1/write'
                                          f' -remoteWrite.bearerTokenFile={sync.VMAGENT_TOKEN}"')
    check("(f) the token file", docker("exec", PREFIX + "guest", "stat", "-c", "%a %U", sync.VMAGENT_TOKEN).stdout.strip(), "600 vmagent")
    cmdlines = docker("exec", PREFIX + "guest", "sh", "-c", "cat /proc/[0-9]*/cmdline | tr '\\0' ' '").stdout
    check("(f) the token in a command line", ("bearerTokenFile" in cmdlines, token_a in cmdlines), (True, False))

    poison(token_a, token_b)
    outage(token_a, token_b)
    seen_by_the_rules(token_a)
    late_samples(token_a, token_b)
    too_much(token_a, token_b)
    older_than_the_in_order_limit(token_a, token_b, work, images["prometheus"])
    alerts_of_the_receiver(token_a, work, images["nginx"])

    interval = int(re.search(r"-configCheckInterval=(\d+)s", " ".join(vmauth_args))[1])
    instances["own"] = []
    generate()
    begin = time.monotonic()
    refused = until(lambda: push(series("h", "node_load1"), token_a) == 401, interval + 10)
    check("(h) A is gone, its token refused", refused, True)  # vmauth also takes its time to answer a wrong token
    print(f"     after {time.monotonic() - begin:.1f} s")
    check("(h) B's token: status", push(series("h2", "node_load1"), token_b), 204)
    with open(config, "w") as f:
        f.write('{"users": [{')
    time.sleep(interval + 3)
    logs = docker("logs", PREFIX + "vmauth")
    check("(i) vmauth reports the invalid file", "using the last successfully loaded config" in logs.stderr + logs.stdout, True)
    check("(i) B's token: status", push(series("i", "node_load1"), token_b), 204)
    check("(i) A's token: status", push(series("i", "node_load1"), token_a), 401)
    until(lambda: stored('{run="i"}'), INTERVAL + 8)
    check("(h, i) stored", stored('{run=~"h2|i"}'), [metric("node_load1", instance_id=B, run=r) for r in ("h2", "i")])

    out = {n: docker("logs", PREFIX + n) for n in NAMES}
    out = {n: r.stdout + r.stderr for n, r in out.items()}
    refusals = [line for line in out["prometheus"].splitlines() if "duplicated_label=instance_id" in line]
    check("Prometheus names the refused series", len(refusals) > 0, True)
    print("    ", refusals[0] if refusals else "", f"({len(refusals)} such lines)")
    check("containers whose log holds a token", [n for n, text in out.items() if token_a in text or token_b in text], [])


def main():
    signal.signal(signal.SIGTERM, lambda *args: sys.exit(143))
    clean()
    try:
        with tempfile.TemporaryDirectory(dir=os.environ.get("REHEARSAL_DIR")) as work:
            os.chmod(work, 0o755)
            rehearse(work)
    finally:
        if failures or sys.exc_info()[0]:
            for n in NAMES:
                logs = docker("logs", "--tail", "15", PREFIX + n, check=False)
                print(f"== last log lines of {n}\n{logs.stdout}{logs.stderr}")
        clean()
    print(f"{len(failures)} deviations" if failures else "all as expected")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
