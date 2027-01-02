"""NVIDIA Fabric Manager partitions in shared NVSwitch mode, driven through `fmpm`.

A GPU group can use NVLink only while the Fabric Manager partition with
exactly its GPUs is active; partitions that share a GPU cannot be active
together.
"""
import json
import subprocess
from contextlib import ExitStack

FMPM_TIMEOUT = 120
_SXM4_A100 = ("0x20b0", "0x20b2")


class FmError(Exception):
    """A Fabric Manager partition could not be activated or deactivated."""


def partition_id(group, p: dict) -> int:
    key = ",".join(map(str, sorted(group)))
    pid = (p.get("fm_partitions") or {}).get(key)
    if pid is None:
        raise FmError(f"no Fabric Manager partition for GPU positions [{key.replace(',', ', ')}]")
    return pid


def check_group(group, p):
    wanted = {p["units"][pos]["bus"] for pos in group}
    pid = partition_id(group, p)
    try:
        result = subprocess.run(["fmpm", "-l"], capture_output=True, text=True, check=True, timeout=FMPM_TIMEOUT)
        # libnvfm writes connection diagnostics before the JSON object.
        data = json.loads(result.stdout[result.stdout.index("{"):])
        available = False
        for part in data["partitionInfo"]:
            addresses = [gpu["pciBusId"].lower().split(":", 1) for gpu in part["gpuInfo"]]
            buses = {f"{int(domain, 16):04x}:{address}" for domain, address in addresses}
            if wanted & buses and part["isActive"]:
                raise FmError(f"GPUs already in active Fabric Manager partition {part['partitionId']}")
            if part["partitionId"] == pid and buses == wanted:
                available = True
        if not available:
            raise FmError(f"Fabric Manager does not report partition {pid} for {sorted(wanted)}")
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as e:
        raise FmError(f"cannot verify Fabric Manager partition {pid}: {e}") from e


def prepare(group, p, sysfs, occupied):
    buses = [p["units"][pos]["bus"] for pos in group]
    driver = sysfs / "bus/pci/drivers/nvidia"
    devices = [sysfs / "bus/pci/devices" / bus for bus in buses]
    for dev in devices:
        if not (driver / dev.name).is_symlink() or (dev / "device").read_text().strip() not in _SXM4_A100:
            raise FmError(f"{dev.name} is not an A100-SXM4 on the NVIDIA driver")
        if (dev / "reset_method").read_text().strip() != "flr bus" or (dev / "power/control").read_text().strip() != "auto":
            raise FmError(f"{dev.name} has unexpected PCI reset or power settings")

    with ExitStack() as rollback:
        # Reset before link training. A second reset at VFIO open destroys the trained links.
        for dev in devices:
            (dev / "power/control").write_text("on")
            rollback.callback((dev / "power/control").write_text, "auto")
            (driver / "unbind").write_text(dev.name)
            try:
                (dev / "reset_method").write_text("flr")
                rollback.callback((dev / "reset_method").write_text, "default")
                (dev / "reset").write_text("1")
            finally:
                (driver / "bind").write_text(dev.name)
        activate(group, p, sysfs=sysfs, occupied=occupied)
        rollback.callback(deactivate, group, p)
        for dev in devices:
            (dev / "reset_method").write_text("\n")
        rollback.pop_all()
    return buses


def release(entry, sysfs):
    with ExitStack() as restore:
        for bus in entry["fm_buses"]:
            dev = sysfs / "bus/pci/devices" / bus
            restore.callback((dev / "power/control").write_text, "auto")
            restore.callback((dev / "reset_method").write_text, "default")
    _fmpm("-d", entry["fm_partition"], subprocess.run)


def _fmpm(flag: str, pid: int, run) -> None:
    argv = ["fmpm", flag, str(pid)]
    try:
        r = run(argv, capture_output=True, text=True, timeout=FMPM_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as e:
        raise FmError(f"fmpm {flag} {pid}: {e}") from None
    if r.returncode != 0:
        detail = (r.stderr or r.stdout or "").strip()
        raise FmError(f"fmpm {flag} {pid} exited {r.returncode}: {detail}")


def activate(group, p: dict, run=subprocess.run, *, sysfs=None, occupied=()) -> None:
    """Activate the partition of exactly `group`'s GPU positions."""
    pid = partition_id(group, p)
    # R620 trains all GPUs bound to nvidia and rejects a link count larger than the partition.
    activated = False
    try:
        with ExitStack() as restore:
            if sysfs is not None:
                driver = sysfs / "bus/pci/drivers/nvidia"
                excluded = set(group).union(occupied)
                for unit in p["units"]:
                    bus = unit["bus"]
                    if unit["position"] not in excluded and (driver / bus).is_symlink():
                        (driver / "unbind").write_text(bus)
                        restore.callback((driver / "bind").write_text, bus)
            _fmpm("-a", pid, run)
            activated = True
    except OSError as e:
        if activated:
            _fmpm("-d", pid, run)
        raise FmError(f"cannot isolate GPUs for partition {pid}: {e}") from e


def deactivate(group, p: dict, run=subprocess.run) -> None:
    _fmpm("-d", partition_id(group, p), run)
