"""Supervise one resource-bounded process group in a preconfigured rootless cgroup."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

here = Path(__file__).resolve().parent
cgroup = Path('/sys/fs/cgroup' + Path('/proc/self/cgroup').read_text().strip().split(':', 2)[2])
limit = int((cgroup / 'memory.max').read_text())
assert 0 < limit <= 512 * 1024**2 and (cgroup / 'memory.swap.max').read_text().strip() == '0'
assert os.geteuid() != 0
budget = 650 * 1024**2
reserve = (11 * 1024**3 + 9) // 10

def disk_bytes(path):
    return int(subprocess.check_output(['/usr/bin/du', '-sB1', str(path)]).split()[0])

def sample(writable=None, immutable=0):
    mem = int(next(s.split()[1] for s in Path('/proc/meminfo').read_text().splitlines() if s.startswith('MemAvailable:'))) * 1024
    used = immutable + disk_bytes(writable or here)
    return mem, shutil.disk_usage(here).free, used

mem, free, used = sample()
record = {'start_host_available_bytes': mem, 'start_available_disk_bytes': free, 'start_capture_disk_bytes': used,
          'memory_max': limit, 'memory_swap_max': 0, 'host_reserve_bytes': reserve, 'disk_reserve_bytes': 2*1024**3,
          'workspace_ceiling_bytes': budget, 'minimum_host_available_bytes': mem, 'minimum_available_disk_bytes': free,
          'maximum_sampled_workspace_bytes': used, 'admitted': False}
path = here / sys.argv[1]
exitcode = 73
# During proof runs the build tree is not mounted and only the transcript directory can grow.
writable = here/'scratch/wire' if sys.argv[-1] in ('states','measure','replay') else None
if writable is not None: writable.mkdir(exist_ok=True)
immutable = used - disk_bytes(writable) if writable is not None else 0
try:
    if mem < reserve + limit or free < 2*1024**3 + budget - used or used > budget:
        raise RuntimeError('prelaunch resource reserve not met')
    record['admitted'] = True
    proc = subprocess.Popen(sys.argv[2:], start_new_session=True)
    while True:
        try:
            mem, free, used = sample(writable, immutable);
            record['minimum_host_available_bytes'] = min(mem, record['minimum_host_available_bytes'])
            record['minimum_available_disk_bytes'] = min(free, record['minimum_available_disk_bytes'])
            record['maximum_sampled_workspace_bytes'] = max(used, record['maximum_sampled_workspace_bytes'])
            if mem < reserve + 32*1024**2 or free < 2*1024**3 + 32*1024**2 or used > budget - 32*1024**2:
                raise RuntimeError('resource guard stop (32 MiB safety margin)')
            if proc.poll() is not None:
                exitcode = proc.returncode
                break
            time.sleep(0.35)
        except BaseException:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            raise
finally:
    record['exit'] = exitcode
    record['scope_memory_peak_bytes'] = int((cgroup / 'memory.peak').read_text())
    record['cgroup_memory_events'] = (cgroup / 'memory.events').read_text().strip().splitlines()
    path.write_text(json.dumps(record, indent=2)+'\n')
sys.exit(exitcode)
