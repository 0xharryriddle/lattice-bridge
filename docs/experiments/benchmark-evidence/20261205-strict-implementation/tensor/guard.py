"""Inside a bounded systemd scope, supervise a single owned process group."""
import datetime
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

MIB = 1 << 20
RAM_FLOOR = (11 * 1024**3 + 9) // 10
DISK_FLOOR = 2 * 1024**3
record_file, timeout, *cmd = sys.argv[1:]
scope = Path('/sys/fs/cgroup' + Path('/proc/self/cgroup').read_text().strip().split(':', 2)[2])
cap = int((scope / 'memory.max').read_text())
assert 0 < cap <= 704*MIB and (scope / 'memory.swap.max').read_text().strip() == '0'
assert len(os.sched_getaffinity(0)) == 1 and os.environ['RAYON_NUM_THREADS'] == '1'

def avail():
    with open('/proc/meminfo') as f:
        mem = int(next(s.split()[1] for s in f if s.startswith('MemAvailable:'))) * 1024
    v = os.statvfs('.')
    return mem, v.f_bavail * v.f_frsize

now = time.monotonic()
mem, disk = avail()
r = dict(started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
         memory_max_bytes=cap, swap_max_bytes=0, ram_floor_bytes=RAM_FLOOR, disk_floor_bytes=DISK_FLOOR,
         cpu_affinity=sorted(os.sched_getaffinity(0)), timeout_s=int(timeout),
         before_available_mem_bytes=mem, before_available_disk_bytes=disk,
         min_sampled_available_mem_bytes=mem, min_sampled_available_disk_bytes=disk, admitted=False)
process = None
code = 75
with open(record_file, 'x') as record:
    try:
        if mem < RAM_FLOOR + cap + 32*MIB or disk < DISK_FLOOR + 256*MIB:
            raise SystemExit('not admitted: memory or disk headroom')
        r['admitted'] = True
        process = subprocess.Popen(cmd, start_new_session=True)
        while True:
            mem, disk = avail()
            r['min_sampled_available_mem_bytes'] = min(mem, r['min_sampled_available_mem_bytes'])
            r['min_sampled_available_disk_bytes'] = min(disk, r['min_sampled_available_disk_bytes'])
            if mem < RAM_FLOOR + 64*MIB or disk < DISK_FLOOR + 128*MIB:
                raise SystemExit('stopped before crossing a host resource floor')
            code_from_child = process.poll()
            if code_from_child is not None:
                code = code_from_child
                break
            if time.monotonic() - now > int(timeout):
                raise SystemExit('stopped at wall-clock deadline')
            time.sleep(0.20)
    except BaseException as e:
        r['stop_reason'] = str(e)
    finally:
        if process is not None and process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
        r.update(exit_code=code, elapsed_s=time.monotonic()-now,
                 scope_memory_peak_bytes=int((scope/'memory.peak').read_text()),
                 memory_events=dict((k,int(n)) for k,n in (l.split() for l in (scope/'memory.events').read_text().splitlines())))
        json.dump(r, record, indent=2); record.write('\n')
sys.exit(code if code >= 0 else 128 - code)
