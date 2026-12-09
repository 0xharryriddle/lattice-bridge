"""Bound a child process group and stop early on loss of host headroom."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys


record = Path(sys.argv[1]); disk_floor = 2 << 30; ram_floor = (11 * (1<<30) + 9) // 10
margin = 64 << 20; minima = [float('inf'), float('inf')]; p = None
max_rss = 0

def tree_rss(pid):
    todo = [pid]; total = 0
    while todo:
        child = todo.pop(); proc = Path('/proc') / str(child)
        try:
            todo.extend(map(int, (proc/'task'/str(child)/'children').read_text().split()))
            total += sum(int(line.split()[1])*1024 for line in (proc/'status').read_text().splitlines() if line.startswith('VmRSS:'))
        except (FileNotFoundError, ProcessLookupError):
            pass  # A short-lived process exited between procfs reads.
    return total

def sample():
    global max_rss
    rss = tree_rss(p.pid) if p else 0
    max_rss = max(max_rss, rss)
    free = shutil.disk_usage(record.parent).free
    mem = int(next(s.split()[1] for s in Path('/proc/meminfo').read_text().splitlines() if s.startswith('MemAvailable:'))) * 1024
    minima[:] = min(minima[0], free), min(minima[1], mem)
    return free > disk_floor + margin and mem > ram_floor + margin and rss < 896 << 20

reason = None
try:
    if not sample(): raise SystemExit('host reserve not initially available')
    p = subprocess.Popen(sys.argv[2:], start_new_session=True)
    while True:
        try: rc = p.wait(timeout=0.25); break
        except subprocess.TimeoutExpired:
            if not sample(): reason = 'headroom stop'; raise SystemExit(reason)
    sample()
finally:
    if p and p.poll() is None:
        os.killpg(p.pid, signal.SIGKILL); p.wait()
    record.write_text(json.dumps({'minimum_observed_disk_available_bytes':minima[0], 'minimum_observed_host_MemAvailable_bytes':minima[1], 'maximum_sampled_tree_RSS_sum_bytes':max_rss, 'tree_RSS_stop_bytes':896<<20, 'floor_disk_bytes':disk_floor, 'floor_memory_bytes':ram_floor, 'stop_margin_bytes':margin, 'monitor_period_seconds':0.25, 'exit_code':p.returncode if p else None, 'stop_reason':reason},indent=2)+'\n')
sys.exit(rc)
