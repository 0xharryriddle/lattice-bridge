"""Time only the existing estimator-call statement in the hash-pinned runner, without replacing it."""
import sys
import time

if sys.argv[0] == '/work/run_revision_sis_estimator.py':
    import faulthandler
    faulthandler.dump_traceback_later(15, repeat=True)
    # The line numbers refer to the SHA-256-pinned source in REPLAY.txt.
    # sys.monitoring leaves all estimator, Sage and SciPy functions uninstrumented.
    mon = sys.monitoring
    observer = 3
    mon.use_tool_id(observer, 'sis-capture')
    start = None
    ordinal = 0

    def line(code, lineno):
        global start, ordinal
        if lineno == 104:  # cost = SIS.lattice(...)
            assert start is None
            start = time.perf_counter_ns(), time.process_time_ns()
        elif start is not None:  # first line event after SIS.lattice returns
            wall = time.perf_counter_ns() - start[0]
            cpu = time.process_time_ns() - start[1]
            start = None
            ordinal += 1
            print(f'sis_call_ns {ordinal} {wall} {cpu}', file=sys.stderr, flush=True)
            if ordinal == 18:
                faulthandler.cancel_dump_traceback_later()

    def activate(code, offset):
        if code.co_filename == sys.argv[0] and code.co_name == 'sage_run':
            mon.set_events(observer, 0)
            mon.set_local_events(observer, code, mon.events.LINE)
        return mon.DISABLE

    mon.register_callback(observer, mon.events.LINE, line)
    mon.register_callback(observer, mon.events.PY_START, activate)
    mon.set_events(observer, mon.events.PY_START)
