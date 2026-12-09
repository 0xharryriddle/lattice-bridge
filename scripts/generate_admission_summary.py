#!/usr/bin/env python3
"""Report evidence in one archived RPC run. No network, prover or gateway access."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sys


REPORT_NAME = 'ADMISSION_STAGES.json'
SCHEMA = 'admission-observations/v1'
DEFINITIONS = {
    'client_results': 'One archived client completion/error record per row; this is not a count of server admissions.',
    'latency_ms': 'Nearest-rank p50/p99 of archived unsigned integer client latency_ms, including transport errors. Missing durations excluded; not CPU time.',
    'offer': 'Requires a recorded send time sent_at_unix_ms for every row and a positive span. Rate = (N - 1) inter-send intervals / first-to-last send span in seconds. Legacy timestamp_utc is a completion second, not a send timestamp.',
    'correlation': 'Single server run only. An enriched client capture must record a server-issued server_request_id (unsigned JSON integer), matching exactly one positive server request_id and one client row. Legacy client request_id is an independent completion counter. Zero is the oversized-request sentinel.',
    'server_contexts': 'Counts of RequestContext Drop rows, not distinct requests. outcome=admitted is the default when no reject reason was tagged, including unused context clones.',
    'stages': 'yes counts positive observations among known client results; unknown = client_results - known. Null means no classified evidence. Stage columns overlap; do not add them.',
    'queue': 'queue_full is before the queue permit; queue_timeout is after queue entry but before a work slot. RPC admission (requests_admitted_total) is work-slot acquisition, not queue entry. Positive queue_ms evidences a slot; zero also represents an unmeasured wait.',
    'rejection': 'A timeout or a matched HTTP 4xx after a proven work slot evidences refusal after queue entry. A post-slot 4xx is an RPC response, not an identified policy reason or gateway decision. An HTTP error alone cannot place a rejection.',
    'bridge_executed': 'Neither client HTTP results nor RPC admission metrics contain correlated, authoritative destination execution events. Execution is unobserved, not zero.',
}


def records(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'{path.name}: expected a regular archive file, not a link or device')
    with path.open(encoding='utf-8') as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError as error:
                raise ValueError(f'{path.name}:{number}: invalid JSON') from error
            if not isinstance(row, dict):
                raise ValueError(f'{path.name}:{number}: expected a JSON object')
            yield number, row


def uint(value):
    return type(value) is int and 0 <= value < 2**64


def latency_summary(histogram):
    n = sum(histogram.values())
    seen = 0
    p50 = p99 = None
    for value, count in sorted(histogram.items()):
        seen += count
        if p50 is None and seen * 2 >= n:
            p50 = value
        if seen * 100 >= 99 * n:
            p99 = value
            break
    return {'samples': n, 'p50': p50, 'p99': p99}


def client_results(path, owners):
    name = path.stem
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name):
        raise ValueError(f'{path.name}: expected a workload identifier')
    n = sends = 0
    first = last = None
    statuses, latency = Counter(), Counter()
    for number, row in records(path):
        if row.get('workload') != name:
            raise ValueError(f'{path.name}:{number}: workload does not match filename')
        n += 1
        status = row.get('status')
        if status is not None:
            if type(status) is not int or not 100 <= status < 600:
                raise ValueError(f'{path.name}:{number}: invalid HTTP status')
            statuses[status] += 1
        elapsed = row.get('latency_ms')
        if uint(elapsed):
            latency[elapsed] += 1
        sent = row.get('sent_at_unix_ms')
        end = row.get('timestamp_utc')
        if uint(sent) and (end is None or (uint(end) and sent // 1000 <= end)):
            sends += 1
            first = sent if first is None else min(first, sent)
            last = sent if last is None else max(last, sent)
        # Never join the client-local request_id to the independent RPC counter.
        rid = row.get('server_request_id')
        if rid is not None and not uint(rid):
            raise ValueError(f'{path.name}:{number}: server_request_id must be an unsigned integer')
        if rid:
            owners[rid] = None if rid in owners else (name, status)

    responses = sum(statuses.values())
    ok = sum(count for status, count in statuses.items() if 200 <= status < 300)
    span = last - first if sends else None
    rate = (n - 1) * 1000 / span if sends == n and span else None
    return {
        'workload': name, 'client_results': n, 'http_2xx': ok,
        'http_non_2xx': responses - ok, 'no_http_status': n - responses,
        'http_status_counts': {str(k): v for k, v in sorted(statuses.items())},
        'latency_ms': latency_summary(latency),
        'offer': {'send_timestamps': sends, 'send_span_ms': span, 'requests_per_s': rate},
    }


def queue_stage(record, status):
    outcome, reason, wait = record.get('outcome'), record.get('reject_reason'), record.get('queue_ms')
    if outcome == 'rejected' and (wait is None or (uint(wait) and wait == 0)):
        if reason == 'payload_oversized' and status in (None, 413):
            return 'before'
        if reason == 'queue_full' and status in (None, 503):
            return 'before'
        if reason == 'queue_timeout' and status in (None, 503):
            return 'timeout'
    if outcome == 'admitted' and reason is None and uint(wait) and wait > 0:
        if status is None:
            return 'slot_no_status'
        if 400 <= status < 500:
            return 'slot_4xx'
        return 'slot'
    return 'unplaced'


def summarize(directory):
    """Aggregate archive-local files; retain per-ID state only for explicit join keys."""
    directory = Path(directory)
    if not directory.is_dir():
        raise ValueError(f'not an admission archive directory: {directory}')
    owners = {}
    workloads = [client_results(path, owners) for path in sorted(directory.glob('*.jsonl'))
                 if not path.name.startswith(('server-', 'SUMMARY'))]

    # A bundled server-metrics.jsonl can be a copy of a rotated metrics file.
    rotations = directory / 'admission-metrics'
    if rotations.is_symlink():
        raise ValueError('admission-metrics must be an archive directory, not a link')
    paths = sorted(rotations.glob('*.jsonl'))
    if not paths and (directory / 'server-metrics.jsonl').is_file():
        paths = [directory / 'server-metrics.jsonl']
    outcomes, reasons = Counter(), Counter()
    matches = {}
    for path in paths:
        for _, row in records(path):
            label = row.get('outcome')
            label = label if label in ('admitted', 'rejected') else 'unknown'
            outcomes[label] += 1
            reason = row.get('reject_reason')
            if label == 'rejected':
                reasons[reason if isinstance(reason, str) and reason else 'unknown'] += 1
            rid = row.get('request_id')
            owner = owners.get(rid) if uint(rid) else None
            if owner is not None:
                # Context clones and reused IDs defeat a one-to-one join, regardless of order.
                matches[rid] = None if rid in matches else (owner[0], label, queue_stage(row, owner[1]))

    stages, labels = defaultdict(Counter), defaultdict(Counter)
    for match in matches.values():
        if match is not None:
            name, label, stage = match
            labels[name][label] += 1
            stages[name][stage] += 1
    for row in workloads:
        name = row['workload']
        counts = stages[name]
        before, timeout, post_4xx = counts['before'], counts['timeout'], counts['slot_4xx']
        slot = post_4xx + counts['slot'] + counts['slot_no_status']
        row['correlated_results'] = sum(counts.values())
        row['correlated_context_labels'] = dict(sorted(labels[name].items()))
        def observed(yes, no):
            known = yes + no
            return {'yes': yes if known else None, 'known': known, 'unknown': row['client_results'] - known}
        row['stages'] = {
            'entered_queue': observed(timeout + slot, before),
            'rejected_before_queue': observed(before, timeout + slot),
            'rejected_after_queue': observed(timeout + post_4xx, before),
            'work_slot_acquired': observed(slot, before + timeout),
            'rejected_before_work_slot': observed(before + timeout, slot),
            'http_4xx_after_work_slot': observed(post_4xx, before + timeout + counts['slot']),
            'bridge_executed': observed(0, 0),
        }
    return {
        'schema': SCHEMA, 'definitions': DEFINITIONS, 'workloads': workloads,
        'server_contexts': {'files': [str(p.relative_to(directory)) for p in paths],
                            'records': sum(outcomes.values()), 'outcome_rows': dict(sorted(outcomes.items())),
                            'rejection_reason_rows': dict(sorted(reasons.items()))} if paths else None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path, help='single-run directory containing archived workload JSONL')
    parser.add_argument('-o', '--output', help=f'new output file (default: archive/{REPORT_NAME}); - for stdout')
    args = parser.parse_args()
    try:
        report = summarize(args.archive)
        if args.output == '-':
            json.dump(report, sys.stdout, indent=2)
            print()
        else:
            path = Path(args.output) if args.output else args.archive / REPORT_NAME
            with path.open('x', encoding='utf-8') as out:
                json.dump(report, out, indent=2)
                out.write('\n')
            print(f'Generated {path}')
    except (OSError, ValueError) as error:
        parser.exit(1, f'{parser.prog}: {error}\n')


if __name__ == '__main__':
    main()
