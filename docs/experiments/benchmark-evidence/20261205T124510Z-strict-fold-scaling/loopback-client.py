"""Client for the ignored Rust honest_verify_loopback test. No address option; fixed rate sweep."""
from collections import Counter, defaultdict
import hashlib
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
import socket
import sys
import time


# Offered rates, one 2-second window each, on one connection with one request in flight.
# A slot whose start time has passed is skipped (counted), never backfilled.
RATES = (2, 4, 8, 16, 32, 64)

class OwnedConnection(HTTPConnection):
    auto_open = False  # Never open or reconnect a socket. Rust supplies its own connected FD.

    def __init__(self):
        sock = socket.socket(fileno=0)
        host, port = sock.getpeername()
        if sock.family != socket.AF_INET or host != '127.0.0.1':
            raise ValueError('expected the test-owned IPv4 loopback connection')
        super().__init__(host, port)
        sock.settimeout(2)
        self.sock = sock
        self.first_send_ns = None

    def send(self, data):
        if self.first_send_ns is None and self.sock is not None:
            self.first_send_ns = time.monotonic_ns()
        super().send(data)


def post(client, path, body, origin, row):
    client.first_send_ns = None
    row['dispatch_ns'] = time.monotonic_ns() - origin
    try:
        client.request('POST', path, body, {'Content-Type': 'application/json'})
        response = client.getresponse()
        row['http_status'] = response.status
        payload = response.read()
    except (OSError, HTTPException) as exc:
        row['transport_error'] = type(exc).__name__
        return {}
    finally:
        row['terminal_ns'] = time.monotonic_ns() - origin
        if client.first_send_ns is not None:
            row['send_ns'] = client.first_send_ns - origin
    row['response_sha3_256'] = hashlib.sha3_256(payload).hexdigest()
    try:
        row['response_body_utf8'] = payload.decode('utf-8')
        return json.loads(row['response_body_utf8'])
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        row['response_error'] = type(exc).__name__
        return {}


def new_attempt(client_id, offered_rps=None, scheduled_ns=None):
    return dict(client_id=client_id, offered_rps=offered_rps, scheduled_ns=scheduled_ns,
                dispatch_ns=None, send_ns=None, terminal_ns=None, http_status=None,
                response_sha3_256=None, transport_error=None, client_skip=None)


def quantiles(values):
    values = sorted(values)
    def rank(p):
        return values[(len(values) * p + 99) // 100 - 1] if values else None
    return dict(n=len(values), p50=rank(50), p99=rank(99))


def write_json(path, value):
    with path.open('x', encoding='utf-8') as dst:
        json.dump(value, dst, indent=2)
        dst.write('\n')


def run(directory):
    origin = time.monotonic_ns()
    client = OwnedConnection()
    fixture = dict(batch_size=1, gates_per_tx=4, seed=42)
    setup = new_attempt('fixture')
    proof = post(client, '/prove', json.dumps(dict(fixture, request_id='fixture')), origin, setup)
    proof_hex = proof.pop('proof_hex', None)
    setup['response'] = proof
    if proof_hex is not None:
        setup['proof_sha256'] = hashlib.sha256(bytes.fromhex(proof_hex.removeprefix('0x'))).hexdigest()
    write_json(directory / 'setup.json', dict(request=fixture, **setup))
    if setup['http_status'] != 200 or proof.get('success') is not True or not proof_hex:
        raise ValueError('untimed arithmetic fixture generation failed; see setup.json')

    attempts = []
    with (directory / 'client.jsonl').open('x', encoding='utf-8') as raw:
        for rps in RATES:
            period = 1_000_000_000 // rps
            # Serialize before each window; only the fixed /verify operation is offered.
            bodies = [(f'honest-{rps}-{i}', json.dumps(dict(fixture, proof_hex=proof_hex,
                       request_id=f'honest-{rps}-{i}')).encode()) for i in range(2 * rps)]
            start = time.monotonic_ns() + 10_000_000
            for i, (client_id, body) in enumerate(bodies):
                due = start + i * period
                row = new_attempt(client_id, rps, due - origin)
                remaining = due - time.monotonic_ns()
                if remaining > 0:
                    time.sleep(remaining / 1e9)
                if remaining <= 0 or time.monotonic_ns() >= due + period:
                    row['client_skip'] = 'missed_slot_no_backfill'
                else:
                    row['response'] = post(client, '/verify', body, origin, row)
                raw.write(json.dumps(row) + '\n')
                attempts.append(row)
            # Do not overlap the two fixed 2 s windows, including their final interarrival.
            time.sleep(max(0, (start + 2_000_000_000 - time.monotonic_ns()) / 1e9))
    client.close()

    # Server and client hash the actual response bytes separately. Attribute only
    # a unique content match AND a single response for that worker-issued ID.
    all_rows = [setup, *attempts]
    owners = Counter(row['response_sha3_256'] for row in all_rows)
    receipts = defaultdict(list)
    server = defaultdict(lambda: defaultdict(list))
    for line in (directory / 'worker-events.jsonl').read_text(encoding='utf-8').splitlines():
        event = json.loads(line)
        rid, stage, value = event['server_request_id'], event['stage'], event['value']
        if type(rid) is not int or not 0 < rid < 2**64:
            raise ValueError('invalid worker-issued ID')
        server[rid][stage].append(value)
        if stage == 'response_sha3_256':
            receipts[value].append(rid)
    for row in all_rows:
        digest = row['response_sha3_256']
        matches = receipts.get(digest, ())
        rid = matches[0] if digest and owners[digest] == len(matches) == 1 else None
        if rid is not None and len(server[rid]['response_sha3_256']) != 1:
            rid = None
        row['server_request_id'] = rid
        for stage in ('admission', 'gkr_verification'):
            values = server.get(rid, {}).get(stage, ())
            row[stage] = values[0] if len(values) == 1 else None
    with (directory / 'joined.jsonl').open('x', encoding='utf-8') as joined:
        for row in attempts:
            # No destination execution event is observed on this worker route.
            row['bridge_execution'] = None
            joined.write(json.dumps(row) + '\n')

    windows = []
    for rate in RATES:
        rows = [row for row in attempts if row['offered_rps'] == rate]
        sent = [row['send_ns'] for row in rows if row['send_ns'] is not None]
        terminal = [row for row in rows if row['terminal_ns'] is not None]
        admissions = [row['admission'] for row in rows if row['admission'] is not None]
        verifications = [row['gkr_verification'] for row in rows if row['gkr_verification'] is not None]
        windows.append(dict(offered_rps=rate, planned=len(rows), sent=len(sent),
            client_skipped=sum(row['client_skip'] is not None for row in rows),
            observed_send_rps=(len(sent) - 1) * 1e9 / (sent[-1] - sent[0]) if len(sent) > 1 else None,
            transport_errors=sum(row['transport_error'] is not None for row in rows),
            http_200=sum(row['http_status'] == 200 for row in rows),
            admission_events=len(admissions), admitted=admissions.count('admitted') if admissions else None,
            verifier_returns=len(verifications), verifier_valid=verifications.count('valid') if verifications else None,
            scheduled_to_terminal_ns=quantiles(row['terminal_ns'] - row['scheduled_ns'] for row in terminal),
            send_to_terminal_ns=quantiles(row['terminal_ns'] - row['send_ns'] for row in terminal
                                          if row['send_ns'] is not None), bridge_executions=None))
    write_json(directory / 'summary.json', dict(schema='honest-rpc-verify/v1', windows=windows,
        transport='one test-owned HTTP/1.1 TCP loopback connection; no reconnects',
        unit='one fixed arithmetic /verify, after one untimed /prove; same worker and proof',
        join='unique SHA3-256 of unchanged response bytes on both sides, then unique event per worker-issued ID/stage',
        setup_server_id=setup['server_request_id'],
        clock='monotonic nanoseconds since client start; send = first HTTP write call; terminal = body read or transport error',
        quantiles='nearest rank, no pooling; scheduled-to-terminal includes send failures, unsent slots excluded',
        limits='six 2-second descriptive windows; one connection, one in flight; skipped slots are not retried; '
               'no capacity, policy gateway or execution measurement'))

    # The setup is admitted but does not invoke the public verifier. This guards
    # against treating every work-slot acquisition as a verifier completion.
    sent_rows = [setup, *(row for row in attempts if row['client_skip'] is None)]
    ids = {row['server_request_id'] for row in sent_rows}
    if not (None not in ids and len(ids) == len(sent_rows) and ids == set(server)
            and setup['admission'] == 'admitted' and not server[setup['server_request_id']].get('gkr_verification')):
        raise ValueError('unjoined setup, false verifier return, or unowned server records')
    for row in sent_rows[1:]:
        response = row.get('response', {})
        if not (row['http_status'] == 200 and response.get('valid') is True and 'error' not in response
                and response.get('request_id') == row['client_id'] and row['admission'] == 'admitted'
                and row['gkr_verification'] == 'valid' and row['scheduled_ns'] <= row['dispatch_ns']
                <= row['send_ns'] <= row['terminal_ns']):
            raise ValueError(f"unverified or unjoined attempt {row['client_id']}; see joined.jsonl")


if __name__ == '__main__':
    run(Path(sys.argv[1]))
