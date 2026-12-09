"""Check original bytes, full sponge states, native-result logs and balanced samples. Does not prove or run OG."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import statistics
import struct
import subprocess

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent / 'fixture/fixtures.tsv'
FIXTURE_SHA = '8d59223485b84a61eb7f76f2d9d16fe9a4a8c8d1eb58968fa44c5ca1b79c8ecd'
JOBS = ('header-rlp', 'source-amb', 'nonce-slot-zero', 'slot', 'account-leaf', 'storage-leaf', 'vars')
RATE = 136
LANES = struct.Struct('<25Q')
MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617  # BN254 Fr
STATE_HEADER = 'case message_bytes block_zero_based padded_rate_block_hex input_25le_hex output_25le_hex final_digest_hex'.split()
SAMPLE_HEADER = 'phase round position case permutations field_elements proof_bytes prove_ns verify_ns verdict'.split()


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def read_json(name):
    return json.loads((HERE / name).read_bytes())


def verify_manifest(path, root):
    names = []
    for line in path.read_text().splitlines():
        digest, name = line.split('  ')
        item = Path(name)
        assert not item.is_absolute() and '..' not in item.parts and name not in names, name
        f = root / item
        assert f.is_file() and not f.is_symlink() and sha(f) == digest, name
        names.append(name)
    return names


def keccak_f1600(state):
    """Keccak-f[1600] reference in lane order x+5*y, independent of the two Rust implementations."""
    a = list(LANES.unpack(state))
    lfsr = 1
    mask = (1 << 64) - 1

    def rot(x, n):
        return ((x << n) | (x >> (64 - n))) & mask

    for _ in range(24):
        col = [a[x] ^ a[5+x] ^ a[10+x] ^ a[15+x] ^ a[20+x] for x in range(5)]
        for x in range(5):
            d = col[(x-1) % 5] ^ rot(col[(x+1) % 5], 1)
            for i in range(x, 25, 5):
                a[i] ^= d
        x, y, carry = 1, 0, a[1]
        for t in range(1, 25):
            x, y = y, (2*x + 3*y) % 5
            i = x + 5*y
            a[i], carry = rot(carry, t*(t+1)//2 % 64), a[i]
        for start in range(0, 25, 5):
            row = a[start:start+5]
            for x in range(5):
                a[start+x] = row[x] ^ (~row[(x+1) % 5] & row[(x+2) % 5])
        for j in range(7):
            if lfsr & 1:
                a[0] ^= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if lfsr & 0x80 else 0)) & 255
    return LANES.pack(*a)


def check_states(path):
    assert sha(FIXTURE) == FIXTURE_SHA, 'unexpected source fixture'
    with FIXTURE.open() as f:
        fixtures = list(csv.reader(f, delimiter='\t'))
    assert tuple(r[0] for r in fixtures) == JOBS
    result = []
    with path.open() as f:
        states = csv.reader(f, delimiter='\t')
        assert next(states) == STATE_HEADER
        for name, raw, digest in fixtures:
            message = bytes.fromhex(raw)
            blocks = len(message) // RATE + 1
            assert blocks in (1, 2, 4)
            padded = bytearray(blocks * RATE)
            padded[:len(message)] = message
            padded[len(message)] = 1
            padded[-1] |= 0x80
            previous = bytes(LANES.size)
            for i in range(blocks):
                rate = padded[i*RATE:(i+1)*RATE]
                before = bytes(a ^ b for a, b in zip(previous[:RATE], rate, strict=True)) + previous[RATE:]
                previous = keccak_f1600(before)
                assert next(states) == [name, str(len(message)), str(i), rate.hex(), before.hex(), previous.hex(), digest], (name, i)
            assert previous[:32].hex() == digest, name
            result.append({'case': name, 'message_bytes': len(message), 'permutations': blocks, 'digest_hex': digest})
        assert next(states, None) is None, 'unexpected extra state row'
    assert [r['permutations'] for r in result] == [4, 1, 1, 1, 1, 1, 2]
    return result


def summarize(public):
    verify_manifest(HERE/'prior.sha256', public)
    base = public / '20261205-strict-implementation/keccacheck'
    upstream = json.loads((base/'source.json').read_bytes())
    runtime = read_json('runtime.json')
    assert runtime['embedded_fixture_sha256'] == FIXTURE_SHA and runtime['challenge_rs_sha256'] == sha(base/'challenge.rs')
    # Output the patched original to stdout only; never modify the published source file.
    driver = subprocess.check_output(['patch', '--silent', '--batch', '--fuzz=0', '-o', '-', str(base/'main.rs')], input=(HERE/'driver.patch').read_bytes())
    assert hashlib.sha256(driver).hexdigest() == runtime['main_rs_sha256']
    assert runtime['rayon_threads'] == 1 and len(bytes.fromhex(runtime['executable_sha256'])) == 32
    registry = read_json('registry.json')
    assert registry == dict(locked_archives=101, locked_archive_bytes=10195063, downloaded_archives=0, accounted_https_response_bytes=0)
    guards = {}
    for stage, mib, status in [('pins', 128, 0), ('build-attempt-1', 512, 73), ('build', 512, 0), ('states', 256, 0), ('measure', 256, 0), ('replay', 256, 0)]:
        g = read_json(stage+'-guard.json')
        assert g['admitted'] is True and g['exit'] == status and g['memory_max'] == mib*2**20 and g['memory_swap_max'] == 0, stage
        assert g['host_reserve_bytes'] == (11*2**30+9)//10 and g['disk_reserve_bytes'] == 2*2**30
        assert g['workspace_ceiling_bytes'] == 650*2**20 and g['maximum_sampled_workspace_bytes'] <= g['workspace_ceiling_bytes'] - 32*2**20
        assert g['minimum_host_available_bytes'] >= g['host_reserve_bytes'] + 32*2**20
        assert g['minimum_available_disk_bytes'] >= g['disk_reserve_bytes'] + 32*2**20
        assert dict(e.split() for e in g['cgroup_memory_events'])['oom_kill'] == '0', stage
        guards[stage] = g

    jobs = check_states(HERE/'states.tsv')
    phases = [('warmup', 1, i+1, i) for i in range(7)] + [('measured', r+1, i+1, (r+i) % 7) for r in range(7) for i in range(7)]
    with (HERE/'samples.csv').open() as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == SAMPLE_HEADER
        samples = list(reader)
    with (HERE/'replay.tsv').open() as f:
        replays = list(csv.reader(f, delimiter='\t'))
    assert {p.name for p in (HERE/'proofs').iterdir()} == {n+'.og' for n in JOBS}
    for job, replay in zip(jobs, replays, strict=True):
        name, blocks = job['case'], job['permutations']
        k = blocks.bit_length() - 1
        elements = 15 + 2*k + 24*(23*(6+k) + 122)
        proof = HERE/'proofs'/(name+'.og')
        assert proof.stat().st_size == 32*elements and replay == [name, str(32*elements), 'accepted'], name
        data = proof.read_bytes()
        assert all(int.from_bytes(data[i:i+32], 'little') < MODULUS for i in range(0, len(data), 32)), name
        job.update(field_elements=elements, canonical_proof_bytes=len(data), proof_sha256=hashlib.sha256(data).hexdigest())
    for s, (phase, rotation, pos, j) in zip(samples, phases, strict=True):
        job = jobs[j]
        assert [s['phase'], s['round'], s['position'], s['case'], s['verdict']] == [phase, str(rotation), str(pos), job['case'], 'accepted'], (phase, rotation, pos)
        assert int(s['permutations']) == job['permutations'] and int(s['field_elements']) == job['field_elements'] and int(s['proof_bytes']) == job['canonical_proof_bytes']
        assert min(int(s['prove_ns']), int(s['verify_ns'])) > 0
    for job in jobs:
        timed = [s for s in samples if s['phase'] == 'measured' and s['case'] == job['case']]
        job['accepted_timed_pairs'] = len(timed)
        for col in ('prove_ns', 'verify_ns'):
            times = [int(s[col]) for s in timed]
            job[col] = dict(median=statistics.median(times), min=min(times), max=max(times))

    timed = [s for s in samples if s['phase'] == 'measured']
    warmup = [s for s in samples if s['phase'] == 'warmup']
    return {
        'outcome': 'native Keccacheck OG accepted the exact public permutation batches of seven AMB source-circuit hash jobs',
        'upstream_commit': upstream['commit'], 'upstream_archive_sha256': upstream['archive_sha256'], 'prior_input_ledger_sha256': sha(HERE/'prior.sha256'),
        'cargo_lock_sha256': sha(base/'Cargo.lock'), 'registry': registry, 'driver_sha256': runtime['main_rs_sha256'],
        'executable_sha256': runtime['executable_sha256'], 'fixture_sha256': FIXTURE_SHA,
        'timer': 'std::time::Instant bracketing upstream OG prove or verify only, after separate external challenge derivations. Excludes reference sponge, public-state comparisons, encoding/decoding, disk I/O and replay. Warmups excluded from statistics.',
        'wire': 'Per job: one original non-WHIR OG transcript, concatenated canonical 32-byte little-endian BN254 Fr elements, exact shape length; excludes public states, message, digest, framing headers and other bridge data.',
        'scope': 'One synthetic AMB source fixture, one proof per job over its exact 1, 2 or 4 real permutations. OG verifies permutation batches against harness-supplied lane-major public input/output states; padding, block linkage and digest are harness checks. No AMB relation proof, MPT/ABI proof, checkpoint/finality, transfer, receipt, folding, signatures, WHIR, recursion, comparative speedup or P128 claim.',
        'data_check': 'All 11 ordered 200-byte input/output state pairs recomputed from raw messages with an independent Python Keccak-f[1600]. Historical native verdicts are read from logs; this checker does not run the OG verifier.',
        'distinct_jobs': len(jobs), 'real_permutations_in_one_fixture': sum(j['permutations'] for j in jobs), 'saved_og_bytes_sum_not_bridge_bytes': sum(j['canonical_proof_bytes'] for j in jobs),
        'accepted': {'warmup_prove_verify_pairs': len(warmup), 'measured_prove_verify_pairs': len(timed), 'real_permutation_instances_in_measured_pairs': sum(int(s['permutations']) for s in timed), 'fresh_process_original_file_replays': len(replays)},
        'preproof_build_interruption': 'The first admitted build stopped when du sampled a disappearing rustc temporary file. The unchanged guard and partially built scratch were used to resume under both locks. No proof, timing or OOM kill from that interruption.',
        'resources': {'build_memory_max_bytes': guards['build']['memory_max'], 'run_memory_max_bytes': guards['measure']['memory_max'], 'memory_swap_max_bytes': 0,
                      'disk_ceiling_bytes': guards['build']['workspace_ceiling_bytes'], 'max_sampled_workspace_bytes': max(g['maximum_sampled_workspace_bytes'] for g in guards.values()),
                      'min_sampled_host_available_bytes': min(g['minimum_host_available_bytes'] for g in guards.values()), 'min_sampled_free_disk_bytes': min(g['minimum_available_disk_bytes'] for g in guards.values()),
                      'measurement_scope_peak_bytes_not_prover_rss': guards['measure']['scope_memory_peak_bytes']},
        'jobs': jobs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('public', nargs='?', type=Path, help='directory containing the earlier H and I public captures')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--states', type=Path, help='check the ordered state TSV before timing')
    modes.add_argument('--summary', action='store_true', help='emit summary from raw originals/results before sealing')
    args = parser.parse_args()
    if not __debug__:
        parser.error('run without -O; checks use assertions')
    if args.states:
        rows = check_states(args.states)
        print(f"{len(rows)} jobs, {sum(r['permutations'] for r in rows)} full state pairs and all digests agree")
        return
    if args.public is None:
        parser.error('provide PUBLIC_EVIDENCE_ROOT')
    if not args.summary:
        names = verify_manifest(HERE/'SHA256SUMS', HERE)
        expected = {p.name for p in HERE.iterdir() if p.name not in ('scratch', 'proofs', 'SHA256SUMS')} | {'proofs/'+n+'.og' for n in JOBS}
        assert set(names) == expected, 'unexpected or missing native manifest members'
    data = json.dumps(summarize(args.public), indent=2) + '\n'
    if args.summary:
        print(data, end='')
    else:
        assert (HERE/'summary.json').read_bytes() == data.encode(), 'archived summary differs from raw outputs'
        print(f'{len(names)} native artifact hashes, all 11 state pairs, 49 measured rows, seven warmups and seven saved native replay verdicts checked (no native proof execution)')


if __name__ == '__main__':
    main()
