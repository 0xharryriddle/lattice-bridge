"""Run the real offline CLI in a disposable directory; never sign or submit a transfer."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def check(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ledger = root / 'local ledger'
        ledger.mkdir()
        path = root / 'policy.json'
        pub = root / 'member.public.pem'
        keys = []
        for _ in range(5):
            # Only the public key goes to disk. The private output is discarded at the provider command.
            subprocess.run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-65', '-out', '/dev/null', '-outpubkey', pub],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            keys.append(subprocess.check_output(['openssl', 'pkey', '-pubin', '-in', pub, '-outform', 'DER']).hex())
        policy = dict(profile='LB-STRICT-TENSOR-GOLDILOCKS-2', source_chain=[1]*32, destination_chain=[2]*32,
                      source_amb=[3]*20, destination_gateway=[4]*20, epoch=1, external_finality_rule='offline-fixture',
                      setup_seed=[5]*32, setup_width=65535, max_opening_coefficient=32767, committee_der_hex=keys,
                      header_hash=[6]*32, state_root=[7]*32)
        path.write_text(json.dumps(policy))
        def run(*args, expect):
            r = subprocess.run([binary, '--policy', path, '--ledger', ledger, *args], capture_output=True, timeout=10)
            if (r.returncode == 0) != expect:
                raise ValueError(f'unexpected status {r.returncode} for {args[0]}: {r.stderr.decode()}')
            return (r.stdout if expect else r.stderr).decode().strip()
        first = run('install', expect=True)
        if not re.fullmatch('[0-9a-f]{128}', first):
            raise ValueError('malformed active pin')
        if 'active pin mismatch' not in run('install', expect=False):
            raise ValueError('reinstall was not refused at its policy fence')
        packet = root / 'not-a-strict-frame'
        packet.write_bytes(b'LB-AMB-1')
        if 'unsupported strict envelope' not in run('verify', packet, expect=False):
            raise ValueError('foreign packet was not refused at its wire tag')
        policy['epoch'] += 1
        policy['committee_der_hex'] = list(reversed(keys))
        path.write_text(json.dumps(policy))
        if 'active pin mismatch' not in run('install', '--previous', '00'*64, expect=False):
            raise ValueError('stale rotation was not refused')
        second = run('install', '--previous', first, expect=True)
        pins = list(ledger.glob('*/active'))
        if len(pins) != 1 or first == second or pins[0].read_bytes() != (2).to_bytes(8, 'big') + bytes.fromhex(second):
            raise ValueError('roster rotation did not preserve the namespace and install the new pin')
        if list(ledger.glob('*/*.receipt.json')):
            raise ValueError('foreign frame spent a key')
        return dict(initial_install=True, duplicate_install_refused=True, old_frame_refused=True,
                    stale_rotation_refused=True, rotated_same_namespace=True, observed_receipts=0,
                    private_key_files=0, signatures_generated=0, transactions=0)


if __name__ == '__main__':
    print(json.dumps(check(str(Path(sys.argv[1]).resolve(strict=True))), indent=2))
