"""Read the archived public assignments. Compute conditional storage floors; never invoke a prover."""
from hashlib import file_digest
import json
from pathlib import Path


def sha(p):
    with p.open('rb') as f:
        return file_digest(f, 'sha256').hexdigest()


def record(path):
    return dict(path=path.as_posix(), sha256=sha(path), bytes=path.stat().st_size)


base = Path('output/benchmark-evidence/20261204T173502Z-fgcs-closure/gkr/fips202')
q = (1 << 61) - 1
D = 54
cap = (1 << D) - 1
cases = []
for depth in (6, 8):
    r = base / f'r01-d{depth}' / f'depth{depth}-basic'
    fixture = Path(f'fixtures/evm-bridge/depth{depth}.json')
    metrics = r / 'metrics.json'
    export = r / 'layer1_gkr_export.json'
    original = json.loads(metrics.read_text())
    statement = json.loads(export.read_text())
    x = statement['public_inputs']
    assert statement['fixture'] == json.loads(fixture.read_text()) == dict(variant='basic', seed=42, depth=depth)
    assert statement['expected_outputs'] == 'all_zero'
    assert len(x) == original['input_count'] and statement['residual_count'] == original['residual_count']
    assert all(0 <= a['real'] < q and 0 <= a['img'] < q for a in x)
    failures = [(i, a) for i, a in enumerate(x) if a['img'] or a['real'] > cap]
    assert failures
    G, I, O = original['gates'], len(x), original['residual_count']
    T = G - I     # real non-input gates; this fixture has one ordered input gate per entry
    W, R = G + 1, T + O
    floor = dict(three_CSC_column_pointer_arrays=3*(W+1)*8, owned_Ajtai_setup=16*((W+D-1)//D)*D*8,
                 three_row_vector_header_arrays=3*R*24,
                 at_least_one_C_RowBlock_for_each_real_transition_gate=T*(8+2*D*8))
    cases.append(dict(depth=depth, input_source=record(export), fixture=record(fixture), metrics=record(metrics),
                      gkr_bundle=record(r/'proof.bundle.bin'), gkr_run_meta=record(r.parent/'run.meta.json'),
                      archived_gkr_statement_hash=bytes(json.loads((r/'proof.bundle.json').read_text())['statement_hash']).hex(),
                      gates=G, public_inputs=I, required_zero_outputs=O, imaginary_nonzero=sum(a['img']!=0 for a in x),
                      native_input_representable_max=cap, unsupported_input_count=len(failures),
                      first_unsupported_input=dict(index=failures[0][0], **failures[0][1]),
                      maximum_public_word=max(a['real'] for a in x), proof_attempted=False, verifier_result=None,
                      proof_bytes=None, prover_ms=None, verifier_ms=None, result='not_admitted_public_input_range',
                      conditional_dimension_model=dict(rows=R, columns=W, public_columns=I+1, packed_columns=(W+D-1)//D,
                          x86_64_payload_lower_bound_bytes=floor, subtotal_bytes=sum(floor.values()))))
print(json.dumps(dict(scope='immutable seed-42 assignments; no fresh circuit construction, timings, or D6/D8 proof attempts',
    archived_gkr_provenance=record(base/'summary.json'), same_statement=cases,
    group_b=dict(requested_flag='--group-b --repetitions 10',completed_samples=0,proof_attempted=False,
                 result='not_admitted_sparse_setup_alone_exceeds_host_headroom',
                 sparse_rows=[391627,391629], sparse_width=524288, sparse_commit_columns=524288,
                 dense_compat_Ajtai_setup_payload_bytes=16*524288*D*8, dense_compat_witness_payload_bytes=524288*D*8,
                 capped_dense_rows=4000,capped_dense_width=4096,three_dense_input_matrices_bytes=3*4000*4096*8,
                 comparison_to_bridge_or_Symphony=False)),indent=2))
