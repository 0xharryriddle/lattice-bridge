#!/usr/bin/env python3
"""
generate_publication_summary.py

Aggregates M3–M7 experiment artifacts into a unified publication evidence
SUMMARY.md (markdown) and paper_tables.tex (LaTeX).
"""
import os, json, csv, glob, sys, statistics
from pathlib import Path
from collections import defaultdict
from generate_admission_summary import summarize as summarize_admission
from generate_capacity_report import read_capacity_rows

def escape_latex(s: str) -> str:
    if not isinstance(s, str):
        return str(s)
    return (s.replace('_', '\\_')
              .replace('&', '\\&')
              .replace('%', '\\%')
              .replace('#', '\\#')
              .replace('$', '\\$'))

def format_bytes(b: int) -> str:
    b = int(b)
    if b >= 1024*1024*1024:
        return f"{b / (1024.0*1024.0*1024.0):.2f} GiB"
    if b >= 1024*1024:
        return f"{b / (1024.0*1024.0):.2f} MiB"
    if b >= 1024:
        return f"{b / 1024.0:.1f} KiB"
    return f"{b} B"

def load_bridge_relation(bundle: Path):
    """Aggregate only accepted GKR samples; list exclusions instead of reinterpreting old fields."""
    bridge_dir = bundle / 'bridge-relation'
    excluded = [f'{p.relative_to(bundle)}: failed run, no successful sample'
                for p in sorted(bridge_dir.glob('iter_*/**/failure.json'))]
    groups = defaultdict(list)
    for path in sorted(bridge_dir.glob('iter_*/**/metrics.json')):
        m = json.loads(path.read_text())
        if (m.get('scenario') != 'bridge_fixture_gkr_only' or m.get('statement_hash_check_ok') is not True
                or m.get('gkr_public_verify_ok') is not True or (path.parent / 'failure.json').exists()):
            excluded.append(f'{path.relative_to(bundle)}: no accepted public GKR measurement')
            continue
        meta = json.loads((path.parent.parent / 'run.meta.json').read_text())
        rss_path = path.parent / 'memory_profile.json'
        rss = json.loads(rss_path.read_text()) if rss_path.exists() else {}
        m['peak_rss_mb'] = (rss['peak_rss_kib'] / 1024 if rss.get('scope') == 'single_depth_runner_process' else None)
        key = (m['variant'], m['depth'], m['seed'], meta['workspace_head_at_run'], meta.get('workspace_status_at_run', ''))
        groups[key].append(m)
    results = []
    for (variant, depth, seed, revision, dirty), records in groups.items():
        def median(field):
            values = [r[field] for r in records]
            return statistics.median(values) if all(v is not None for v in values) else None
        results.append({
            'profile': f'{variant}-D{depth}, seed {seed}, {revision[:12]}' + (' (dirty)' if dirty else ''),
            'samples': len(records), 'prover_ms': median('gkr_prove_ms'),
            'verifier_ms': median('gkr_public_verify_ms'), 'statement_hash_check_ms': median('statement_hash_check_ms'),
            'proof_bytes': median('proof_bundle_bincode_bytes'), 'proof_json_pretty_bytes': median('proof_bundle_json_pretty_bytes'),
            'calldata_bytes': median('calldata_bytes'), 'peak_rss_mb': median('peak_rss_mb'),
            'message_blocks': median('fixture_message_keccak_blocks'), 'node_blocks': median('fixture_mpt_keccak_blocks'),
        })
    return results, excluded

def load_baselines(bundle: Path):
    baselines_dir = bundle / "baselines"
    results = []
    if not baselines_dir.is_dir():
        return results
    csv_path = baselines_dir / "baseline_comparison.csv"
    if not csv_path.exists():
        return results
    with open(csv_path, newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            def opt_float(k):
                v = row.get(k, '').strip()
                if not v or v == 'N/A':
                    return None
                try:
                    return float(v)
                except:
                    return None
            def opt_int(k):
                v = row.get(k, '').strip()
                if not v or v == 'N/A':
                    return None
                try:
                    return int(v)
                except:
                    return None
            baseline, status = row.get('baseline', ''), row.get('status', '')
            notes = row.get('notes', '').strip()
            scenario = row.get('scenario') or baseline
            fixture = row.get('fixture_id', '')
            provenance = ', '.join(x for x in (fixture, row.get('repetition') and f"sample {row['repetition']}",
                                               row.get('nightstream_revision')) if x)
            good = status in ('NativeMeasured', 'ExternalReproduced', 'PaperCostModel')
            if baseline == 'pi_univ' and status == 'NativeMeasured':
                good = (scenario == 'bridge_fixture_gkr_only' and row.get('gkr_public_verify_ok') == 'true'
                        and row.get('statement_hash_check_ok') == 'true' and row.get('proof_encoding') == 'gkr_bundle_bincode')
                if not good:
                    status = 'Unmeasured (public GKR)'
                    notes = 'No successful public GKR timing or binary encoding established by this row.'
                elif opt_float('prover_ms') is None or opt_float('verifier_ms') is None or opt_int('proof_bytes') is None:
                    raise ValueError(f'incomplete accepted GKR row: {fixture}')
            elif status == 'NativeMeasured' and opt_float('verifier_ms') is None:
                good, status = False, 'Unmeasured'
            if row.get('statement_hash_check_ok'):
                check = row['statement_hash_check_ok']
                public = row.get('gkr_public_verify_ok') or 'not attempted'
                notes += f" Statement binding: {check} ({row['statement_hash_check_ms']} ms); public GKR: {public}."
            if good and scenario == 'bridge_fixture_gkr_only':
                calldata = row.get('calldata_bytes') or 'unmeasured'
                notes += f" Binary encoding: {row['proof_encoding']}; pretty JSON: {row['proof_json_pretty_bytes']} B; actual ABI calldata: {calldata}."
            results.append({
                'baseline': baseline, 'scenario': scenario, 'status': status,
                'assumption': row.get('assumption', '') if good else 'not assessed',
                'prover_ms': opt_float('prover_ms') if good else None,
                'verifier_ms': opt_float('verifier_ms') if good else None,
                'proof_bytes': opt_int('proof_bytes') if good else None,
                'notes': f'{provenance}: {notes}' if provenance else notes,
            })
    return results

def load_param_sweep(bundle: Path):
    # Captured rows take precedence over historical generated CSV. CSV-only packages
    # use the same reconciliation, without inventing parameters the old table omitted.
    rows = read_capacity_rows(bundle / 'param-sweep', allow_csv=True)
    for row in rows:
        fixture = f"depth{row['depth']}"
        if row['scenario'] is not None:
            fixture += f" {row['scenario']}"
        if row['seed'] is not None:
            fixture += f" seed={row['seed']}"
        row.update(fixture=fixture, d=row['ring_degree_d'], q_bits=row['modulus_q_bits'], fits=row['capacity_ok'])
    return rows

def load_admission(bundle: Path):
    directory = bundle / 'admission-dos'
    # Historical SUMMARY.json files use HTTP and latency as proxies for admission and CPU.
    return summarize_admission(directory)['workloads'] if directory.is_dir() else []


def admission_tables(rows):
    if not rows:
        return []
    stages, timing = [], []
    for row in rows:
        stages.append([
            row['workload'], row['client_results'],
            f"{row['http_2xx']}/{row['http_non_2xx']}/{row['no_http_status']}", row['correlated_results'],
            *(f"{fact['yes']}/{fact['known']}" if fact['known'] else 'N/A'
              for fact in (row['stages'][key] for key in ('entered_queue', 'rejected_before_queue', 'rejected_after_queue',
                                                           'work_slot_acquired', 'http_4xx_after_work_slot', 'bridge_executed'))),
        ])
        lat, offer = row['latency_ms'], row['offer']
        timing.append([row['workload'], lat['samples'], lat['p50'], lat['p99'], offer['send_timestamps'],
                       offer['send_span_ms'], offer['requests_per_s']])
    return [
        ('admission-dos', 'Archived HTTP and queue observations',
         'HTTP counts are 2xx/non-2xx/no status. Stage cells show yes/known among client rows with evidence; '
         'the remaining rows are unknown. A timeout is post-queue but pre-work-slot; a matched post-slot 4xx is an HTTP refusal, not a gateway decision. N/A means no classified row.',
         ('Workload', 'Client rows', 'HTTP counts', 'Joined', 'Entered queue', 'Pre-queue reject',
          'Post-queue reject', 'Work slot', 'Post-slot 4xx', 'Bridge executed'), stages),
        ('admission-timing', 'Archived client timing',
         'Nearest-rank latency over timed client rows, including transport errors; not CPU time. '
         'Offer rate is (N-1) inter-send intervals divided by the first-to-last send span in seconds. '
         'It requires a send timestamp for every row and a positive span. Completion timestamps alone give N/A.',
         ('Workload', 'Timed rows', 'p50 (ms)', 'p99 (ms)', 'Send timestamps', 'Send span (ms)', 'Offers/s'), timing),
    ]

def load_claim_map(bundle: Path):
    """Return content of the claim map for inclusion in SUMMARY and LaTeX."""
    # Bundle is output/publication-evidence/<ts>; project root is three levels up.
    repo_root = bundle.parent.parent.parent
    claim_map_path = repo_root / "docs" / "experiments" / "publication-evidence" / "CLAIM_MAP.md"
    if claim_map_path.exists():
        return claim_map_path.read_text()
    return None

def generate_summary(bundle: Path):
    fixtures = []
    manifest_path = bundle / "fixtures" / "evm-bridge" / "manifest.index.json"
    if manifest_path.exists():
        with open(manifest_path) as f:
            manifest = json.load(f)
        for item in manifest:
            fixtures.append({
                'filename': item.get('filename',''),
                'size_bytes': item.get('size_bytes',0),
                'sha256': item.get('sha256','')
            })

    bridge, excluded_bridge = load_bridge_relation(bundle)
    baselines = load_baselines(bundle)
    param_sweep = load_param_sweep(bundle)
    capacity_header = ('Fixture', 'd', 'q bits', 'B', 'Base count', 'Modeled count', 'Count source', 'Model ratio', 'Fits')
    capacity_note = ('The ratio compares the modeled count with the sizing bound, not a measured norm or calldata. '
                     'For legacy rows the base is the original m_final; the modeled count is derived using the recorded '
                     'depth convention and checked against the exact bound and ratio.')
    capacity_rows = [(p['fixture'], str(p['d']), str(p['q_bits']), str(p['decomposition_base'] or 'unrecorded'),
                      str(p['base_constraints']), str(p['m_final']), p['numerator_source'], f"{p['norm_slack']:.9g}",
                      'yes' if p['fits'] else 'OVER') for p in param_sweep]
    admission = admission_tables(load_admission(bundle))
    claim_map_text = load_claim_map(bundle)

    md = []
    md.append(f"# Publication Evidence Summary\n")
    md.append(f"\nBundle: `{bundle}`\n")
    md.append(f"Fixtures loaded: {len(fixtures)}\n")
    md.append(f"Accepted GKR fixture samples: {sum(r['samples'] for r in bridge)}\n")
    md.append("\n---\n\n")

    # 1. Fixture Inventory
    md.append("## 1. Fixture Inventory\n\n")
    if not fixtures:
        md.append("*(no fixtures)*)\n")
    else:
        md.append("| filename | size_bytes | sha256 |\n|----------|------------|--------|\n")
        for f in fixtures:
            md.append(f"| {f['filename']} | {f['size_bytes']} | {f['sha256']} |\n")

    md.append("\n## 2. GKR-only fixture measurements\n\n")
    md.append("Medians of successful public verification runs. Hash binding is timed separately; process RSS is not prover-only RSS.\n\n")
    if not bridge:
        md.append("No accepted public GKR samples.\n")
    else:
        md.append("| fixture | n | GKR prove ms | public GKR verify ms | hash check ms | bundle bincode B | pretty JSON B | ABI calldata B | runner peak MiB |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|\n")
        for r in bridge:
            peak = f"{r['peak_rss_mb']:.1f}" if r['peak_rss_mb'] is not None else 'unmeasured'
            calldata = r['calldata_bytes'] if r['calldata_bytes'] is not None else 'unmeasured'
            md.append(f"| {r['profile']} | {r['samples']} | {r['prover_ms']:.3f} | {r['verifier_ms']:.3f} | {r['statement_hash_check_ms']:.3f} | {r['proof_bytes']} | {r['proof_json_pretty_bytes']} | {calldata} | {peak} |\n")
    for reason in excluded_bridge:
        md.append(f"\nExcluded: {reason}\n")

    # 3. SOTA Comparison
    md.append("\n## 3. SOTA Comparison Table\n\n")
    if not baselines:
        md.append("*(no baseline data)*)\n")
    else:
        md.append("| scenario | evidence | assumption | prover_ms | verifier_ms | proof_bytes | notes |\n|---|---|---|---:|---:|---:|---|\n")
        for b in baselines:
            prover = f"{b['prover_ms']:.2f}" if b['prover_ms'] is not None else "N/A"
            verifier = f"{b['verifier_ms']:.2f}" if b['verifier_ms'] is not None else "N/A"
            pbytes = b['proof_bytes'] if b['proof_bytes'] is not None else "N/A"
            notes = b['notes'] or '-'
            md.append(f"| {b['scenario']} | {b['status']} | {b['assumption']} | {prover} | {verifier} | {pbytes} | {notes} |\n")

    md.append("\n## 4. Fixture Keccak block counts\n\n")
    md.append("Counts from encoded fixture lengths, not a gate census or a measurement of an optimized backend.\n\n")
    md.append("| fixture | message blocks | trie node blocks |\n|---|---:|---:|\n")
    for r in bridge:
        md.append(f"| {r['profile']} | {r['message_blocks']} | {r['node_blocks']} |\n")

    md.append("\n## 5. Ring-Degree Capacity Sizing Model\n\n")
    if not capacity_rows:
        md.append("*(no capacity sweep data)*\n")
    else:
        md.append(capacity_note + '\n\n')
        md.append('| ' + ' | '.join(capacity_header) + ' |\n|' + '---|' * len(capacity_header) + '\n')
        for cells in capacity_rows:
            md.append('| ' + ' | '.join(cells) + ' |\n')

    # 6. Admission Robustness Table
    md.append("\n## 6. Admission Robustness Table\n\n")
    if not admission:
        md.append('*(No archived workload JSONL; admission and execution are unavailable.)*\n')
    for _, title, note, header, rows in admission:
        md.append(f'**{title}.** {note}\n\n')
        md.append('| ' + ' | '.join(header) + ' |\n|' + '---|' * len(header) + '\n')
        for row in rows:
            md.append('| ' + ' | '.join('N/A' if cell is None else str(cell) for cell in row) + ' |\n')
        md.append('\n')

    # 7. Unavailable Baselines
    md.append("\n## 7. Unavailable Baselines\n\n")
    unavail_path = bundle / "baselines" / "unavailable_baselines.md"
    if unavail_path.exists():
        content = unavail_path.read_text().strip()
        if content:
            md.append(content + "\n")
        else:
            md.append("All targeted baseline systems are represented in the comparison table.\n")
    else:
        md.append("All targeted baseline systems are represented in the comparison table.\n")

    # 8. Paper Claim Map
    md.append("\n## 8. Paper Claim Map\n\n")
    if claim_map_text:
        md.append(claim_map_text)
    else:
        md.append("Claim map to be generated.\n")

    out_md = bundle / "SUMMARY.md"
    with open(out_md, 'w') as f:
        f.write("".join(md))
    print(f"Generated {out_md}")

    # LaTeX generation - produce tables for paper
    tex = []
    def add(line: str):
        tex.append(line + "\n")

    # No public-verifier latency or calldata can be inferred from an envelope hash or file size.
    add(r"\begin{table}[htbp]")
    add(r"\centering")
    add(r"\caption{Accepted GKR-only fixture measurements (medians)}\label{tab:piuniv-bench}")
    add(r"\resizebox{\columnwidth}{!}{%")
    add(r"\begin{tabular}{lrrrrrrr}\toprule")
    add(r"Fixture & $n$ & Prove (ms) & Public verify (ms) & Hash (ms) & Binary (B) & JSON (B) & ABI calldata (B)\\\midrule")
    for r in bridge:
        profile = escape_latex(r['profile'])
        calldata = r['calldata_bytes'] if r['calldata_bytes'] is not None else 'unmeasured'
        add(f"{profile} & {r['samples']} & {r['prover_ms']:.3f} & {r['verifier_ms']:.3f} & {r['statement_hash_check_ms']:.3f} & {r['proof_bytes']} & {r['proof_json_pretty_bytes']} & {calldata}" + r"\\")
    add(r"\bottomrule")
    add(r"\end{tabular}}")
    add(r"\end{table}")
    add("")

    # Table 2: SOTA Baseline Comparison
    if baselines:
        add(r"\begin{table}[htbp]")
        add(r"\centering")
        add(r"\caption{SOTA Baseline Comparison (Pi\_univ vs Prior Work)}\label{tab:sota}")
        add(r"\resizebox{\columnwidth}{!}{%")
        add(r"\begin{tabular}{l l l r r r l}\toprule")
        add(r"Scenario & Evidence & Assumption & Prover (ms) & Verifier (ms) & Proof bytes & Notes \\\midrule")
        for b in baselines:
            baseline, status = escape_latex(b['scenario']), escape_latex(b['status'])
            assumption = escape_latex(b['assumption'])
            prover = f"{b['prover_ms']:.2f}" if b['prover_ms'] is not None else "N/A"
            verifier = f"{b['verifier_ms']:.2f}" if b['verifier_ms'] is not None else "N/A"
            pbytes = b['proof_bytes'] if b['proof_bytes'] is not None else "N/A"
            notes = escape_latex(b['notes'] or '-')
            add(f"{baseline} & {status} & {assumption} & {prover} & {verifier} & {pbytes} & {notes}" + r"\\")
        add(r"\bottomrule")
        add(r"\end{tabular}}")
        add(r"\end{table}")
        add("")

    # Admission evidence uses the same denominators in Markdown and LaTeX.
    for label, title, note, header, rows in admission:
        add(r"\begin{table}[htbp]")
        add(r"\centering")
        add(r'\caption{' + title + '. ' + note + r'}\label{tab:' + label + '}')
        add(r"\resizebox{\columnwidth}{!}{%")
        add(r'\begin{tabular}{l' + 'r' * (len(header) - 1) + r'}\toprule')
        add(' & '.join(header) + r' \\\midrule')
        for row in rows:
            add(' & '.join('N/A' if cell is None else escape_latex(cell) for cell in row) + r' \\')
        add(r"\bottomrule")
        add(r"\end{tabular}}")
        add(r"\end{table}")
        add("")

    # Table 4: Capacity Sweep
    if capacity_rows:
        add(r"\begin{table}[htbp]")
        add(r"\centering")
        add(r"\caption{Lattice capacity sizing model. " + escape_latex(capacity_note) + r"}\label{tab:capacity}")
        add(r"\resizebox{\columnwidth}{!}{%")
        add(r"\begin{tabular}{l r r r r r l r l}\toprule")
        add(' & '.join(capacity_header) + r' \\ \midrule')
        for cells in capacity_rows:
            add(' & '.join(map(escape_latex, cells)) + r' \\')
        add(r"\bottomrule")
        add(r"\end{tabular}}")
        add(r"\end{table}")

    out_tex = bundle / "paper_tables.tex"
    with open(out_tex, 'w') as f:
        f.write("\n".join(tex))

def main():
    if len(sys.argv) < 2:
        print("Usage: generate_publication_summary.py <bundle_dir>")
        sys.exit(1)
    bundle = Path(sys.argv[1])
    generate_summary(bundle)

if __name__ == '__main__':
    main()
