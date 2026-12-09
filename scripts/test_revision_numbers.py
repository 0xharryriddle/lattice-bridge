"""The numeric audit must notice a changed result or missing active source, without editing the paper."""
import json
import unittest

import check_revision_numbers as audit


class RevisionNumbers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.main = (audit.PAPER / 'main.tex').read_text(encoding='utf-8-sig')
        cls.sources = ((audit.PAPER / 'supplementary.tex').read_text(),
                       (audit.PAPER / 'figs/fig_backend_stress.tex').read_text(),
                       json.loads((audit.PHASE0 / 'summary.json').read_bytes()),
                       audit.package_revision.git(audit.ROOT, 'cat-file', 'blob', audit.COMPARISON).decode(),
                       json.loads((audit.ROOT / 'output/publication-evidence/20260822-admission-dos/client_status_summary.json').read_bytes()),
                       audit.CAPACITY_CSV.read_text(), audit.GKR_CSV.read_text())

    def test_substituting_a_legacy_timer_is_reported_in_its_own_row(self):
        label = 'Binding check median (ms)'
        actual = audit.row(audit.table(self.main, 'piuniv-bench'), label)[1]
        changed = self.main.replace(f'{label} & {actual}', f'{label} & 1269.000')
        failures = [r for r in audit.audit(changed, *self.sources) if not r['match']]
        self.assertEqual([r['quantity'] for r in failures], [label])
        self.assertEqual(failures[0]['expected'][0], actual)

    def test_failed_public_verification_cannot_feed_revised_table(self):
        sources = list(self.sources)
        # Leave the old binding check successful; it cannot stand in for proof verification.
        lines = sources[-1].splitlines()
        column = lines[0].split(',').index('gkr_public_verify_ok')
        sample = lines[1].split(',')
        sample[column] = 'False'
        lines[1] = ','.join(sample)
        sources[-1] = '\n'.join(lines)
        with self.assertRaisesRegex(ValueError, 'unaccepted revised GKR'):
            audit.audit(self.main, *sources)

    def test_archived_plot_cannot_silently_replace_active_table(self):
        source = self.main.replace(r'\input{figs/fig_backend_stress.tex}', r'\includegraphics{figs/fig_backend_stress.pdf}')
        with self.assertRaisesRegex(ValueError, 'active comparator'):
            audit.audit(source, *self.sources)


if __name__ == '__main__':
    unittest.main()
