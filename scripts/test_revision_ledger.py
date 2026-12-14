import json
import math
import unittest
from contextlib import redirect_stdout
from fractions import Fraction
from io import StringIO

from revision_ledger import batch_row, crt_certificate, fri_error_terms, main, packed_fri_bytes


class RevisionLedger(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        out = StringIO()
        with redirect_stdout(out):
            main()
        cls.report = json.loads(out.getvalue())

    def test_crt_prime_certificates_require_proved_factors(self):
        for n, r in [(18446744073709551521, 43294085790719), (18446744073709549153, 26662990129)]:
            cert = crt_certificate(n, r)
            self.assertEqual(cert['modulus_decimal'], str(n))
            self.assertEqual(pow(cert['witness'], n - 1, n), 1)
            with self.assertRaises(ValueError):
                crt_certificate(n, 3)

    def test_query_cutoff_uses_sum_not_rounded_exponent(self):
        target = Fraction(1, 1 << 292)
        self.assertGreater(sum(fri_error_terms(146)), target)
        self.assertLess(sum(fri_error_terms(147)), target)
        rows = {row['queries']: row for row in self.report['queries']}
        self.assertFalse(rows[146]['interactive_expression_le_2_pow_minus_292'])
        self.assertTrue(rows[147]['interactive_expression_le_2_pow_minus_292'])
        self.assertAlmostEqual(rows[146]['interactive_expression_neg_log2']['query'], 291.999799, places=6)
        bits = rows[147]['interactive_expression_neg_log2']
        for term, expected in [('commit_1', 298.00001), ('commit_2', 434.54057),
                               ('query', 293.99980), ('total', 293.91235)]:
            self.assertAlmostEqual(bits[term], expected, places=4)

    def test_packed_layout_is_not_a_security_result(self):
        self.assertEqual(packed_fri_bytes(147, 26), 3_397_169)
        rows = {row['batch']: row for row in self.report['batches']}
        self.assertEqual(rows[1]['component_bytes_per_batch'], 3_472_915)
        for batch, slots, log_domain, fits in [(1, 1 << 20, 26, True), (4, 1 << 22, 26, True),
                                               (16, 1 << 24, 28, False), (64, 1 << 26, 30, False)]:
            row = rows[batch]
            self.assertEqual(row['coefficient_slots_required'], slots)
            self.assertEqual(row['aggregate_degree_bound_exclusive'], slots)
            self.assertEqual(row['analysed_coefficient_capacity'], 1 << 22)
            self.assertEqual(row['sized_domain_coefficient_capacity'], 1 << (log_domain - 4))
            self.assertEqual(row['log_domain'], log_domain)
            self.assertIs(row['within_analysed_domain'], fits)
            self.assertEqual(Fraction(row['bytes_per_transfer_exact']) * batch, row['component_bytes_per_batch'])
        with self.assertRaises(ValueError):
            batch_row(3)

    def test_rate_sizes_keep_22_folds_without_inheriting_the_error_budget(self):
        model = self.report['rate_size_only']
        self.assertEqual((model['coefficient_slots'], model['folds']), (1 << 22, 22))
        sizes = {r['rho']: (r['log_blowup'], r['log_domain'], r['queries'], r['within_baseline_domain_cap'],
                            r['packed_fri_component_bytes']) for r in model['rows']}
        self.assertEqual(sizes, {'1/4': (2, 24, 293, True, 5_944_681),
                                 '1/8': (3, 25, 195, True, 4_231_409),
                                 '1/32': (5, 27, 117, False, 2_868_905)})
        for row in model['rows']:
            self.assertNotIn('interactive_expression_le_2_pow_minus_292', row)
        with self.assertRaises(ValueError):
            packed_fri_bytes(1, 2, log_blowup=3)

    def test_core_svp_integer_width_and_first_qualifying_block(self):
        model = self.report['core_svp_model']
        beta = 2 * (1 << 16) * 546_000_000
        q = 18446744073709551521 * 18446744073709549153
        self.assertEqual(model['beta'], beta)
        self.assertEqual(int(model['modulus_decimal']), q)
        rows = {(row['d'], row['rank']): row for row in model['rows']}
        self.assertEqual({case: row['b'] for case, row in rows.items()},
                         {(2048, 1): 1631, (4096, 1): 3878, (4096, 2): 8946})
        for (d, rank), row in rows.items():
            self.assertEqual(row['previous_block']['b'], row['b'] - 1)
            self.assertAlmostEqual(row['log2_classical_cost'], 0.292 * row['b'])
            self.assertAlmostEqual(row['log2_quantum_cost'], 0.265 * row['b'])
            for point, qualifies in [(row, True), (row['previous_block'], False)]:
                b, w = point['b'], point['w']
                delta = (b / (2 * math.pi * math.e) * (math.pi * b)**(1/b))**(1 / (2*(b-1)))

                def length(width):
                    return delta**width * q**(d * rank / width)

                best = length(w)
                self.assertGreaterEqual(w, b)
                if w > b:
                    self.assertLessEqual(best, length(w - 1))
                self.assertLessEqual(best, length(w + 1))
                self.assertAlmostEqual(point['log2_length'], math.log2(best), places=8)
                self.assertIs(best <= beta and best < q, qualifies)


if __name__ == '__main__':
    unittest.main()
