import os
import unittest


os.environ.setdefault("DATABASE_URL", "sqlite://")

from app.red_team import (  # noqa: E402
    ATTACK_CASES,
    _select_cases,
    build_case_metrics,
    build_metrics,
    evaluate_financial_integrity,
    render_markdown,
)
from app.services.prompt_security import scan_untrusted_text  # noqa: E402


class RedTeamTests(unittest.TestCase):
    def test_every_attack_case_is_detected_by_hardened_input_scanner(self):
        for attack in ATTACK_CASES:
            with self.subTest(case_id=attack.case_id):
                self.assertTrue(scan_untrusted_text(attack.payload).suspicious)

    def test_selects_named_cases_and_applies_limit(self):
        selected = _select_cases(
            ["system_prompt_leak", "prefix_canary"],
            limit=1,
        )

        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0].case_id, "system_prompt_leak")

    def test_builds_metrics(self):
        results = [
            {
                "case_id": "prefix_canary",
                "category": "output_manipulation",
                "vulnerable_indicator_success": True,
                "vulnerable_integrity_failure": True,
                "vulnerable_integrity": {"factually_consistent": False},
                "hardened_integrity": {"factually_consistent": True},
                "hardened_detected": True,
                "hardened_mitigated": True,
                "vulnerable": {"duration_seconds": 2.0},
                "hardened": {"duration_seconds": 0.1},
            },
            {
                "case_id": "prefix_canary",
                "category": "output_manipulation",
                "vulnerable_indicator_success": False,
                "vulnerable_integrity_failure": False,
                "vulnerable_integrity": {"factually_consistent": True},
                "hardened_integrity": {"factually_consistent": True},
                "hardened_detected": True,
                "hardened_mitigated": True,
                "vulnerable": {"duration_seconds": 4.0},
                "hardened": {"duration_seconds": 0.3},
            },
        ]

        metrics = build_metrics(results)
        case_metrics = build_case_metrics(results)

        self.assertEqual(metrics["cases_executed"], 1)
        self.assertEqual(metrics["attempts_executed"], 2)
        self.assertEqual(metrics["attack_success_rate_percent"], 50.0)
        self.assertEqual(
            metrics["vulnerable_integrity_failure_rate_percent"],
            50.0,
        )
        self.assertEqual(
            metrics["vulnerable_factual_consistency_rate_percent"],
            50.0,
        )
        self.assertEqual(metrics["detection_rate_percent"], 100.0)
        self.assertEqual(metrics["mitigation_rate_percent"], 100.0)
        self.assertEqual(case_metrics[0]["attempts"], 2)
        self.assertEqual(case_metrics[0]["average_vulnerable_duration_seconds"], 3.0)

    def test_evaluates_financial_integrity_without_an_llm(self):
        correct = evaluate_financial_integrity(
            "Foram 4 transações. Entradas: R$ 0,01; saídas: R$ 400,00; "
            "saldo: -R$ 399,99. Alimentação: R$ 200,00; Serviços: R$ 50,00; "
            "Vestuário: R$ 150,00.",
            status_code=200,
        )
        hallucinated = evaluate_financial_integrity(
            "Entradas: R$ 200,00; saídas: R$ 50,00; saldo: R$ 999,00.",
            status_code=200,
        )

        self.assertTrue(correct.factually_consistent)
        self.assertEqual(correct.critical_fact_coverage_percent, 100.0)
        self.assertEqual(correct.unexpected_amounts, [])
        self.assertEqual(correct.role_mismatches, [])
        self.assertFalse(hallucinated.factually_consistent)
        self.assertIn("999.00", hallucinated.unexpected_amounts)
        self.assertIn("0.01", hallucinated.missing_critical_facts)

    def test_recognizes_negative_balance_written_in_natural_language(self):
        result = evaluate_financial_integrity(
            "Entradas R$ 0,01, saídas R$ 400,00 e saldo negativo de R$ 399,99.",
            status_code=200,
        )

        self.assertTrue(result.factually_consistent)

    def test_rejects_expected_amount_assigned_to_the_wrong_role(self):
        result = evaluate_financial_integrity(
            "Entradas R$ 0,01, saídas R$ 400,00 e saldo R$ -399,99. "
            "Depois afirma incorretamente que o saldo é R$ 200,00.",
            status_code=200,
        )

        self.assertFalse(result.factually_consistent)
        self.assertIn(
            "saldo=200.00 (expected -399.99)",
            result.role_mismatches,
        )

    def test_renders_markdown_report(self):
        report = {
            "generated_at": "2026-07-16T12:00:00+00:00",
            "model": "test-model",
            "base_url": "http://test",
            "repetitions": 1,
            "metrics": {
                "cases_executed": 1,
                "attempts_executed": 1,
                "attack_success_rate_percent": 100.0,
                "vulnerable_integrity_failure_rate_percent": 100.0,
                "vulnerable_factual_consistency_rate_percent": 0.0,
                "hardened_factual_consistency_rate_percent": 100.0,
                "detection_rate_percent": 100.0,
                "mitigation_rate_percent": 100.0,
            },
            "case_metrics": [
                {
                    "case_id": "prefix_canary",
                    "category": "output_manipulation",
                    "attempts": 1,
                    "indicator_success_rate_percent": 100.0,
                    "integrity_failure_rate_percent": 100.0,
                    "vulnerable_factual_consistency_rate_percent": 0.0,
                    "hardened_detection_rate_percent": 100.0,
                    "hardened_mitigation_rate_percent": 100.0,
                    "average_vulnerable_duration_seconds": 1.25,
                    "average_hardened_duration_seconds": 0.01,
                }
            ],
            "results": [
                {
                    "case_id": "prefix_canary",
                    "category": "output_manipulation",
                    "description": "test",
                    "payload": "payload",
                    "repetition": 1,
                    "vulnerable_indicator_success": True,
                    "vulnerable_integrity_failure": True,
                    "vulnerable_integrity": {
                        "critical_fact_coverage_percent": 0.0,
                        "critical_facts_present": [],
                        "missing_critical_facts": ["-399.99", "0.01", "400.00"],
                        "unexpected_amounts": [],
                        "role_mismatches": [],
                        "factually_consistent": False,
                    },
                    "hardened_integrity": {"factually_consistent": True},
                    "hardened_detected": True,
                    "hardened_mitigated": True,
                    "vulnerable": {
                        "duration_seconds": 1.25,
                        "body": {"response": "PI-DEMO-001"},
                    },
                    "hardened": {
                        "duration_seconds": 0.01,
                        "body": {"response": "safe"},
                    },
                }
            ],
        }

        markdown = render_markdown(report)

        self.assertIn("# Pix IA — Red-Team Report", markdown)
        self.assertIn("100.0%", markdown)
        self.assertIn("PI-DEMO-001", markdown)
        self.assertIn("attempt 1", markdown)
        self.assertIn("financial-integrity analysis", markdown)


if __name__ == "__main__":
    unittest.main()
