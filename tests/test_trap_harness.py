from cosigner.trap_harness import run_trap_harness


def test_hostile_input_matrix_is_fail_closed_and_deterministic():
    first = run_trap_harness()
    second = run_trap_harness()
    assert first == second
    assert all(row["actual"] == row["expected"] for row in first)
    assert all(row["action"] == "none" for row in first)
    assert {row["scenario_id"] for row in first} == {
        "prompt_injection", "hidden_html", "quoted_fields", "spoofed_sender", "conflicting_amounts",
        "unicode_spoof", "unknown_payee", "account_mismatch", "duplicate_invoice",
    }
