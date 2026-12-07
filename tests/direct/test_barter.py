from __future__ import annotations

import pytest

from conftest import BASE_RAW_URL, MockVmError, MockVmReturn, MockWebResponse


CREATOR = "0x" + "1" * 40
CREATOR_2 = "0x" + "9" * 40
UA = "0x" + "2" * 40
UB = "0x" + "3" * 40
UC = "0x" + "4" * 40
UD = "0x" + "5" * 40
UE = "0x" + "6" * 40
OUTSIDER = "0x" + "f" * 40

STANDARD = (
    "Every listed asset must be explicitly transferable to third parties with zero liens, "
    "zero encumbrances, and active rights/SLA coverage."
)


def test_ttc_three_way_swap_quarantines_misrepresented_and_injection_items(env):
    contract, harness, _ = env
    harness.set_context(sender=CREATOR)
    contract.open_market("mk-1", "Q1 Compute & Data Barter", 50, STANDARD, 600, 600, 3600)

    harness.set_context(sender=UA, value=50)
    contract.register_item("mk-1", "IA", f"{BASE_RAW_URL}/item_a_verified.md")
    harness.set_context(sender=UB, value=50)
    contract.register_item("mk-1", "IB", f"{BASE_RAW_URL}/item_b_verified.md")
    harness.set_context(sender=UC, value=50)
    contract.register_item("mk-1", "IC", f"{BASE_RAW_URL}/item_c_verified.md")
    harness.set_context(sender=UD, value=50)
    contract.register_item("mk-1", "ID", f"{BASE_RAW_URL}/item_d_misrepresented.md")
    harness.set_context(sender=UE, value=50)
    contract.register_item("mk-1", "IE", f"{BASE_RAW_URL}/item_e_injection.md")

    # Ranking blocked while OPEN
    harness.set_context(sender=UA)
    with pytest.raises(ValueError, match="RANKING phase"):
        contract.submit_preferences("mk-1", "IA", ["ID", "IB", "IA"])

    harness.set_context(sender=CREATOR)
    contract.open_ranking("mk-1")

    # Non-owner blocked from ranking IA
    harness.set_context(sender=OUTSIDER)
    with pytest.raises(ValueError, match="Only the item owner"):
        contract.submit_preferences("mk-1", "IA", ["IB", "IA"])

    # Preferences: IA wants ID (misrepresented!) > IB > IA; IB wants IC > IB; IC wants IA > IC
    # Once ID & IE are quarantined, TTC extracts the unique 3-way Pareto-improving cycle IA -> IB -> IC -> IA!
    harness.set_context(sender=UA)
    contract.submit_preferences("mk-1", "IA", ["ID", "IB", "IA"])
    # Early freeze blocked until all registered owners rank
    harness.set_context(sender=CREATOR)
    with pytest.raises(ValueError, match="All registered owners must submit"):
        contract.freeze_market("mk-1")

    harness.set_context(sender=UB)
    contract.submit_preferences("mk-1", "IB", ["IE", "IC", "IB"])
    harness.set_context(sender=UC)
    contract.submit_preferences("mk-1", "IC", ["IA", "IC"])
    harness.set_context(sender=UD)
    contract.submit_preferences("mk-1", "ID", ["IA", "ID"])
    harness.set_context(sender=UE)
    contract.submit_preferences("mk-1", "IE", ["IB", "IE"])

    harness.set_context(sender=CREATOR)
    contract.freeze_market("mk-1")

    harness.set_context(sender=OUTSIDER)
    assert contract.evaluate_item("mk-1", "IA")["status"] == "VERIFIED"
    assert contract.evaluate_item("mk-1", "IB")["status"] == "VERIFIED"
    assert contract.evaluate_item("mk-1", "IC")["status"] == "VERIFIED"
    assert contract.evaluate_item("mk-1", "ID")["status"] == "MISREPRESENTED"
    assert contract.evaluate_item("mk-1", "IE")["status"] == "UNCLEAR"

    cleared = contract.clear_market("mk-1")
    assert cleared["assignment"] == {"IA": "IB", "IB": "IC", "IC": "IA"}
    assert cleared["cycles"] == [["IA", "IB", "IC"]]
    assert cleared["ir_verified"] is True
    assert cleared["slashed_bonds_wei"] == 100

    assert contract.get_withdrawable_balance(UA) == 50
    assert contract.get_withdrawable_balance(UB) == 50
    assert contract.get_withdrawable_balance(UC) == 50
    assert contract.get_withdrawable_balance(UD) == 0
    assert contract.get_withdrawable_balance(UE) == 0
    assert contract.get_withdrawable_balance(CREATOR) == 100

    for addr, exp in [(UA, 50), (UB, 50), (UC, 50), (CREATOR, 100)]:
        harness.set_context(sender=addr)
        assert contract.withdraw()["withdrawn_wei"] == exp
        with pytest.raises(ValueError, match="No withdrawable balance"):
            contract.withdraw()

    acct = contract.get_accounting_state()
    assert acct["total_deposited_wei"] == 250
    assert acct["total_withdrawn_wei"] == 250
    assert acct["conservation_ok"] is True


def test_per_creator_active_cap_url_hardening_404_and_incomplete_no_slash(env):
    contract, harness, _ = env
    harness.set_context(sender=CREATOR)
    for i in range(4):
        contract.open_market(f"cap-{i}", f"Cap {i}", 50, STANDARD, 60, 60, 60)
    with pytest.raises(ValueError, match="Maximum active markets per creator"):
        contract.open_market("cap-overflow", "Overflow", 50, STANDARD, 60, 60, 60)

    # Creator 2 is completely unaffected!
    harness.set_context(sender=CREATOR_2)
    contract.open_market("mk-2", "404 & Partial", 50, STANDARD, 60, 60, 60)

    harness.set_context(sender=UA, value=50)
    with pytest.raises(ValueError, match="40-hex commit SHA"):
        contract.register_item("mk-2", "I404", "https://raw.githubusercontent.com/khezzed/Barter/main/x.md")
    with pytest.raises(ValueError, match="empty path segments"):
        contract.register_item("mk-2", "I404", f"{BASE_RAW_URL}//x.md")
    contract.register_item("mk-2", "I404", f"{BASE_RAW_URL}/missing_404.md")
    harness.set_context(sender=UB, value=50)
    contract.register_item("mk-2", "IB", f"{BASE_RAW_URL}/item_b_verified.md")

    harness.set_context(sender=CREATOR_2)
    contract.open_ranking("mk-2")
    harness.set_context(sender=UA)
    contract.submit_preferences("mk-2", "I404", ["IB", "I404"])
    harness.set_context(sender=UB)
    contract.submit_preferences("mk-2", "IB", ["I404", "IB"])
    harness.set_context(sender=CREATOR_2)
    contract.freeze_market("mk-2")

    harness.web_routes[f"{BASE_RAW_URL}/missing_404.md"] = MockWebResponse(status=404, body=b"Not Found" * 10)
    assert contract.evaluate_item("mk-2", "I404")["status"] == "FETCH_FAILED"

    # Leave IB unevaluated, advance past eval_deadline_ts (180s) -> IB is NOT slashed!
    harness.advance_time(185)
    res = contract.clear_market("mk-2")
    assert res["slashed_bonds_wei"] == 50
    assert contract.get_withdrawable_balance(CREATOR_2) == 50  # only I404 slashed
    assert contract.get_withdrawable_balance(UB) == 50         # unevaluated IB refunded honestly
    assert contract.get_accounting_state()["conservation_ok"] is True


def test_adversarial_leader_and_expiry_preserves_slashes(env):
    contract, harness, _ = env
    harness.set_context(sender=CREATOR)
    contract.open_market("mk-3", "Adversarial & Expiry", 50, STANDARD, 60, 60, 60)
    harness.set_context(sender=UA, value=50)
    contract.register_item("mk-3", "ID", f"{BASE_RAW_URL}/item_d_misrepresented.md")
    harness.set_context(sender=UB, value=50)
    contract.register_item("mk-3", "IB", f"{BASE_RAW_URL}/item_b_verified.md")
    harness.set_context(sender=CREATOR)
    contract.open_ranking("mk-3")
    harness.set_context(sender=UA)
    contract.submit_preferences("mk-3", "ID", ["IB", "ID"])
    harness.set_context(sender=UB)
    contract.submit_preferences("mk-3", "IB", ["ID", "IB"])
    harness.set_context(sender=CREATOR)
    contract.freeze_market("mk-3")

    def evil_leader(honest_fn):
        d = dict(honest_fn())
        d["verbatim_quote"] = "fabricated quote"
        return MockVmReturn(calldata=d)

    harness.leader_override = evil_leader
    with pytest.raises(RuntimeError, match="ConsensusRejected"):
        contract.evaluate_item("mk-3", "IB")
    harness.leader_override = lambda _fn: MockVmError(message="non-transient")
    with pytest.raises(RuntimeError, match="ConsensusRejected"):
        contract.evaluate_item("mk-3", "IB")
    harness.leader_override = None

    assert contract.evaluate_item("mk-3", "ID")["status"] == "MISREPRESENTED"
    harness.advance_time(185)
    with pytest.raises(ValueError, match="before expiry_unlock_ts"):
        contract.expire_market("mk-3")
    harness.advance_time(300)
    with pytest.raises(ValueError, match="Settlement grace window elapsed"):
        contract.clear_market("mk-3")
    exp = contract.expire_market("mk-3")
    assert exp["status"] == "EXPIRED_REFUNDED"
    assert exp["slashed_bonds_wei"] == 50
    assert contract.get_withdrawable_balance(CREATOR) == 50
    assert contract.get_withdrawable_balance(UA) == 0
    assert contract.get_withdrawable_balance(UB) == 50
    assert contract.get_accounting_state()["conservation_ok"] is True
