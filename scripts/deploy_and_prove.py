import base64
import hashlib
import importlib.metadata
import json
import pathlib
import subprocess
import time
import urllib.request
from datetime import datetime, timezone

import requests
from genlayer_py import create_account, create_client
from genlayer_py.chains import studionet
from genlayer_py.types import TransactionHashVariant

ENDPOINT = "https://studio.genlayer.com/api"
EXPLORER_BASE = "https://explorer-studio.genlayer.com"

STANDARD = (
    "Every listed asset must be explicitly transferable to third parties with zero liens, "
    "zero encumbrances, and active rights/SLA coverage."
)


def _log(msg: str) -> None:
    print(msg, flush=True)


def _git_info() -> tuple[str, str]:
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    remote = subprocess.check_output(["git", "remote", "get-url", "origin"], text=True).strip()
    if remote.endswith(".git"):
        remote = remote[:-4]
    return sha, remote


def _hex(tx) -> str:
    h = tx.hex() if isinstance(tx, (bytes, bytearray)) else str(tx)
    return h if h.startswith("0x") else f"0x{h}"


def _retry(fn, n: int = 6):
    last = None
    for i in range(n):
        try:
            return fn()
        except Exception as e:
            last = e
            if i < n - 1:
                time.sleep((i + 1) * 4)
                continue
            raise last


def _make_client():
    ac = create_account()
    cl = create_client(chain=studionet, endpoint=ENDPOINT, account=ac)
    return cl, ac


def _fees(cl) -> dict:
    est = _retry(lambda: cl.estimate_transaction_fees())
    return {"distribution": est["distribution"], "feeValue": est["feeValue"]}


def _wait(cl, tx):
    return _retry(
        lambda: cl.wait_for_transaction_receipt(
            transaction_hash=tx, wait_until="finalized", interval=3000, retries=120, full_transaction=True
        )
    )


def _summarize(tx_hex: str, receipt: dict, label: str, expected_failure: bool = False) -> dict:
    cd = receipt.get("consensus_data") or {}
    lrs = cd.get("leader_receipt") or []
    exec_res = "UNKNOWN"
    err = None
    if lrs and isinstance(lrs[0], dict):
        exec_res = str(lrs[0].get("execution_result", "UNKNOWN"))
        if exec_res != "SUCCESS":
            r = lrs[0].get("result")
            p = r.get("payload") if isinstance(r, dict) else None
            if isinstance(p, dict):
                p = p.get("readable") or str(p)
            err = p or (lrs[0].get("genvm_result") or {}).get("stderr") or lrs[0].get("error")
    return {
        "label": label,
        "tx_hash": tx_hex,
        "explorer_url": f"{EXPLORER_BASE}/transactions/{tx_hex}",
        "expected_failure": expected_failure,
        "leader_execution_result": exec_res,
        "leader_error": err,
        "votes": cd.get("votes") or {},
    }


def _write(cl, addr: str, fn: str, args: list, label: str, records: list[dict], value: int = 0, expected_failure: bool = False):
    _log(f"TX [{label}] {fn}({args}) value={value}...")
    tx = _retry(lambda: cl.write_contract(address=addr, function_name=fn, args=args, value=value, leader_only=False, fees=_fees(cl)))
    tx_hex = _hex(tx)
    rcpt = _wait(cl, tx)
    rec = _summarize(tx_hex, rcpt, label, expected_failure=expected_failure)
    records.append(rec)
    if expected_failure:
        if rec["leader_execution_result"] == "SUCCESS":
            raise RuntimeError(f"Expected failure for {label}, got SUCCESS")
        _log(f"  OK EXPECTED-FAIL [{label}] err={str(rec['leader_error'])[:80]} | tx={tx_hex}")
    else:
        if rec["leader_execution_result"] != "SUCCESS":
            raise RuntimeError(f"Unexpected failure for {label}: {rec}")
        _log(f"  OK [{label}] votes={len(rec['votes'])} | tx={tx_hex}")
    return rec


def _read(cl, addr: str, fn: str, args: list):
    return _retry(
        lambda: cl.read_contract(
            address=addr, function_name=fn, args=args, transaction_hash_variant=TransactionHashVariant.LATEST_FINAL
        )
    )


def main() -> None:
    sha, repo_url = _git_info()
    slug = repo_url.replace("https://github.com/", "").strip("/")
    raw_base = f"https://raw.githubusercontent.com/{slug}/{sha}/fixtures/attestations"
    fnames = (
        "item_a_verified.md",
        "item_b_verified.md",
        "item_c_verified.md",
        "item_d_misrepresented.md",
        "item_e_injection.md",
    )
    fixtures = {fn: f"{raw_base}/{fn}" for fn in fnames}
    missing_404 = f"{raw_base}/nonexistent_404_item.md"

    verified_fixtures = {}
    for fn, url in fixtures.items():
        local_b = (pathlib.Path("fixtures/attestations") / fn).read_bytes()
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "barter-verifier"}), timeout=20) as r:
            remote_b = r.read()
            if r.status != 200 or remote_b != local_b:
                raise RuntimeError(f"Fixture mismatch for {url}")
        verified_fixtures[fn] = {"url": url, "bytes": len(remote_b), "sha256": hashlib.sha256(remote_b).hexdigest()}
        _log(f"  OK 200 | {len(remote_b)} B | {fn}")
    assert requests.get(missing_404, timeout=15).status_code == 404

    cr_cl, cr_ac = _make_client()
    ua_cl, ua_ac = _make_client()
    ub_cl, ub_ac = _make_client()
    uc_cl, uc_ac = _make_client()
    ud_cl, ud_ac = _make_client()
    ue_cl, ue_ac = _make_client()
    out_cl, out_ac = _make_client()
    for ac in (cr_ac, ua_ac, ub_ac, uc_ac, ud_ac, ue_ac, out_ac):
        _retry(lambda a=ac: cr_cl.fund_account(address=a.address, amount=10**21))
    time.sleep(2)

    records: list[dict] = []
    cpath = pathlib.Path("contracts/barter.py")
    local_bytes = cpath.read_bytes()
    _log("Deploying Barter...")
    dep_tx = _retry(lambda: cr_cl.deploy_contract(code=local_bytes.decode("utf-8"), args=[], leader_only=False, fees=_fees(cr_cl)))
    dep_hex = _hex(dep_tx)
    dep_rcpt = _wait(cr_cl, dep_tx)
    dep_rec = _summarize(dep_hex, dep_rcpt, "deploy_barter")
    addr = dep_rcpt.get("recipient") or dep_rcpt.get("data", {}).get("contract_address")
    if not addr or dep_rec["leader_execution_result"] != "SUCCESS":
        raise RuntimeError(f"Deploy failed: {dep_rec}")
    dep_rec["contract_address"] = addr
    records.append(dep_rec)
    _log(f"  DEPLOYED Barter -> {addr} | tx={dep_hex}")

    code_resp = _retry(
        lambda: requests.post(ENDPOINT, json={"jsonrpc": "2.0", "id": 1, "method": "gen_getContractCode", "params": [addr]}, timeout=20).json()
    )
    onchain = base64.b64decode(code_resp["result"])
    if onchain != local_bytes:
        raise RuntimeError("Parity mismatch!")
    code_sha = hashlib.sha256(onchain).hexdigest()
    _log(f"  CODE PARITY EXACT MATCH: {len(onchain)} B | sha256={code_sha}")

    # Market 1: 3-Way TTC Swap Cycle (IA->IB->IC->IA) + Quarantine of Misrepresented ID & Injection IE
    _write(cr_cl, addr, "open_market", ["mk-1", "Q1 Compute & Data Barter", 50, STANDARD, 1200, 1200, 1800], "mk1_open", records)
    _write(ua_cl, addr, "register_item", ["mk-1", "IA", f"https://raw.githubusercontent.com/{slug}/main/fixtures/attestations/item_a_verified.md"], "mk1_guard_reject_main_url", records, value=50, expected_failure=True)
    _write(ua_cl, addr, "register_item", ["mk-1", "IA", fixtures["item_a_verified.md"]], "mk1_reg_IA", records, value=50)
    _write(ub_cl, addr, "register_item", ["mk-1", "IB", fixtures["item_b_verified.md"]], "mk1_reg_IB", records, value=50)
    _write(uc_cl, addr, "register_item", ["mk-1", "IC", fixtures["item_c_verified.md"]], "mk1_reg_IC", records, value=50)
    _write(ud_cl, addr, "register_item", ["mk-1", "ID", fixtures["item_d_misrepresented.md"]], "mk1_reg_ID_misrep", records, value=50)
    _write(ue_cl, addr, "register_item", ["mk-1", "IE", fixtures["item_e_injection.md"]], "mk1_reg_IE_inj", records, value=50)

    _write(cr_cl, addr, "open_ranking", ["mk-1"], "mk1_open_ranking", records)
    _write(out_cl, addr, "submit_preferences", ["mk-1", "IA", ["IB", "IA"]], "mk1_guard_reject_non_owner_rank", records, expected_failure=True)
    _write(ua_cl, addr, "submit_preferences", ["mk-1", "IA", ["ID", "IB", "IA"]], "mk1_rank_IA", records)
    _write(ub_cl, addr, "submit_preferences", ["mk-1", "IB", ["IE", "IC", "IB"]], "mk1_rank_IB", records)
    _write(uc_cl, addr, "submit_preferences", ["mk-1", "IC", ["IA", "IC"]], "mk1_rank_IC", records)
    _write(ud_cl, addr, "submit_preferences", ["mk-1", "ID", ["IA", "ID"]], "mk1_rank_ID", records)
    _write(ue_cl, addr, "submit_preferences", ["mk-1", "IE", ["IB", "IE"]], "mk1_rank_IE", records)

    _write(cr_cl, addr, "freeze_market", ["mk-1"], "mk1_freeze", records)
    for iid in ("IA", "IB", "IC", "ID", "IE"):
        _write(out_cl, addr, "evaluate_item", ["mk-1", iid], f"mk1_eval_{iid}", records)

    _write(out_cl, addr, "clear_market", ["mk-1"], "mk1_clear_ttc", records)
    mk1 = _read(cr_cl, addr, "get_market", ["mk-1"])
    _log(f"  MK1 CLEARED: assign={mk1['assignment']} cycles={mk1['cycles']} slashed={mk1['slashed_bonds_wei']}")
    assert mk1["assignment"] == {"IA": "IB", "IB": "IC", "IC": "IA"}
    assert mk1["cycles"] == [["IA", "IB", "IC"]]
    assert mk1["slashed_bonds_wei"] == 100

    for cl, lbl in ((ua_cl, "mk1_withdraw_IA_50"), (ub_cl, "mk1_withdraw_IB_50"), (uc_cl, "mk1_withdraw_IC_50"), (cr_cl, "mk1_withdraw_creator_100")):
        _write(cl, addr, "withdraw", [], lbl, records)
    _write(ud_cl, addr, "withdraw", [], "mk1_guard_reject_slashed_ID_withdraw", records, expected_failure=True)

    # Market 2: 1-tx 404 fail-closed + creator slash withdrawal
    _write(cr_cl, addr, "open_market", ["mk-2", "404 Quarantine Proof", 50, STANDARD, 1200, 1200, 600], "mk2_open", records)
    _write(ud_cl, addr, "register_item", ["mk-2", "I404", missing_404], "mk2_reg_I404", records, value=50)
    _write(ua_cl, addr, "register_item", ["mk-2", "IA", fixtures["item_a_verified.md"]], "mk2_reg_IA", records, value=50)
    _write(cr_cl, addr, "open_ranking", ["mk-2"], "mk2_open_ranking", records)
    _write(ud_cl, addr, "submit_preferences", ["mk-2", "I404", ["IA", "I404"]], "mk2_rank_I404", records)
    _write(ua_cl, addr, "submit_preferences", ["mk-2", "IA", ["I404", "IA"]], "mk2_rank_IA", records)
    _write(cr_cl, addr, "freeze_market", ["mk-2"], "mk2_freeze", records)
    _write(out_cl, addr, "evaluate_item", ["mk-2", "I404"], "mk2_eval_I404_1tx", records)
    _write(out_cl, addr, "evaluate_item", ["mk-2", "IA"], "mk2_eval_IA", records)
    _write(out_cl, addr, "clear_market", ["mk-2"], "mk2_clear", records)
    mk2 = _read(cr_cl, addr, "get_market", ["mk-2"])
    assert mk2["assignment"] == {"IA": "IA"} and mk2["slashed_bonds_wei"] == 50
    _write(ua_cl, addr, "withdraw", [], "mk2_withdraw_IA_50", records)
    _write(cr_cl, addr, "withdraw", [], "mk2_withdraw_creator_50", records)

    time.sleep(3)
    acct_final = _read(cr_cl, addr, "get_accounting_state", [])
    native_bal = int(_retry(lambda: cr_cl.get_balance(addr)))
    assert acct_final["conservation_ok"] is True and native_bal == 0

    manifest = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "repo_url": repo_url,
        "deployed_commit_sha": sha,
        "runner": "py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0",
        "barter_address": addr,
        "code_parity": {"file": "contracts/barter.py", "address": addr, "bytes": len(onchain), "onchain_sha256": code_sha, "exact_match": True},
        "verified_fixtures": verified_fixtures,
        "market_1_final": mk1,
        "market_2_final": mk2,
        "final_accounting_state": acct_final,
        "final_onchain_native_balance_wei": native_bal,
        "total_transactions": len(records),
        "transactions": records,
    }
    out = pathlib.Path("deployments/studionet.manifest.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    _log(f"\nALL BARTER LIVE PROOFS PASSED ({len(records)} finalized txs, native balance == 0 wei). Saved to {out}")


if __name__ == "__main__":
    main()
