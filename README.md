# Barter — Evidence-Verified Multi-Party Top Trading Cycles (TTC) Exchange

**Barter** is a GenLayer Intelligent Contract (`GenVM v0.4.0`) that combines **Equivalence Principle** verification of real-world asset attestations with **Gale's Top Trading Cycles (TTC)** multi-party barter clearing and bonded native-token escrow.

Participants list indivisible items (e.g., compute leases, datasets, API credits) with pinned `raw.githubusercontent.com` attestation URLs and submit strict preference rankings over other items. Before clearing, GenLayer validators independently fetch each attestation and reach consensus on whether the asset is `VERIFIED`, `MISREPRESENTED`, `UNCLEAR`, or `FETCH_FAILED`. Misrepresented, prompt-injection, or unreachable listings are pruned before clearing and have their bonds slashed, while verified assets clear atomically in Pareto-efficient, individually rational, strategy-proof trade cycles (`IA -> IB -> IC -> IA`).

## Live GenLayer StudioNet Deployment & Proofs

| Field | Value |
| --- | --- |
| **Network** | GenLayer StudioNet (`https://studio.genlayer.com/api`) |
| **Contract Address** | `0xdE721562244478F3DD3909c33cAB3F788fB35CFc` |
| **Deploy Transaction** | `0x60d9adbef5e0f08eaec7eb203e311271697a2db379a68cdfd962b300e4743feb` |
| **Deployed Commit SHA** | `a3fd7a0848141073546e81b9b34edd96fb7b41dc` |
| **Source Code Parity** | **Exact Byte Match** (`40,424 B`, `sha256: d920db79b9cc70123b669b7e994e2f1be918fd9d8e06fc5c9661f45eeb7cbb03`) |
| **Finalized Proof Txs** | **39** (including expected-fail guard checks, all 5/5 validator consensus) |
| **Residual Native Balance** | `0 wei` (`conservation_ok: true`, `total_deposited_wei == total_withdrawn_wei == 350`) |

Full deployment manifest with every transaction hash and on-chain state snapshot: [`deployments/studionet.manifest.json`](deployments/studionet.manifest.json).

### Live Proof Summary
1. **Market `mk-1` (3-Way TTC Cycle + Slash Quarantine)**:
   - Registered 5 items (`IA`, `IB`, `IC` verified; `ID` misrepresented; `IE` prompt injection) with `50 wei` bonds each.
   - `IA` ranked `['ID', 'IB', 'IA']` and `IB` ranked `['IE', 'IC', 'IB']` — both initially preferred bad items.
   - Equivalence Principle consensus verified `IA`, `IB`, `IC`, rejected `ID` (`MISREPRESENTED`) and `IE` (`UNCLEAR`), and pruned `ID`/`IE` prior to TTC.
   - `clear_market('mk-1')` executed exact TTC on the verified set, clearing the 3-way cycle `IA -> IB -> IC -> IA` (`ir_verified: true`), refunding `50 wei` each to `IA`, `IB`, `IC`, and slashing `100 wei` (`ID` + `IE`) to the market creator.
2. **Market `mk-2` (1-Tx HTTP 404 Fail-Closure)**:
   - Unreachable attestation (`HTTP 404`) permanently finalized as `FETCH_FAILED` in a single transaction, slashing its `50 wei` bond while returning `IA`'s `50 wei` bond cleanly.
3. **Security Guards Proven On-Chain**:
   - Unpinned `main` branch GitHub URL rejected (`40-hex commit SHA` required).
   - Non-owner preference submission rejected.
   - Slashed participant withdrawal rejected (`No withdrawable balance available`).

## Contract Architecture (`contracts/barter.py`)

- **13 Public Methods** (`9` write, `4` view):
  - Write: `open_market`, `register_item` (payable), `open_ranking`, `submit_preferences`, `freeze_market`, `evaluate_item`, `clear_market`, `expire_market`, `withdraw`
  - View: `get_market`, `get_item`, `get_withdrawable_balance`, `get_accounting_state`
- **Equivalence Principle Security**:
  - Pinned `raw.githubusercontent.com/<owner>/<repo>/<40-hex-sha>/...` URL validation (no branch refs, queries, fragments, redirects, or path traversal).
  - Prompt-injection fencing (`<UNTRUSTED_ATTESTATION>` / `<VERIFICATION_STANDARD>` tag escaping) and grounded `verbatim_quote` verification inside `gl.vm.run_nondet`.
  - Strict `CORE_ENVELOPE_KEYS` equality between leader and validators; `[TRANSIENT]` prefix retry on HTTP 5xx/network/LLM errors; 1-tx permanent `FETCH_FAILED` closure on 404/401/403/oversize.
- **Escrow & Liveness Guarantees**:
  - Per-creator active cap (`MAX_ACTIVE_MARKETS_PER_CREATOR = 4`), `EXPIRY_GRACE_SEC = 300`, honest bond refunds for unevaluated `PENDING` items on expiry, slash-preserving expiry, CEI `withdraw()`, and strict global wei conservation.

## Local Verification

```bash
genvm-lint check contracts/barter.py
genvm-lint typecheck contracts/barter.py
pytest tests/direct -v
```
