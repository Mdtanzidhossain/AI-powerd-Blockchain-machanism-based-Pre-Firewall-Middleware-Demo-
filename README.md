# AI-powerd-Blockchain-machanism-based-Pre-Firewall-Middleware-Demo-


# AI + Blockchain Pre-Firewall Middleware (Demo)

**Goal:** Show how an **AI/ML detector** and a **blockchain-backed policy layer** can make decisions *before* the firewall, with **adaptive encryption/decryption tiers** and **immutable audit logs**.

> ⚠️ This repo is a **research/demo**. It uses a simple XOR cipher to illustrate tiered encryption. Replace with real crypto (AES-GCM via KMS/HSM) for any production use.

---

## Features

* 🧠 **AI Output Ingest**: consumes CSV/JSONL with `src_ip, risk_score, category, …`.
* 🧾 **Policy Engine (mock “chain reads”)**: applies ICT-law-like rules & geo/data-class constraints.
* 🧑‍⚖️ **Immutable-style Logging**: writes a tiny “on-chain” JSONL (DecisionLog) + full “off-chain” evidence.
* 🧲 **Reputation & History**: IP reputation + **IP family (/24)** history escalate actions/tiers.
* 🔐 **Adaptive Protection**: `STD_ENCRYPT → MED → STRONG → HIGH → LOCKDOWN` + allow / rate-limit / quarantine / block.
* 📉 **Firewall Offload (concept)**: Only prioritized/clean flows pass through to the firewall.

---

## Repository Structure

```
.
├─ demo_ai_blockchain_firewall_v2.py     # Main demo script (AI → Policy → Chain Logs → Adaptive Crypto)
├─ sample_input_v2.csv                   # Example AI outputs (CSV)
├─ decisions.csv                         # (created by script) final action summary
├─ decisionlog_onchain.jsonl             # (created by script) tiny immutable-style records
├─ evidence_offchain.jsonl               # (created by script) full evidence for audits
└─ history.jsonl                         # (created by script) subnet memory across runs
```

---

## Quickstart

### Prerequisites

* **Python 3.8+**
* No extra packages required (standard library only).

### Run (Windows CMD / PowerShell / macOS / Linux)

```bash
python demo_ai_blockchain_firewall_v2.py --input sample_input_v2.csv --outdir .
```

**Outputs (in `--outdir`):**

* `decisions.csv` – final action + encryption tier per flow
* `decisionlog_onchain.jsonl` – on-chain-style metadata (hashes, policyId, action, tier)
* `evidence_offchain.jsonl` – full evidence (context + cipher/decrypt previews)
* `history.jsonl` – accumulates BLOCK/QUARANTINE counts per **/24 subnet**

---

## Input Schema

CSV/JSONL fields (headers/keys):

| Field           | Type | Required | Example            |
| --------------- | ---- | -------- | ------------------ |
| `src_ip`        | str  | ✅        | `203.0.113.10`     |
| `risk_score`    | int  | ✅        | `82`               |
| `category`      | str  | ✅        | `Lateral_Movement` |
| `country`       | str  | optional | `BD` (default)     |
| `data_class`    | str  | optional | `PII` (default)    |
| `purpose`       | str  | optional | `read` (default)   |
| `model_version` | str  | optional | `ae_0.6_xgb_0.4`   |

**Sample (`sample_input_v2.csv`):**

```csv
src_ip,risk_score,category,country,data_class,purpose,model_version
203.0.113.10,82,Lateral_Movement,BD,PII,read,ae_0.6_xgb_0.4
198.51.100.42,37,Benign,EU,GEN,browse,ae_0.6_xgb_0.4
203.0.113.77,65,Discovery,US,PII,read,ae_0.6_xgb_0.4
203.0.113.55,72,Privilege_Escalation,US,PII,read,ae_0.6_xgb_0.4
```

> **Encoding tip:** Save as **CSV UTF-8**. If you see `UnicodeDecodeError`, re-save as UTF-8 or patch the reader to try `utf-8-sig/cp1252`.

---

## How It Works (Pipeline)

1. **AI output** (risk & category) + context → script input.
2. **Reputation lookup** (mocked “blockchain read”).
3. **Policy check** (mocked “blockchain read”) → geo, data-class, category → base action/tier.
4. **History escalation**: if the **/24 subnet** has prior BLOCK/QUARANTINE or very low reputation, **raise the tier** (up to `LOCKDOWN`).
5. **Enforcement (simulated)**:

   * Action: `ALLOW`, `RATE_LIMIT`, `QUARANTINE`, or `BLOCK`
   * Tier: `STD_ENCRYPT`, `MED_ENCRYPT`, `STRONG_ENCRYPT`, `HIGH_ENCRYPT`, `LOCKDOWN`
6. **Logging**:

   * **On-chain**: minimal metadata + `decisionHash`
   * **Off-chain**: full record (context, cipher/decrypt previews)
   * **History**: per-subnet decision memory

**Why this matters:** The firewall only receives **filtered, prioritized traffic**; every decision is **auditable** and **policy/law aware**.

---

## Example Output (decision record)

`decisions.csv` (excerpt):

```
src_ip,ip_family,risk_score,rep_score,category,country,data_class,final_action,enc_tier,policy_id
203.0.113.10,203.0.113.0/24,82,25,Lateral_Movement,BD,PII,BLOCK,HIGH_ENCRYPT,BD_PII_read_v2
```

`decisionlog_onchain.jsonl` (excerpt):

```json
{"meta":{"decisionHash":"0x...","policyId":"BD_PII_read_v2","severity":2,"action":0,"encTier":"HIGH_ENCRYPT","modelVer":"ae_0.6_xgb_0.4","approver":"auto-policy","ts":1730031205},"evidence_hash":"0x..."}
```

---

## Architecture (Concept)

```
AI Detector  →  Policy Engine  →  Reputation/Policy (chain read)  →  Action + Tier
                                         │                                   │
                                         └──────── DecisionLog (chain write) ┘
                      └── Adaptive Encryption/Decryption (by tier) ──┘
                                      ↓
                                  Firewall
```

* **Reads** from “blockchain” → reputation & policy.
* **Writes** minimal immutable evidence (hash) on “blockchain”.
* **Keeps** full evidence off-chain (privacy/perf).
* **Escalates** tiers with subnet history and low reputation.

---

## Moving From Demo → Prototype

Replace the placeholders step-by-step:

### 1) Real Crypto (AES-GCM)

* Install:

  ```bash
  pip install cryptography
  ```
* Replace XOR functions with AES-GCM keys from **KMS/HSM** (AWS KMS, GCP KMS, HashiCorp Vault).
* Use **envelope encryption**: DEK (data) wrapped by KEK (policy), released on smart-contract token.

### 2) Real Blockchain

* Start **Hyperledger Fabric** or **Quorum/Polygon Edge** devnet.
* Implement contracts:

  * `PolicyRegistry.check(country, data_class, purpose, category, risk)`
  * `DecisionLog.commit(decisionHash, policyId, action, encTier, modelVer, approver, ts)`
  * Optional: `ReputationRegistry.getScore(entityKey)`
* Use an SDK (web3.py / Fabric SDK) to replace the mock reads/writes.

### 3) Real Data Sources

* Stream Zeek/Suricata/SIEM telemetry (Kafka).
* Call your live AI service (REST/gRPC) to get risk & category.

### 4) Firewall/SDN Integration

* Push dynamic blocklists to **Fortinet/PAN** via API.
* Optionally apply **SDN** (OpenFlow/eBPF) for edge drops.

### 5) Metrics & Experiments

* Added latency (p95), blockchain TPS, encryption time.
* Firewall offload (% reduction in sessions/alerts).
* Detection precision/recall; audit completeness.

---

## Troubleshooting

* **UnicodeDecodeError**: Save CSV as **UTF-8** (Excel: *CSV UTF-8*).
* **No outputs**: Check you passed `--outdir` and the script has write permissions.
* **Weird cipher preview**: Expected with demo XOR; switch to AES-GCM for realistic ciphertext.

---

## Security Notes

* XOR cipher is **not secure**; it’s only to **demonstrate tier orchestration**.
* Never write PII or raw payloads to any blockchain. Only store **hashes + metadata**.
* Use **permissioned ledgers** and **HSM/KMS** for all production keys.

---

## Citation / Acknowledgment

If you use this demo in academic work, please cite your **AI + Blockchain middleware** paper and this repository.

---

## Contributing

PRs welcome!
* Keep demo paths simple.
* Add examples for new policies/tiers.
* Document any real-crypto or real-chain integrations clearly.

---

### Maintainers

* Lead: *tanzid*
* CO - Researcher: *Kashfi*, *Andrew*, *Ahnaf*

---

