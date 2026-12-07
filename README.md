# BULLA

Offline tokenization with split key custody, a detokenization policy engine and a tamper-evident ledger.
Phase 2 of a larger build. Python 3.10+, stdlib plus `cryptography`, no network, no services.

```
python -m pip install -r requirements.txt
python -m bulla demo                          # Phase 1 tamper demo, then the Phase 2 attacks
python -m unittest discover -s tests -t .     # 89 tests
```

## Why I built it this way

Most large tokenization and custody losses I studied did not come from someone breaking AES. They came from the path around the keys: a valid identity calling detokenize when it should not, a record or log edited by someone with database access, a signing flow nobody could audit afterwards.

Phase 1 made two things testable:

1. A stored value cannot be changed, moved or re-homed without the change being detected on the next read.
2. Every tokenize and detokenize leaves an entry in a log that cannot be quietly rewritten, including the failed attempts.

Phase 1 also had an honest hole: one key file held everything. Whoever had `keyring.json` could decrypt the vault, rewrite the ledger and re-MAC its head. Phase 2 is about closing that hole and putting a gate in front of detokenize:

3. No single person holds a usable key. The keys exist whole only in memory, after a quorum of custodians unseals them, and the ledger signing key is behind the same quorum.
4. Holding a valid identity is not enough to pull data. Every detokenize request is signed, fresh, bound to a tenant, matched against a default-deny policy, rate limited, and above a size threshold it needs a second person. Every decision lands in the ledger.

## The names

**Bulla** (plural bullae): hollow clay envelopes used in Mesopotamia around 3500 to 3200 BCE. Small clay tokens recording a transaction were sealed inside, and the outside was often impressed with the tokens and a seal. To check the contents you had to break the envelope. That is literally where the word "token" in this sense comes from, and it maps cleanly onto an AEAD envelope: the GCM tag is the unbroken clay, and the keyed commitment written to the ledger is the impression on the outside. Two honest caveats: the idea that these impressions led to writing is a leading hypothesis (Schmandt-Besserat), not settled fact, and the anti-tampering purpose is an inference from how they were made.

**Khipu**: knotted cords the Inca state used for accounting. Researchers (Urton, among others) have described redundant accounts and summed totals on higher-level cords that supervisors could cross-check. The ledger here does the software version of that: each entry is a leaf, the Merkle tree rolls leaves up into parent hashes, and a separate hash chain gives a second, independent account of the same history.

**Hufu**: bronze tiger tallies from Warring States and Han China, split in two. The court kept one half and the commander the other, and an order to move troops was valid only when the halves matched. One surviving tally sets a threshold (more than 50 soldiers) above which the halves had to meet, with an exception for beacon-fire emergencies. That is a threshold rule with a break-glass path. To be accurate about it: a split tally is two-party authorization, not secret sharing. Shamir (1979) is the first real threshold scheme, and that is what HUFU uses.

**Kautilya**: the traditional author of the Arthashastra (Maurya-era India; the dating of the text is debated). Book II lists forty ways an official can embezzle from the treasury and assumes officials will try. The policy engine starts from the same assumption about callers.

## What is in Phase 1 (unchanged, summarized)

### Token core (`bulla/core.py`)

- **Random vault tokens by default.** `tok_` plus 160 random bits, base32. No mathematical relationship to the value.
- **FF1 only when the format is required** (`--mode ff1`), from NIST SP 800-38G, tested against all nine NIST samples. Domains below 10^6 are refused. No FF3 or FF3-1.
- FF1 tradeoffs I accepted: the key version travels out of band, equal values give equal tokens within a tenant, and a key leak reverses every FF1 token. Detokenize refuses FF1 strings the ledger never saw issued, so it is not a free decryption oracle.

### Sealed vault (`bulla/vault.py`)

```
DEK        = 32 fresh random bytes per record
ciphertext = AES-256-GCM(DEK,    nonce,  value, AAD = token | tenant | alg)
wrapped    = AES-256-GCM(KEK[v], wnonce, DEK,   AAD = token | tenant | v)
```

Flipped bits, swapped ciphertexts, an edited tenant column and an edited key-version column all fail authentication, and each is a test. The key version is in the wrap AAD only, so rotation re-wraps 32-byte DEKs and never touches a stored value.

### KHIPU ledger (`bulla/khipu.py`, `bulla/merkle.py`)

Append-only JSON lines. Each entry carries a keyed HMAC commitment to the value, never the value. A hash chain and an RFC 6962 Merkle tree cover the same entries, with inclusion and consistency proofs. `verify` recomputes everything, checks the signed tree head, catches truncation, and fails any "successful" detokenize whose commitment differs from the tokenize it answers. Every call returns a receipt `(seq, leaf, size, root)`.

One Phase 1 detail changed: the tree head used to be HMAC'd with a key from the keyring. It is now signed with Ed25519 (below).

## What is new in Phase 2

### HUFU: threshold key custody (`bulla/hufu.py`, `bulla/shamir.py`, `bulla/keyring.py`)

```
custody set   RK  = 32 random bytes, Shamir 3-of-5 over GF(2^8), one share file per custodian
recovery set  RRK = 32 random bytes, Shamir 4-of-5, separate custodians (break-glass)

keyring.sealed:
  wraps.custody  = AES-256-GCM(RK,  KDK, AAD = "bulla/kdk/v1" | "custody"  | set_id)
  wraps.recovery = AES-256-GCM(RRK, KDK, AAD = "bulla/kdk/v1" | "recovery" | set_id)
  body           = AES-256-GCM(KDK, {KEKs by version, commitment key, Ed25519 ledger key,
                                     caller API keys, pinned policy hash},
                               AAD = "bulla/keyring/v2" | generation)

custody.json (public manifest): per share SHA-256("bulla/share/v1" | set | set_id | x | y),
                                a key check value per set, the ledger public key and its fingerprint
```

`bulla init` creates both share sets and writes the genesis ledger entry (set ids, thresholds, manifest hash, ledger key fingerprint). From then on the KEKs and the ledger signing key are never on disk in the clear. A test scans every file in the state directory for the KEK, commitment key and signing key in raw, base64 and hex form.

Unseal reads t share files, checks each against its commitment, interpolates RK in a bytearray, checks the key check value, unwraps the KDK, decrypts the keyring, and zeroes RK. Seal logs the event and zeroes every key the keyring object holds.

Decisions and tradeoffs:

- **I split a root key, not the KEKs.** If the shares were the KEK, every rotation would mean re-dealing shares to five people. Splitting a root key that wraps a keyring data key (KDK) means rotation, caller registration and policy changes just re-encrypt the keyring body. Custodians keep the same share for the life of the set.
- **A KDK in the middle so two unseal paths can share one keyring.** The custody set and the recovery set each wrap the same KDK. Either path can open and re-save the keyring without knowing the other root key.
- **Shamir over GF(2^8), written by hand.** It is about 100 lines, byte-wise, using the AES field polynomial, the same construction HashiCorp Vault uses. I did not find a pure-Python package that is small, maintained and easy to audit, and I would rather own 100 lines with exhaustive tests than import something I cannot read in one sitting. The tests check FIPS-197 field products, inverses for all 255 nonzero elements, reconstruction from every t-subset for five (t, n) pairs, and perfect secrecy exhaustively: for t=2 one share takes all 256 values for every secret byte, and for t=3 the pair of shares is a bijection of the 65,536 coefficient pairs.
- **Share integrity: hash commitments in a public manifest, not Feldman VSS.** A commitment over (set, set id, x, y) catches a flipped bit, a relabelled share, a made-up share, a share from an old or foreign set, and a recovery share offered on the custody path, and it names the custodian. If someone also edits the manifest, the key check value and then the keyring's GCM tag still fail, just without naming the share. Feldman or Pedersen VSS would let each custodian verify their share without trusting the dealer. Here the dealer is the init process on one machine, so VSS would add a lot of math for little gain in this phase.
- **Ed25519 for tree heads.** With an HMAC, anyone who could verify could also forge. Now the verifier needs only the public key (`bulla verify` takes no shares), and the private key is sealed behind the quorum. The genesis entry records the key fingerprint, and `verify --pin FP` checks against a fingerprint the auditor wrote down somewhere the host cannot edit. The demo shows why the pin matters: an attacker who rewrites everything from genesis with their own key gets a ledger that agrees with itself.
- **Break-glass is a separate share set with a higher quorum** (init refuses `rt <= t`). It needs a written reason, the `breakglass` entry is signed into KHIPU before the keys are handed back, and the session expires on its own (15 minutes by default, checked on every key use).
- **Failed unseal attempts are logged, one step late.** Without the signing key nothing can be signed, so a failed attempt goes into a small queue file and the next successful unseal signs every queued attempt into KHIPU. The demo's insider makes 5 failed attempts and they all appear in the ledger at the next break-glass.
- **Keyring rollback is caught.** Every keyring save bumps a generation number that is authenticated in the body and recorded in the ledger. Restoring an older `keyring.sealed` (for example one from before a caller was removed) fails on unseal with `KeyringRollback`.
- **Memory only, best effort.** One-shot CLI commands unseal, run and seal inside one process. `bulla unseal` keeps keys in memory for a session that reads commands from stdin until `seal`. Secrets live in bytearrays that `wipe()` zeroes, but `cryptography` and the interpreter make copies Python cannot reach.

### KAUTILYA: detokenization policy engine (`bulla/kautilya.py`, `examples/policy.json`)

A caller sends a JSON request signed with its HMAC-SHA256 API key:

```
{"v": 1, "caller": "settle-1", "tenant": "acme", "purpose": "settlement",
 "tokens": ["tok_..."], "ts": 1765281600, "nonce": "<32 hex>", "sig": "<hex>",
 "approval": {"approver": "risk-1", "sig": "<hex over the request digest>"}}
```

The gate runs these checks in order. The first one that fails decides, and its rule id goes in the ledger:

| Rule id | Fails when |
|---|---|
| `SYS-policy-integrity` | policy file missing, invalid, or its SHA-256 is not the hash pinned in the sealed keyring |
| `SYS-malformed` | request shape |
| `SYS-auth` | unknown caller or bad signature |
| `SYS-stale` | `ts` more than 120 s from the gate's clock, either direction |
| `SYS-replay` | (caller, nonce) already seen in the window |
| `SYS-tenant` | the caller is bound to a different tenant |
| `<deny rule>` | an explicit deny rule matches; deny wins over allow |
| `DEFAULT-deny` | no allow rule matches role, tenant, purpose and every token's class |
| `<rule>:time-window` | outside the rule's UTC hours or days |
| `<rule>:max-records` | more distinct tokens than the rule allows per request |
| `<rule>:two-person` | above `two_person_above` without a valid approval from a different caller with an approver role in the same tenant |
| `<rule>:rate` | the caller's request or record budget for that rule is spent (sliding window) |
| `<rule>` | allowed |

The decision is appended to KHIPU before anything is decrypted, and each detokenize entry that follows carries the decision's seq and the caller.

Decisions and tradeoffs:

- **JSON policy evaluated in Python, not OPA or Cedar.** The design doc names OPA or Cedar. Both mean a binary or a native extension, and this repo runs offline from a plain Python install. The evaluator is about 150 lines and the check order above is the whole semantics. Unknown keys are errors, so a typo such as `max_record` cannot silently drop a limit. Allow-by-default is refused at parse time.
- **The policy hash is pinned inside the sealed keyring.** Editing `policy.json` on disk makes the gate fail closed for everyone. Changing policy takes `policy-load`, which needs an unsealed keyring (a quorum) and is logged with the new hash and rule ids.
- **Token class comes from the ledger,** recorded at tokenize time, not from the request. A caller cannot relabel a PAN as something less sensitive.
- **HMAC API keys, kept in the sealed keyring.** The gate needs the shared secret to verify, so I put it behind the same quorum as the KEKs. The caller's copy is a git-ignored file under `callers/`. The tradeoff: whoever controls the unsealed gate can impersonate callers. Asymmetric client keys would fix that and are the next step.
- **Replay and rate state survive a restart.** Both the nonce cache and the per-caller budgets are rebuilt from the ledger's decision entries when a gate starts, so restarting the service does not reopen the replay window or refill anyone's budget. There is a test for each.
- **The approval signs the request digest.** An approval for one batch cannot be stapled onto a different batch. Self-approval, an approver from another tenant, an approver without an approver role and a forged approval signature are each a test.
- **Rate budgets catch the split-up pull.** The two-person rule alone invites the obvious move: ask for 50 records at a time instead of 150. The demo shows the per-caller record budget stopping that after 300 records in the hour.
- **Purpose is asserted by the caller, not proven.** The policy binds purpose to role, and the purpose is in the signed request and the ledger, so it gives accountability, not proof.

The ledger keeps every request a caller signs, so this also gives Phase 4 (anomaly detection) its feature stream for free.

## Demo output (actual run, this machine)

`python -m bulla demo`, run on 2026-12-07. Part A is the Phase 1 tamper demo, now running on a custody that was initialized and unsealed first:

<details>
<summary>Part A (Phase 1 tamper demo)</summary>

```
BULLA demo  (home: a temporary directory)

Part A: Phase 1 tamper demo (custody 3-of-5 initialized and unsealed first)

[1] Seal: tokenize sample data (public test PANs, example.com address)
  vault  4111111111111111       -> tok_sjikyg4qsrfrmvarhr7ajc7ijsul7huz   seq=1  (2.56 ms)
  vault  5555555555554444       -> tok_k4ibm2cpsqtmn246k2r7mdmytdni4pxj   seq=2  (2.16 ms)
  vault  378282246310005        -> tok_n5pv4hdilp7g2ryd57y75cfu4x2m4oxt   seq=3  (2.20 ms)
  vault  test.user@example.com  -> tok_ln7bgoqcuiwxxjgxnrl4bqb3c5j5s4ia   seq=4  (2.21 ms)
  ff1    4111111111111111       -> 6117768046001345   seq=5  (2.21 ms)

[2] Open: detokenize every token and compare
  tok_sjikyg4qsrfrmvarhr7a -> 4111111111111111       match=True  (1.28 ms)
  tok_k4ibm2cpsqtmn246k2r7 -> 5555555555554444       match=True  (1.18 ms)
  tok_n5pv4hdilp7g2ryd57y7 -> 378282246310005        match=True  (1.20 ms)
  tok_ln7bgoqcuiwxxjgxnrl4 -> test.user@example.com  match=True  (1.26 ms)
  6117768046001345         -> 4111111111111111       match=True  (1.54 ms)
  verify: OK  entries=11  root=e9632c5a393d8121...  (13.41 ms)

[3] Key versions: rotate the KEK (re-wrap DEKs only)
  active KEK is now v2; re-wrapped 4 records (9.05 ms)
  detokenize after rotation: 4111111111111111 match=True
  records by KEK version: {2: 4}

[4] Tamper with the vault: flip one bit in a sealed ciphertext
  detected: VaultIntegrityError: ciphertext failed authentication for tok_k4ibm2cpsqtmn246k2r7mdmytdni4pxj
  and re-home a record to another tenant by editing the tenant column
  detected: VaultIntegrityError: wrapped DEK failed authentication for tok_n5pv4hdilp7g2ryd57y75cfu4x2m4oxt
  both failed attempts were written to the ledger:
    seq=13 op=detokenize outcome=VaultIntegrityError
    seq=14 op=detokenize outcome=VaultIntegrityError
  verify: OK  entries=15  root=f94ac99acde4635a...  (6.88 ms)
  an auditor copies the tree head: size=15 root=f94ac99acde4635a...

[5] Tamper with the ledger: rewrite a failure as a success
  verify: FAIL  entries=15  root=da2c9b79c8dfdc17...  (0.93 ms)
    - seq 13: entry body does not match its leaf hash
    - seq 13: chain hash mismatch
    - seq 13: detokenize marked ok but its commitment is missing or differs from the tokenize commitment
    - seq 14: prev link broken

[6] Same edit, and the attacker recomputes every leaf and chain hash
  verify: FAIL  entries=15  root=79e57b834fbef9f8...  (0.93 ms)
    - seq 13: detokenize marked ok but its commitment is missing or differs from the tokenize commitment
    - Merkle root does not match the signed tree head
    - chain head does not match the signed tree head
  auditor's copied tree head (size=15) consistent with the forged log: False

Part A result: all tampering detected
```

</details>

Part B, the Phase 2 attacks:

```
Part B: Phase 2, split key custody (HUFU) and the policy gate (KAUTILYA)

[7] Init custody: root keys split, nothing whole on disk
  custody 3-of-5: custodian-1, custodian-2, custodian-3, custodian-4, custodian-5
  recovery 4-of-5 (break-glass): recovery-1, recovery-2, recovery-3, recovery-4, recovery-5
  ledger signing key: Ed25519, fingerprint 997e3bd73d923e82925475841dd34c6b (the auditor pins this)
  init + seal took 34.8 ms
  PASS  no file in the state directory contains the KEK bytes  [0 files]

[8] Unseal with custodians 1, 3 and 5
  unsealed in 6.60 ms (check shares, interpolate, open keyring, log)
  policy pinned: examples/policy.json; callers registered: support-1, settle-1, risk-1, fraud-1, globex-1
  tokenized 1 + 150 test PANs as class 'pan' for tenant acme

[9] KAUTILYA: a normal request, then replay, expiry and forgery
  support-1 refund 1 PAN     -> ALLOW rule=R1-support-refund  (allowed)
  PASS  legitimate single-record refund is allowed
  same request replayed      -> DENY  rule=SYS-replay  (nonce already used)
  PASS  replayed request blocked
  signed 10 minutes ago      -> DENY  rule=SYS-stale  (request ts is 600 s off, window is 120 s)
  PASS  expired request blocked
  signed with someone's key  -> DENY  rule=SYS-auth  (bad request signature)
  PASS  forged signature blocked

[10] Wrong tenant, wrong purpose
  globex caller, acme token  -> DENY  rule=SYS-tenant  (caller is bound to tenant 'globex')
  PASS  caller from another tenant blocked
  support-1 for marketing    -> DENY  rule=D1-no-marketing  (explicit deny rule)
  PASS  explicit deny rule wins
  support-1 for analytics    -> DENY  rule=DEFAULT-deny  (no allow rule for role=support purpose=analytics classes=pan)
  PASS  no matching rule means deny

[11] Bulk exfiltration by a settlement insider
  150 records, no approver   -> DENY  rule=R2-settlement-batch:two-person  (150 records > 100 needs a second approver: no approval attached)
  PASS  bulk pull without a second person blocked
  150 records, self-approved -> DENY  rule=R2-settlement-batch:two-person  (150 records > 100 needs a second approver: self-approval)
  PASS  self-approval rejected
  150 records + risk-1 signs -> ALLOW rule=R2-settlement-batch  (allowed)
  PASS  approved batch released (two-person rule satisfied)
  now the insider splits the pull into 50-record requests (under the two-person threshold):
    3 chunks allowed, then -> DENY  rule=R2-settlement-batch:rate  (budget 4/20 requests, 300/300 records per 3600 s; this asks for 50)
  PASS  split exfiltration stopped by the per-caller record budget  [300 of 300 per hour used]

[12] Time window: fraud analyst on a Sunday at 03:00 UTC
  fraud-1 investigation      -> DENY  rule=R3-fraud-weekday:time-window  (outside the rule's hours or days)
  PASS  off-hours request blocked

[13] Someone edits policy.json on disk to raise a limit
  any request                -> DENY  rule=SYS-policy-integrity  (policy file does not match the pinned hash (edited on disk?))
  PASS  edited policy fails closed
  decisions in KHIPU: 16 for 16 requests sent
  PASS  every decision, allow or deny, is in the ledger

[14] Seal: keys wiped from memory
  PASS  keyring refuses use after seal  [Sealed]

[15] Insider with one custodian share (plus the sealed keyring file)
  1 share  -> QuorumError: 1 of 3 custody shares presented; quorum not met
  PASS  one share cannot unseal
  2 shares -> QuorumError: 2 of 3 custody shares presented; quorum not met
  PASS  two shares cannot unseal
  2 shares, interpolated by hand, bypassing the quorum check -> KeyringError: reconstructed root key does not open the sealed keyring
  PASS  interpolating below threshold gives a useless key

[16] Forged and misplaced shares are caught and named
  one bit flipped in custodian-4's share -> custodian-4 (x=4): does not match its commitment (corrupted or forged)
  PASS  forged share detected and named
  recovery share offered for a normal unseal -> recovery-1 (x=1): is a recovery share; this unseal needs custody shares
  PASS  wrong-set share named

[17] Break-glass: recovery quorum is higher and always logged
  3 recovery shares -> QuorumError: 3 of 4 recovery shares presented; quorum not met
  PASS  break-glass needs 4, not 3
  4 recovery shares + reason -> unsealed in 39.57 ms, mode=breakglass
  ledger seq=483 op=breakglass custodians=['recovery-1', 'recovery-2', 'recovery-3', 'recovery-4'] reason='custodians unreachable (demo)'
  PASS  break-glass written to KHIPU before the keys are handed out
  the insider's 5 failed unseal attempts were signed into KHIPU by this unseal
  PASS  failed unseal attempts are logged at the next successful unseal  [5]
  61 s later -> Sealed: the session window expired; unseal again with a quorum of shares
  PASS  break-glass session expires on its own

[18] Ledger rewrite by the insider: has keyring.sealed, custody.json, one share, write access
  (a) flip the rate-limit deny to allow, recompute every hash: verify ok=False
      - Merkle root does not match the signed tree head
      - chain head does not match the signed tree head
  PASS  rehashed ledger fails: no quorum, no signing key
  (b) mint a new signing key, swap it into custody.json and the genesis entry, re-sign:
      verify against the swapped local manifest: ok=True (the file agrees with itself)
      verify against the auditor's pinned fingerprint: ok=False
      - ledger key bad00c135d76687194cfc6e878d2965b is not the pinned key 997e3bd73d923e82925475841dd34c6b
  PASS  key swap caught by the pinned fingerprint
      auditor's earlier tree head (size=484) consistent with forged log: False
  PASS  key swap caught by the auditor's earlier tree head

[19] The real ledger, checked by an auditor with only the public key and the pinned fingerprint
  verify: OK  entries=484  root=fe1dff617d7e84e7...  (10.03 ms)
  PASS  real ledger verifies with the public key alone
  decisions by rule: D1-no-marketing=1, DEFAULT-deny=1, R1-support-refund=1, R2-settlement-batch=4, R2-settlement-batch:rate=1, R2-settlement-batch:two-person=2, R3-fraud-weekday:time-window=1, SYS-auth=1, SYS-policy-integrity=1, SYS-replay=1, SYS-stale=1, SYS-tenant=1

Part B result: 29/29 checks passed

Overall: every attack in parts A and B was stopped or detected
```

The step I care about most is 18. The insider has the sealed keyring file, the manifest, one custodian share and write access to the ledger. One share cannot unseal (step 15), so they cannot sign. If they mint their own signing key and rewrite the ledger from genesis, the file agrees with itself, and only two things catch it: the fingerprint the auditor pinned, and a tree head the auditor copied earlier. That is why I print the fingerprint at init and tell the operator to record it somewhere the host cannot edit.

## Tests (actual run)

`python -m unittest discover -s tests -t .` on Python 3.13.2: `Ran 89 tests ... OK`. CI runs the same on 3.10 and 3.12. All 37 Phase 1 tests still pass, with setup changes I want to be upfront about: the shared test helper now initializes custody and unseals with three shares, one core test skips the new genesis entry when it lists ledger operations, and the three CLI tests now run `init`, pass shares, and detokenize through the gate with a registered caller.

| Area | Tests | What is checked |
|---|---|---|
| Phase 1 (vectors, round trip, AAD, key versions, tamper, Merkle) | 34 | As before: NIST FF1 and AES-GCM vectors, 100/100 vault bit flips, 100/100 ledger mutations, proofs for trees of 1 to 33 leaves. |
| Shamir | 11 | FIPS-197 field products, all inverses, commutativity over all 65,536 pairs, every t-subset reconstructs for 5 (t, n) pairs, t-1 shares give a different value, exhaustive perfect-secrecy checks for t=2 and t=3, input validation. |
| HUFU custody | 22 | No key in the clear in any file; all 10 3-of-5 subsets open the same keyring; 0, 1 and 2 shares refused; 2 shares interpolated by hand do not open the keyring; flipped, relabelled, made-up, duplicate, unreadable and foreign-set shares each named; forged share plus forged commitment caught by the key check value; failed attempts signed in at the next unseal; seal zeroes the key buffers; break-glass needs 4 recovery shares, a reason, refuses custody shares, is logged and expires; verifier needs only the public key; head edit breaks the signature; ledger rewrite with the keyring file and one share fails; key swap caught by genesis check and by the pin; keyring rollback detected. |
| KAUTILYA policy | 17 | Allow path links the detokenize to its decision; unknown caller, wrong key and fields edited after signing; replay, including after a gate restart; stale and future timestamps; malformed requests; wrong-tenant caller; default deny and explicit deny; max records; two-person rule (none, self, wrong role, wrong tenant, forged, moved approval, valid); split exfiltration hits the record budget, survives a restart, resets after the window; request rate per caller; time windows; edited or missing policy fails closed; every decision logged; no pinned policy means deny; the sample policy parses and ten malformed ones are rejected. |
| Policy fuzz | 1 | 10,000 random requests (random callers, wrong keys, tenants, purposes, sizes up to 150, clock skew, approvals, 3% replays, times across a week). Every allow is checked against an independent oracle written from the policy text. Result: 0 unauthorized allows. To check the fuzz itself, I planted four bypasses one at a time (skip the tenant check, the two-person check, the freshness check, the signature check) and it failed on each. |
| CLI | 4 | Init, caller-add, policy-load, tokenize, detokenize through the gate, verify with only the public key and a pin, wrong tenant exits 3, too few shares exits 2, unseal session over stdin, FF1 small domain, demo exits 0 with no FAIL line. |

## Latency (measured on this machine)

Hardware: Intel Core i5-9300H laptop, 8 GB RAM, SSD, Windows 11, Python 3.13.2.
`python -m bulla bench -n 1000`: 1,000 test PANs per operation, single thread. Unseal is timed over 50 runs. The policy lines time 1,000 signed single-record requests each.

Ledger fsync on (default):

```
  unseal 3-of-5        n=50    p50=  1.219 ms  p95=  1.334 ms  p99= 23.474 ms  mean=  1.676 ms   (check shares, interpolate, open keyring)
  unseal + open        n=50    p50= 16.096 ms  p95= 17.420 ms  p99= 17.835 ms  mean= 16.256 ms   (plus open vault and ledger, log the unseal)
  tokenize vault       n=1000  p50=  6.375 ms  p95=  7.644 ms  p99= 16.623 ms  mean=  6.211 ms
  detokenize vault     n=1000  p50=  3.376 ms  p95=  3.971 ms  p99= 19.322 ms  mean=  3.876 ms
  tokenize ff1         n=1000  p50=  3.405 ms  p95=  4.056 ms  p99=  5.819 ms  mean=  3.182 ms
  detokenize ff1       n=1000  p50=  3.450 ms  p95=  3.942 ms  p99=  5.763 ms  mean=  3.538 ms
  throughput (all ops, single thread, incl. ledger append): 238 ops/s
  ledger verify       entries=4052  ok=True  89.0 ms
  inclusion proof     tree=4052  hashes=12  bytes=384  verify=15.5 us
  consistency proof   2026->4052  hashes=12  bytes=384  verify=28.2 us  ok=True
  KEK rotation        re-wrapped 1000 DEKs to v2 in 22.9 ms
  policy decide        n=1000  p50=  0.053 ms  p95=  0.072 ms  p99=  0.127 ms  mean=  0.055 ms   (auth, replay, rules, rate; no ledger write)
  policy decision      n=1000  p50=  3.341 ms  p95=  3.658 ms  p99= 19.337 ms  mean=  3.812 ms   (same, plus the KHIPU append)
  policy decisions allowed: 2000/2000
```

Ledger fsync off (`--no-fsync`; SQLite commits keep their default durability):

```
  unseal 3-of-5        n=50    p50=  1.203 ms  p95=  1.339 ms  p99= 23.911 ms  mean=  1.669 ms   (check shares, interpolate, open keyring)
  unseal + open        n=50    p50= 14.923 ms  p95= 16.068 ms  p99= 16.894 ms  mean= 15.018 ms   (plus open vault and ledger, log the unseal)
  tokenize vault       n=1000  p50=  3.820 ms  p95=  4.137 ms  p99=  6.559 ms  mean=  3.979 ms
  detokenize vault     n=1000  p50=  0.177 ms  p95=  0.189 ms  p99=  0.235 ms  mean=  0.179 ms
  tokenize ff1         n=1000  p50=  0.410 ms  p95=  0.487 ms  p99=  0.703 ms  mean=  0.420 ms
  detokenize ff1       n=1000  p50=  0.309 ms  p95=  0.402 ms  p99=  0.683 ms  mean=  0.403 ms
  throughput (all ops, single thread, incl. ledger append): 803 ops/s
  ledger verify       entries=4052  ok=True  87.8 ms
  inclusion proof     tree=4052  hashes=12  bytes=384  verify=14.5 us
  consistency proof   2026->4052  hashes=12  bytes=384  verify=27.7 us  ok=True
  KEK rotation        re-wrapped 1000 DEKs to v2 in 96.3 ms
  policy decide        n=1000  p50=  0.053 ms  p95=  0.072 ms  p99=  0.106 ms  mean=  0.054 ms   (auth, replay, rules, rate; no ledger write)
  policy decision      n=1000  p50=  0.249 ms  p95=  0.278 ms  p99=  0.382 ms  mean=  0.255 ms   (same, plus the KHIPU append)
  policy decisions allowed: 2000/2000
```

How I read these numbers:

- **Unseal costs about 1.2 ms** at p50: read three shares, check commitments, interpolate 32 bytes, check the key check value, unwrap the KDK and decrypt the keyring. The p99 of about 23 ms is the first run in each batch (cold file cache and first use of the AES and Ed25519 code paths). Opening the vault and ledger and signing the unseal entry brings it to about 15 ms, and a profile shows most of that is Windows file opens, not crypto. Break-glass in the demo took about 40 ms because it also signed five queued failed attempts into the ledger, each with an fsync.
- **The policy decision itself is about 0.05 ms** p50 (signature check, replay cache, rule match, rate window). With the ledger write it is 0.25 ms p50 and 0.38 ms p99 without fsync, and 3.3 ms p50 with fsync. The fsync p99 of 19 ms is disk noise, the same tail the Phase 1 numbers showed.
- **Signing tree heads with Ed25519 added very little.** Vault detokenize without fsync moved from 0.156 ms (Phase 1) to 0.177 ms p50. Ed25519 signing is about 50 us per append in a profile.
- **Against the design targets** (p99 under 5 ms tokenize and under 10 ms detokenize, 2,000 ops/s per core): durable logging still misses them on this laptop, as in Phase 1. Group commit is still the fix, and it still belongs with the service layer. I would rather publish the miss than tune the benchmark.
- **Numbers vary by disk.** Run `python -m bulla bench` on your own machine.

## CLI

```
python -m bulla init                                   # 3-of-5 custody, 4-of-5 recovery; prints share paths and key fingerprint
python -m bulla status                                 # no shares needed
python -m bulla verify [--pin FP] [--receipt JSON]     # no shares needed; exit 1 on any problem

S="--share .bulla/custodians/custodian-1.share --share .bulla/custodians/custodian-3.share --share .bulla/custodians/custodian-5.share"
python -m bulla $S caller-add support-1 --role support --tenant acme    # writes .bulla/callers/support-1.key
python -m bulla $S policy-load examples/policy.json
python -m bulla $S tokenize 4111111111111111 --tenant acme --class pan
python -m bulla $S detokenize tok_... --tenant acme --caller support-1 --purpose refund
python -m bulla $S detokenize tok_a tok_b ... --tenant acme --caller settle-1 --purpose settlement \
    --approver-key .bulla/callers/risk-1.key                             # two-person rule
python -m bulla $S rotate
python -m bulla $S retire 1                            # only if no record uses v1
python -m bulla $S unseal                              # session: commands on stdin until "seal"
python -m bulla --breakglass --reason "..." --share <4 recovery shares> unseal
python -m bulla demo
python -m bulla bench -n 1000 [--no-fsync]
```

`BULLA_SHARES` (paths joined with the OS path separator) works instead of repeated `--share`. Detokenize exits 0 on allow, 3 on deny. State goes to `./.bulla/`, or to `$BULLA_HOME` or `--home` if set.

## What Phase 2 does not protect against

I would rather list these than have a reviewer find them:

- **One machine deals all the shares.** `init` generates both root keys and writes all ten share files into one directory. In a real ceremony each custodian takes their file and the local copies are destroyed, and the dealing machine is trusted for that moment. Share files are not encrypted to each custodian (Vault does this with PGP keys).
- **An unsealed process holds every key.** Anyone with control of the running host while it is unsealed can detokenize and sign tree heads. Sealing limits the window; it does not remove the risk. The design doc puts the KEK in SoftHSM2 and signs checkpoints with FROST so the signing key is never whole. I deferred both: SoftHSM2 is awkward to install offline on Windows, and FROST in Python means a Rust binding. The keyring interface is narrow so either can drop in.
- **The pinned fingerprint is only as good as where it is kept.** Without `--pin`, a host-level attacker who rewrites the ledger from genesis with a new key passes local `verify`. Demo step 18 shows this on purpose. Independent witnesses (Phase 6) are the real fix.
- **A rollback of all state together is not caught locally.** Restoring an older keyring alone is caught. Restoring an older keyring, ledger and vault as one set is caught only by someone holding a later receipt or tree head.
- **The failed-attempt queue is an unsigned file.** Someone with disk access can delete it before the next unseal.
- **Break-glass expiry is a software control.** It is checked on each key use. Code running inside the process can copy keys before the window closes.
- **The gate holds every caller's HMAC key.** Compromise of the unsealed gate allows caller impersonation. Ed25519 client keys would remove that.
- **`Bulla.detokenize` is an in-process library call and does not go through KAUTILYA.** The CLI only reaches detokenize through the gate. A service layer would expose only the gate.
- **Time trusts the local clock.** Freshness, time windows, rate windows and break-glass expiry all use it.
- **Purpose is caller-asserted.** It is signed and logged, not verified.
- **No masking yet.** An allowed request returns full values. Partial reveal (last four digits) belongs in the policy as a rule property.
- **Single process, no concurrency control.** Two processes writing the same ledger would fork it.
- **The GF(2^8) table lookups are not constant time,** and Python cannot reliably wipe key material from memory. Both were true in Phase 1 too.
- **The tree head is not fsync'd.** It is derived from the durable log and rebuilt after a crash, as before.

## Roadmap

From the design doc, with what Phase 2 covered:

1. Split: Shamir t-of-n root key and quorum unseal (done); SoftHSM2 and FROST signing (deferred, see above).
2. Judge: policy engine with quotas, two-person rule, time windows and break-glass (done); masking and quorum-signed policy changes (next).
3. Watch: canary tokens and anomaly detection on the decision stream KHIPU now records.
4. Heal: risk-triggered rotation with bounded autonomy.
5. Witness: co-signed tree heads, split-view detection, hybrid PQC signatures.
6. Mint: asset-token module with threshold approval.
7. Forty Ways: an attack scenario harness and scorecard.

## Layout

```
bulla/
  core.py         token core: init/open/seal, vault and FF1 modes, commitments, ledger calls
  shamir.py       Shamir secret sharing over GF(2^8)
  hufu.py         custody: share sets, commitments, quorum unseal, break-glass
  keyring.py      the unsealed keyring: KEKs, keys, callers, sealed file format, wipe
  kautilya.py     policy parsing, signed requests, the gate
  vault.py        AES-256-GCM envelope records in SQLite, AAD binding, re-wrap
  ff1.py          NIST SP 800-38G FF1 (no FF3/FF3-1)
  khipu.py        hash-chained ledger, Ed25519-signed tree head, verify, receipts
  merkle.py       RFC 6962 hashing, inclusion and consistency proofs
  demo.py         demo part A (Phase 1 tamper demo)
  demo_phase2.py  demo part B (custody and policy attacks)
  bench.py        latency measurement
  cli.py          argument parsing and the unseal session
examples/policy.json
tests/            89 unittest tests
docs/WALKTHROUGH.md
```

All sample data is public test data: card-network test PANs (4111111111111111, 5555555555554444, 378282246310005) and example.com addresses. No keys, shares or API keys are committed. `.bulla/`, share files, caller key files and the sealed keyring are git-ignored.

MIT licensed.

## License

Apache License 2.0. See [LICENSE](LICENSE). I moved from MIT to Apache-2.0 before taking outside contributions: it adds an explicit patent grant, which matters to the companies that would run this.
