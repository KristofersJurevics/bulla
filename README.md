# BULLA

Offline tokenization with a sealed vault and a tamper-evident ledger.
Phase 1 of a larger build. Python 3.10+, stdlib plus `cryptography`, no network, no services.

```
python -m pip install -r requirements.txt
python -m bulla demo          # tokenize, then tamper with the vault and the ledger
python -m unittest -v         # 37 tests
```

## Why I built it this way

Most large tokenization and custody losses I studied did not come from someone breaking AES. They came from the path around the keys: a valid identity calling detokenize when it should not, a record or log edited by someone with database access, a signing flow nobody could audit afterwards. So Phase 1 is about two things you can test today:

1. A stored value cannot be changed, moved or re-homed without the change being detected on the next read.
2. Every tokenize and detokenize leaves an entry in a log that cannot be quietly rewritten, including the failed attempts.

Access policy, split custody, anomaly detection and witnesses come in later phases (see the roadmap at the end). I kept them out on purpose so this layer is small enough to read in one sitting.

## The names

**Bulla** (plural bullae): hollow clay envelopes used in Mesopotamia around 3500 to 3200 BCE. Small clay tokens recording a transaction were sealed inside, and the outside was often impressed with the tokens and a seal. To check the contents you had to break the envelope. That is literally where the word "token" in this sense comes from, and it maps cleanly onto an AEAD envelope: the GCM tag is the unbroken clay, and the keyed commitment written to the ledger is the impression on the outside. Two honest caveats: the idea that these impressions led to writing is a leading hypothesis (Schmandt-Besserat), not settled fact, and the anti-tampering purpose is an inference from how they were made.

**Khipu**: knotted cords the Inca state used for accounting. Researchers (Urton, among others) have described redundant accounts and summed totals on higher-level cords that supervisors could cross-check. The ledger here does the software version of that: each entry is a leaf, the Merkle tree rolls leaves up into parent hashes, and a separate hash chain gives a second, independent account of the same history.

## What is in Phase 1

### Token core (`bulla/core.py`)

- **Random vault tokens by default.** `tok_` plus 160 random bits, base32. The token has no mathematical relationship to the value, so stealing tokens gets you nothing without the vault and the keys. Two tokenizations of the same PAN give two different tokens.
- **FF1 only when the format is required** (`--mode ff1`). Some downstream systems insist on a 16-digit field. FF1 gives a same-length digit string, keyed per tenant (HKDF from the active KEK) with the tenant as the tweak. I implemented FF1 from NIST SP 800-38G (`bulla/ff1.py`) and test it against all nine NIST FF1 sample vectors. It uses integer arithmetic only for the byte-length calculation, because the Rev 1 draft disallows floating point there. Domains below 10^6 are refused.
- **No FF3 or FF3-1.** FF3 was broken, attacks on the tweak schedule hit FF3-1 too, and the Rev 1 draft drops it. There is a test that fails if a module with `ff3` in its name ever appears.

Tradeoffs I accepted with FF1:
- A format-preserving token has nowhere to carry metadata, so the key version travels out of band (`--key-version`). Vault tokens carry theirs in the record.
- FF1 is deterministic, so equal values give equal tokens within a tenant. That is useful for joins, and it is also a leak.
- If the key leaks, every FF1 token reverses. That is why it is not the default.
- Detokenize refuses FF1 strings the ledger never saw issued. Without that check the endpoint is a free decryption oracle for any 16-digit string.
- If the output does not match the commitment logged at tokenize time (for example, wrong key version), the call fails instead of returning garbage.

### Sealed vault (`bulla/vault.py`)

SQLite table, one envelope per record:

```
DEK        = 32 fresh random bytes per record
ciphertext = AES-256-GCM(DEK,    nonce,  value, AAD = token | tenant | alg)
wrapped    = AES-256-GCM(KEK[v], wnonce, DEK,   AAD = token | tenant | v)
```

AAD fields are length-prefixed, so `("tok_ab","c")` and `("tok_a","bc")` cannot collide. Here is what that buys, and each item is a test:

- Flip any bit in the nonce, ciphertext, wrap nonce or wrapped DEK: authentication fails.
- Copy a ciphertext or wrapped DEK from another row: fails, because the token id is in both AADs.
- Edit the `tenant` column to re-home a record: fails, because the caller's tenant goes into the AAD, not the stored column.
- Edit the `kek_version` column: fails, because the version is in the wrap AAD.

I put the key version in the wrap AAD and left it out of the data AAD on purpose. That way rotating the KEK only re-wraps 32-byte DEKs and never decrypts or re-encrypts a stored value. The rotation test checks that every ciphertext is byte-for-byte unchanged afterwards. A version can only be retired once no record is wrapped under it.

Keys live in `.bulla/keyring.json`, separate from the vault and ledger, and git-ignored. That file is the weakest part of Phase 1, and I say more about it below.

### KHIPU ledger (`bulla/khipu.py`, `bulla/merkle.py`)

An append-only JSON-lines file. Each tokenize, detokenize (successful or not), rotate and retire writes an entry with:
- the tenant, token, algorithm and key version
- the outcome
- a keyed HMAC commitment to the value. It is keyed because a plain SHA-256 of a PAN is brute-forceable from the size of the PAN space.

Plaintext values never go in the ledger, and a test checks that.

Two structures cover the same entries:
- a hash chain: `chain[i] = SHA-256(chain[i-1] || leaf[i])`
- an RFC 6962 Merkle tree, with `0x00` leaf and `0x01` node prefixes, inclusion proofs and consistency proofs (RFC 9162 verification)

The current tree head (size, root, chain head) is MAC'd with a ledger key and stored next to the log. `verify` recomputes everything and checks:
- each leaf matches its entry body
- the chain links are intact
- the root and chain head match the MAC'd head
- the head size matches the entry count, which catches truncation
- every successful detokenize carries the same commitment as the tokenize it answers

That last check turns "someone rewrote a failure as a success" into a hard failure. A receipt `(seq, leaf, size, root)` comes back from every call and can be checked later with `verify --receipt`. It is the client's half of the record.

## Demo output (actual run, this machine)

`python -m bulla demo`, run on 2026-12-07:

```
BULLA demo  (home: a temporary directory)

[1] Seal: tokenize sample data (public test PANs, example.com address)
  vault  4111111111111111       -> tok_apncu3yskuyzkrzcyddshsdsxzizxt77   seq=0  (13.30 ms)
  vault  5555555555554444       -> tok_malo2ujpss4t3c6umv5ojgao4hnu5fi4   seq=1  (6.50 ms)
  vault  378282246310005        -> tok_qqvx7k3b5xeuuribkftn65yehwtpo4fp   seq=2  (6.87 ms)
  vault  test.user@example.com  -> tok_d44bfr5vqxf22bthwo2lkrgx6ak66x24   seq=3  (6.27 ms)
  ff1    4111111111111111       -> 7649991246575712   seq=4  (3.79 ms)

[2] Open: detokenize every token and compare
  tok_apncu3yskuyzkrzcydds -> 4111111111111111       match=True  (2.98 ms)
  tok_malo2ujpss4t3c6umv5o -> 5555555555554444       match=True  (3.10 ms)
  tok_qqvx7k3b5xeuuribkftn -> 378282246310005        match=True  (3.19 ms)
  tok_d44bfr5vqxf22bthwo2l -> test.user@example.com  match=True  (3.18 ms)
  7649991246575712         -> 4111111111111111       match=True  (3.98 ms)
  verify: OK  entries=10  root=f0c97d08af420714...  (19.50 ms)

[3] Key versions: rotate the KEK (re-wrap DEKs only)
  active KEK is now v2; re-wrapped 4 records (8.53 ms)
  detokenize after rotation: 4111111111111111 match=True
  records by KEK version: {2: 4}

[4] Tamper with the vault: flip one bit in a sealed ciphertext
  detected: VaultIntegrityError: ciphertext failed authentication for tok_malo2ujpss4t3c6umv5ojgao4hnu5fi4
  and re-home a record to another tenant by editing the tenant column
  detected: VaultIntegrityError: wrapped DEK failed authentication for tok_qqvx7k3b5xeuuribkftn65yehwtpo4fp
  both failed attempts were written to the ledger:
    seq=12 op=detokenize outcome=VaultIntegrityError
    seq=13 op=detokenize outcome=VaultIntegrityError
  verify: OK  entries=14  root=76ff70ed5d1ab150...  (9.90 ms)
  an auditor copies the tree head: size=14 root=76ff70ed5d1ab150...

[5] Tamper with the ledger: rewrite a failure as a success
  verify: FAIL  entries=14  root=f601a65a62b56249...  (0.83 ms)
    - seq 12: entry body does not match its leaf hash
    - seq 12: chain hash mismatch
    - seq 12: detokenize marked ok but its commitment is missing or differs from the tokenize commitment
    - seq 13: prev link broken

[6] Same edit, and the attacker recomputes every leaf and chain hash
  verify: FAIL  entries=14  root=a1a346265b2f1473...  (0.92 ms)
    - seq 12: detokenize marked ok but its commitment is missing or differs from the tokenize commitment
    - Merkle root does not match the MAC'd tree head
    - chain head does not match the MAC'd tree head
  auditor's copied tree head (size=14) consistent with the forged log: False

Result: all tampering detected
```

Step 6 is the one I care about. An attacker who knows the algorithm and recomputes every hash gets a file that agrees with itself. It still fails in three independent ways:
- the commitment check
- the MAC'd head
- the auditor's earlier copy of the tree head, which no longer has a valid consistency proof

## Tests (actual run)

`python -m unittest -v` on Python 3.13.2: `Ran 37 tests ... OK`. What they cover:

| Area | What is checked |
|---|---|
| Known answers | All 9 NIST FF1 samples, both directions. AES-256-GCM spec test cases 13 to 16 through `cryptography`. The integer FF1 byte length matches the float formula for 5 radixes and v = 1 to 59. |
| Round trip | Vault mode on 7 values (test PANs, empty string, Unicode, 4 KB). FF1 on 5 values, with length and digits preserved. Persistence across reopen. |
| AAD binding | Re-homed tenant, swapped ciphertext and nonce, swapped wrapped DEK, renamed token id, every AAD field changed one at a time, length-prefix collision. |
| Key versions | Rotate re-wraps 25 records with ciphertext unchanged. New records use the active version. An edited version column fails. Retire is blocked while a version is in use. A retired version gives `UnknownKeyVersion`. An FF1 token needs its own version. |
| Tamper, vault | **100/100** random single-bit flips across nonce, ciphertext, wrap nonce and wrapped DEK, over records wrapped under v1 and v2, all detected. The failures are logged and the ledger still verifies. |
| Tamper, ledger | **100/100** random mutations, all detected: edit, edit plus full rehash, delete, delete plus rehash, swap, duplicate, truncate, truncate plus rehash, insert a forged entry plus rehash. |
| Merkle | Inclusion proofs for every index in trees of 1 to 33 leaves. Consistency proofs for every (old, new) pair up to 33. Rejection cases for both. The incremental frontier matches the recursive root. |
| CLI | Tokenize, detokenize and verify with a receipt. Wrong tenant exits 2. FF1 small domain refused. The demo exits 0. |

The tamper tests use a fixed seed (1177) so a failure can be reproduced. Before committing, I also reran them with seeds 1 to 20: 4,000 trials, 0 missed.

## Latency (measured on this machine)

Hardware: Intel Core i5-9300H laptop, 8 GB RAM, SSD, Windows 11, Python 3.13.2.
Each run is `python -m bulla bench -n 1000`: 1,000 test PANs per operation, every operation including its ledger append, single thread.

Ledger fsync on (default):

```
  tokenize vault       n=1000  p50=  6.479 ms  p95=  8.946 ms  p99= 17.227 ms  mean=  7.088 ms
  detokenize vault     n=1000  p50=  3.444 ms  p95=  5.439 ms  p99= 10.118 ms  mean=  4.059 ms
  tokenize ff1         n=1000  p50=  3.484 ms  p95=  4.994 ms  p99=  6.530 ms  mean=  3.898 ms
  detokenize ff1       n=1000  p50=  3.488 ms  p95=  4.450 ms  p99=  7.141 ms  mean=  3.695 ms
  throughput (all ops, single thread, incl. ledger append): 213 ops/s
  ledger verify       entries=4000  ok=True  98.5 ms
  inclusion proof     tree=4000  hashes=12  bytes=384  verify=15.5 us
  consistency proof   2000->4000  hashes=9  bytes=288  verify=39.2 us  ok=True
  KEK rotation        re-wrapped 1000 DEKs to v2 in 24.4 ms
```

Ledger fsync off (`--no-fsync`; SQLite commits keep their default durability):

```
  tokenize vault       n=1000  p50=  3.373 ms  p95=  5.870 ms  p99= 20.255 ms  mean=  4.266 ms
  detokenize vault     n=1000  p50=  0.156 ms  p95=  0.265 ms  p99=  0.329 ms  mean=  0.170 ms
  tokenize ff1         n=1000  p50=  0.359 ms  p95=  0.712 ms  p99=  1.037 ms  mean=  0.413 ms
  detokenize ff1       n=1000  p50=  0.299 ms  p95=  0.432 ms  p99=  0.609 ms  mean=  0.404 ms
  throughput (all ops, single thread, incl. ledger append): 761 ops/s
  ledger verify       entries=4000  ok=True  104.7 ms
  inclusion proof     tree=4000  hashes=12  bytes=384  verify=17.7 us
  consistency proof   2000->4000  hashes=9  bytes=288  verify=27.5 us  ok=True
  KEK rotation        re-wrapped 1000 DEKs to v2 in 22.6 ms
```

How I read these numbers:
- **The crypto is not the cost.** Unsealing one record (unwrap plus decrypt) measured about 38 us in a profile. Almost all the remaining time goes to the disk: the SQLite commit on tokenize and the ledger fsync on every event.
- **An earlier version was slower.** It opened and atomically replaced files on each event, and on Windows the file opens and renames alone cost about 1.5 ms per event. Keeping the handles open fixed most of that.
- **Against the design targets:** the plan targets p99 under 5 ms for tokenize and under 10 ms for detokenize, and at least 2,000 ops/s per core. With durable logging, this build misses all three on this laptop. With the ledger fsync off, detokenize meets its target and tokenize does not, because the SQLite commit is still in the path.
- **The fix is group commit**, batching fsyncs across concurrent requests, and it belongs with the service layer in a later phase. I would rather publish the miss than tune the benchmark.
- **Numbers vary by disk.** Run `python -m bulla bench` on your own machine.

## CLI

```
python -m bulla tokenize 4111111111111111 --tenant acme            # {"token": "tok_...", "receipt": {...}}
python -m bulla tokenize 4111111111111111 --tenant acme --mode ff1
python -m bulla detokenize tok_... --tenant acme
python -m bulla verify [--receipt '<receipt json>']                 # exit 1 on any problem
python -m bulla rotate                                              # new KEK version, re-wrap DEKs
python -m bulla retire 1                                            # only if no record uses v1
python -m bulla demo
python -m bulla bench -n 1000 [--no-fsync]
```

State goes to `./.bulla/`, or to `$BULLA_HOME` or `--home` if set.

## What Phase 1 does not protect against

I would rather list these than have a reviewer find them:

- **Anyone holding `keyring.json` can do anything.** That includes rewriting the ledger and re-MACing the head. Phase 2 replaces the file with a Shamir-split root KEK unsealed into SoftHSM2.
- **A rollback to an older, valid log plus head pair is not caught by `verify` alone.** It is caught by anyone holding a later receipt or a copied tree head. That is what the demo shows, and why Phase 6 adds independent witnesses.
- **No authorization.** Anyone who can run the CLI with the keyring can detokenize. The policy engine (purpose binding, quotas, quorum) is Phase 3.
- **The tree head is not fsync'd.** It is derived from the durable log. After a crash it can be stale, `verify` flags that, and it is rebuilt from the log.
- **Single process, no concurrency control.**
- **Python cannot reliably wipe key material from memory.**

## Roadmap

From the design doc, unchanged:

1. Split: Shamir t-of-n root KEK, SoftHSM2, quorum unseal.
2. Judge: policy engine (purpose, masking, quotas, break-glass).
3. Watch: canary tokens and anomaly detection on detokenize.
4. Heal: risk-triggered rotation with bounded autonomy.
5. Witness: co-signed tree heads, split-view detection, hybrid PQC signatures.
6. Mint: asset-token module with threshold approval.
7. Forty Ways: an attack scenario harness and scorecard.

## Layout

```
bulla/
  core.py      token core: vault and FF1 modes, commitments, ledger calls
  vault.py     AES-256-GCM envelope records in SQLite, AAD binding, re-wrap
  ff1.py       NIST SP 800-38G FF1 (no FF3/FF3-1)
  keyring.py   versioned KEKs, HKDF FF1 keys, ledger MAC and commitment keys
  khipu.py     hash-chained ledger, MAC'd tree head, verify, receipts
  merkle.py    RFC 6962 hashing, inclusion and consistency proofs
  demo.py      the tamper demo above
  bench.py     latency measurement
  cli.py       argument parsing
tests/         37 unittest tests
docs/WALKTHROUGH.md
```

All sample data is public test data: card-network test PANs (4111111111111111, 5555555555554444, 378282246310005) and an example.com address. No keys are committed. `.bulla/` and key files are git-ignored.

MIT licensed.
