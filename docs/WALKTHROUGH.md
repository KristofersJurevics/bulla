# Walkthrough

A guided tour for someone reading the code for the first time, or preparing to talk about it.

## File tour, in reading order

0. **`bulla/shamir.py`** (about 100 lines, no dependencies). GF(2^8) tables, `split` (one random polynomial per secret byte) and `combine` (Lagrange at x = 0). Read the module docstring for what it does not do: integrity.
1. **`bulla/merkle.py`** (about 140 lines). Start here, because it has no dependencies.
   - `leaf_hash` and `node_hash` use the RFC 6962 domain-separation prefixes.
   - `Frontier` keeps one hash per perfect subtree, so appending to the log never rescans it.
   - `inclusion_proof` and `consistency_proof` are the recursive RFC 6962 definitions.
   - The two `verify_*` functions are the iterative RFC 9162 algorithms.
2. **`bulla/ff1.py`**. FF1 from SP 800-38G:
   - `_setup` builds P and computes `b` without floats.
   - `_round_y` is the Feistel round function (CBC-MAC PRF, then extend with ECB to `d` bytes).
   - `encrypt_digits` and `decrypt_digits` are the ten rounds.
   - The domain floor check is in `_check`.
3. **`bulla/keyring.py`**: the unsealed keyring, in memory only.
   - `open_sealed` is the whole unseal path after interpolation: unwrap the KDK, decrypt the body.
   - versioned KEKs, `rotate` and `retire`, the HKDF-derived FF1 key per tenant and version
   - the commitment key, the Ed25519 ledger key (`sign_head`), caller API keys, the pinned policy hash
   - `wipe` and `_live`: seal, and the break-glass expiry check on every key use
4. **`bulla/vault.py`**:
   - `data_aad` and `wrap_aad` are the security core of the vault. Read them first.
   - `seal` and `open_record` are the envelope.
   - `rewrap` is key rotation.
5. **`bulla/khipu.py`**:
   - `append` writes one entry and updates the head.
   - `verify` is the auditor.
   - `check_receipt` is the client's half of the record.
6. **`bulla/hufu.py`**:
   - `init` deals two share sets (custody 3-of-5, recovery 4-of-5) and writes the public manifest.
   - `check_shares` is where a bad share gets its name. Read the order of the checks.
   - `unseal` interpolates into a bytearray, checks the key check value, opens the keyring and zeroes the root.
7. **`bulla/core.py`**: glue.
   - `Bulla.init`, `Bulla.open` and `seal` are the custody lifecycle. `open` signs queued failed attempts into the ledger and writes the break-glass entry before returning.
   - `detokenize` logs failures before re-raising them, and refuses FF1 tokens it never issued.
8. **`bulla/kautilya.py`**:
   - `parse_policy` rejects anything it does not understand.
   - `make_request` and `approve` are the client side.
   - `Gate.decide` is the whole policy: read it top to bottom, the order of the checks is the semantics.
   - `Gate._seed_state` rebuilds replay and rate state from the ledger.
9. **`bulla/demo.py`** and **`bulla/demo_phase2.py`**: the scripted attacks. `forge_rehash` is what an attacker without keys can do; step 18 is what an attacker with their own key can do.
10. **`tests/test_tamper.py`**, **`tests/test_hufu.py`**, **`tests/test_kautilya.py`**: the 100/100 trials, the custody attacks, and the 10,000-request policy fuzz with its oracle.

## Likely interview questions

### Phase 1

**1. Why random tokens by default and not FPE everywhere?**
A random token has no relationship to the value, so the only way back is through the vault, and the vault is where you put controls and logging. With FPE, the token is the ciphertext:
- a single key leak reverses every token ever issued, including copies sitting in downstream systems
- small domains are attackable
- the output is deterministic

I use FF1 only where a legacy field forces the format. Even then I log a commitment, and I refuse to decrypt strings I never issued, so detokenize is not a decryption oracle.

**2. What does the AAD actually stop, given the attacker cannot forge GCM tags anyway?**
Without AAD, each ciphertext is valid on its own, so an attacker with write access to the table can rearrange valid pieces. Some examples:
- copy record A's ciphertext into record B's row, so a request for B returns A's value
- move a record into another tenant
- downgrade the key-version column

Binding token id, tenant, algorithm and key version into the AAD makes every one of those an authentication failure. The tenant used in the AAD is the caller's tenant, not the stored column, so editing the column does not help.

**3. Why is the key version in the wrap AAD but not the data AAD?**
So that rotation is a re-wrap. If the data AAD included the KEK version, rotating would mean decrypting and re-encrypting every value, which puts plaintext in memory across the whole dataset and turns a 24 ms job into a full data migration. The version is still authenticated, through the wrapped DEK. The test checks that ciphertexts are byte-identical after rotation.

**4. If an attacker can edit the ledger file, why can't they just recompute all the hashes?**
They can, and the demo does exactly that in step 6. What they cannot do without the signing key is:
- produce a signed tree head that matches the new root
- make detokenize entries carry the right HMAC commitment
- produce a consistency proof from a tree head someone copied earlier to the forged tree

In Phase 1 the honest limit was that whoever held the key file could rewrite everything. Phase 2 moved the head to Ed25519 with the private key behind a custodian quorum, so the remaining limit is a host attacker who swaps in a new key and rewrites from genesis. The pinned fingerprint and earlier tree heads catch that locally, and Phase 6 witnesses are the real fix.

**5. Why both a hash chain and a Merkle tree?**
They answer different questions:
- The chain makes linear verification trivial and pinpoints the first broken entry.
- The Merkle tree gives O(log n) proofs. With 4,000 entries, an inclusion proof is 12 hashes (384 bytes) and verifies in about 16 us. A consistency proof shows that today's log extends yesterday's without rewriting it.

Receipts and witnesses need the tree. The chain costs one hash per entry, and it is a second, independent account to reconcile, which is the khipu idea.

### Phase 2: HUFU

**6. Why split a root key that wraps a keyring, instead of splitting the KEK itself?**
Because the KEK rotates and the custodians should not. If the shares were the KEK, every rotation would mean a new dealing ceremony for five people. With a root key wrapping a keyring data key, rotation, new callers and policy changes only re-encrypt the keyring body. It also lets two independent share sets (custody and recovery) open the same keyring, since each wraps the same KDK.

**7. What exactly do t-1 shares reveal, and how do you know?**
Nothing about the secret, information-theoretically. Each secret byte gets its own random polynomial of degree t-1, so for any t-1 shares and any candidate secret there is exactly one polynomial that fits. The tests check this exhaustively for small cases: for t=2 one share byte takes all 256 values for every secret byte, and for t=3 the pair of shares is a bijection of all 65,536 coefficient pairs. What t-1 shares do not stop is someone collecting the t-th, which is why failed unseal attempts are logged.

**8. A custodian hands in a corrupted or forged share. What happens?**
Shamir itself does not notice: interpolation with a wrong share just gives a wrong key. So every share has a SHA-256 commitment over (set, set id, x, y) in the public manifest, checked before interpolation. That names the bad custodian for a flipped bit, a relabelled x, a made-up x, a share from an old set, or a recovery share on the custody path. If the attacker also edits the manifest, the key check value fails, and if they edit that too, the keyring's GCM tag fails. The difference is that only the first layer names who. Feldman VSS would let custodians verify shares without trusting the dealer; I chose not to because the dealer is the init process in this phase.

**9. How is break-glass different from just having more custodians?**
It is a separate share set with a strictly higher quorum (4-of-5 versus 3-of-5, enforced at init), and it requires a written reason. The `breakglass` entry is signed into KHIPU before the keys are returned to the caller, and if that write fails the keyring is wiped. The session expires on its own after 15 minutes by default. The point is that the emergency path is more expensive and louder than the normal one, the way the hufu tally had a beacon-fire exception that everyone could see.

**10. Why Ed25519 for the tree head when you already had an HMAC?**
With an HMAC, every verifier holds the forging key. With a signature, `bulla verify` needs only the public key and takes no shares, so auditors can verify without being able to write. The cost is about 50 us per append. The new risk is key substitution, which the genesis entry, the pinned fingerprint and earlier tree heads cover.

### Phase 2: KAUTILYA

**11. Walk me through what happens to one detokenize request.**
Policy integrity (hash pinned in the sealed keyring), shape, caller lookup and HMAC signature, freshness within 120 s, nonce replay, tenant binding, explicit deny rules, allow rule match on role, tenant, purpose and every token's class, time window, max records, two-person rule, then the per-caller rate budget. The first failure decides. The decision goes into KHIPU with its rule id before anything is decrypted, and each detokenize entry carries the decision's seq.

**12. An insider with a valid settlement role wants 10,000 card numbers. What stops them?**
Above 100 records the two-person rule needs a risk officer to sign the same request digest, so a single person cannot do it, and an approval cannot be moved to another request. Splitting into requests of 50 avoids the two-person rule but hits the per-caller record budget (300 per hour in the sample policy). Restarting the service does not reset that budget, because it is rebuilt from the ledger. Every attempt, allowed or denied, is in the ledger with the caller's name, which is the feature stream for Phase 4 anomaly detection.

**13. Why default deny, and how do you stop a policy typo from becoming an allow?**
Default allow is refused when the policy is parsed. Unknown keys are errors, so `max_record` instead of `max_records` fails loudly instead of silently dropping a limit. Explicit deny rules win over allow rules. And editing the file on disk after it was loaded fails closed, because the gate compares it to the hash pinned in the sealed keyring.

**14. Why HMAC API keys and not mTLS or signatures?**
Offline and stdlib-only, HMAC is the simplest thing that gives authentication plus integrity of every field, with the timestamp and nonce for replay. The tradeoff is that the server holds every caller's key, so a compromised unsealed gate can impersonate callers. I put those keys inside the sealed keyring so they at least need the quorum. Ed25519 client keys would remove the shared secret and are the next step.

**15. How do you know the policy engine does not leak?**
Unit tests for each check, and a fuzz run of 10,000 random requests where every allow is compared to an independent oracle written from the policy text, not from the engine. The result is 0 unauthorized allows. To check that the fuzz can actually see a bug, I planted four bypasses one at a time (tenant check, two-person check, freshness check, signature check) and it failed on each.

## Extension exercises

1. **Group commit.** Batch ledger fsyncs across requests: queue entries, flush every 2 ms or 64 entries, whichever comes first, and only return receipts after the flush. Then re-measure p99 against the 5 ms tokenize target, and explain what changes about the durability guarantee.
2. **Keyed-HMAC join tokens.** Add a third mode that returns `HMAC(tenant_join_key, value)`, so analytics can join on PAN without detokenizing. Things to decide:
   - Should this mode be allowed to detokenize at all? (It should not.)
   - How should it be versioned?
   - What do you log?
3. **Witnesses.** Tree heads are now signed with Ed25519. Write a second "witness" process that fetches heads, checks consistency proofs against the last head it saw, and co-signs. Add a test where the log forks (two different entries at the same seq) and show that the witness catches it.
4. **Name the bad share without the manifest.** When more than t shares are presented and the reconstructed key fails the key check value, try each t-subset and report the share that appears in every failing subset. What is the minimum number of extra shares needed to identify one liar? Two liars?
5. **Masking.** Add a `reveal` property to allow rules (`full`, `last4`, `none`) and apply it in `Gate.detokenize`. Decide what goes in the ledger when a masked value is returned.
6. **Asymmetric callers.** Replace caller HMAC keys with Ed25519 keys so the gate stores only public keys. What changes in the threat model for a compromised gate?
