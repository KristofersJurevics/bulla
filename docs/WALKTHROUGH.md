# Walkthrough

A guided tour for someone reading the code for the first time, or preparing to talk about it.

## File tour, in reading order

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
3. **`bulla/keyring.py`**:
   - versioned KEKs
   - `rotate` and `retire`
   - the HKDF-derived FF1 key per tenant and version
   - the ledger MAC key
   - the commitment key
4. **`bulla/vault.py`**:
   - `data_aad` and `wrap_aad` are the security core of the vault. Read them first.
   - `seal` and `open_record` are the envelope.
   - `rewrap` is key rotation.
5. **`bulla/khipu.py`**:
   - `append` writes one entry and updates the head.
   - `verify` is the auditor.
   - `check_receipt` is the client's half of the record.
6. **`bulla/core.py`**: glue. Note that `detokenize` logs failures before re-raising them, and refuses FF1 tokens it never issued.
7. **`bulla/demo.py`**: the scripted attack. `forge_rehash` is what an attacker without keys can do.
8. **`tests/test_tamper.py`**: the 100/100 trials and the list of mutation kinds.

## Five likely interview questions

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
They can, and the demo does exactly that in step 6. What they cannot do without the keyring is:
- produce a MAC'd tree head that matches the new root
- make detokenize entries carry the right HMAC commitment
- produce a consistency proof from a tree head someone copied earlier to the forged tree

The honest limit: someone who holds the keyring can rewrite everything. Phase 2 splits that key and Phase 6 adds independent witnesses, which is the real fix.

**5. Why both a hash chain and a Merkle tree?**
They answer different questions:
- The chain makes linear verification trivial and pinpoints the first broken entry.
- The Merkle tree gives O(log n) proofs. With 4,000 entries, an inclusion proof is 12 hashes (384 bytes) and verifies in about 16 us. A consistency proof shows that today's log extends yesterday's without rewriting it.

Receipts and witnesses need the tree. The chain costs one hash per entry, and it is a second, independent account to reconcile, which is the khipu idea.

## Three extension exercises

1. **Group commit.** Batch ledger fsyncs across requests: queue entries, flush every 2 ms or 64 entries, whichever comes first, and only return receipts after the flush. Then re-measure p99 against the 5 ms tokenize target, and explain what changes about the durability guarantee.
2. **Keyed-HMAC join tokens.** Add a third mode that returns `HMAC(tenant_join_key, value)`, so analytics can join on PAN without detokenizing. Things to decide:
   - Should this mode be allowed to detokenize at all? (It should not.)
   - How should it be versioned?
   - What do you log?
3. **Signed tree heads.** Replace the HMAC on the tree head with an Ed25519 signature (available in `cryptography`). Then write a second "witness" process that fetches heads, checks consistency proofs against the last head it saw, and co-signs. Add a test where the log forks (two different entries at the same seq) and show that the witness catches it.
