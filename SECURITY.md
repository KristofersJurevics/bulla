# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub Security Advisories:
[open a private report](https://github.com/Saivignesh-1177/bulla/security/advisories/new)
(Security tab, then "Report a vulnerability"). Do not open a public issue for a suspected vulnerability.

A useful report has the commit or release you tested, the commands or input that reproduce the problem,
and what you observed. If it involves a state directory, describe how you built it; please don't attach
real share files, keys or caller key files.

## Scope

BULLA is an offline tokenization vault with split key custody, a detokenization policy engine, a
tamper-evident ledger and an AI data firewall. It is a portfolio project, not a hosted service.

In scope:

- Vault (`bulla/vault.py`, `bulla/core.py`, `bulla/ff1.py`): a stored value that can be read, changed,
  moved to another tenant or re-homed to another key version without detection.
- Ledger (`bulla/khipu.py`, `bulla/merkle.py`): an edit, truncation or rewrite that `verify` accepts, an
  acknowledged operation that is not durable, or a proof that verifies for the wrong tree.
- Custody (`bulla/hufu.py`, `bulla/shamir.py`, `bulla/keyring.py`, `bulla/kms.py`): unsealing below the
  quorum, a forged or foreign share that is accepted, a key written to disk in the clear, or a key provider
  endpoint taken from `keyring.sealed`.
- Policy gate (`bulla/kautilya.py`): any request that is allowed when the policy text says deny, including
  replay, stale, wrong-tenant, self-approved or split requests.
- AI firewall (`bulla/detect.py`, `bulla/normalize.py`, `bulla/firewall.py`, `bulla/gateway.py`,
  `bulla/rag.py`): a configured type in a standard form reaching the upstream model or the RAG index, a
  token revealed without an allow decision, or an unsigned or replayed gateway request that is served.
- Crafted input that crashes or hangs any of the above (for example catastrophic regex backtracking).

Out of scope:

- The limits already listed in [docs/LIMITS.md](docs/LIMITS.md), such as an unsealed process holding
  every key, the local clock being trusted, or regex detection missing obfuscated forms it does not know.
  Ideas for closing them are welcome as ordinary issues.
- Attacks that need the signing key, a quorum of shares or control of the unsealed process.
- The sample data and sample keys in `examples/` and the demo, which are public test values.
- Findings in `cryptography` or the optional cloud SDKs themselves; please report those upstream.

## What to expect

- An acknowledgement within 5 business days.
- A first assessment within 14 days, with a severity and a plan.
- A fix, or a written decision to accept the risk, published as a GitHub Security Advisory. You are credited
  unless you ask not to be.

Only the `main` branch and the latest release are supported. There is no bug bounty.
