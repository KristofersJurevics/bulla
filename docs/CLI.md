# BULLA CLI reference

All commands, as `python -m bulla --help` lists them, with the flags I use most.

```
python -m bulla init                                   # 3-of-5 custody, 4-of-5 recovery; prints share paths and key fingerprint
python -m bulla status                                 # no shares needed
python -m bulla verify [--pin FP] [--receipt JSON]     # no shares needed; exit 1 on any problem

S="--share .bulla/custodians/custodian-1.share --share .bulla/custodians/custodian-3.share --share .bulla/custodians/custodian-5.share"
python -m bulla $S caller-add support-1 --role support --tenant acme    # writes .bulla/callers/support-1.key
python -m bulla $S policy-load examples/policy.json
TOK=$(python -m bulla $S tokenize 4111111111111111 --tenant acme --class pan --token-only)
python -m bulla $S detokenize "$TOK" --tenant acme --caller support-1 --purpose refund
python -m bulla $S detokenize tok_a tok_b ... --tenant acme --caller settle-1 --purpose settlement \
    --approver-key .bulla/callers/risk-1.key                             # two-person rule
python -m bulla $S rotate
python -m bulla $S retire 1                            # only if no record uses v1
python -m bulla $S unseal                              # session: commands on stdin until "seal"
python -m bulla --breakglass --reason "..." --share <4 recovery shares> unseal
python -m bulla $S firewall-load examples/firewall.json   # pin the AI firewall config
python -m bulla $S redact "card 4111 1111 1111 1111" --tenant acme  # or pipe text on stdin
python -m bulla $S ingest notes/*.txt --tenant acme          # tokenize, then chunk into .bulla/rag-index.json
python -m bulla $S ask "Which customer has login email jdoe@example.com?" --caller care-1 \
    --purpose customer-reply --detokenize                    # offline mock model unless --upstream-url
python -m bulla $S gateway --port 8088 [--upstream-url URL --upstream-key-env VAR]
python -m bulla serve --host 0.0.0.0 --port 8088          # gateway plus /healthz, /readyz, /metrics; seals on SIGTERM
python -m bulla fips-status                                  # which OpenSSL cryptography loaded, FIPS provider active or not

# Phase 4 key providers (SDKs from requirements-kms.txt; Transit needs none)
python -m bulla --kms vault-transit --kms-key bulla-kdk --kms-addr https://bao.internal:8200 init --kms-mode auto
python -m bulla --kms vault-transit --kms-key bulla-kdk status          # auto mode: no shares
python -m bulla --kms aws-kms --kms-key alias/bulla init --kms-mode dual  # shares AND the KMS for every unseal
python -m bulla $S --kms azure-kv --kms-key https://v.vault.azure.net/keys/bulla kms-enroll   # add auto to an existing keyring
python -m bulla demo
python -m bulla bench -n 1000 [--no-fsync] [--threads 4 16]
python -m bulla eval-ai [--docs 400] [--seed 1177] [--runs 200] [--json report.json]
```

`tokenize --token-only` prints a single token line (digits with `--mode ff1`); the default remains JSON with a receipt. Both forms acknowledge the same ledger entry before returning.

`BULLA_SHARES` (paths joined with the OS path separator) works instead of repeated `--share`. `BULLA_KMS`, `BULLA_KMS_KEY`, `VAULT_ADDR` or `BAO_ADDR`, `VAULT_TOKEN`, `BULLA_PKCS11_LIB`, `BULLA_PKCS11_TOKEN` and `BULLA_PKCS11_PIN` work instead of the KMS flags; tokens and PINs are read only from the environment. Detokenize exits 0 on allow, 3 on deny. State goes to `./.bulla/`, or to `$BULLA_HOME` or `--home` if set.

### AI firewall latency

See the `eval-ai` latency block in [RESULTS.md](RESULTS.md). In short (Phase 3): about 0.6 ms to redact 1 KB and 7 ms for 10 KB when the values already have tokens; minting new tokens cost about 33 ms for a fresh 1 KB prompt with fsync. Phase 4 commits a prompt's new tokens together: in the Phase 4 `eval-ai` run a fresh 1 KB prompt took 4.7 ms p50 with fsync, a fresh 10 KB prompt 23 ms, and 8 threads sustained 288 fresh 1 KB prompts per second.
