# Build & Test
make test

# Design choices
- MuSig2 lib: btcd's musig2 libary. It fits right in with btcd and handles multi-sig Schnorr signing well.
- Taproot: Used aggregated Schnorr keys for collaborative custody. Boarding tx creates Taproot outputs with collaborative (MuSig2 joint spending) and unilateral (timeout-based) exit paths. Commitment tx batches VTXOs in Taproot trees, forfeit tx enables penalty spending from batch/connector outputs.
- Fee calc: the fees are a rough estimate. The approach should be a dummy tx, sign it and then get the almost exact fee from that signed tx. You must add the correct witness data to get the dummy tx size correct. I did not have time for this though.

# Time spent
Total: 4 hrs