Starting inputs, from COL-1's recording (`vectors/colibri.json`, case
`checkpoint-mainnet`), for the pinned Colibri (3.2.5's code):

- `decode_proof/checkpoint-mainnet.ssz`: the checkpoint proof the prover
  served (`vectors/fixtures/colibri/checkpoints/mainnet/proof.ssz`).
- `verify_proof/checkpoint-mainnet`: the same proof, 4-byte length first,
  then the `checkpointz` answer main's quorum gave its one request, the same
  way. It verifies.

And the 3.0.3 recording's, kept as the other path:

- `decode_proof/checkpoint-mainnet-3.0.3.ssz`, `verify_proof/checkpoint-mainnet-3.0.3`:
  a proof whose ZK sync proof is the retired guest's. It decodes; the
  verifier refuses it (`unregistered zk program hash!`).
