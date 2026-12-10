# SHRINCS examples

Each file is a complete, offline example of the SHRINCS spending path in the
[cryptography-upgrade proposal](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338).
It builds a single-leaf Merkle-root output, signs a dummy spend, and verifies its
witness locally. Bitcoin does not enforce this experimental policy. Do not fund
the printed addresses.

## Running

Requires Rust 1.85 or newer. From the repository root:

```sh
cd bitcoin/examples/shrincs
cargo run --locked --release --example shrincs-stateful
cargo run --locked --release --example shrincs-stateless
```

The examples print the public key, script, Merkle root, regtest address, sighash,
witness layout, sizes, transaction IDs, and tampering checks. Add `-- --hex` to
either command to print the full sighash preimage and serialized transaction.

| Example | SHRINCS signature | Transaction size |
| --- | --- | --- |
| [stateful.rs](stateful.rs) | 548 bytes | 247 vB |
| [stateless.rs](stateless.rs) | 5,777 bytes | 1,554 vB |

## Prototype rules

The wire format combines [BIP 360 v0.13](https://github.com/bitcoin/bips/blob/59520473c15be207f36155a0c83f0351de260436/bip-0360.mediawiki)
(witness v2) with the [CHECKSIGMUX draft](https://github.com/pqc-workgroup/CHECKSIGMUX/blob/b94dcc30fb6624ed6c4dc7cb18eae9b89ac72ade93f1ca1bdf019c6913982ac2/leaf-version-0xc2.mediawiki)
(leaf `0xc2`, explicit `SIGHASH_ALL`). SHRINCS scheme flag `0x01` and context
`rust-bitcoin-shrincs-demo-v1` are local demo choices, not protocol assignments.
The proposal has not finalized this combination. Each output has one PQC leaf;
these examples do not implement the optional P-521 leaf or tripwire.

The verifier checks only this spending template, not general Script execution,
chain validity, or scheme-specific sigops accounting. Sizes use current weight
rules. The prevout is fictional, and no transaction is broadcast.

Each run uses a fresh throwaway key. Stateful wallets must atomically reserve
counters in durable, rollback-resistant storage before signing and never reuse
them. Stateless signing needs no counter. Both use `shrincs` 0.2.0, which follows
this [pinned SHRINCS specification](https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md).
