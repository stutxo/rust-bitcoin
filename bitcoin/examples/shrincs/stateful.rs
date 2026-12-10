// SPDX-License-Identifier: CC0-1.0

//! Stateful SHRINCS in a single-leaf P2MR/CHECKSIGMUX prototype.
//! Run here: cargo run --locked --release --example shrincs-stateful -- --hex
//! Experimental local rules, not an activated Bitcoin spending condition.

use bitcoin::ext::*;
use bitcoin::hashes::sha256t;
use bitcoin::hex::DisplayHex;
use bitcoin::locktime::absolute;
use bitcoin::opcodes::all::OP_CHECKSIG;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashTag, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{
    encoding, transaction, Address, AddressParams, Amount, OutPoint, ScriptPubKeyBuf, ScriptSigBuf,
    Sequence, TaprootLeaf, TaprootLeafBuf, Transaction, TxIn, TxOut, Txid, Witness, WitnessProgram,
    WitnessVersion,
};
use shrincs::{keygen, sign, verify, TreeStructure, STATEFUL_SIGNATURE_MIN_SIZE};

// BIP-0360 v0.13 transport + the CHECKSIGMUX draft; see README for pinned sources.
const LEAF_VERSION: u8 = 0xc2;
// Neither this SHRINCS flag nor this context is assigned by the proposals.
const DEMO_SCHEME_FLAG: u8 = 0x01;
const CONTEXT: &[u8] = b"rust-bitcoin-shrincs-demo-v1";
const HASH_TYPE: u8 = TapSighashType::All as u8;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!(
        "Experimental local rules: Bitcoin does not enforce this SHRINCS policy. Do not fund."
    );
    let mut seed = [0_u8; 48];
    getrandom::fill(&mut seed)?;
    let keys = keygen(&seed, TreeStructure::Unbalanced { depth: 1 })?;

    let mut flagged_key = [DEMO_SCHEME_FLAG; 49];
    flagged_key[1..].copy_from_slice(&keys.public);
    let script =
        TaprootLeafBuf::builder().push_slice(flagged_key).push_opcode(OP_CHECKSIG).into_script();
    let root = leaf_hash(&script); // One script leaf: the TapLeaf hash IS the Merkle root.
    let address = p2mr_address(root);
    let control = [LEAF_VERSION | 1]; // P2MR has no internal key or parity bit; low bit must be 1.
    let (mut tx, prevout) = dummy_transaction(address.script_pubkey());
    let (digest, preimage) = signing_message(&tx, &prevout, root);

    println!("\nOUTPUT COMMITMENT");
    println!("Public key: {}", keys.public.as_hex());
    println!("Demo scheme flag: 0x{DEMO_SCHEME_FLAG:02x}; leaf version: 0x{LEAF_VERSION:02x}");
    println!("Leaf script (asm): {script}");
    println!("Leaf script (hex): {script:x}");
    println!("Leaf hash / Merkle root: {}", root.to_byte_array().as_hex());
    println!("Regtest address: {address}");
    println!("scriptPubKey: {:x}", prevout.script_pubkey);
    println!("Control block: {}", control.as_hex());
    println!("One PQC leaf, no key path, no Merkle siblings.");

    println!("\nSIGNING");
    println!("Signing context: {}", std::str::from_utf8(CONTEXT)?);
    println!("SIGHASH_ALL: 0x{HASH_TYPE:02x}; ext_flag: 1; key_version: 0x{DEMO_SCHEME_FLAG:02x}");
    println!("Sighash: {}", digest.as_hex());

    // Reserve before signing and never reclaim a slot after failure.
    // A persistent wallet needs atomic, durable, rollback-resistant storage.
    // This example creates a fresh throwaway key and signs only once.
    let mut next_counter = 0_u64;
    let counter = next_counter;
    next_counter += 1;
    let signature = sign(&digest, CONTEXT, &keys.secret, Some(counter), None)?;
    assert!(signature.is_stateful());
    assert_eq!(signature.len(), STATEFUL_SIGNATURE_MIN_SIZE);
    println!("Stateful slot consumed: {counter}; next unused slot: {next_counter}");

    let mut encoded_signature = signature.as_bytes().to_vec();
    encoded_signature.push(HASH_TYPE);
    tx.inputs[0].witness =
        Witness::from_slice(&[encoded_signature.as_slice(), script.as_bytes(), &control]);
    println!(
        "Signature: {} bytes; with sighash byte: {} bytes",
        signature.len(),
        encoded_signature.len()
    );
    println!("Signature prefix: {}...", signature.as_bytes()[..32].as_hex());

    println!("\nSPENDING WITNESS");
    let labels = ["signature || sighash byte", "leaf script", "control block"];
    for (index, (item, label)) in tx.inputs[0].witness.iter().zip(labels).enumerate() {
        println!("witness[{index}]: {} bytes ({label})", item.len());
    }
    println!("Serialized witness: {} bytes", tx.inputs[0].witness.size());
    println!(
        "Transaction: {} bytes; {} WU; {} vB (current weight rules)",
        tx.total_size(),
        tx.weight().to_wu(),
        tx.vsize()
    );
    println!("Input: 50000 sat; output: 49000 sat; fee: 1000 sat.");
    println!("txid: {}", tx.compute_txid());
    println!("wtxid: {}", tx.compute_wtxid());

    let raw_tx = encoding::encode_to_vec(&tx);
    let decoded: Transaction = encoding::decode_from_slice(&raw_tx)?;
    assert_eq!(decoded, tx);
    assert!(verify_example_spend(&decoded, &prevout));
    check_tampering(&tx, &prevout);
    println!("\nCHECKS");
    println!("Serialization round-trip: passed.");
    println!("Local template verification: passed (not a consensus interpreter).");
    println!("Tampering rejected: output, prevout amount/root, signature, sighash, key, scheme, control.");
    if std::env::args().any(|arg| arg == "--hex") {
        println!("Sighash preimage: {}", preimage.as_hex());
        println!("Raw transaction: {}", raw_tx.as_hex());
    } else {
        println!("Add -- --hex for the full sighash preimage and transaction hex.");
    }
    Ok(())
}

/// A nonexistent prevout and a dummy spend returning 49,000 sat to the same policy.
fn dummy_transaction(script: ScriptPubKeyBuf) -> (Transaction, TxOut) {
    let prevout = TxOut { amount: Amount::from_sat_u32(50_000), script_pubkey: script.clone() };
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        inputs: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([0; 32]), vout: 0 },
            script_sig: ScriptSigBuf::new(),
            sequence: Sequence::ENABLE_LOCKTIME_AND_RBF,
            witness: Witness::default(),
        }],
        outputs: vec![TxOut { amount: Amount::from_sat_u32(49_000), script_pubkey: script }],
    };
    (tx, prevout)
}

fn leaf_hash(script: &TaprootLeaf) -> TapLeafHash {
    TapLeafHash::from_script(
        script,
        LeafVersion::from_consensus(LEAF_VERSION).expect("valid even leaf version"),
    )
}

fn p2mr_address(root: TapLeafHash) -> Address {
    let program = WitnessProgram::new(WitnessVersion::V2, &root.to_byte_array())
        .expect("32-byte witness program");
    Address::from_witness_program(program, AddressParams::REGTEST)
}

/// CHECKSIGMUX SIGHASH_ALL, input 0, no annex or OP_CODESEPARATOR.
fn signing_message(tx: &Transaction, prevout: &TxOut, leaf: TapLeafHash) -> ([u8; 32], Vec<u8>) {
    let mut data = Vec::new();
    SighashCache::new(tx)
        .taproot_encode_signing_data_to(
            &mut data,
            0,
            &Prevouts::All(std::slice::from_ref(prevout)),
            None,
            Some((leaf, u32::MAX)),
            TapSighashType::All,
        )
        .expect("one input and one prevout");

    // The library encodes key_version=0. CHECKSIGMUX uses the public-key scheme flag.
    // Assert the entire 37-byte extension before changing its key_version byte.
    assert_eq!(data.len(), 212);
    let extension = data.len() - 37;
    assert_eq!(&data[extension..extension + 32], leaf.as_byte_array());
    assert_eq!(&data[extension + 32..], &[0, 0xff, 0xff, 0xff, 0xff]);
    data[extension + 32] = DEMO_SCHEME_FLAG;
    (sha256t::Hash::<TapSighashTag>::hash(&data).to_byte_array(), data)
}

/// Verifies only this single-input, single-output, single-leaf CHECKSIG template.
/// This local verifier omits chain validation and scheme-specific sigops accounting.
fn verify_example_spend(tx: &Transaction, prevout: &TxOut) -> bool {
    if tx.inputs.len() != 1 || tx.outputs.len() != 1 || !tx.inputs[0].script_sig.is_empty() {
        return false;
    }
    let items: Vec<_> = tx.inputs[0].witness.iter().collect();
    let [encoded, script, control] = items.as_slice() else { return false };
    if encoded.len() < 2 || encoded.len() > 6000 || *control != [LEAF_VERSION | 1] {
        return false;
    }
    if script.len() != 51
        || script[0] != 49
        || script[1] != DEMO_SCHEME_FLAG
        || script[50] != OP_CHECKSIG.to_u8()
    {
        return false;
    }
    let (hash_type, signature) = encoded.split_last().expect("checked signature length");
    if *hash_type != HASH_TYPE {
        return false;
    }
    let root = leaf_hash(TaprootLeaf::from_bytes(script));
    if prevout.script_pubkey != p2mr_address(root).script_pubkey() {
        return false;
    }
    let (digest, _) = signing_message(tx, prevout, root);
    verify(&digest, signature, CONTEXT, &script[2..50])
}

fn check_tampering(tx: &Transaction, prevout: &TxOut) {
    let mut changed = tx.clone();
    changed.outputs[0].amount = Amount::from_sat_u32(48_999);
    assert!(!verify_example_spend(&changed, prevout));
    let mut wrong_prevout = prevout.clone();
    wrong_prevout.amount = Amount::from_sat_u32(49_999);
    assert!(!verify_example_spend(tx, &wrong_prevout));
    let mut wrong_root = prevout.script_pubkey.as_bytes().to_vec();
    wrong_root[2] ^= 1;
    wrong_prevout = prevout.clone();
    wrong_prevout.script_pubkey = ScriptPubKeyBuf::from(wrong_root);
    assert!(!verify_example_spend(tx, &wrong_prevout));

    let witness = tx.inputs[0].witness.to_vec();
    // Signature body, hash type, public key, scheme flag, and control-byte low bit.
    for (item, byte) in [(0, 32), (0, witness[0].len() - 1), (1, 2), (1, 1), (2, 0)] {
        let mut corrupted = witness.clone();
        corrupted[item][byte] ^= 1;
        let mut changed = tx.clone();
        changed.inputs[0].witness = Witness::from_slice(&corrupted);
        assert!(!verify_example_spend(&changed, prevout));
    }
}
