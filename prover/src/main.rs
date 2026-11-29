use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::process;

use vak_dpdp_stark_prover::field::Fp;
use vak_dpdp_stark_prover::json::{escape_json_str, parse_json, JsonValue};
use vak_dpdp_stark_prover::poseidon2::{
    empty_leaf_limbs, hex_to_limbs4, limbs4_to_hex, poseidon2_compress_pair, poseidon2_permute_t12,
    poseidon2_permute_t8, poseidon2_sponge_commit, DOMAIN_TAG_LEAF,
};
use vak_dpdp_stark_prover::stark::{
    deserialize_stark_proof_json, extract_receipt_witness, prove_batch_stark,
    serialize_stark_proof_json, verify_batch_stark,
};

fn read_input(path_arg: Option<&str>) -> Result<String, String> {
    match path_arg {
        Some(p) if p != "-" => fs::read_to_string(p).map_err(|e| format!("Failed reading {}: {}", p, e)),
        _ => {
            let mut s = String::new();
            io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| format!("Failed reading stdin: {}", e))?;
            Ok(s)
        }
    }
}

fn write_output(path_arg: Option<&str>, content: &str) -> Result<(), String> {
    match path_arg {
        Some(p) if p != "-" => {
            fs::write(p, content.as_bytes()).map_err(|e| format!("Failed writing {}: {}", p, e))
        }
        _ => {
            let mut out = io::stdout().lock();
            out.write_all(content.as_bytes())
                .and_then(|_| out.write_all(b"\n"))
                .map_err(|e| format!("Failed writing stdout: {}", e))
        }
    }
}

fn cmd_parity() -> String {
    let mut s8 = [
        Fp::new(1),
        Fp::new(2),
        Fp::new(3),
        Fp::new(4),
        Fp::new(5),
        Fp::new(6),
        Fp::new(7),
        Fp::new(8),
    ];
    poseidon2_permute_t8(&mut s8);

    let mut s12 = [
        Fp::new(1),
        Fp::new(2),
        Fp::new(3),
        Fp::new(4),
        Fp::new(5),
        Fp::new(6),
        Fp::new(7),
        Fp::new(8),
        Fp::new(9),
        Fp::new(10),
        Fp::new(11),
        Fp::new(12),
    ];
    poseidon2_permute_t12(&mut s12);

    let sponge8 = poseidon2_sponge_commit(
        &[
            Fp::new(10),
            Fp::new(20),
            Fp::new(30),
            Fp::new(40),
            Fp::new(50),
            Fp::new(4),
            Fp::new(0),
            Fp::new(1700000000000),
        ],
        DOMAIN_TAG_LEAF,
        8,
    );
    let sponge12 = poseidon2_sponge_commit(
        &[
            Fp::new(10),
            Fp::new(20),
            Fp::new(30),
            Fp::new(40),
            Fp::new(50),
            Fp::new(4),
            Fp::new(0),
            Fp::new(1700000000000),
        ],
        DOMAIN_TAG_LEAF,
        12,
    );
    let empty = empty_leaf_limbs();
    let pair = poseidon2_compress_pair(&sponge8, &empty);

    let fmt_vec = |xs: &[Fp]| -> String {
        let parts: Vec<String> = xs.iter().map(|x| format!("\"{}\"", x.as_u64())).collect();
        format!("[{}]", parts.join(","))
    };

    format!(
        "{{\"t8\":{},\"t12\":{},\"sponge8Hex\":{},\"sponge12Hex\":{},\"emptyLeafHex\":{},\"compressPairHex\":{}}}",
        fmt_vec(&s8),
        fmt_vec(&s12),
        escape_json_str(&limbs4_to_hex(&sponge8)),
        escape_json_str(&limbs4_to_hex(&sponge12)),
        escape_json_str(&limbs4_to_hex(&empty)),
        escape_json_str(&limbs4_to_hex(&pair))
    )
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        return Err("Usage: vak-dpdp-stark-prover <--parity | --prove | --verify> [--in <file>] [--out <file>] [--root <hex>]".to_string());
    }

    let mode = args[1].as_str();
    let mut in_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut root_arg: Option<String> = None;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--in" if i + 1 < args.len() => {
                in_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--root" if i + 1 < args.len() => {
                root_arg = Some(args[i + 1].clone());
                i += 2;
            }
            other => return Err(format!("Unknown argument: {}", other)),
        }
    }

    match mode {
        "--parity" => {
            write_output(out_path.as_deref(), &cmd_parity())?;
            Ok(())
        }
        "--prove" => {
            let raw = read_input(in_path.as_deref())?;
            let json = parse_json(&raw)?;
            let receipts_arr = match &json {
                JsonValue::Array(arr) => arr,
                JsonValue::Object(map) => map
                    .get("receipts")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| "Input object must contain 'receipts' array".to_string())?,
                _ => return Err("Expected JSON array or { receipts: [...] }".to_string()),
            };
            let expected_root = match root_arg
                .as_deref()
                .or_else(|| json.get("expectedMerkleRootHex").and_then(|v| v.as_str()))
            {
                Some(h) => Some(hex_to_limbs4(h)?),
                None => None,
            };

            let mut witnesses = Vec::with_capacity(receipts_arr.len());
            for item in receipts_arr {
                witnesses.push(extract_receipt_witness(item)?);
            }
            let proof = prove_batch_stark(&witnesses, expected_root)?;
            let out_json = serialize_stark_proof_json(&proof);
            write_output(out_path.as_deref(), &out_json)?;
            Ok(())
        }
        "--verify" => {
            let raw = read_input(in_path.as_deref())?;
            let json = parse_json(&raw)?;
            let proof_val = json.get("proof").unwrap_or(&json);
            let root_hex = root_arg
                .as_deref()
                .or_else(|| json.get("expectedMerkleRootHex").and_then(|v| v.as_str()))
                .ok_or_else(|| "Missing expectedMerkleRootHex".to_string())?;
            let expected_root = hex_to_limbs4(root_hex)?;
            let proof = deserialize_stark_proof_json(proof_val)?;
            match verify_batch_stark(&proof, expected_root) {
                Ok(()) => {
                    let res = format!(
                        "{{\"valid\":true,\"receiptCount\":{},\"traceLength\":{},\"friQueries\":{},\"merkleRootHex\":{}}}",
                        proof.receipt_count,
                        proof.trace_len,
                        proof.queries.len(),
                        escape_json_str(&limbs4_to_hex(&proof.merkle_root))
                    );
                    write_output(out_path.as_deref(), &res)?;
                    Ok(())
                }
                Err(reason) => {
                    let res = format!(
                        "{{\"valid\":false,\"reason\":{}}}",
                        escape_json_str(&reason)
                    );
                    let _ = write_output(out_path.as_deref(), &res);
                    Err(reason)
                }
            }
        }
        _ => Err(format!("Unsupported mode: {}", mode)),
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("{{\"ok\":false,\"error\":{}}}", escape_json_str(&err));
        process::exit(1);
    }
}
