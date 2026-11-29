use crate::field::{
    batch_inv, coset_eval_from_coeffs, eval_poly, interpolate_subgroup, ntt_in_place, two_adic_root,
    Fp, MULTIPLICATIVE_GEN,
};
use crate::json::{escape_json_str, JsonValue};
use crate::poseidon2::{
    apply_external_matrix_in_place, apply_internal_matrix_in_place, hex_to_limbs4, limbs4_to_hex,
    poseidon2_compress_pair, poseidon2_permute_t12, poseidon2_permute_t8, poseidon2_sponge_commit,
    round_constants_t12, round_constants_t8, Poseidon2Challenger, DOMAIN_TAG_EMPTY_LEAF,
    DOMAIN_TAG_LEAF, INTERNAL_DIAG_T12, INTERNAL_DIAG_T8, MERKLE_INTERNAL_TAG,
};

pub const BLOWUP_FACTOR: usize = 8;
pub const NUM_QUOTIENT_CHUNKS: usize = 7; // Supports constraint degree <= 8
pub const NUM_FRI_QUERIES: usize = 20;
pub const FRI_FINAL_SIZE: usize = 16; // Final domain size = 16 -> degree < 2 (2 coefficients)
pub const DOMAIN_TAG_STARK_CHALLENGER: u64 = 20_250_888;
pub const DOMAIN_TAG_MERKLE_LEAF_ROW: u64 = 20_250_701;

// Base column layout (T8-only mode: 104 cols; T8+T12 mode: 235 cols)
const COL_IN8: usize = 0; // 8 cols [0..8)
const COL_SBOX8: usize = 8; // 86 cols [8..94)
const COL_IS_LEAF1: usize = 94;
const COL_IS_LEAF2: usize = 95;
const COL_IS_LEAF3: usize = 96;
const COL_IS_EMPTY_PAD: usize = 97;
const COL_IS_MERKLE: usize = 98;
const COL_IS_ROOT: usize = 99;
const COL_NODE_ID: usize = 100;
const COL_PASSES: usize = 101;
const COL_RESIDUAL: usize = 102;
const COL_RAW_PII: usize = 103;
const MAIN_COLS_T8: usize = 104;

const COL_IS_T12: usize = 104;
const COL_IN12: usize = 105; // 12 cols [105..117)
const COL_SBOX12: usize = 117; // 118 cols [117..235)
const MAIN_COLS_T12: usize = 235;

#[derive(Clone, Debug)]
pub struct ReceiptWitness {
    pub fields: [Fp; 8],
    pub width: usize,
    pub passes_completed: u64,
    pub residual_non_zero_bytes: u64,
    pub raw_pii_bytes_in_receipt: u64,
    pub leaf_limbs: [Fp; 4],
}

#[derive(Clone, Debug)]
struct MerkleTree {
    levels: Vec<Vec<[Fp; 4]>>,
}

impl MerkleTree {
    fn from_rows(rows: &[Vec<Fp>]) -> Self {
        assert!(!rows.is_empty());
        let width = rows.len().next_power_of_two().max(2);
        let mut level0 = Vec::with_capacity(width);
        for row in rows {
            level0.push(poseidon2_sponge_commit(row, DOMAIN_TAG_MERKLE_LEAF_ROW, 12));
        }
        let pad = [Fp::ZERO; 4];
        while level0.len() < width {
            level0.push(pad);
        }
        Self::from_leaves(level0)
    }

    fn from_fp_pairs(vals: &[Fp]) -> Self {
        assert!(vals.len() >= 2 && vals.len().is_power_of_two());
        let mut level0 = Vec::with_capacity(vals.len());
        for &v in vals {
            level0.push(poseidon2_sponge_commit(&[v], DOMAIN_TAG_MERKLE_LEAF_ROW, 12));
        }
        Self::from_leaves(level0)
    }

    fn from_leaves(level0: Vec<[Fp; 4]>) -> Self {
        let mut levels = Vec::new();
        levels.push(level0);
        while levels.last().unwrap().len() > 1 {
            let cur = levels.last().unwrap();
            let mut next = Vec::with_capacity(cur.len() / 2);
            for pair in cur.chunks_exact(2) {
                next.push(poseidon2_compress_pair(&pair[0], &pair[1]));
            }
            levels.push(next);
        }
        Self { levels }
    }

    fn root(&self) -> [Fp; 4] {
        self.levels.last().unwrap()[0]
    }

    fn open(&self, mut idx: usize) -> Vec<[Fp; 4]> {
        let depth = self.levels.len() - 1;
        let mut siblings = Vec::with_capacity(depth);
        for d in 0..depth {
            siblings.push(self.levels[d][idx ^ 1]);
            idx >>= 1;
        }
        siblings
    }
}

fn verify_merkle_row_opening(
    row: &[Fp],
    idx: usize,
    siblings: &[[Fp; 4]],
    expected_root: &[Fp; 4],
) -> bool {
    let leaf = poseidon2_sponge_commit(row, DOMAIN_TAG_MERKLE_LEAF_ROW, 12);
    verify_merkle_leaf_opening(leaf, idx, siblings, expected_root)
}

fn verify_merkle_leaf_opening(
    mut acc: [Fp; 4],
    mut idx: usize,
    siblings: &[[Fp; 4]],
    expected_root: &[Fp; 4],
) -> bool {
    for sib in siblings {
        acc = if (idx & 1) == 0 {
            poseidon2_compress_pair(&acc, sib)
        } else {
            poseidon2_compress_pair(sib, &acc)
        };
        idx >>= 1;
    }
    &acc == expected_root
}

#[derive(Clone, Debug)]
pub struct StarkQueryOpening {
    pub index: usize,
    pub main_row: Vec<Fp>,
    pub main_sibs: Vec<[Fp; 4]>,
    pub main_neg_row: Vec<Fp>,
    pub main_neg_sibs: Vec<[Fp; 4]>,
    pub aux_val: Fp,
    pub aux_sibs: Vec<[Fp; 4]>,
    pub aux_neg_val: Fp,
    pub aux_neg_sibs: Vec<[Fp; 4]>,
    pub quot_row: Vec<Fp>,
    pub quot_sibs: Vec<[Fp; 4]>,
    pub quot_neg_row: Vec<Fp>,
    pub quot_neg_sibs: Vec<[Fp; 4]>,
    pub fri_layers: Vec<FriQueryLayerOpening>,
}

#[derive(Clone, Debug)]
pub struct FriQueryLayerOpening {
    pub val: Fp,
    pub val_sibs: Vec<[Fp; 4]>,
    pub neg_val: Fp,
    pub neg_sibs: Vec<[Fp; 4]>,
}

#[derive(Clone, Debug)]
pub struct StarkProof {
    pub receipt_count: usize,
    pub tree_width: usize,
    pub trace_len: usize,
    pub has_t12: bool,
    pub merkle_root: [Fp; 4],
    pub main_root: [Fp; 4],
    pub aux_root: [Fp; 4],
    pub quot_root: [Fp; 4],
    pub ood_main_z: Vec<Fp>,
    pub ood_main_wz: Vec<Fp>,
    pub ood_aux_z: Fp,
    pub ood_aux_wz: Fp,
    pub ood_quot_z: Vec<Fp>,
    pub fri_roots: Vec<[Fp; 4]>,
    pub fri_final_poly: Vec<Fp>, // coefficients [c0, c1]
    pub queries: Vec<StarkQueryOpening>,
}

fn parse_u64_hex_slice(s: &str, start: usize, end: usize) -> Result<u64, String> {
    if s.len() < end {
        return Err("Hex string too short for telemetry field".to_string());
    }
    u64::from_str_radix(&s[start..end], 16).map_err(|e| e.to_string())
}

pub fn extract_receipt_witness(val: &JsonValue) -> Result<ReceiptWitness, String> {
    let tenant_blind = val
        .get("tenantBlindHash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing tenantBlindHash".to_string())?;
    let subject_commit = val
        .get("subjectBlindCommitment")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing subjectBlindCommitment".to_string())?;
    let target_commit = val
        .get("targetBlindCommitment")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing targetBlindCommitment".to_string())?;
    let dek_commit = val
        .get("dekShredCommitment")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing dekShredCommitment".to_string())?;
    let issued_epoch_ms = val
        .get("issuedEpochMs")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "Missing issuedEpochMs".to_string())?;

    let wt = val
        .get("wipeTelemetry")
        .ok_or_else(|| "Missing wipeTelemetry".to_string())?;
    let total_bytes = wt
        .get("totalBytesZeroized")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "Missing totalBytesZeroized".to_string())?;
    let passes_completed = wt
        .get("passesCompleted")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "Missing passesCompleted".to_string())?;
    let residual_non_zero = wt
        .get("residualNonZeroBytes")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "Missing residualNonZeroBytes".to_string())?;
    let raw_pii_bytes = wt
        .get("rawPiiBytesInReceipt")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "Missing rawPiiBytesInReceipt".to_string())?;

    if residual_non_zero != 0 {
        return Err("AIR witness violation: residualNonZeroBytes != 0".to_string());
    }
    if passes_completed != 4 {
        return Err("AIR witness violation: passesCompleted != 4".to_string());
    }
    if raw_pii_bytes != 0 {
        return Err("AIR witness violation: rawPiiBytesInReceipt != 0".to_string());
    }

    let leaf_obj = val
        .get("poseidon2Leaf")
        .ok_or_else(|| "Missing poseidon2Leaf".to_string())?;
    let width = leaf_obj
        .get("width")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "Missing poseidon2Leaf.width".to_string())? as usize;
    if width != 8 && width != 12 {
        return Err(format!("Unsupported Poseidon2 width {}", width));
    }
    let commit_hex = leaf_obj
        .get("commitmentHex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing poseidon2Leaf.commitmentHex".to_string())?;
    let leaf_limbs = hex_to_limbs4(commit_hex)?;

    let f0 = Fp::new(parse_u64_hex_slice(tenant_blind, 0, 14)?);
    let f1 = Fp::new(parse_u64_hex_slice(subject_commit, 2, 16)?);
    let f2 = Fp::new(parse_u64_hex_slice(target_commit, 2, 16)?);
    let f3 = Fp::new(parse_u64_hex_slice(dek_commit, 2, 16)?);
    let f4 = Fp::new(total_bytes);
    let f5 = Fp::new(passes_completed);
    let f6 = Fp::new(residual_non_zero);
    let f7 = Fp::new(issued_epoch_ms);
    let fields = [f0, f1, f2, f3, f4, f5, f6, f7];

    let expected_leaf = poseidon2_sponge_commit(&fields, DOMAIN_TAG_LEAF, width);
    if expected_leaf != leaf_limbs {
        return Err("Receipt Poseidon2 leaf commitment mismatch against telemetry".to_string());
    }

    Ok(ReceiptWitness {
        fields,
        width,
        passes_completed,
        residual_non_zero_bytes: residual_non_zero,
        raw_pii_bytes_in_receipt: raw_pii_bytes,
        leaf_limbs,
    })
}

fn fill_poseidon2_t8_row(row: &mut [Fp], state_in: [Fp; 8]) -> [Fp; 8] {
    for i in 0..8 {
        row[COL_IN8 + i] = state_in[i];
    }
    let mut st = state_in;
    apply_external_matrix_in_place(&mut st);
    let rcs = &round_constants_t8().rounds;
    let mut s_idx = 0usize;

    for r in 0..4 {
        for i in 0..8 {
            let v = st[i].add(rcs[r][i]).pow7();
            row[COL_SBOX8 + s_idx] = v;
            st[i] = v;
            s_idx += 1;
        }
        apply_external_matrix_in_place(&mut st);
    }

    for p in 0..22 {
        let r = 4 + p;
        let v = st[0].add(rcs[r][0]).pow7();
        row[COL_SBOX8 + s_idx] = v;
        st[0] = v;
        s_idx += 1;
        apply_internal_matrix_in_place(&mut st, &INTERNAL_DIAG_T8);
    }

    for f in 0..4 {
        let r = 26 + f;
        for i in 0..8 {
            let v = st[i].add(rcs[r][i]).pow7();
            row[COL_SBOX8 + s_idx] = v;
            st[i] = v;
            s_idx += 1;
        }
        apply_external_matrix_in_place(&mut st);
    }

    st
}

fn fill_poseidon2_t12_row(row: &mut [Fp], state_in: [Fp; 12]) -> [Fp; 12] {
    for i in 0..12 {
        row[COL_IN12 + i] = state_in[i];
    }
    let mut st = state_in;
    apply_external_matrix_in_place(&mut st);
    let rcs = &round_constants_t12().rounds;
    let mut s_idx = 0usize;

    for r in 0..4 {
        for i in 0..12 {
            let v = st[i].add(rcs[r][i]).pow7();
            row[COL_SBOX12 + s_idx] = v;
            st[i] = v;
            s_idx += 1;
        }
        apply_external_matrix_in_place(&mut st);
    }

    for p in 0..22 {
        let r = 4 + p;
        let v = st[0].add(rcs[r][0]).pow7();
        row[COL_SBOX12 + s_idx] = v;
        st[0] = v;
        s_idx += 1;
        apply_internal_matrix_in_place(&mut st, &INTERNAL_DIAG_T12);
    }

    for f in 0..4 {
        let r = 26 + f;
        for i in 0..12 {
            let v = st[i].add(rcs[r][i]).pow7();
            row[COL_SBOX12 + s_idx] = v;
            st[i] = v;
            s_idx += 1;
        }
        apply_external_matrix_in_place(&mut st);
    }

    st
}

/// Evaluates all AIR transition and boundary constraints at a point.
/// Returns `(trans_combined, bnd_combined)` using `gamma` powers.
fn evaluate_air_constraints(
    cur: &[Fp],
    next: &[Fp],
    aux_cur: Fp,
    aux_next: Fp,
    alpha: Fp,
    beta: Fp,
    gamma: Fp,
    merkle_root: &[Fp; 4],
    has_t12: bool,
) -> (Fp, Fp) {
    let mut trans_acc = Fp::ZERO;
    let mut g_pow = Fp::ONE;

    let mut push_trans = |c: Fp| {
        trans_acc = trans_acc.add(c.mul(g_pow));
        g_pow = g_pow.mul(gamma);
    };

    let is_leaf1 = cur[COL_IS_LEAF1];
    let is_leaf2 = cur[COL_IS_LEAF2];
    let is_leaf3 = cur[COL_IS_LEAF3];
    let is_empty_pad = cur[COL_IS_EMPTY_PAD];
    let is_merkle = cur[COL_IS_MERKLE];
    let is_root = cur[COL_IS_ROOT];
    let node_id = cur[COL_NODE_ID];
    let passes = cur[COL_PASSES];
    let residual = cur[COL_RESIDUAL];
    let raw_pii = cur[COL_RAW_PII];
    let is_t12 = if has_t12 { cur[COL_IS_T12] } else { Fp::ZERO };

    // 1. Booleanity & mutual exclusion
    for &flg in &[is_leaf1, is_leaf2, is_leaf3, is_empty_pad, is_merkle, is_root] {
        push_trans(flg.mul(Fp::ONE.sub(flg)));
    }
    push_trans(is_root.mul(Fp::ONE.sub(is_merkle)));

    let op_sum = is_leaf1
        .add(is_leaf2)
        .add(is_leaf3)
        .add(is_empty_pad)
        .add(is_merkle);
    push_trans(op_sum.mul(Fp::ONE.sub(op_sum)));

    if has_t12 {
        push_trans(is_t12.mul(Fp::ONE.sub(is_t12)));
        push_trans(is_t12.mul(Fp::ONE.sub(is_leaf1.add(is_leaf3))));
    }

    let active_t8 = op_sum.sub(is_t12);

    // 2. Poseidon2 t=8 S-box constraints (degree <= 8) + derive cur_out8 (degree 1)
    let mut st8 = [Fp::ZERO; 8];
    for i in 0..8 {
        st8[i] = cur[COL_IN8 + i];
    }
    apply_external_matrix_in_place(&mut st8);
    let rcs8 = &round_constants_t8().rounds;
    let mut s_idx = 0usize;

    for r in 0..4 {
        for i in 0..8 {
            let sbox_in = st8[i].add(rcs8[r][i]).pow7();
            let sbox_col = cur[COL_SBOX8 + s_idx];
            push_trans(active_t8.mul(sbox_col.sub(sbox_in)));
            st8[i] = sbox_col;
            s_idx += 1;
        }
        apply_external_matrix_in_place(&mut st8);
    }
    for p in 0..22 {
        let r = 4 + p;
        let sbox_in = st8[0].add(rcs8[r][0]).pow7();
        let sbox_col = cur[COL_SBOX8 + s_idx];
        push_trans(active_t8.mul(sbox_col.sub(sbox_in)));
        st8[0] = sbox_col;
        s_idx += 1;
        apply_internal_matrix_in_place(&mut st8, &INTERNAL_DIAG_T8);
    }
    for f in 0..4 {
        let r = 26 + f;
        for i in 0..8 {
            let sbox_in = st8[i].add(rcs8[r][i]).pow7();
            let sbox_col = cur[COL_SBOX8 + s_idx];
            push_trans(active_t8.mul(sbox_col.sub(sbox_in)));
            st8[i] = sbox_col;
            s_idx += 1;
        }
        apply_external_matrix_in_place(&mut st8);
    }
    let cur_out8 = st8;

    // 3. Poseidon2 t=12 S-box constraints (if enabled)
    let mut cur_out12 = [Fp::ZERO; 12];
    if has_t12 {
        let mut st12 = [Fp::ZERO; 12];
        for i in 0..12 {
            st12[i] = cur[COL_IN12 + i];
        }
        apply_external_matrix_in_place(&mut st12);
        let rcs12 = &round_constants_t12().rounds;
        let mut s12 = 0usize;
        for r in 0..4 {
            for i in 0..12 {
                let sbox_in = st12[i].add(rcs12[r][i]).pow7();
                let sbox_col = cur[COL_SBOX12 + s12];
                push_trans(is_t12.mul(sbox_col.sub(sbox_in)));
                st12[i] = sbox_col;
                s12 += 1;
            }
            apply_external_matrix_in_place(&mut st12);
        }
        for p in 0..22 {
            let r = 4 + p;
            let sbox_in = st12[0].add(rcs12[r][0]).pow7();
            let sbox_col = cur[COL_SBOX12 + s12];
            push_trans(is_t12.mul(sbox_col.sub(sbox_in)));
            st12[0] = sbox_col;
            s12 += 1;
            apply_internal_matrix_in_place(&mut st12, &INTERNAL_DIAG_T12);
        }
        for f in 0..4 {
            let r = 26 + f;
            for i in 0..12 {
                let sbox_in = st12[i].add(rcs12[r][i]).pow7();
                let sbox_col = cur[COL_SBOX12 + s12];
                push_trans(is_t12.mul(sbox_col.sub(sbox_in)));
                st12[i] = sbox_col;
                s12 += 1;
            }
            apply_external_matrix_in_place(&mut st12);
        }
        cur_out12 = st12;
    }

    // 4. Leaf sponge & telemetry constraints
    let leaf1_t8 = is_leaf1.mul(Fp::ONE.sub(is_t12));
    // Initial capacity [20250777, 8, 1, 0]
    push_trans(leaf1_t8.mul(cur[COL_IN8 + 4].sub(Fp::new(DOMAIN_TAG_LEAF))));
    push_trans(leaf1_t8.mul(cur[COL_IN8 + 5].sub(Fp::new(8))));
    push_trans(leaf1_t8.mul(cur[COL_IN8 + 6].sub(Fp::ONE)));
    push_trans(leaf1_t8.mul(cur[COL_IN8 + 7]));

    // leaf1_t8 -> next is leaf2 (and backward/entry guard: next is leaf2 => cur is leaf1_t8)
    push_trans(leaf1_t8.mul(Fp::ONE.sub(next[COL_IS_LEAF2])));
    push_trans(next[COL_IS_LEAF2].mul(Fp::ONE.sub(leaf1_t8)));
    push_trans(leaf1_t8.mul(next[COL_NODE_ID].sub(node_id)));
    for j in 4..8 {
        push_trans(leaf1_t8.mul(next[COL_IN8 + j].sub(cur_out8[j])));
    }
    push_trans(leaf1_t8.mul(next[COL_IN8 + 1].sub(cur_out8[1]).sub(next[COL_PASSES])));
    push_trans(leaf1_t8.mul(next[COL_IN8 + 2].sub(cur_out8[2]).sub(next[COL_RESIDUAL])));

    // leaf2 telemetry checks & -> leaf3 transition
    push_trans(is_leaf2.mul(passes.sub(Fp::new(4))));
    push_trans(is_leaf2.mul(residual));
    push_trans(is_leaf2.mul(raw_pii));
    push_trans(is_leaf2.mul(Fp::ONE.sub(next[COL_IS_LEAF3])));
    push_trans(is_leaf2.mul(next[COL_NODE_ID].sub(node_id)));
    push_trans(is_leaf2.mul(next[COL_IN8].sub(cur_out8[0].add(Fp::ONE))));
    for j in 1..8 {
        push_trans(is_leaf2.mul(next[COL_IN8 + j].sub(cur_out8[j])));
    }

    if has_t12 {
        let leaf1_t12 = is_leaf1.mul(is_t12);
        // Backward/entry guard: next is leaf3 => cur must be is_leaf2 or leaf1_t12;
        // and is_leaf2 must not splice into is_t12=1 on the next row.
        push_trans(next[COL_IS_LEAF3].mul(Fp::ONE.sub(is_leaf2).sub(leaf1_t12)));
        push_trans(is_leaf2.mul(next[COL_IS_T12]));

        push_trans(leaf1_t12.mul(cur[COL_IN12 + 8].sub(Fp::new(DOMAIN_TAG_LEAF))));
        push_trans(leaf1_t12.mul(cur[COL_IN12 + 9].sub(Fp::new(8))));
        push_trans(leaf1_t12.mul(cur[COL_IN12 + 10].sub(Fp::ONE)));
        push_trans(leaf1_t12.mul(cur[COL_IN12 + 11]));
        push_trans(leaf1_t12.mul(cur[COL_IN12 + 5].sub(passes)));
        push_trans(leaf1_t12.mul(cur[COL_IN12 + 6].sub(residual)));
        push_trans(leaf1_t12.mul(passes.sub(Fp::new(4))));
        push_trans(leaf1_t12.mul(residual));
        push_trans(leaf1_t12.mul(raw_pii));

        push_trans(leaf1_t12.mul(Fp::ONE.sub(next[COL_IS_LEAF3])));
        push_trans(leaf1_t12.mul(Fp::ONE.sub(next[COL_IS_T12])));
        push_trans(leaf1_t12.mul(next[COL_NODE_ID].sub(node_id)));
        push_trans(leaf1_t12.mul(next[COL_IN12].sub(cur_out12[0].add(Fp::ONE))));
        for j in 1..12 {
            push_trans(leaf1_t12.mul(next[COL_IN12 + j].sub(cur_out12[j])));
        }
    } else {
        // Backward/entry guard: next is leaf3 => cur must be is_leaf2
        push_trans(next[COL_IS_LEAF3].mul(Fp::ONE.sub(is_leaf2)));
    }

    // Empty pad leaf: [0, 1, 0, 0, 20250000, 1, 1, 0]
    let pad_expect = [
        Fp::ZERO,
        Fp::ONE,
        Fp::ZERO,
        Fp::ZERO,
        Fp::new(DOMAIN_TAG_EMPTY_LEAF),
        Fp::ONE,
        Fp::ONE,
        Fp::ZERO,
    ];
    for j in 0..8 {
        push_trans(is_empty_pad.mul(cur[COL_IN8 + j].sub(pad_expect[j])));
    }

    // Root row checks
    push_trans(is_root.mul(node_id.sub(Fp::ONE)));
    for k in 0..4 {
        push_trans(is_root.mul(cur_out8[k].sub(merkle_root[k])));
    }

    // 5. Merkle bus running-product transition:
    // Produced digest (on is_leaf3 + is_empty_pad + is_merkle - is_root)
    let a2 = alpha.mul(alpha);
    let a3 = a2.mul(alpha);
    let a4 = a3.mul(alpha);

    let mut prod_digest = [Fp::ZERO; 4];
    for k in 0..4 {
        prod_digest[k] = if has_t12 {
            cur_out8[k].add(is_t12.mul(cur_out12[k].sub(cur_out8[k])))
        } else {
            cur_out8[k]
        };
    }
    let prod_flag = is_leaf3.add(is_empty_pad).add(is_merkle).sub(is_root);
    let prod_fp = node_id
        .add(alpha.mul(prod_digest[0]))
        .add(a2.mul(prod_digest[1]))
        .add(a3.mul(prod_digest[2]))
        .add(a4.mul(prod_digest[3]));
    let p_eff = Fp::ONE.sub(prod_flag).add(prod_flag.mul(beta.sub(prod_fp)));

    // Consumed children (left & right) when is_merkle == 1
    let two_id = node_id.add(node_id);
    let two_id_plus_1 = two_id.add(Fp::ONE);
    let left0 = cur[COL_IN8].sub(Fp::new(MERKLE_INTERNAL_TAG));
    let cons_l_fp = two_id
        .add(alpha.mul(left0))
        .add(a2.mul(cur[COL_IN8 + 1]))
        .add(a3.mul(cur[COL_IN8 + 2]))
        .add(a4.mul(cur[COL_IN8 + 3]));
    let cons_r_fp = two_id_plus_1
        .add(alpha.mul(cur[COL_IN8 + 4]))
        .add(a2.mul(cur[COL_IN8 + 5]))
        .add(a3.mul(cur[COL_IN8 + 6]))
        .add(a4.mul(cur[COL_IN8 + 7]));

    let cl_eff = Fp::ONE.sub(is_merkle).add(is_merkle.mul(beta.sub(cons_l_fp)));
    let cr_eff = Fp::ONE.sub(is_merkle).add(is_merkle.mul(beta.sub(cons_r_fp)));

    let bus_trans = aux_next.mul(cl_eff).mul(cr_eff).sub(aux_cur.mul(p_eff));
    push_trans(bus_trans);

    // 6. Boundary constraints at row 0 (x = 1): is_root == 1, is_merkle == 1, Z == 1,
    // and row 0 cannot start directly at is_leaf2 or is_leaf3.
    let b0 = is_root.sub(Fp::ONE);
    let b1 = is_merkle.sub(Fp::ONE);
    let b2 = aux_cur.sub(Fp::ONE);
    let b3 = is_leaf2;
    let b4 = is_leaf3;
    let g2 = gamma.mul(gamma);
    let g3 = g2.mul(gamma);
    let g4 = g3.mul(gamma);
    let bnd_acc = b0
        .add(gamma.mul(b1))
        .add(g2.mul(b2))
        .add(g3.mul(b3))
        .add(g4.mul(b4));

    (trans_acc, bnd_acc)
}

pub fn prove_batch_stark(
    receipts: &[ReceiptWitness],
    expected_merkle_root: Option<[Fp; 4]>,
) -> Result<StarkProof, String> {
    if receipts.is_empty() {
        return Err("Cannot generate STARK proof for empty receipt batch".to_string());
    }

    let n = receipts.len();
    let tree_width = n.next_power_of_two().max(2);
    let has_t12 = receipts.iter().any(|r| r.width == 12);
    let main_cols = if has_t12 { MAIN_COLS_T12 } else { MAIN_COLS_T8 };

    // Build canonical Merkle tree bottom-up (heap-indexed 1 .. 2*tree_width)
    let mut nodes = vec![[Fp::ZERO; 4]; 2 * tree_width];
    let empty_leaf = poseidon2_sponge_commit(&[Fp::ZERO], DOMAIN_TAG_EMPTY_LEAF, 8);
    for i in 0..tree_width {
        nodes[tree_width + i] = if i < n {
            receipts[i].leaf_limbs
        } else {
            empty_leaf
        };
    }
    for u in (1..tree_width).rev() {
        nodes[u] = poseidon2_compress_pair(&nodes[2 * u], &nodes[2 * u + 1]);
    }
    let merkle_root = nodes[1];
    if let Some(exp) = expected_merkle_root {
        if exp != merkle_root {
            return Err("Computed Poseidon2 Merkle root mismatches expectedMerkleRootHex".to_string());
        }
    }

    // Count required trace rows:
    // Row 0: root internal node (u = 1)
    // Remaining internal nodes: u = 2 .. tree_width - 1 (tree_width - 2 rows)
    // Leaves: 3 rows per t=8 receipt, 2 rows per t=12 receipt, 1 row per empty pad leaf
    let mut used_rows = 1 + (tree_width - 2);
    for r in receipts {
        used_rows += if r.width == 12 { 2 } else { 3 };
    }
    used_rows += tree_width - n;

    let trace_len = used_rows.next_power_of_two().max(8);
    let mut trace = vec![vec![Fp::ZERO; main_cols]; trace_len];

    // Row 0: root internal node u = 1
    {
        let row = &mut trace[0];
        row[COL_IS_MERKLE] = Fp::ONE;
        row[COL_IS_ROOT] = Fp::ONE;
        row[COL_NODE_ID] = Fp::ONE;
        let left = nodes[2];
        let right = nodes[3];
        let state_in = [
            left[0].add(Fp::new(MERKLE_INTERNAL_TAG)),
            left[1],
            left[2],
            left[3],
            right[0],
            right[1],
            right[2],
            right[3],
        ];
        let out = fill_poseidon2_t8_row(row, state_in);
        debug_assert_eq!([out[0], out[1], out[2], out[3]], merkle_root);
    }

    let mut row_cursor = 1usize;

    // Leaves
    for i in 0..tree_width {
        let node_id = Fp::new((tree_width + i) as u64);
        if i < n {
            let w = &receipts[i];
            if w.width == 8 {
                let s1_in = [
                    w.fields[0],
                    w.fields[1],
                    w.fields[2],
                    w.fields[3],
                    Fp::new(DOMAIN_TAG_LEAF),
                    Fp::new(8),
                    Fp::ONE,
                    Fp::ZERO,
                ];
                trace[row_cursor][COL_IS_LEAF1] = Fp::ONE;
                trace[row_cursor][COL_NODE_ID] = node_id;
                let s1_out = fill_poseidon2_t8_row(&mut trace[row_cursor], s1_in);
                row_cursor += 1;

                let s2_in = [
                    s1_out[0].add(w.fields[4]),
                    s1_out[1].add(w.fields[5]),
                    s1_out[2].add(w.fields[6]),
                    s1_out[3].add(w.fields[7]),
                    s1_out[4],
                    s1_out[5],
                    s1_out[6],
                    s1_out[7],
                ];
                trace[row_cursor][COL_IS_LEAF2] = Fp::ONE;
                trace[row_cursor][COL_NODE_ID] = node_id;
                trace[row_cursor][COL_PASSES] = Fp::new(w.passes_completed);
                trace[row_cursor][COL_RESIDUAL] = Fp::new(w.residual_non_zero_bytes);
                trace[row_cursor][COL_RAW_PII] = Fp::new(w.raw_pii_bytes_in_receipt);
                let s2_out = fill_poseidon2_t8_row(&mut trace[row_cursor], s2_in);
                row_cursor += 1;

                let s3_in = [
                    s2_out[0].add(Fp::ONE),
                    s2_out[1],
                    s2_out[2],
                    s2_out[3],
                    s2_out[4],
                    s2_out[5],
                    s2_out[6],
                    s2_out[7],
                ];
                trace[row_cursor][COL_IS_LEAF3] = Fp::ONE;
                trace[row_cursor][COL_NODE_ID] = node_id;
                let _s3_out = fill_poseidon2_t8_row(&mut trace[row_cursor], s3_in);
                row_cursor += 1;
            } else {
                let s1_in = [
                    w.fields[0],
                    w.fields[1],
                    w.fields[2],
                    w.fields[3],
                    w.fields[4],
                    w.fields[5],
                    w.fields[6],
                    w.fields[7],
                    Fp::new(DOMAIN_TAG_LEAF),
                    Fp::new(8),
                    Fp::ONE,
                    Fp::ZERO,
                ];
                trace[row_cursor][COL_IS_LEAF1] = Fp::ONE;
                trace[row_cursor][COL_IS_T12] = Fp::ONE;
                trace[row_cursor][COL_NODE_ID] = node_id;
                trace[row_cursor][COL_PASSES] = Fp::new(w.passes_completed);
                trace[row_cursor][COL_RESIDUAL] = Fp::new(w.residual_non_zero_bytes);
                trace[row_cursor][COL_RAW_PII] = Fp::new(w.raw_pii_bytes_in_receipt);
                let s1_out = fill_poseidon2_t12_row(&mut trace[row_cursor], s1_in);
                row_cursor += 1;

                let mut s2_in = s1_out;
                s2_in[0] = s2_in[0].add(Fp::ONE);
                trace[row_cursor][COL_IS_LEAF3] = Fp::ONE;
                trace[row_cursor][COL_IS_T12] = Fp::ONE;
                trace[row_cursor][COL_NODE_ID] = node_id;
                let _s2_out = fill_poseidon2_t12_row(&mut trace[row_cursor], s2_in);
                row_cursor += 1;
            }
        } else {
            let pad_in = [
                Fp::ZERO,
                Fp::ONE,
                Fp::ZERO,
                Fp::ZERO,
                Fp::new(DOMAIN_TAG_EMPTY_LEAF),
                Fp::ONE,
                Fp::ONE,
                Fp::ZERO,
            ];
            trace[row_cursor][COL_IS_EMPTY_PAD] = Fp::ONE;
            trace[row_cursor][COL_NODE_ID] = node_id;
            let _out = fill_poseidon2_t8_row(&mut trace[row_cursor], pad_in);
            row_cursor += 1;
        }
    }

    // Internal nodes u = 2 .. tree_width - 1
    for u in 2..tree_width {
        let left = nodes[2 * u];
        let right = nodes[2 * u + 1];
        let state_in = [
            left[0].add(Fp::new(MERKLE_INTERNAL_TAG)),
            left[1],
            left[2],
            left[3],
            right[0],
            right[1],
            right[2],
            right[3],
        ];
        trace[row_cursor][COL_IS_MERKLE] = Fp::ONE;
        trace[row_cursor][COL_NODE_ID] = Fp::new(u as u64);
        let _out = fill_poseidon2_t8_row(&mut trace[row_cursor], state_in);
        row_cursor += 1;
    }
    debug_assert_eq!(row_cursor, used_rows);

    // Phase 1: Interpolate main trace columns & LDE on coset g * H_lde
    let lde_len = trace_len * BLOWUP_FACTOR;
    let shift = Fp::new(MULTIPLICATIVE_GEN);

    let mut main_coeffs = Vec::with_capacity(main_cols);
    let mut main_lde_cols = Vec::with_capacity(main_cols);
    for c in 0..main_cols {
        let col_evals: Vec<Fp> = (0..trace_len).map(|r| trace[r][c]).collect();
        let coeffs = interpolate_subgroup(&col_evals);
        let lde = coset_eval_from_coeffs(&coeffs, lde_len, shift);
        main_coeffs.push(coeffs);
        main_lde_cols.push(lde);
    }

    let mut main_lde_rows = vec![vec![Fp::ZERO; main_cols]; lde_len];
    for r in 0..lde_len {
        for c in 0..main_cols {
            main_lde_rows[r][c] = main_lde_cols[c][r];
        }
    }
    let main_tree = MerkleTree::from_rows(&main_lde_rows);
    let main_root = main_tree.root();

    // Fiat-Shamir Challenger
    let mut chal = Poseidon2Challenger::new(DOMAIN_TAG_STARK_CHALLENGER);
    chal.observe(Fp::new(n as u64));
    chal.observe(Fp::new(tree_width as u64));
    chal.observe(Fp::new(trace_len as u64));
    chal.observe(Fp::new(if has_t12 { 1 } else { 0 }));
    chal.observe_slice(&merkle_root);
    chal.observe_slice(&main_root);

    let alpha = chal.sample_fp();
    let beta = chal.sample_fp();

    // Phase 2: Build bus running product Z
    let a2 = alpha.mul(alpha);
    let a3 = a2.mul(alpha);
    let a4 = a3.mul(alpha);
    let mut aux_col = vec![Fp::ZERO; trace_len];
    aux_col[0] = Fp::ONE;

    let mut nums = Vec::with_capacity(trace_len);
    let mut denoms = Vec::with_capacity(trace_len);
    for r in 0..trace_len {
        let row = &trace[r];
        let is_leaf3 = row[COL_IS_LEAF3];
        let is_empty_pad = row[COL_IS_EMPTY_PAD];
        let is_merkle = row[COL_IS_MERKLE];
        let is_root = row[COL_IS_ROOT];
        let node_id = row[COL_NODE_ID];
        let is_t12 = if has_t12 { row[COL_IS_T12] } else { Fp::ZERO };

        // Compute outputs directly via poseidon2_permute (exact match to AIR degree-1 output)
        let out_digest = if is_t12.as_u64() == 1 {
            let mut st12 = [Fp::ZERO; 12];
            st12.copy_from_slice(&row[COL_IN12..COL_IN12 + 12]);
            poseidon2_permute_t12(&mut st12);
            [st12[0], st12[1], st12[2], st12[3]]
        } else {
            let mut st8 = [Fp::ZERO; 8];
            st8.copy_from_slice(&row[COL_IN8..COL_IN8 + 8]);
            poseidon2_permute_t8(&mut st8);
            [st8[0], st8[1], st8[2], st8[3]]
        };

        let prod_flag = is_leaf3.add(is_empty_pad).add(is_merkle).sub(is_root);
        let prod_fp = node_id
            .add(alpha.mul(out_digest[0]))
            .add(a2.mul(out_digest[1]))
            .add(a3.mul(out_digest[2]))
            .add(a4.mul(out_digest[3]));
        let p_eff = Fp::ONE.sub(prod_flag).add(prod_flag.mul(beta.sub(prod_fp)));

        let two_id = node_id.add(node_id);
        let two_id_p1 = two_id.add(Fp::ONE);
        let left0 = row[COL_IN8].sub(Fp::new(MERKLE_INTERNAL_TAG));
        let cons_l = two_id
            .add(alpha.mul(left0))
            .add(a2.mul(row[COL_IN8 + 1]))
            .add(a3.mul(row[COL_IN8 + 2]))
            .add(a4.mul(row[COL_IN8 + 3]));
        let cons_r = two_id_p1
            .add(alpha.mul(row[COL_IN8 + 4]))
            .add(a2.mul(row[COL_IN8 + 5]))
            .add(a3.mul(row[COL_IN8 + 6]))
            .add(a4.mul(row[COL_IN8 + 7]));

        let cl_eff = Fp::ONE.sub(is_merkle).add(is_merkle.mul(beta.sub(cons_l)));
        let cr_eff = Fp::ONE.sub(is_merkle).add(is_merkle.mul(beta.sub(cons_r)));

        nums.push(p_eff);
        denoms.push(cl_eff.mul(cr_eff));
    }

    let inv_denoms = batch_inv(&denoms).ok_or_else(|| "Bus denominator hit zero".to_string())?;
    for r in 0..(trace_len - 1) {
        aux_col[r + 1] = aux_col[r].mul(nums[r]).mul(inv_denoms[r]);
    }
    // Verify wrap-around back to row 0 == 1
    let wrap_val = aux_col[trace_len - 1]
        .mul(nums[trace_len - 1])
        .mul(inv_denoms[trace_len - 1]);
    if wrap_val != Fp::ONE {
        return Err("Merkle bus running-product wrap-around failed (unbalanced tree)".to_string());
    }

    let aux_coeffs = interpolate_subgroup(&aux_col);
    let aux_lde = coset_eval_from_coeffs(&aux_coeffs, lde_len, shift);
    let aux_tree = MerkleTree::from_fp_pairs(&aux_lde);
    let aux_root = aux_tree.root();
    chal.observe_slice(&aux_root);

    let gamma = chal.sample_fp();

    // Evaluate quotient Q(x) on coset D = shift * H_lde
    let w_lde = two_adic_root(lde_len.trailing_zeros());
    let mut x_vals = Vec::with_capacity(lde_len);
    let mut zh_vals = Vec::with_capacity(lde_len);
    let mut xm1_vals = Vec::with_capacity(lde_len);
    let mut cur_x = shift;
    for _ in 0..lde_len {
        x_vals.push(cur_x);
        zh_vals.push(cur_x.pow(trace_len as u64).sub(Fp::ONE));
        xm1_vals.push(cur_x.sub(Fp::ONE));
        cur_x = cur_x.mul(w_lde);
    }
    let inv_zh = batch_inv(&zh_vals).ok_or_else(|| "Z_H vanished on coset".to_string())?;
    let inv_xm1 = batch_inv(&xm1_vals).ok_or_else(|| "X-1 vanished on coset".to_string())?;

    let mut q_coset_evals = Vec::with_capacity(lde_len);
    for i in 0..lde_len {
        let next_i = (i + BLOWUP_FACTOR) % lde_len; // shifting by omega_T on H_lde is +BLOWUP_FACTOR
        let (t_c, b_c) = evaluate_air_constraints(
            &main_lde_rows[i],
            &main_lde_rows[next_i],
            aux_lde[i],
            aux_lde[next_i],
            alpha,
            beta,
            gamma,
            &merkle_root,
            has_t12,
        );
        q_coset_evals.push(t_c.mul(inv_zh[i]).add(b_c.mul(inv_xm1[i])));
    }

    // Recover coefficients of Q(X) on coset: INTT then divide by shift^k
    let mut q_coeffs = q_coset_evals;
    ntt_in_place(&mut q_coeffs, true);
    let inv_shift = shift.inv().unwrap();
    let mut inv_shift_pow = Fp::ONE;
    for coeff in q_coeffs.iter_mut() {
        *coeff = coeff.mul(inv_shift_pow);
        inv_shift_pow = inv_shift_pow.mul(inv_shift);
    }

    // Verify high-degree coefficients [NUM_QUOTIENT_CHUNKS * trace_len .. lde_len) are strictly ZERO!
    let max_q_deg = NUM_QUOTIENT_CHUNKS * trace_len;
    for (deg, &c) in q_coeffs.iter().enumerate().skip(max_q_deg) {
        if c != Fp::ZERO {
            return Err(format!(
                "AIR constraint residual non-zero at quotient degree {} (soundness check failed)",
                deg
            ));
        }
    }

    let mut quot_chunk_coeffs = Vec::with_capacity(NUM_QUOTIENT_CHUNKS);
    let mut quot_chunk_lde = Vec::with_capacity(NUM_QUOTIENT_CHUNKS);
    for j in 0..NUM_QUOTIENT_CHUNKS {
        let chunk = q_coeffs[j * trace_len..(j + 1) * trace_len].to_vec();
        let lde = coset_eval_from_coeffs(&chunk, lde_len, shift);
        quot_chunk_coeffs.push(chunk);
        quot_chunk_lde.push(lde);
    }

    let mut quot_lde_rows = vec![vec![Fp::ZERO; NUM_QUOTIENT_CHUNKS]; lde_len];
    for i in 0..lde_len {
        for j in 0..NUM_QUOTIENT_CHUNKS {
            quot_lde_rows[i][j] = quot_chunk_lde[j][i];
        }
    }
    let quot_tree = MerkleTree::from_rows(&quot_lde_rows);
    let quot_root = quot_tree.root();
    chal.observe_slice(&quot_root);

    // Sample out-of-domain point z outside H and D
    let mut z = chal.sample_fp();
    while z == Fp::ZERO || z.pow(trace_len as u64) == Fp::ONE || z.pow(lde_len as u64) == shift.pow(lde_len as u64) {
        z = z.add(Fp::ONE);
    }
    let w_trace = two_adic_root(trace_len.trailing_zeros());
    let wz = z.mul(w_trace);

    let ood_main_z: Vec<Fp> = main_coeffs.iter().map(|c| eval_poly(c, z)).collect();
    let ood_main_wz: Vec<Fp> = main_coeffs.iter().map(|c| eval_poly(c, wz)).collect();
    let ood_aux_z = eval_poly(&aux_coeffs, z);
    let ood_aux_wz = eval_poly(&aux_coeffs, wz);
    let ood_quot_z: Vec<Fp> = quot_chunk_coeffs.iter().map(|c| eval_poly(c, z)).collect();

    chal.observe_slice(&ood_main_z);
    chal.observe_slice(&ood_main_wz);
    chal.observe(ood_aux_z);
    chal.observe(ood_aux_wz);
    chal.observe_slice(&ood_quot_z);

    let zeta = chal.sample_fp();

    // Build DEEP polynomial evaluations on coset D:
    // D(x) = sum_c zeta^c (M_c(x) - M_c(z))/(x-z) + sum_c zeta^(C+c) (M_c(x) - M_c(wz))/(x-wz)
    //      + zeta^(2C) (A(x)-A(z))/(x-z) + zeta^(2C+1) (A(x)-A(wz))/(x-wz)
    //      + sum_j zeta^(2C+2+j) (Q_j(x)-Q_j(z))/(x-z)
    let mut xz_vals = Vec::with_capacity(lde_len);
    let mut xwz_vals = Vec::with_capacity(lde_len);
    for &x in &x_vals {
        xz_vals.push(x.sub(z));
        xwz_vals.push(x.sub(wz));
    }
    let inv_xz = batch_inv(&xz_vals).unwrap();
    let inv_xwz = batch_inv(&xwz_vals).unwrap();

    let mut deep_evals = Vec::with_capacity(lde_len);
    for i in 0..lde_len {
        let mut num_z = Fp::ZERO;
        let mut num_wz = Fp::ZERO;
        let mut z_pow = Fp::ONE;
        for c in 0..main_cols {
            num_z = num_z.add(z_pow.mul(main_lde_rows[i][c].sub(ood_main_z[c])));
            z_pow = z_pow.mul(zeta);
        }
        for c in 0..main_cols {
            num_wz = num_wz.add(z_pow.mul(main_lde_rows[i][c].sub(ood_main_wz[c])));
            z_pow = z_pow.mul(zeta);
        }
        num_z = num_z.add(z_pow.mul(aux_lde[i].sub(ood_aux_z)));
        z_pow = z_pow.mul(zeta);
        num_wz = num_wz.add(z_pow.mul(aux_lde[i].sub(ood_aux_wz)));
        z_pow = z_pow.mul(zeta);
        for j in 0..NUM_QUOTIENT_CHUNKS {
            num_z = num_z.add(z_pow.mul(quot_lde_rows[i][j].sub(ood_quot_z[j])));
            z_pow = z_pow.mul(zeta);
        }
        deep_evals.push(num_z.mul(inv_xz[i]).add(num_wz.mul(inv_xwz[i])));
    }

    // FRI commit phase: fold deep_evals down from lde_len -> FRI_FINAL_SIZE
    let mut fri_layers_evals: Vec<Vec<Fp>> = Vec::new();
    let mut fri_trees: Vec<MerkleTree> = Vec::new();
    let mut fri_roots: Vec<[Fp; 4]> = Vec::new();

    let mut cur_evals = deep_evals;
    let mut cur_shift = shift;
    let mut cur_w = w_lde;
    let inv_two = Fp::new(2).inv().unwrap();

    while cur_evals.len() > FRI_FINAL_SIZE {
        let cur_n = cur_evals.len();
        let half = cur_n / 2;
        let fri_beta = chal.sample_fp();

        // Compute x values for first half
        let mut xs = Vec::with_capacity(half);
        let mut x = cur_shift;
        for _ in 0..half {
            xs.push(x);
            x = x.mul(cur_w);
        }
        let inv_2xs: Vec<Fp> = batch_inv(&xs)
            .unwrap()
            .into_iter()
            .map(|v| v.mul(inv_two))
            .collect();

        let mut next_evals = Vec::with_capacity(half);
        for i in 0..half {
            let f_pos = cur_evals[i];
            let f_neg = cur_evals[i + half];
            let even = f_pos.add(f_neg).mul(inv_two);
            let odd = f_pos.sub(f_neg).mul(inv_2xs[i]);
            next_evals.push(even.add(fri_beta.mul(odd)));
        }

        if next_evals.len() > FRI_FINAL_SIZE {
            let tree = MerkleTree::from_fp_pairs(&next_evals);
            let root = tree.root();
            chal.observe_slice(&root);
            fri_roots.push(root);
            fri_trees.push(tree);
        }
        fri_layers_evals.push(next_evals.clone());
        cur_evals = next_evals;
        cur_shift = cur_shift.square();
        cur_w = cur_w.square();
    }

    // Final polynomial interpolation on cur_shift * H_{FRI_FINAL_SIZE} -> degree < 2 (2 coeffs)
    let mut final_coeffs = cur_evals.clone();
    ntt_in_place(&mut final_coeffs, true);
    let inv_cs = cur_shift.inv().unwrap();
    let mut inv_csp = Fp::ONE;
    for c in final_coeffs.iter_mut() {
        *c = c.mul(inv_csp);
        inv_csp = inv_csp.mul(inv_cs);
    }
    let fri_final_poly = vec![final_coeffs[0], final_coeffs[1]];
    chal.observe_slice(&fri_final_poly);

    // Query phase
    let half_lde = lde_len / 2;
    let mut queries = Vec::with_capacity(NUM_FRI_QUERIES);
    for _ in 0..NUM_FRI_QUERIES {
        let q0 = chal.sample_index(half_lde);
        let q0_neg = q0 + half_lde;

        let mut fri_openings = Vec::with_capacity(fri_trees.len());
        let mut idx = q0;
        let mut layer_len = half_lde;
        for (layer_idx, tree) in fri_trees.iter().enumerate() {
            let half = layer_len / 2;
            let pos = idx % half;
            let neg = pos + half;
            let evals = &fri_layers_evals[layer_idx];
            fri_openings.push(FriQueryLayerOpening {
                val: evals[pos],
                val_sibs: tree.open(pos),
                neg_val: evals[neg],
                neg_sibs: tree.open(neg),
            });
            idx = pos;
            layer_len = half;
        }

        queries.push(StarkQueryOpening {
            index: q0,
            main_row: main_lde_rows[q0].clone(),
            main_sibs: main_tree.open(q0),
            main_neg_row: main_lde_rows[q0_neg].clone(),
            main_neg_sibs: main_tree.open(q0_neg),
            aux_val: aux_lde[q0],
            aux_sibs: aux_tree.open(q0),
            aux_neg_val: aux_lde[q0_neg],
            aux_neg_sibs: aux_tree.open(q0_neg),
            quot_row: quot_lde_rows[q0].clone(),
            quot_sibs: quot_tree.open(q0),
            quot_neg_row: quot_lde_rows[q0_neg].clone(),
            quot_neg_sibs: quot_tree.open(q0_neg),
            fri_layers: fri_openings,
        });
    }

    Ok(StarkProof {
        receipt_count: n,
        tree_width,
        trace_len,
        has_t12,
        merkle_root,
        main_root,
        aux_root,
        quot_root,
        ood_main_z,
        ood_main_wz,
        ood_aux_z,
        ood_aux_wz,
        ood_quot_z,
        fri_roots,
        fri_final_poly,
        queries,
    })
}

pub fn verify_batch_stark(proof: &StarkProof, expected_merkle_root: [Fp; 4]) -> Result<(), String> {
    if proof.receipt_count == 0
        || !proof.tree_width.is_power_of_two()
        || proof.tree_width < proof.receipt_count
        || !proof.trace_len.is_power_of_two()
        || proof.trace_len < 8
    {
        return Err("Invalid STARK batch dimensions".to_string());
    }
    if proof.merkle_root != expected_merkle_root {
        return Err("STARK merkleRootHex mismatches expectedMerkleRootHex".to_string());
    }
    let main_cols = if proof.has_t12 {
        MAIN_COLS_T12
    } else {
        MAIN_COLS_T8
    };
    if proof.ood_main_z.len() != main_cols
        || proof.ood_main_wz.len() != main_cols
        || proof.ood_quot_z.len() != NUM_QUOTIENT_CHUNKS
        || proof.fri_final_poly.len() != 2
        || proof.queries.len() != NUM_FRI_QUERIES
    {
        return Err("Malformed STARK proof vector lengths".to_string());
    }

    let lde_len = proof.trace_len * BLOWUP_FACTOR;
    let mut expected_fri_layers = 0usize;
    let mut sz = lde_len;
    while sz > FRI_FINAL_SIZE {
        sz /= 2;
        if sz > FRI_FINAL_SIZE {
            expected_fri_layers += 1;
        }
    }
    if proof.fri_roots.len() != expected_fri_layers {
        return Err("Invalid FRI commitment layer count".to_string());
    }

    // Reconstruct Fiat-Shamir challenges
    let mut chal = Poseidon2Challenger::new(DOMAIN_TAG_STARK_CHALLENGER);
    chal.observe(Fp::new(proof.receipt_count as u64));
    chal.observe(Fp::new(proof.tree_width as u64));
    chal.observe(Fp::new(proof.trace_len as u64));
    chal.observe(Fp::new(if proof.has_t12 { 1 } else { 0 }));
    chal.observe_slice(&proof.merkle_root);
    chal.observe_slice(&proof.main_root);

    let alpha = chal.sample_fp();
    let beta = chal.sample_fp();

    chal.observe_slice(&proof.aux_root);
    let gamma = chal.sample_fp();

    chal.observe_slice(&proof.quot_root);
    let shift = Fp::new(MULTIPLICATIVE_GEN);
    let mut z = chal.sample_fp();
    while z == Fp::ZERO
        || z.pow(proof.trace_len as u64) == Fp::ONE
        || z.pow(lde_len as u64) == shift.pow(lde_len as u64)
    {
        z = z.add(Fp::ONE);
    }
    let w_trace = two_adic_root(proof.trace_len.trailing_zeros());
    let wz = z.mul(w_trace);

    // Check AIR algebraic identity at OOD point z
    let (trans_z, bnd_z) = evaluate_air_constraints(
        &proof.ood_main_z,
        &proof.ood_main_wz,
        proof.ood_aux_z,
        proof.ood_aux_wz,
        alpha,
        beta,
        gamma,
        &proof.merkle_root,
        proof.has_t12,
    );
    let inv_zh_z = z
        .pow(proof.trace_len as u64)
        .sub(Fp::ONE)
        .inv()
        .ok_or_else(|| "Invalid OOD z on trace domain".to_string())?;
    let inv_xm1_z = z
        .sub(Fp::ONE)
        .inv()
        .ok_or_else(|| "Invalid OOD z = 1".to_string())?;
    let rhs = trans_z.mul(inv_zh_z).add(bnd_z.mul(inv_xm1_z));

    let z_t = z.pow(proof.trace_len as u64);
    let mut lhs = Fp::ZERO;
    let mut z_t_pow = Fp::ONE;
    for &q_j in &proof.ood_quot_z {
        lhs = lhs.add(q_j.mul(z_t_pow));
        z_t_pow = z_t_pow.mul(z_t);
    }
    if lhs != rhs {
        return Err("OOD AIR quotient identity check failed".to_string());
    }

    chal.observe_slice(&proof.ood_main_z);
    chal.observe_slice(&proof.ood_main_wz);
    chal.observe(proof.ood_aux_z);
    chal.observe(proof.ood_aux_wz);
    chal.observe_slice(&proof.ood_quot_z);
    let zeta = chal.sample_fp();

    // Sample FRI betas
    let total_folds = (lde_len / FRI_FINAL_SIZE).trailing_zeros() as usize;
    let mut fri_betas = Vec::with_capacity(total_folds);
    for round in 0..total_folds {
        let b = chal.sample_fp();
        fri_betas.push(b);
        if round < proof.fri_roots.len() {
            chal.observe_slice(&proof.fri_roots[round]);
        }
    }
    chal.observe_slice(&proof.fri_final_poly);

    // Verify all FRI queries
    let half_lde = lde_len / 2;
    let w_lde = two_adic_root(lde_len.trailing_zeros());
    let inv_two = Fp::new(2).inv().unwrap();
    let expected_lde_depth = lde_len.trailing_zeros() as usize;

    let compute_deep = |x: Fp, main_row: &[Fp], aux_val: Fp, quot_row: &[Fp]| -> Option<Fp> {
        let inv_xz = x.sub(z).inv()?;
        let inv_xwz = x.sub(wz).inv()?;
        let mut num_z = Fp::ZERO;
        let mut num_wz = Fp::ZERO;
        let mut z_pow = Fp::ONE;
        for c in 0..main_cols {
            num_z = num_z.add(z_pow.mul(main_row[c].sub(proof.ood_main_z[c])));
            z_pow = z_pow.mul(zeta);
        }
        for c in 0..main_cols {
            num_wz = num_wz.add(z_pow.mul(main_row[c].sub(proof.ood_main_wz[c])));
            z_pow = z_pow.mul(zeta);
        }
        num_z = num_z.add(z_pow.mul(aux_val.sub(proof.ood_aux_z)));
        z_pow = z_pow.mul(zeta);
        num_wz = num_wz.add(z_pow.mul(aux_val.sub(proof.ood_aux_wz)));
        z_pow = z_pow.mul(zeta);
        for j in 0..NUM_QUOTIENT_CHUNKS {
            num_z = num_z.add(z_pow.mul(quot_row[j].sub(proof.ood_quot_z[j])));
            z_pow = z_pow.mul(zeta);
        }
        Some(num_z.mul(inv_xz).add(num_wz.mul(inv_xwz)))
    };

    for q in &proof.queries {
        let expected_idx = chal.sample_index(half_lde);
        if q.index != expected_idx {
            return Err("FRI query index mismatch against Fiat-Shamir".to_string());
        }
        if q.main_row.len() != main_cols
            || q.main_neg_row.len() != main_cols
            || q.quot_row.len() != NUM_QUOTIENT_CHUNKS
            || q.quot_neg_row.len() != NUM_QUOTIENT_CHUNKS
            || q.fri_layers.len() != proof.fri_roots.len()
        {
            return Err("Malformed FRI query payload".to_string());
        }
        let q0 = q.index;
        let q0_neg = q0 + half_lde;

        if q.main_sibs.len() != expected_lde_depth
            || q.main_neg_sibs.len() != expected_lde_depth
            || q.aux_sibs.len() != expected_lde_depth
            || q.aux_neg_sibs.len() != expected_lde_depth
            || q.quot_sibs.len() != expected_lde_depth
            || q.quot_neg_sibs.len() != expected_lde_depth
        {
            return Err("Invalid Merkle proof depth in query".to_string());
        }

        if !verify_merkle_row_opening(&q.main_row, q0, &q.main_sibs, &proof.main_root)
            || !verify_merkle_row_opening(&q.main_neg_row, q0_neg, &q.main_neg_sibs, &proof.main_root)
            || !verify_merkle_row_opening(&[q.aux_val], q0, &q.aux_sibs, &proof.aux_root)
            || !verify_merkle_row_opening(&[q.aux_neg_val], q0_neg, &q.aux_neg_sibs, &proof.aux_root)
            || !verify_merkle_row_opening(&q.quot_row, q0, &q.quot_sibs, &proof.quot_root)
            || !verify_merkle_row_opening(&q.quot_neg_row, q0_neg, &q.quot_neg_sibs, &proof.quot_root)
        {
            return Err("Merkle commitment verification failed in FRI query".to_string());
        }

        let x0 = shift.mul(w_lde.pow(q0 as u64));
        let x0_neg = x0.neg();
        let mut f_pos = compute_deep(x0, &q.main_row, q.aux_val, &q.quot_row)
            .ok_or_else(|| "DEEP denom zero".to_string())?;
        let mut f_neg = compute_deep(x0_neg, &q.main_neg_row, q.aux_neg_val, &q.quot_neg_row)
            .ok_or_else(|| "DEEP neg denom zero".to_string())?;

        let mut cur_x = x0;
        let mut cur_idx = q0;
        let mut cur_half = half_lde;

        for round in 0..total_folds {
            let even = f_pos.add(f_neg).mul(inv_two);
            let inv_2x = cur_x
                .inv()
                .ok_or_else(|| "Zero x in FRI fold".to_string())?
                .mul(inv_two);
            let odd = f_pos.sub(f_neg).mul(inv_2x);
            let folded = even.add(fri_betas[round].mul(odd));

            cur_x = cur_x.square();
            if round < proof.fri_roots.len() {
                let next_half = cur_half / 2;
                let pos = cur_idx % next_half;
                let neg = pos + next_half;
                let layer_open = &q.fri_layers[round];
                if layer_open.val_sibs.len() != cur_half.trailing_zeros() as usize
                    || layer_open.neg_sibs.len() != cur_half.trailing_zeros() as usize
                {
                    return Err("Invalid FRI layer Merkle depth".to_string());
                }
                if !verify_merkle_row_opening(
                    &[layer_open.val],
                    pos,
                    &layer_open.val_sibs,
                    &proof.fri_roots[round],
                ) || !verify_merkle_row_opening(
                    &[layer_open.neg_val],
                    neg,
                    &layer_open.neg_sibs,
                    &proof.fri_roots[round],
                ) {
                    return Err("FRI layer Merkle path verification failed".to_string());
                }
                // Check which side (pos vs neg) matches `cur_idx`
                let opened_target = if cur_idx < next_half {
                    layer_open.val
                } else {
                    layer_open.neg_val
                };
                if folded != opened_target {
                    return Err("FRI folding consistency mismatch".to_string());
                }
                f_pos = layer_open.val;
                f_neg = layer_open.neg_val;
                if cur_idx >= next_half {
                    cur_x = cur_x.neg();
                }
                cur_idx = pos;
                cur_half = next_half;
            } else {
                // Final layer: check against final polynomial c0 + c1 * cur_x
                let final_eval = proof.fri_final_poly[0].add(proof.fri_final_poly[1].mul(cur_x));
                if folded != final_eval {
                    return Err("FRI final low-degree polynomial check failed".to_string());
                }
            }
        }
    }

    Ok(())
}

// ============================================================================
// JSON SERIALIZATION / DESERIALIZATION OF STARK PROOF
// ============================================================================

fn limbs4_to_json_array(limbs: &[Fp; 4]) -> String {
    format!(
        "[\"{}\",\"{}\",\"{}\",\"{}\"]",
        limbs[0].as_u64(),
        limbs[1].as_u64(),
        limbs[2].as_u64(),
        limbs[3].as_u64()
    )
}

fn fp_slice_to_json(vals: &[Fp]) -> String {
    let mut s = String::from("[");
    for (i, v) in vals.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('"');
        s.push_str(&v.as_u64().to_string());
        s.push('"');
    }
    s.push(']');
    s
}

fn sibs_to_json(sibs: &[[Fp; 4]]) -> String {
    let mut s = String::from("[");
    for (i, sib) in sibs.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('"');
        s.push_str(&limbs4_to_hex(sib));
        s.push('"');
    }
    s.push(']');
    s
}

pub fn serialize_stark_proof_json(proof: &StarkProof) -> String {
    let mut out = String::new();
    out.push('{');
    out.push_str("\"schema\":\"VAK-DPDP2025-GOLDILOCKS-POSEIDON2-FRI-STARK-V1\",");
    out.push_str("\"field\":\"Goldilocks-64\",");
    out.push_str("\"primeDec\":\"18446744069414584321\",");
    out.push_str(&format!("\"receiptCount\":{},", proof.receipt_count));
    out.push_str(&format!("\"treeWidth\":{},", proof.tree_width));
    out.push_str(&format!("\"traceLength\":{},", proof.trace_len));
    out.push_str(&format!("\"blowupFactor\":{},", BLOWUP_FACTOR));
    out.push_str(&format!("\"friQueries\":{},", NUM_FRI_QUERIES));
    out.push_str(&format!("\"hasT12\":{},", proof.has_t12));
    out.push_str(&format!(
        "\"merkleRootHex\":{},",
        escape_json_str(&limbs4_to_hex(&proof.merkle_root))
    ));
    out.push_str(&format!(
        "\"merkleRootLimbs\":{},",
        limbs4_to_json_array(&proof.merkle_root)
    ));
    out.push_str(&format!(
        "\"mainTraceRootHex\":{},",
        escape_json_str(&limbs4_to_hex(&proof.main_root))
    ));
    out.push_str(&format!(
        "\"auxTraceRootHex\":{},",
        escape_json_str(&limbs4_to_hex(&proof.aux_root))
    ));
    out.push_str(&format!(
        "\"quotientRootHex\":{},",
        escape_json_str(&limbs4_to_hex(&proof.quot_root))
    ));
    out.push_str(&format!("\"oodMainZ\":{},", fp_slice_to_json(&proof.ood_main_z)));
    out.push_str(&format!("\"oodMainWz\":{},", fp_slice_to_json(&proof.ood_main_wz)));
    out.push_str(&format!("\"oodAuxZ\":\"{}\",", proof.ood_aux_z.as_u64()));
    out.push_str(&format!("\"oodAuxWz\":\"{}\",", proof.ood_aux_wz.as_u64()));
    out.push_str(&format!("\"oodQuotZ\":{},", fp_slice_to_json(&proof.ood_quot_z)));
    out.push_str(&format!("\"friRoots\":{},", sibs_to_json(&proof.fri_roots)));
    out.push_str(&format!(
        "\"friFinalPoly\":{},",
        fp_slice_to_json(&proof.fri_final_poly)
    ));
    out.push_str("\"queries\":[");
    for (qi, q) in proof.queries.iter().enumerate() {
        if qi > 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str(&format!("\"index\":{},", q.index));
        out.push_str(&format!("\"mainRow\":{},", fp_slice_to_json(&q.main_row)));
        out.push_str(&format!("\"mainSibs\":{},", sibs_to_json(&q.main_sibs)));
        out.push_str(&format!("\"mainNegRow\":{},", fp_slice_to_json(&q.main_neg_row)));
        out.push_str(&format!("\"mainNegSibs\":{},", sibs_to_json(&q.main_neg_sibs)));
        out.push_str(&format!("\"auxVal\":\"{}\",", q.aux_val.as_u64()));
        out.push_str(&format!("\"auxSibs\":{},", sibs_to_json(&q.aux_sibs)));
        out.push_str(&format!("\"auxNegVal\":\"{}\",", q.aux_neg_val.as_u64()));
        out.push_str(&format!("\"auxNegSibs\":{},", sibs_to_json(&q.aux_neg_sibs)));
        out.push_str(&format!("\"quotRow\":{},", fp_slice_to_json(&q.quot_row)));
        out.push_str(&format!("\"quotSibs\":{},", sibs_to_json(&q.quot_sibs)));
        out.push_str(&format!("\"quotNegRow\":{},", fp_slice_to_json(&q.quot_neg_row)));
        out.push_str(&format!("\"quotNegSibs\":{},", sibs_to_json(&q.quot_neg_sibs)));
        out.push_str("\"friLayers\":[");
        for (li, fl) in q.fri_layers.iter().enumerate() {
            if li > 0 {
                out.push(',');
            }
            out.push('{');
            out.push_str(&format!("\"val\":\"{}\",", fl.val.as_u64()));
            out.push_str(&format!("\"valSibs\":{},", sibs_to_json(&fl.val_sibs)));
            out.push_str(&format!("\"negVal\":\"{}\",", fl.neg_val.as_u64()));
            out.push_str(&format!("\"negSibs\":{}", sibs_to_json(&fl.neg_sibs)));
            out.push('}');
        }
        out.push(']');
        out.push('}');
    }
    out.push(']');
    out.push('}');
    out
}

fn parse_fp_val(v: &JsonValue) -> Result<Fp, String> {
    v.as_u64()
        .map(Fp::new)
        .ok_or_else(|| "Expected u64 field element".to_string())
}

fn parse_fp_vec(v: &JsonValue) -> Result<Vec<Fp>, String> {
    let arr = v.as_array().ok_or_else(|| "Expected array of Fp".to_string())?;
    arr.iter().map(parse_fp_val).collect()
}

fn parse_sibs_vec(v: &JsonValue) -> Result<Vec<[Fp; 4]>, String> {
    let arr = v.as_array().ok_or_else(|| "Expected array of hex digests".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| "Expected hex string".to_string())?;
        out.push(hex_to_limbs4(s)?);
    }
    Ok(out)
}

pub fn deserialize_stark_proof_json(val: &JsonValue) -> Result<StarkProof, String> {
    let receipt_count = val
        .get("receiptCount")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "Missing receiptCount".to_string())? as usize;
    let tree_width = val
        .get("treeWidth")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "Missing treeWidth".to_string())? as usize;
    let trace_len = val
        .get("traceLength")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "Missing traceLength".to_string())? as usize;
    let has_t12 = match val.get("hasT12") {
        Some(JsonValue::Bool(b)) => *b,
        _ => return Err("Missing hasT12".to_string()),
    };
    let merkle_root = hex_to_limbs4(
        val.get("merkleRootHex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing merkleRootHex".to_string())?,
    )?;
    let main_root = hex_to_limbs4(
        val.get("mainTraceRootHex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing mainTraceRootHex".to_string())?,
    )?;
    let aux_root = hex_to_limbs4(
        val.get("auxTraceRootHex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing auxTraceRootHex".to_string())?,
    )?;
    let quot_root = hex_to_limbs4(
        val.get("quotientRootHex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing quotientRootHex".to_string())?,
    )?;
    let ood_main_z = parse_fp_vec(val.get("oodMainZ").ok_or("Missing oodMainZ")?)?;
    let ood_main_wz = parse_fp_vec(val.get("oodMainWz").ok_or("Missing oodMainWz")?)?;
    let ood_aux_z = parse_fp_val(val.get("oodAuxZ").ok_or("Missing oodAuxZ")?)?;
    let ood_aux_wz = parse_fp_val(val.get("oodAuxWz").ok_or("Missing oodAuxWz")?)?;
    let ood_quot_z = parse_fp_vec(val.get("oodQuotZ").ok_or("Missing oodQuotZ")?)?;
    let fri_roots = parse_sibs_vec(val.get("friRoots").ok_or("Missing friRoots")?)?;
    let fri_final_poly = parse_fp_vec(val.get("friFinalPoly").ok_or("Missing friFinalPoly")?)?;

    let q_arr = val
        .get("queries")
        .and_then(|v| v.as_array())
        .ok_or("Missing queries")?;
    let mut queries = Vec::with_capacity(q_arr.len());
    for qv in q_arr {
        let index = qv
            .get("index")
            .and_then(|v| v.as_u64())
            .ok_or("Missing query.index")? as usize;
        let fl_arr = qv
            .get("friLayers")
            .and_then(|v| v.as_array())
            .ok_or("Missing query.friLayers")?;
        let mut fri_layers = Vec::with_capacity(fl_arr.len());
        for flv in fl_arr {
            fri_layers.push(FriQueryLayerOpening {
                val: parse_fp_val(flv.get("val").ok_or("Missing friLayer.val")?)?,
                val_sibs: parse_sibs_vec(flv.get("valSibs").ok_or("Missing friLayer.valSibs")?)?,
                neg_val: parse_fp_val(flv.get("negVal").ok_or("Missing friLayer.negVal")?)?,
                neg_sibs: parse_sibs_vec(flv.get("negSibs").ok_or("Missing friLayer.negSibs")?)?,
            });
        }
        queries.push(StarkQueryOpening {
            index,
            main_row: parse_fp_vec(qv.get("mainRow").ok_or("Missing mainRow")?)?,
            main_sibs: parse_sibs_vec(qv.get("mainSibs").ok_or("Missing mainSibs")?)?,
            main_neg_row: parse_fp_vec(qv.get("mainNegRow").ok_or("Missing mainNegRow")?)?,
            main_neg_sibs: parse_sibs_vec(qv.get("mainNegSibs").ok_or("Missing mainNegSibs")?)?,
            aux_val: parse_fp_val(qv.get("auxVal").ok_or("Missing auxVal")?)?,
            aux_sibs: parse_sibs_vec(qv.get("auxSibs").ok_or("Missing auxSibs")?)?,
            aux_neg_val: parse_fp_val(qv.get("auxNegVal").ok_or("Missing auxNegVal")?)?,
            aux_neg_sibs: parse_sibs_vec(qv.get("auxNegSibs").ok_or("Missing auxNegSibs")?)?,
            quot_row: parse_fp_vec(qv.get("quotRow").ok_or("Missing quotRow")?)?,
            quot_sibs: parse_sibs_vec(qv.get("quotSibs").ok_or("Missing quotSibs")?)?,
            quot_neg_row: parse_fp_vec(qv.get("quotNegRow").ok_or("Missing quotNegRow")?)?,
            quot_neg_sibs: parse_sibs_vec(qv.get("quotNegSibs").ok_or("Missing quotNegSibs")?)?,
            fri_layers,
        });
    }

    Ok(StarkProof {
        receipt_count,
        tree_width,
        trace_len,
        has_t12,
        merkle_root,
        main_root,
        aux_root,
        quot_root,
        ood_main_z,
        ood_main_wz,
        ood_aux_z,
        ood_aux_wz,
        ood_quot_z,
        fri_roots,
        fri_final_poly,
        queries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poseidon2::empty_leaf_limbs;

    fn make_valid_witness(width: usize, total_bytes: u64) -> ReceiptWitness {
        let fields = [
            Fp::new(0x1111_2222_3333),
            Fp::new(0x4444_5555_6666),
            Fp::new(0x7777_8888_9999),
            Fp::new(0xaaaa_bbbb_cccc),
            Fp::new(total_bytes),
            Fp::new(4),
            Fp::ZERO,
            Fp::new(1_760_000_000_000),
        ];
        let leaf_limbs = poseidon2_sponge_commit(&fields, DOMAIN_TAG_LEAF, width);
        ReceiptWitness {
            fields,
            width,
            passes_completed: 4,
            residual_non_zero_bytes: 0,
            raw_pii_bytes_in_receipt: 0,
            leaf_limbs,
        }
    }

    fn forge_proof_from_trace(
        trace: &[Vec<Fp>],
        receipt_count: usize,
        tree_width: usize,
        has_t12: bool,
        merkle_root: [Fp; 4],
    ) -> StarkProof {
        let trace_len = trace.len();
        let main_cols = trace[0].len();
        let lde_len = trace_len * BLOWUP_FACTOR;
        let shift = Fp::new(MULTIPLICATIVE_GEN);

        let mut main_coeffs = Vec::with_capacity(main_cols);
        let mut main_lde_cols = Vec::with_capacity(main_cols);
        for c in 0..main_cols {
            let col_evals: Vec<Fp> = (0..trace_len).map(|r| trace[r][c]).collect();
            let coeffs = interpolate_subgroup(&col_evals);
            let lde = coset_eval_from_coeffs(&coeffs, lde_len, shift);
            main_coeffs.push(coeffs);
            main_lde_cols.push(lde);
        }
        let mut main_lde_rows = vec![vec![Fp::ZERO; main_cols]; lde_len];
        for r in 0..lde_len {
            for c in 0..main_cols {
                main_lde_rows[r][c] = main_lde_cols[c][r];
            }
        }
        let main_tree = MerkleTree::from_rows(&main_lde_rows);
        let main_root = main_tree.root();

        let mut chal = Poseidon2Challenger::new(DOMAIN_TAG_STARK_CHALLENGER);
        chal.observe(Fp::new(receipt_count as u64));
        chal.observe(Fp::new(tree_width as u64));
        chal.observe(Fp::new(trace_len as u64));
        chal.observe(Fp::new(if has_t12 { 1 } else { 0 }));
        chal.observe_slice(&merkle_root);
        chal.observe_slice(&main_root);

        let alpha = chal.sample_fp();
        let beta = chal.sample_fp();

        let a2 = alpha.mul(alpha);
        let a3 = a2.mul(alpha);
        let a4 = a3.mul(alpha);
        let mut aux_col = vec![Fp::ZERO; trace_len];
        aux_col[0] = Fp::ONE;
        let mut nums = Vec::with_capacity(trace_len);
        let mut denoms = Vec::with_capacity(trace_len);
        for row in trace {
            let is_leaf3 = row[COL_IS_LEAF3];
            let is_empty_pad = row[COL_IS_EMPTY_PAD];
            let is_merkle = row[COL_IS_MERKLE];
            let is_root = row[COL_IS_ROOT];
            let node_id = row[COL_NODE_ID];
            let is_t12 = if has_t12 { row[COL_IS_T12] } else { Fp::ZERO };
            let out_digest = if is_t12.as_u64() == 1 {
                let mut st12 = [Fp::ZERO; 12];
                st12.copy_from_slice(&row[COL_IN12..COL_IN12 + 12]);
                poseidon2_permute_t12(&mut st12);
                [st12[0], st12[1], st12[2], st12[3]]
            } else {
                let mut st8 = [Fp::ZERO; 8];
                st8.copy_from_slice(&row[COL_IN8..COL_IN8 + 8]);
                poseidon2_permute_t8(&mut st8);
                [st8[0], st8[1], st8[2], st8[3]]
            };
            let prod_flag = is_leaf3.add(is_empty_pad).add(is_merkle).sub(is_root);
            let prod_fp = node_id
                .add(alpha.mul(out_digest[0]))
                .add(a2.mul(out_digest[1]))
                .add(a3.mul(out_digest[2]))
                .add(a4.mul(out_digest[3]));
            let p_eff = Fp::ONE.sub(prod_flag).add(prod_flag.mul(beta.sub(prod_fp)));
            let two_id = node_id.add(node_id);
            let two_id_p1 = two_id.add(Fp::ONE);
            let left0 = row[COL_IN8].sub(Fp::new(MERKLE_INTERNAL_TAG));
            let cons_l = two_id
                .add(alpha.mul(left0))
                .add(a2.mul(row[COL_IN8 + 1]))
                .add(a3.mul(row[COL_IN8 + 2]))
                .add(a4.mul(row[COL_IN8 + 3]));
            let cons_r = two_id_p1
                .add(alpha.mul(row[COL_IN8 + 4]))
                .add(a2.mul(row[COL_IN8 + 5]))
                .add(a3.mul(row[COL_IN8 + 6]))
                .add(a4.mul(row[COL_IN8 + 7]));
            let cl_eff = Fp::ONE.sub(is_merkle).add(is_merkle.mul(beta.sub(cons_l)));
            let cr_eff = Fp::ONE.sub(is_merkle).add(is_merkle.mul(beta.sub(cons_r)));
            nums.push(p_eff);
            denoms.push(cl_eff.mul(cr_eff));
        }
        let inv_denoms = batch_inv(&denoms).unwrap();
        for r in 0..(trace_len - 1) {
            aux_col[r + 1] = aux_col[r].mul(nums[r]).mul(inv_denoms[r]);
        }

        let aux_coeffs = interpolate_subgroup(&aux_col);
        let aux_lde = coset_eval_from_coeffs(&aux_coeffs, lde_len, shift);
        let aux_tree = MerkleTree::from_fp_pairs(&aux_lde);
        let aux_root = aux_tree.root();
        chal.observe_slice(&aux_root);
        let gamma = chal.sample_fp();

        let w_lde = two_adic_root(lde_len.trailing_zeros());
        let mut x_vals = Vec::with_capacity(lde_len);
        let mut zh_vals = Vec::with_capacity(lde_len);
        let mut xm1_vals = Vec::with_capacity(lde_len);
        let mut cur_x = shift;
        for _ in 0..lde_len {
            x_vals.push(cur_x);
            zh_vals.push(cur_x.pow(trace_len as u64).sub(Fp::ONE));
            xm1_vals.push(cur_x.sub(Fp::ONE));
            cur_x = cur_x.mul(w_lde);
        }
        let inv_zh = batch_inv(&zh_vals).unwrap();
        let inv_xm1 = batch_inv(&xm1_vals).unwrap();

        let mut q_coset_evals = Vec::with_capacity(lde_len);
        for i in 0..lde_len {
            let next_i = (i + BLOWUP_FACTOR) % lde_len;
            let (t_c, b_c) = evaluate_air_constraints(
                &main_lde_rows[i],
                &main_lde_rows[next_i],
                aux_lde[i],
                aux_lde[next_i],
                alpha,
                beta,
                gamma,
                &merkle_root,
                has_t12,
            );
            q_coset_evals.push(t_c.mul(inv_zh[i]).add(b_c.mul(inv_xm1[i])));
        }
        let mut q_coeffs = q_coset_evals;
        ntt_in_place(&mut q_coeffs, true);
        let inv_shift = shift.inv().unwrap();
        let mut inv_shift_pow = Fp::ONE;
        for coeff in q_coeffs.iter_mut() {
            *coeff = coeff.mul(inv_shift_pow);
            inv_shift_pow = inv_shift_pow.mul(inv_shift);
        }
        // Forger truncates Q(X) to the allowed NUM_QUOTIENT_CHUNKS and runs OOD/DEEP/FRI honestly
        let mut quot_chunk_coeffs = Vec::with_capacity(NUM_QUOTIENT_CHUNKS);
        let mut quot_chunk_lde = Vec::with_capacity(NUM_QUOTIENT_CHUNKS);
        for j in 0..NUM_QUOTIENT_CHUNKS {
            let chunk = q_coeffs[j * trace_len..(j + 1) * trace_len].to_vec();
            let lde = coset_eval_from_coeffs(&chunk, lde_len, shift);
            quot_chunk_coeffs.push(chunk);
            quot_chunk_lde.push(lde);
        }
        let mut quot_lde_rows = vec![vec![Fp::ZERO; NUM_QUOTIENT_CHUNKS]; lde_len];
        for i in 0..lde_len {
            for j in 0..NUM_QUOTIENT_CHUNKS {
                quot_lde_rows[i][j] = quot_chunk_lde[j][i];
            }
        }
        let quot_tree = MerkleTree::from_rows(&quot_lde_rows);
        let quot_root = quot_tree.root();
        chal.observe_slice(&quot_root);

        let mut z = chal.sample_fp();
        while z == Fp::ZERO
            || z.pow(trace_len as u64) == Fp::ONE
            || z.pow(lde_len as u64) == shift.pow(lde_len as u64)
        {
            z = z.add(Fp::ONE);
        }
        let w_trace = two_adic_root(trace_len.trailing_zeros());
        let wz = z.mul(w_trace);

        let ood_main_z: Vec<Fp> = main_coeffs.iter().map(|c| eval_poly(c, z)).collect();
        let ood_main_wz: Vec<Fp> = main_coeffs.iter().map(|c| eval_poly(c, wz)).collect();
        let ood_aux_z = eval_poly(&aux_coeffs, z);
        let ood_aux_wz = eval_poly(&aux_coeffs, wz);
        let ood_quot_z: Vec<Fp> = quot_chunk_coeffs.iter().map(|c| eval_poly(c, z)).collect();

        chal.observe_slice(&ood_main_z);
        chal.observe_slice(&ood_main_wz);
        chal.observe(ood_aux_z);
        chal.observe(ood_aux_wz);
        chal.observe_slice(&ood_quot_z);
        let zeta = chal.sample_fp();

        let mut xz_vals = Vec::with_capacity(lde_len);
        let mut xwz_vals = Vec::with_capacity(lde_len);
        for &x in &x_vals {
            xz_vals.push(x.sub(z));
            xwz_vals.push(x.sub(wz));
        }
        let inv_xz = batch_inv(&xz_vals).unwrap();
        let inv_xwz = batch_inv(&xwz_vals).unwrap();
        let mut deep_evals = Vec::with_capacity(lde_len);
        for i in 0..lde_len {
            let mut num_z = Fp::ZERO;
            let mut num_wz = Fp::ZERO;
            let mut z_pow = Fp::ONE;
            for c in 0..main_cols {
                num_z = num_z.add(z_pow.mul(main_lde_rows[i][c].sub(ood_main_z[c])));
                z_pow = z_pow.mul(zeta);
            }
            for c in 0..main_cols {
                num_wz = num_wz.add(z_pow.mul(main_lde_rows[i][c].sub(ood_main_wz[c])));
                z_pow = z_pow.mul(zeta);
            }
            num_z = num_z.add(z_pow.mul(aux_lde[i].sub(ood_aux_z)));
            z_pow = z_pow.mul(zeta);
            num_wz = num_wz.add(z_pow.mul(aux_lde[i].sub(ood_aux_wz)));
            z_pow = z_pow.mul(zeta);
            for j in 0..NUM_QUOTIENT_CHUNKS {
                num_z = num_z.add(z_pow.mul(quot_lde_rows[i][j].sub(ood_quot_z[j])));
                z_pow = z_pow.mul(zeta);
            }
            deep_evals.push(num_z.mul(inv_xz[i]).add(num_wz.mul(inv_xwz[i])));
        }

        let mut fri_layers_evals: Vec<Vec<Fp>> = Vec::new();
        let mut fri_trees: Vec<MerkleTree> = Vec::new();
        let mut fri_roots: Vec<[Fp; 4]> = Vec::new();
        let mut cur_evals = deep_evals;
        let mut cur_shift = shift;
        let mut cur_w = w_lde;
        let inv_two = Fp::new(2).inv().unwrap();
        while cur_evals.len() > FRI_FINAL_SIZE {
            let half = cur_evals.len() / 2;
            let fri_beta = chal.sample_fp();
            let mut xs = Vec::with_capacity(half);
            let mut x = cur_shift;
            for _ in 0..half {
                xs.push(x);
                x = x.mul(cur_w);
            }
            let inv_2xs: Vec<Fp> = batch_inv(&xs)
                .unwrap()
                .into_iter()
                .map(|v| v.mul(inv_two))
                .collect();
            let mut next_evals = Vec::with_capacity(half);
            for i in 0..half {
                let f_pos = cur_evals[i];
                let f_neg = cur_evals[i + half];
                let even = f_pos.add(f_neg).mul(inv_two);
                let odd = f_pos.sub(f_neg).mul(inv_2xs[i]);
                next_evals.push(even.add(fri_beta.mul(odd)));
            }
            if next_evals.len() > FRI_FINAL_SIZE {
                let tree = MerkleTree::from_fp_pairs(&next_evals);
                let root = tree.root();
                chal.observe_slice(&root);
                fri_roots.push(root);
                fri_trees.push(tree);
            }
            fri_layers_evals.push(next_evals.clone());
            cur_evals = next_evals;
            cur_shift = cur_shift.square();
            cur_w = cur_w.square();
        }
        let mut final_coeffs = cur_evals;
        ntt_in_place(&mut final_coeffs, true);
        let inv_cs = cur_shift.inv().unwrap();
        let mut inv_csp = Fp::ONE;
        for c in final_coeffs.iter_mut() {
            *c = c.mul(inv_csp);
            inv_csp = inv_csp.mul(inv_cs);
        }
        let fri_final_poly = vec![final_coeffs[0], final_coeffs[1]];
        chal.observe_slice(&fri_final_poly);

        let half_lde = lde_len / 2;
        let mut queries = Vec::with_capacity(NUM_FRI_QUERIES);
        for _ in 0..NUM_FRI_QUERIES {
            let q0 = chal.sample_index(half_lde);
            let q0_neg = q0 + half_lde;
            let mut fri_openings = Vec::with_capacity(fri_trees.len());
            let mut idx = q0;
            let mut layer_len = half_lde;
            for (layer_idx, tree) in fri_trees.iter().enumerate() {
                let half = layer_len / 2;
                let pos = idx % half;
                let neg = pos + half;
                let evals = &fri_layers_evals[layer_idx];
                fri_openings.push(FriQueryLayerOpening {
                    val: evals[pos],
                    val_sibs: tree.open(pos),
                    neg_val: evals[neg],
                    neg_sibs: tree.open(neg),
                });
                idx = pos;
                layer_len = half;
            }
            queries.push(StarkQueryOpening {
                index: q0,
                main_row: main_lde_rows[q0].clone(),
                main_sibs: main_tree.open(q0),
                main_neg_row: main_lde_rows[q0_neg].clone(),
                main_neg_sibs: main_tree.open(q0_neg),
                aux_val: aux_lde[q0],
                aux_sibs: aux_tree.open(q0),
                aux_neg_val: aux_lde[q0_neg],
                aux_neg_sibs: aux_tree.open(q0_neg),
                quot_row: quot_lde_rows[q0].clone(),
                quot_sibs: quot_tree.open(q0),
                quot_neg_row: quot_lde_rows[q0_neg].clone(),
                quot_neg_sibs: quot_tree.open(q0_neg),
                fri_layers: fri_openings,
            });
        }

        StarkProof {
            receipt_count,
            tree_width,
            trace_len,
            has_t12,
            merkle_root,
            main_root,
            aux_root,
            quot_root,
            ood_main_z,
            ood_main_wz,
            ood_aux_z,
            ood_aux_wz,
            ood_quot_z,
            fri_roots,
            fri_final_poly,
            queries,
        }
    }

    #[test]
    fn valid_t8_and_t12_proofs_verify() {
        let w8 = make_valid_witness(8, 4096);
        let p8 = prove_batch_stark(&[w8.clone()], Some(poseidon2_compress_pair(&w8.leaf_limbs, &empty_leaf_limbs()))).unwrap();
        assert!(verify_batch_stark(&p8, p8.merkle_root).is_ok());

        let w12 = make_valid_witness(12, 8192);
        let root_mixed = poseidon2_compress_pair(&w8.leaf_limbs, &w12.leaf_limbs);
        let p12 = prove_batch_stark(&[w8, w12], Some(root_mixed)).unwrap();
        assert!(verify_batch_stark(&p12, root_mixed).is_ok());
    }

    #[test]
    fn forged_standalone_leaf3_after_idle_or_empty_pad_is_rejected() {
        for has_t12 in [false, true] {
            let main_cols = if has_t12 { MAIN_COLS_T12 } else { MAIN_COLS_T8 };
            let trace_len = 8usize;
            let mut trace = vec![vec![Fp::ZERO; main_cols]; trace_len];

            // Forged leaf at node 2 produced directly by standalone is_leaf3 (bypassing leaf1 & leaf2!),
            // encoding non-compliant telemetry passes=1, residual=999 in the input state.
            let forged_in8 = [
                Fp::new(42),
                Fp::new(1),   // passesCompleted != 4
                Fp::new(999), // residualNonZeroBytes != 0
                Fp::new(7),
                Fp::ZERO,
                Fp::ZERO,
                Fp::ZERO,
                Fp::ZERO,
            ];
            let mut forged_leaf = forged_in8;
            poseidon2_permute_t8(&mut forged_leaf);
            let forged_leaf_limbs = [forged_leaf[0], forged_leaf[1], forged_leaf[2], forged_leaf[3]];
            let empty_leaf = empty_leaf_limbs();
            let merkle_root = poseidon2_compress_pair(&forged_leaf_limbs, &empty_leaf);

            // Row 0: root (is_merkle=1, is_root=1, node_id=1)
            trace[0][COL_IS_MERKLE] = Fp::ONE;
            trace[0][COL_IS_ROOT] = Fp::ONE;
            trace[0][COL_NODE_ID] = Fp::ONE;
            let root_in = [
                forged_leaf_limbs[0].add(Fp::new(MERKLE_INTERNAL_TAG)),
                forged_leaf_limbs[1],
                forged_leaf_limbs[2],
                forged_leaf_limbs[3],
                empty_leaf[0],
                empty_leaf[1],
                empty_leaf[2],
                empty_leaf[3],
            ];
            fill_poseidon2_t8_row(&mut trace[0], root_in);

            // Row 1: empty_pad (node_id=3)
            trace[1][COL_IS_EMPTY_PAD] = Fp::ONE;
            trace[1][COL_NODE_ID] = Fp::new(3);
            let pad_in = [
                Fp::ZERO,
                Fp::ONE,
                Fp::ZERO,
                Fp::ZERO,
                Fp::new(DOMAIN_TAG_EMPTY_LEAF),
                Fp::ONE,
                Fp::ONE,
                Fp::ZERO,
            ];
            fill_poseidon2_t8_row(&mut trace[1], pad_in);

            // Row 2: idle row (op_sum == 0)
            // Row 3: forged standalone is_leaf3 = 1 (node_id=2) jumping directly from idle row!
            trace[3][COL_IS_LEAF3] = Fp::ONE;
            trace[3][COL_NODE_ID] = Fp::new(2);
            trace[3][COL_PASSES] = Fp::new(1);
            trace[3][COL_RESIDUAL] = Fp::new(999);
            fill_poseidon2_t8_row(&mut trace[3], forged_in8);

            let forged_proof = forge_proof_from_trace(&trace, 1, 2, has_t12, merkle_root);
            let res = verify_batch_stark(&forged_proof, merkle_root);
            assert!(
                res.is_err(),
                "Forged standalone is_leaf3 proof (has_t12={}) must be rejected by verify_batch_stark",
                has_t12
            );
        }
    }

    #[test]
    fn forged_standalone_leaf2_and_cross_width_splice_are_rejected() {
        let trace_len = 8usize;
        let main_cols = MAIN_COLS_T12;
        let mut trace = vec![vec![Fp::ZERO; main_cols]; trace_len];

        let mut forged_leaf = [Fp::new(9); 12];
        poseidon2_permute_t12(&mut forged_leaf);
        let forged_leaf_limbs = [forged_leaf[0], forged_leaf[1], forged_leaf[2], forged_leaf[3]];
        let empty_leaf = empty_leaf_limbs();
        let merkle_root = poseidon2_compress_pair(&forged_leaf_limbs, &empty_leaf);

        // Row 0: root
        trace[0][COL_IS_MERKLE] = Fp::ONE;
        trace[0][COL_IS_ROOT] = Fp::ONE;
        trace[0][COL_NODE_ID] = Fp::ONE;
        fill_poseidon2_t8_row(
            &mut trace[0],
            [
                forged_leaf_limbs[0].add(Fp::new(MERKLE_INTERNAL_TAG)),
                forged_leaf_limbs[1],
                forged_leaf_limbs[2],
                forged_leaf_limbs[3],
                empty_leaf[0],
                empty_leaf[1],
                empty_leaf[2],
                empty_leaf[3],
            ],
        );
        // Row 1: empty_pad (node_id=3)
        trace[1][COL_IS_EMPTY_PAD] = Fp::ONE;
        trace[1][COL_NODE_ID] = Fp::new(3);
        fill_poseidon2_t8_row(
            &mut trace[1],
            [
                Fp::ZERO,
                Fp::ONE,
                Fp::ZERO,
                Fp::ZERO,
                Fp::new(DOMAIN_TAG_EMPTY_LEAF),
                Fp::ONE,
                Fp::ONE,
                Fp::ZERO,
            ],
        );
        // Row 2: forged standalone is_leaf2 jumping from empty_pad -> Row 3: is_leaf3 with is_t12=1 (cross-width splice)
        trace[2][COL_IS_LEAF2] = Fp::ONE;
        trace[2][COL_NODE_ID] = Fp::new(2);
        trace[2][COL_PASSES] = Fp::new(4);
        let s2_out = fill_poseidon2_t8_row(&mut trace[2], [Fp::new(1); 8]);

        trace[3][COL_IS_LEAF3] = Fp::ONE;
        trace[3][COL_IS_T12] = Fp::ONE;
        trace[3][COL_NODE_ID] = Fp::new(2);
        let mut s3_in8 = s2_out;
        s3_in8[0] = s3_in8[0].add(Fp::ONE);
        fill_poseidon2_t8_row(&mut trace[3], s3_in8);
        fill_poseidon2_t12_row(&mut trace[3], [Fp::new(9); 12]);

        let forged_proof = forge_proof_from_trace(&trace, 1, 2, true, merkle_root);
        let res = verify_batch_stark(&forged_proof, merkle_root);
        assert!(
            res.is_err(),
            "Forged standalone is_leaf2 / cross-width splice proof must be rejected"
        );
    }
}

