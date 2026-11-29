use crate::field::Fp;
use crate::sha256::sha256;

pub const TOTAL_ROUNDS: usize = 30;
pub const FULL_ROUNDS_HALF: usize = 4;
pub const PARTIAL_ROUNDS: usize = 22;

pub const DOMAIN_TAG_LEAF: u64 = 20_250_777;
pub const DOMAIN_TAG_EMPTY_LEAF: u64 = 20_250_000;
pub const MERKLE_INTERNAL_TAG: u64 = 0x4d52_4b4c;

pub const INTERNAL_DIAG_T8: [u64; 8] = [9, 13, 21, 37, 69, 133, 261, 517];
pub const INTERNAL_DIAG_T12: [u64; 12] = [9, 13, 21, 37, 69, 133, 261, 517, 1029, 2053, 4101, 8197];

#[derive(Clone, Debug)]
pub struct RoundConstants<const W: usize> {
    pub rounds: [[Fp; W]; TOTAL_ROUNDS],
}

fn build_rc<const W: usize>() -> RoundConstants<W> {
    let mut rounds = [[Fp::ZERO; W]; TOTAL_ROUNDS];
    let mut r = 0;
    while r < TOTAL_ROUNDS {
        let mut i = 0;
        while i < W {
            let label = format!("VAK-DPDP-PLONKY3-POSEIDON2-T{}-R{}-I{}", W, r, i);
            let digest = sha256(label.as_bytes());
            let raw = u64::from_le_bytes([
                digest[0], digest[1], digest[2], digest[3],
                digest[4], digest[5], digest[6], digest[7],
            ]);
            rounds[r][i] = Fp::new(raw);
            i += 1;
        }
        r += 1;
    }
    RoundConstants { rounds }
}

pub fn round_constants_t8() -> &'static RoundConstants<8> {
    static CACHE: std::sync::OnceLock<RoundConstants<8>> = std::sync::OnceLock::new();
    CACHE.get_or_init(build_rc::<8>)
}

pub fn round_constants_t12() -> &'static RoundConstants<12> {
    static CACHE: std::sync::OnceLock<RoundConstants<12>> = std::sync::OnceLock::new();
    CACHE.get_or_init(build_rc::<12>)
}

#[inline(always)]
pub fn apply_m4_in_place(s: &mut [Fp], offset: usize) {
    let x0 = s[offset];
    let x1 = s[offset + 1];
    let x2 = s[offset + 2];
    let x3 = s[offset + 3];

    let t0 = x0.add(x1);
    let t1 = x2.add(x3);
    let two_x1 = x1.add(x1);
    let two_x3 = x3.add(x3);
    let t2 = two_x1.add(t1);
    let t3 = two_x3.add(t0);
    let four_t1 = t1.add(t1).add(t1).add(t1);
    let four_t0 = t0.add(t0).add(t0).add(t0);
    let t4 = four_t1.add(t3);
    let t5 = four_t0.add(t2);
    let t6 = t3.add(t5);
    let t7 = t2.add(t4);

    s[offset] = t6;
    s[offset + 1] = t5;
    s[offset + 2] = t7;
    s[offset + 3] = t4;
}

#[inline(always)]
pub fn apply_external_matrix_in_place<const W: usize>(state: &mut [Fp; W]) {
    let mut blk = 0;
    while blk < W {
        apply_m4_in_place(state, blk);
        blk += 4;
    }
    let mut lane = 0;
    while lane < 4 {
        let mut sum = Fp::ZERO;
        let mut b = 0;
        while b < W {
            sum = sum.add(state[b + lane]);
            b += 4;
        }
        let mut b2 = 0;
        while b2 < W {
            state[b2 + lane] = state[b2 + lane].add(sum);
            b2 += 4;
        }
        lane += 1;
    }
}

#[inline(always)]
pub fn apply_internal_matrix_in_place<const W: usize>(state: &mut [Fp; W], diag: &[u64; W]) {
    let mut sum = Fp::ZERO;
    let mut i = 0;
    while i < W {
        sum = sum.add(state[i]);
        i += 1;
    }
    let mut j = 0;
    while j < W {
        let d = Fp::new(diag[j]);
        state[j] = sum.add(d.mul(state[j]));
        j += 1;
    }
}

pub fn poseidon2_permute_t8(state: &mut [Fp; 8]) {
    let rcs = &round_constants_t8().rounds;
    apply_external_matrix_in_place(state);

    for r in 0..FULL_ROUNDS_HALF {
        let rc = &rcs[r];
        for i in 0..8 {
            state[i] = state[i].add(rc[i]).pow7();
        }
        apply_external_matrix_in_place(state);
    }

    for p in 0..PARTIAL_ROUNDS {
        let r = FULL_ROUNDS_HALF + p;
        state[0] = state[0].add(rcs[r][0]).pow7();
        apply_internal_matrix_in_place(state, &INTERNAL_DIAG_T8);
    }

    for f in 0..FULL_ROUNDS_HALF {
        let r = FULL_ROUNDS_HALF + PARTIAL_ROUNDS + f;
        let rc = &rcs[r];
        for i in 0..8 {
            state[i] = state[i].add(rc[i]).pow7();
        }
        apply_external_matrix_in_place(state);
    }
}

pub fn poseidon2_permute_t12(state: &mut [Fp; 12]) {
    let rcs = &round_constants_t12().rounds;
    apply_external_matrix_in_place(state);

    for r in 0..FULL_ROUNDS_HALF {
        let rc = &rcs[r];
        for i in 0..12 {
            state[i] = state[i].add(rc[i]).pow7();
        }
        apply_external_matrix_in_place(state);
    }

    for p in 0..PARTIAL_ROUNDS {
        let r = FULL_ROUNDS_HALF + p;
        state[0] = state[0].add(rcs[r][0]).pow7();
        apply_internal_matrix_in_place(state, &INTERNAL_DIAG_T12);
    }

    for f in 0..FULL_ROUNDS_HALF {
        let r = FULL_ROUNDS_HALF + PARTIAL_ROUNDS + f;
        let rc = &rcs[r];
        for i in 0..12 {
            state[i] = state[i].add(rc[i]).pow7();
        }
        apply_external_matrix_in_place(state);
    }
}

pub fn poseidon2_sponge_commit(fields: &[Fp], domain_tag: u64, width: usize) -> [Fp; 4] {
    assert!(width == 8 || width == 12, "Supported sponge widths are 8 and 12");
    let rate = width - 4;

    let mut padded = Vec::with_capacity(fields.len() + rate);
    padded.extend_from_slice(fields);
    padded.push(Fp::ONE);
    while (padded.len() % rate) != 0 {
        padded.push(Fp::ZERO);
    }

    if width == 8 {
        let mut state = [Fp::ZERO; 8];
        state[rate] = Fp::new(domain_tag);
        state[rate + 1] = Fp::new(fields.len() as u64);
        state[rate + 2] = Fp::ONE;

        for chunk in padded.chunks_exact(rate) {
            for j in 0..rate {
                state[j] = state[j].add(chunk[j]);
            }
            poseidon2_permute_t8(&mut state);
        }
        [state[0], state[1], state[2], state[3]]
    } else {
        let mut state = [Fp::ZERO; 12];
        state[rate] = Fp::new(domain_tag);
        state[rate + 1] = Fp::new(fields.len() as u64);
        state[rate + 2] = Fp::ONE;

        for chunk in padded.chunks_exact(rate) {
            for j in 0..rate {
                state[j] = state[j].add(chunk[j]);
            }
            poseidon2_permute_t12(&mut state);
        }
        [state[0], state[1], state[2], state[3]]
    }
}

pub fn empty_leaf_limbs() -> [Fp; 4] {
    poseidon2_sponge_commit(&[Fp::ZERO], DOMAIN_TAG_EMPTY_LEAF, 8)
}

pub fn poseidon2_compress_pair(left: &[Fp; 4], right: &[Fp; 4]) -> [Fp; 4] {
    let mut state8 = [
        left[0].add(Fp::new(MERKLE_INTERNAL_TAG)),
        left[1],
        left[2],
        left[3],
        right[0],
        right[1],
        right[2],
        right[3],
    ];
    poseidon2_permute_t8(&mut state8);
    [state8[0], state8[1], state8[2], state8[3]]
}

pub fn limbs4_to_hex(limbs: &[Fp; 4]) -> String {
    format!(
        "0x{:016x}{:016x}{:016x}{:016x}",
        limbs[0].as_u64(),
        limbs[1].as_u64(),
        limbs[2].as_u64(),
        limbs[3].as_u64()
    )
}

pub fn hex_to_limbs4(hex_str: &str) -> Result<[Fp; 4], String> {
    let clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Expected 64-hex (256-bit) 4-limb Goldilocks digest".to_string());
    }
    let l0 = u64::from_str_radix(&clean[0..16], 16).map_err(|e| e.to_string())?;
    let l1 = u64::from_str_radix(&clean[16..32], 16).map_err(|e| e.to_string())?;
    let l2 = u64::from_str_radix(&clean[32..48], 16).map_err(|e| e.to_string())?;
    let l3 = u64::from_str_radix(&clean[48..64], 16).map_err(|e| e.to_string())?;
    Ok([Fp::new(l0), Fp::new(l1), Fp::new(l2), Fp::new(l3)])
}

/// Fiat-Shamir Poseidon2 sponge challenger (width t=8, rate 4).
#[derive(Clone, Debug)]
pub struct Poseidon2Challenger {
    state: [Fp; 8],
    absorb_pos: usize,
    squeeze_pos: usize,
}

impl Poseidon2Challenger {
    pub fn new(domain_tag: u64) -> Self {
        let mut state = [Fp::ZERO; 8];
        state[4] = Fp::new(domain_tag);
        state[5] = Fp::ONE;
        Self {
            state,
            absorb_pos: 0,
            squeeze_pos: 4,
        }
    }

    pub fn observe(&mut self, val: Fp) {
        self.squeeze_pos = 4;
        self.state[self.absorb_pos] = self.state[self.absorb_pos].add(val);
        self.absorb_pos += 1;
        if self.absorb_pos == 4 {
            poseidon2_permute_t8(&mut self.state);
            self.absorb_pos = 0;
        }
    }

    pub fn observe_slice(&mut self, vals: &[Fp]) {
        for &v in vals {
            self.observe(v);
        }
    }

    pub fn sample_fp(&mut self) -> Fp {
        if self.absorb_pos > 0 || self.squeeze_pos >= 4 {
            poseidon2_permute_t8(&mut self.state);
            self.absorb_pos = 0;
            self.squeeze_pos = 0;
        }
        let v = self.state[self.squeeze_pos];
        self.squeeze_pos += 1;
        v
    }

    pub fn sample_index(&mut self, bound_pow2: usize) -> usize {
        assert!(bound_pow2.is_power_of_two());
        let mask = (bound_pow2 - 1) as u64;
        (self.sample_fp().as_u64() & mask) as usize
    }
}
