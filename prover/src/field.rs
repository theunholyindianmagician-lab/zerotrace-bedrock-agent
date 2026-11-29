/// Goldilocks-64 prime field: p = 2^64 - 2^32 + 1 = 18446744069414584321 (0xffffffff00000001).
pub const GOLDILOCKS_PRIME: u64 = 0xffff_ffff_0000_0001;
pub const GOLDILOCKS_PRIME_U128: u128 = GOLDILOCKS_PRIME as u128;

/// Multiplicative generator of F_p^*.
pub const MULTIPLICATIVE_GEN: u64 = 7;

/// Primitive 2^32-th root of unity in Goldilocks-64: 7^((p-1)/2^32) mod p.
pub const TWO_ADIC_GEN_32: u64 = 1_753_635_133_440_165_772;
pub const TWO_ADICITY: u32 = 32;

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Default)]
#[repr(transparent)]
pub struct Fp(pub u64);

impl Fp {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    #[inline(always)]
    pub const fn new(v: u64) -> Self {
        if v >= GOLDILOCKS_PRIME {
            Self(v - GOLDILOCKS_PRIME)
        } else {
            Self(v)
        }
    }

    #[inline(always)]
    pub const fn from_u128(v: u128) -> Self {
        Self((v % GOLDILOCKS_PRIME_U128) as u64)
    }

    #[inline(always)]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    #[inline(always)]
    pub const fn add(self, rhs: Self) -> Self {
        let sum = (self.0 as u128) + (rhs.0 as u128);
        if sum >= GOLDILOCKS_PRIME_U128 {
            Self((sum - GOLDILOCKS_PRIME_U128) as u64)
        } else {
            Self(sum as u64)
        }
    }

    #[inline(always)]
    pub const fn sub(self, rhs: Self) -> Self {
        if self.0 >= rhs.0 {
            Self(self.0 - rhs.0)
        } else {
            Self(GOLDILOCKS_PRIME - (rhs.0 - self.0))
        }
    }

    #[inline(always)]
    pub const fn neg(self) -> Self {
        if self.0 == 0 {
            Self::ZERO
        } else {
            Self(GOLDILOCKS_PRIME - self.0)
        }
    }

    #[inline(always)]
    pub const fn mul(self, rhs: Self) -> Self {
        Self(((self.0 as u128 * rhs.0 as u128) % GOLDILOCKS_PRIME_U128) as u64)
    }

    #[inline(always)]
    pub const fn square(self) -> Self {
        self.mul(self)
    }

    #[inline]
    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if (exp & 1) == 1 {
                acc = acc.mul(base);
            }
            exp >>= 1;
            if exp > 0 {
                base = base.square();
            }
        }
        acc
    }

    #[inline(always)]
    pub const fn pow7(self) -> Self {
        let x2 = self.square();
        let x3 = x2.mul(self);
        let x6 = x3.square();
        x6.mul(self)
    }

    #[inline]
    pub fn inv(self) -> Option<Self> {
        if self.0 == 0 {
            None
        } else {
            Some(self.pow(GOLDILOCKS_PRIME - 2))
        }
    }
}

/// Returns primitive 2^log_n-th root of unity in F_p.
pub fn two_adic_root(log_n: u32) -> Fp {
    assert!(log_n <= TWO_ADICITY, "log_n exceeds Goldilocks 2-adicity");
    let mut r = Fp(TWO_ADIC_GEN_32);
    for _ in log_n..TWO_ADICITY {
        r = r.square();
    }
    r
}

/// Batch inversion using Montgomery's trick.
pub fn batch_inv(vals: &[Fp]) -> Option<Vec<Fp>> {
    if vals.is_empty() {
        return Some(Vec::new());
    }
    let mut prefix = Vec::with_capacity(vals.len());
    let mut acc = Fp::ONE;
    for &v in vals {
        if v.0 == 0 {
            return None;
        }
        acc = acc.mul(v);
        prefix.push(acc);
    }
    let mut inv_acc = acc.inv()?;
    let mut out = vec![Fp::ZERO; vals.len()];
    for i in (0..vals.len()).rev() {
        let prev = if i == 0 { Fp::ONE } else { prefix[i - 1] };
        out[i] = inv_acc.mul(prev);
        inv_acc = inv_acc.mul(vals[i]);
    }
    Some(out)
}

/// In-place radix-2 Cooley-Tukey NTT over a power-of-two slice.
pub fn ntt_in_place(buf: &mut [Fp], inverse: bool) {
    let n = buf.len();
    assert!(n.is_power_of_two(), "NTT size must be power of two");
    if n <= 1 {
        return;
    }
    let log_n = n.trailing_zeros();

    // Bit-reversal permutation
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            buf.swap(i, j);
        }
    }

    let root = two_adic_root(log_n);
    let root_use = if inverse {
        root.inv().expect("root is nonzero")
    } else {
        root
    };

    let mut len = 2usize;
    while len <= n {
        let half = len >> 1;
        let step = n / len;
        let wlen = root_use.pow(step as u64);
        for start in (0..n).step_by(len) {
            let mut w = Fp::ONE;
            for k in 0..half {
                let u = buf[start + k];
                let v = buf[start + k + half].mul(w);
                buf[start + k] = u.add(v);
                buf[start + k + half] = u.sub(v);
                w = w.mul(wlen);
            }
        }
        len <<= 1;
    }

    if inverse {
        let inv_n = Fp::new(n as u64).inv().expect("n nonzero");
        for x in buf.iter_mut() {
            *x = x.mul(inv_n);
        }
    }
}

/// Evaluates polynomial coefficients (of length <= domain_size) on coset `shift * H`.
pub fn coset_eval_from_coeffs(coeffs: &[Fp], domain_size: usize, shift: Fp) -> Vec<Fp> {
    assert!(domain_size.is_power_of_two());
    assert!(coeffs.len() <= domain_size);
    let mut buf = vec![Fp::ZERO; domain_size];
    let mut shift_pow = Fp::ONE;
    for i in 0..coeffs.len() {
        buf[i] = coeffs[i].mul(shift_pow);
        shift_pow = shift_pow.mul(shift);
    }
    ntt_in_place(&mut buf, false);
    buf
}

/// Interpolates evaluations on H (subgroup) into polynomial coefficients.
pub fn interpolate_subgroup(evals: &[Fp]) -> Vec<Fp> {
    let mut buf = evals.to_vec();
    ntt_in_place(&mut buf, true);
    buf
}

/// Evaluates polynomial `coeffs` at arbitrary point `z` via Horner's method.
pub fn eval_poly(coeffs: &[Fp], z: Fp) -> Fp {
    let mut acc = Fp::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc.mul(z).add(c);
    }
    acc
}
