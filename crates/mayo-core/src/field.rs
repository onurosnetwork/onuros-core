//! Finite Field F_16 (GF(2^4) = GF(2)[x] / (x^4 + x + 1))
//!
//! High-performance constant-time Galois field arithmetic for MAYO-3.

use core::ops::{Add, AddAssign, Div, DivAssign, Mul, MulAssign, Neg, Sub, SubAssign};

/// An element of the finite field GF(16), stored in the low 4 bits of a u8.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GF16(pub u8);

impl core::fmt::Debug for GF16 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "GF16({:x})", self.0)
    }
}

impl GF16 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    #[inline(always)]
    pub const fn new(val: u8) -> Self {
        Self(val & 0x0F)
    }

    #[inline(always)]
    pub const fn value(self) -> u8 {
        self.0
    }

    #[inline(always)]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Constant-time multiplication modulo x^4 + x + 1 (0x13).
    #[inline(always)]
    fn mul_const_time(self, rhs: Self) -> Self {
        let mut a = self.0 & 0x0F;
        let mut b = rhs.0 & 0x0F;
        let mut product = 0u8;
        for _ in 0..4 {
            let add_mask = 0u8.wrapping_sub(b & 1);
            product ^= a & add_mask;
            let high_bit = (a >> 3) & 1;
            let reduction_mask = 0u8.wrapping_sub(high_bit);
            a = ((a << 1) & 0x0F) ^ (0x03 & reduction_mask);
            b >>= 1;
        }
        Self::new(product)
    }

    /// Multiplicative inverse using a fixed addition chain (a^14).
    /// Zero maps to zero for API compatibility; callers must ensure non-zero input.
    #[inline(always)]
    pub fn inv(self) -> Self {
        let x2 = self * self;
        let x4 = x2 * x2;
        let x8 = x4 * x4;
        x8 * x4 * x2
    }

    /// Constant-time select: returns `a` if `choice == 1`, else `b`
    #[inline(always)]
    pub const fn select(a: Self, b: Self, choice: u8) -> Self {
        let mask = 0u8.wrapping_sub(choice & 1);
        Self((a.0 & mask) | (b.0 & !mask))
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Add for GF16 {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

#[allow(clippy::suspicious_op_assign_impl)]
impl AddAssign for GF16 {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Sub for GF16 {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0) // Addition and subtraction are identical in characteristic 2
    }
}

#[allow(clippy::suspicious_op_assign_impl)]
impl SubAssign for GF16 {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl Neg for GF16 {
    type Output = Self;
    #[inline(always)]
    fn neg(self) -> Self {
        self // Negation is identity in characteristic 2
    }
}

impl Mul for GF16 {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        self.mul_const_time(rhs)
    }
}

impl MulAssign for GF16 {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Div for GF16 {
    type Output = Self;
    #[inline(always)]
    fn div(self, rhs: Self) -> Self {
        self * rhs.inv()
    }
}

impl DivAssign for GF16 {
    #[inline(always)]
    fn div_assign(&mut self, rhs: Self) {
        *self = *self / rhs;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_mul(mut a: u8, mut b: u8) -> u8 {
        let mut product = 0u8;
        for _ in 0..4 {
            if (b & 1) != 0 {
                product ^= a;
            }
            let high = a & 0x08;
            a = (a << 1) & 0x0F;
            if high != 0 {
                a ^= 0x03;
            }
            b >>= 1;
        }
        product & 0x0F
    }

    #[test]
    fn multiplication_matches_reference_for_all_field_elements() {
        for a in 0..16 {
            for b in 0..16 {
                assert_eq!(GF16::new(a) * GF16::new(b), GF16::new(reference_mul(a, b)));
            }
        }
    }

    #[test]
    fn test_addition_properties() {
        for a in 0..16 {
            let x = GF16::new(a);
            assert_eq!(x + GF16::ZERO, x);
            assert_eq!(x + x, GF16::ZERO); // Characteristic 2: x + x = 0
        }
    }

    #[test]
    fn test_multiplication_properties() {
        for a in 0..16 {
            let x = GF16::new(a);
            assert_eq!(x * GF16::ZERO, GF16::ZERO);
            assert_eq!(x * GF16::ONE, x);
            if a > 0 {
                assert_eq!(x * x.inv(), GF16::ONE, "Inversion failed for {a}");
            }
        }
    }

    #[test]
    fn test_distributivity() {
        for a in 0..16 {
            for b in 0..16 {
                for c in 0..16 {
                    let x = GF16::new(a);
                    let y = GF16::new(b);
                    let z = GF16::new(c);
                    assert_eq!(x * (y + z), (x * y) + (x * z));
                }
            }
        }
    }
}
