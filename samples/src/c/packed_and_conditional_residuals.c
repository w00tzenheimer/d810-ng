/*
 * Independently authored M0 neutral qualification fixtures for:
 *  - Scalar MBA cancellations
 *  - Low-qword packed arithmetic projections (M1 candidate)
 *  - Bounded saturating packed stores via PACKUSWB (M2 candidate)
 *  - Incremented-byte magic-divide modulo (M3a conditional gate)
 *  - Paired RAX:RDX System-V AMD64 returns (M3b conditional gate)
 *  - Two-block sign-clear + unsigned-compare sign test (M3c conditional gate)
 *
 * Compile for x86-64 System-V ABI at -O0 -fno-inline -fno-builtin so the
 * intended microcode shapes survive to IDA's decompiler. Every positive shape
 * has an independently authored simple sibling checked by an executable oracle.
 */
#include <stdint.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <emmintrin.h>
#include <tmmintrin.h>
#define M0_HAS_SSE2 1
#else
#define M0_HAS_SSE2 0
#endif

#include "platform.h"

/* -------------------------------------------------------------------------
 * 1. Scalar cancellations (existing portfolio control)
 * ------------------------------------------------------------------------- */
EXPORT uint64_t m0_scalar_cancel_linear(uint64_t a, uint64_t b) {
    uint64_t sum_xor = (a ^ b) + (UINT64_C(2) * (a & b));
    uint64_t sum_or = (a | b) + (a & b);
    return (sum_xor - sum_or) + a;
}

EXPORT uint64_t m0_truth_scalar_cancel_linear(uint64_t a, uint64_t b) {
    (void)b;
    return a;
}

EXPORT uint64_t m0_scalar_cancel_coeff(uint64_t a, uint64_t b) {
    return (UINT64_C(3) * (a ^ b)) + (UINT64_C(6) * (a & b)) - (UINT64_C(3) * b);
}

EXPORT uint64_t m0_truth_scalar_cancel_coeff(uint64_t a, uint64_t b) {
    (void)b;
    return UINT64_C(3) * a;
}

EXPORT uint64_t m0_scalar_cancel_masked(uint64_t a, uint64_t b) {
    uint64_t ma = a & UINT64_C(0xFF);
    uint64_t mb = b & UINT64_C(0xFF);
    return (ma ^ mb) + (UINT64_C(2) * (ma & mb));
}

EXPORT uint64_t m0_truth_scalar_cancel_masked(uint64_t a, uint64_t b) {
    return (a & UINT64_C(0xFF)) + (b & UINT64_C(0xFF));
}

/* -------------------------------------------------------------------------
 * 2. Low-qword packed arithmetic (M1 candidate + high-lane negative control)
 * ------------------------------------------------------------------------- */
#if M0_HAS_SSE2
EXPORT uint64_t m0_packed_qword_add(uint64_t a, uint64_t b) {
    __m128i va = _mm_cvtsi64_si128((long long)a);
    __m128i vb = _mm_cvtsi64_si128((long long)b);
    __m128i vr = _mm_add_epi64(va, vb);
    return (uint64_t)_mm_cvtsi128_si64(vr);
}

EXPORT uint64_t m0_truth_packed_qword_add(uint64_t a, uint64_t b) {
    return a + b;
}

EXPORT uint64_t m0_packed_qword_sub(uint64_t a, uint64_t b) {
    __m128i va = _mm_cvtsi64_si128((long long)a);
    __m128i vb = _mm_cvtsi64_si128((long long)b);
    __m128i vr = _mm_sub_epi64(va, vb);
    return (uint64_t)_mm_cvtsi128_si64(vr);
}

EXPORT uint64_t m0_truth_packed_qword_sub(uint64_t a, uint64_t b) {
    return a - b;
}

EXPORT uint64_t m0_packed_qword_xor(uint64_t a, uint64_t b) {
    __m128i va = _mm_cvtsi64_si128((long long)a);
    __m128i vb = _mm_cvtsi64_si128((long long)b);
    __m128i vr = _mm_xor_si128(va, vb);
    return (uint64_t)_mm_cvtsi128_si64(vr);
}

EXPORT uint64_t m0_truth_packed_qword_xor(uint64_t a, uint64_t b) {
    return a ^ b;
}

EXPORT uint64_t m0_packed_qword_mba_add(uint64_t a, uint64_t b) {
    __m128i va = _mm_cvtsi64_si128((long long)a);
    __m128i vb = _mm_cvtsi64_si128((long long)b);
    __m128i x = _mm_xor_si128(va, vb);
    __m128i c = _mm_slli_epi64(_mm_and_si128(va, vb), 1);
    __m128i vr = _mm_add_epi64(x, c);
    return (uint64_t)_mm_cvtsi128_si64(vr);
}

EXPORT uint64_t m0_truth_packed_qword_mba_add(uint64_t a, uint64_t b) {
    return a + b;
}

/* Negative control: nonzero high lane is live and observed downstream. */
EXPORT uint64_t m0_packed_qword_high_lane_live(uint64_t a, uint64_t b) {
    __m128i v1 = _mm_set_epi64x((long long)(b ^ UINT64_C(0xA5A5A5A5A5A5A5A5)), (long long)a);
    __m128i v2 = _mm_set_epi64x((long long)a, (long long)b);
    __m128i sum = _mm_add_epi64(v1, v2);
    uint64_t lo = (uint64_t)_mm_cvtsi128_si64(sum);
    uint64_t hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(sum, 8));
    return lo ^ hi;
}

EXPORT uint64_t m0_truth_packed_qword_high_lane_live(uint64_t a, uint64_t b) {
    uint64_t lo = a + b;
    uint64_t hi = (b ^ UINT64_C(0xA5A5A5A5A5A5A5A5)) + a;
    return lo ^ hi;
}

/* -------------------------------------------------------------------------
 * 3. Bounded saturating packed store via PACKUSWB (M2 candidate)
 * ------------------------------------------------------------------------- */
static const uint8_t M0_PACK_SHUFFLE_MASK[16] = {
    0, 1, 2, 3, 4, 5, 6, 7, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80
};

EXPORT void m0_packed_store_packuswb(
    int16_t w0, int16_t w1, int16_t w2, int16_t w3, uint32_t *out
) {
    __m128i words = _mm_set_epi16(0, 0, 0, 0, w3, w2, w1, w0);
    __m128i sat = _mm_packus_epi16(words, _mm_setzero_si128());
    __m128i mask = _mm_loadu_si128((const __m128i *)M0_PACK_SHUFFLE_MASK);
    __m128i shuffled = _mm_shuffle_epi8(sat, mask);
    *out = (uint32_t)_mm_cvtsi128_si32(shuffled);
}

static uint8_t m0_clamp_u8(int16_t w) {
    if (w < 0) {
        return 0;
    }
    if (w > 255) {
        return 255;
    }
    return (uint8_t)w;
}

EXPORT void m0_truth_packed_store_packuswb(
    int16_t w0, int16_t w1, int16_t w2, int16_t w3, uint32_t *out
) {
    uint32_t b0 = (uint32_t)m0_clamp_u8(w0);
    uint32_t b1 = (uint32_t)m0_clamp_u8(w1);
    uint32_t b2 = (uint32_t)m0_clamp_u8(w2);
    uint32_t b3 = (uint32_t)m0_clamp_u8(w3);
    *out = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
}
#endif

/* -------------------------------------------------------------------------
 * 4. Incremented-byte magic-divide modulo (M3a conditional gate)
 * ------------------------------------------------------------------------- */
EXPORT uint32_t m0_inc_byte_mod3_magic(uint8_t b) {
    uint32_t x = (uint32_t)b + UINT32_C(1);
    uint32_t q = (uint32_t)(((uint64_t)x * UINT64_C(0xAAAAAAAB)) >> 33);
    return x - (UINT32_C(3) * q);
}

EXPORT uint32_t m0_truth_inc_byte_mod3_magic(uint8_t b) {
    return ((uint32_t)b + UINT32_C(1)) % UINT32_C(3);
}

EXPORT uint32_t m0_inc_byte_mod5_magic(uint8_t b) {
    uint32_t x = (uint32_t)b + UINT32_C(1);
    uint32_t q = (uint32_t)(((uint64_t)x * UINT64_C(0xCCCCCCCD)) >> 34);
    return x - (UINT32_C(5) * q);
}

EXPORT uint32_t m0_truth_inc_byte_mod5_magic(uint8_t b) {
    return ((uint32_t)b + UINT32_C(1)) % UINT32_C(5);
}

EXPORT uint32_t m0_inc_byte_mod7_magic(uint8_t b) {
    uint32_t x = (uint32_t)b + UINT32_C(1);
    uint32_t q = (uint32_t)(((uint64_t)x * UINT64_C(0x92492493)) >> 34);
    return x - (UINT32_C(7) * q);
}

EXPORT uint32_t m0_truth_inc_byte_mod7_magic(uint8_t b) {
    return ((uint32_t)b + UINT32_C(1)) % UINT32_C(7);
}

/* -------------------------------------------------------------------------
 * 5. Paired RAX:RDX System-V AMD64 returns (M3b conditional gate)
 * ------------------------------------------------------------------------- */
typedef struct {
    uint64_t lo;
    uint64_t hi;
} m0_u64_pair_t;

__attribute__((noinline))
static m0_u64_pair_t m0_pair_callee(uint64_t x, uint64_t y) {
    m0_u64_pair_t pair;
    pair.lo = x ^ UINT64_C(0x1122334455667788);
    pair.hi = y + UINT64_C(0x99AABBCCDDEEFF00);
    return pair;
}

__attribute__((noinline))
static uint64_t m0_consume_pair_ptr(const m0_u64_pair_t *p) {
    return (p->lo + p->hi) ^ (p->hi >> 3);
}

EXPORT uint64_t m0_paired_return_caller(uint64_t x, uint64_t y) {
    m0_u64_pair_t spilled = m0_pair_callee(x, y);
    return m0_consume_pair_ptr(&spilled);
}

EXPORT uint64_t m0_truth_paired_return_caller(uint64_t x, uint64_t y) {
    uint64_t lo = x ^ UINT64_C(0x1122334455667788);
    uint64_t hi = y + UINT64_C(0x99AABBCCDDEEFF00);
    return (lo + hi) ^ (hi >> 3);
}

/* -------------------------------------------------------------------------
 * 6. Two-block sign implications (M3c conditional gate + negative controls)
 * ------------------------------------------------------------------------- */
EXPORT uint32_t m0_two_block_sign_implication(uint32_t x, uint32_t y) {
    uint32_t lhs = x & UINT32_C(0x7FFFFFFF);
    if (lhs >= y) {
        uint32_t diff = lhs - y;
        if ((int32_t)diff < 0) {
            return UINT32_C(0xDEADBEEF);
        }
        return diff + UINT32_C(1);
    }
    return y;
}

EXPORT uint32_t m0_truth_two_block_sign_implication(uint32_t x, uint32_t y) {
    uint32_t lhs = x & UINT32_C(0x7FFFFFFF);
    if (lhs >= y) {
        return (lhs - y) + UINT32_C(1);
    }
    return y;
}

/* Negative control 1: second predecessor brings an unmasked value to diff sign test. */
EXPORT uint32_t m0_two_block_sign_extra_pred(uint32_t x, uint32_t y, uint32_t bypass) {
    uint32_t val;
    if (bypass) {
        val = x;
    } else {
        uint32_t lhs = x & UINT32_C(0x7FFFFFFF);
        if (lhs < y) {
            return y;
        }
        val = lhs;
    }
    uint32_t diff = val - y;
    if ((int32_t)diff < 0) {
        return UINT32_C(0xBAD0C0DE);
    }
    return diff + UINT32_C(1);
}

EXPORT uint32_t m0_truth_two_block_sign_extra_pred(uint32_t x, uint32_t y, uint32_t bypass) {
    uint32_t val;
    if (bypass) {
        val = x;
    } else {
        uint32_t lhs = x & UINT32_C(0x7FFFFFFF);
        if (lhs < y) {
            return y;
        }
        val = lhs;
    }
    uint32_t diff = val - y;
    if ((int32_t)diff < 0) {
        return UINT32_C(0xBAD0C0DE);
    }
    return diff + UINT32_C(1);
}

/* Negative control 2: unique predecessor and unsigned lhs >= y, but lhs sign bit is NOT clear. */
EXPORT uint32_t m0_two_block_sign_unmasked_lhs(uint32_t x, uint32_t y) {
    if (x >= y) {
        uint32_t diff = x - y;
        if ((int32_t)diff < 0) {
            return UINT32_C(0xFACEB00C);
        }
        return diff + UINT32_C(1);
    }
    return y;
}

EXPORT uint32_t m0_truth_two_block_sign_unmasked_lhs(uint32_t x, uint32_t y) {
    if (x >= y) {
        uint32_t diff = x - y;
        if ((int32_t)diff < 0) {
            return UINT32_C(0xFACEB00C);
        }
        return diff + UINT32_C(1);
    }
    return y;
}
