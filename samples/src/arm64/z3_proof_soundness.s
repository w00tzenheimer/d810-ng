// AArch64 code that an unsound definition search rewrites incorrectly.
//
// Written in assembly to keep the exact register reuse each case depends on.
// Build on macOS from samples/:
//   clang -arch arm64 -dynamiclib \
//     -install_name @rpath/z3_proof_soundness_arm64.dylib \
//     -o bins/z3_proof_soundness_arm64.dylib src/arm64/z3_proof_soundness.s

    .text

// int store_if_all_set(int *a, int *b, int *c, int *d, int *out)
//
// Each ccmp sets the flags from a comparison on one path and from an immediate
// on the other, so the flags are constant on one path only.
    .globl _store_if_all_set
    .p2align 2
_store_if_all_set:
    cmp     x0, #0
    ccmp    x1, #0, #4, ne
    ccmp    x2, #0, #4, ne
    ccmp    x3, #0, #4, ne
    ccmp    x4, #0, #4, ne
    b.eq    1f
    ldr     w8, [x0]
    ldr     w9, [x1]
    add     w8, w8, w9
    ldr     w9, [x2]
    add     w8, w8, w9
    ldr     w9, [x3]
    add     w8, w8, w9
    str     w8, [x4]
    mov     w0, #1
    ret
1:  mov     w0, #0
    ret

// uint32_t clamped_window(const struct window *w, uint32_t base)
//
// The length is the difference of two different loads. Treating them as one
// value makes it zero and the clamp unreachable.
    .globl _clamped_window
    .p2align 2
_clamped_window:
    mov     w10, #0x40000000
    ldr     x8, [x0, #0x28]
    ldr     x9, [x0, #0x18]
    sub     x8, x8, x9
    add     w9, w1, w8
    cmp     x8, x10
    csel    w0, w10, w9, hi
    ret

// uint64_t sum_reused_register(uint64_t a, uint64_t b, uint64_t c, ...)
//
// Returns a + b + c, written as a + ((b ^ c) + 2 * (b & c)). gcc -O0 output for
// mba_shape_reassociation_02: x1 holds b, then b ^ c, before the addition.
    .globl _sum_reused_register
    .p2align 2
_sum_reused_register:
    sub     sp, sp, #64
    str     x0, [sp, #56]
    str     x1, [sp, #48]
    str     x2, [sp, #40]
    str     x3, [sp, #32]
    str     x4, [sp, #24]
    str     x5, [sp, #16]
    str     x6, [sp, #8]
    str     x7, [sp]
    ldr     x1, [sp, #48]
    ldr     x0, [sp, #40]
    eor     x1, x1, x0
    ldr     x2, [sp, #48]
    ldr     x0, [sp, #40]
    and     x0, x2, x0
    lsl     x0, x0, #1
    add     x1, x1, x0
    ldr     x0, [sp, #56]
    add     x0, x1, x0
    add     sp, sp, #64
    ret

// int difference_before_overwrite(int a, int b, int c)
//
// w9 = a - b is computed before w1 is overwritten with a, and tested in the
// next block. Reading w1 after the overwrite makes the difference zero.
    .globl _difference_before_overwrite
    .p2align 2
_difference_before_overwrite:
    sub     w9, w0, w1
    mov     w1, w0
    cbz     w2, 1f
    cbz     w9, 1f
    mov     w0, #7
    ret
1:  add     w0, w1, #3
    ret
