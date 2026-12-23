// Ordinary (not obfuscated) AArch64 code whose predicates look constant to an
// unsound proof. D810 must leave both functions alone.
//
// Written in assembly because clang may lower the null checks to cbz instead of
// ccmp. Build on macOS from samples/:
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
