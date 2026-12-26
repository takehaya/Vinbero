#ifndef VINBERO_CSID_H
#define VINBERO_CSID_H

#include <linux/types.h>
#include <bpf/bpf_helpers.h>

/*
 * NEXT for a function SID (block | node | function | argument). The caller
 * bounds-checks all 16 bytes of the IPv6 destination and handles an all-zero
 * argument as the terminal case. Otherwise shift consumes node AND function.
 * Hand the result to the FIB (XDP_PASS for Linux forwarding). These helpers
 * neither decrement Hop Limit nor dispatch another local SID. Call shift
 * from a __noinline packet processing function (see plugin-custom-behavior).
 *
 * Keep both offsets constant for the BPF verifier. The longest argument is
 * eight bytes. Copy it before writing because source and target can overlap.
 */
#define VINBERO_CSID_FUNCTIONS(format, block, arg)                             \
static __always_inline int vinbero_csid_##format##_arg_is_zero(const __u8 *da) \
{                                                                             \
    __u64 tail = 0;                                                           \
    __builtin_memcpy(&tail, da + (arg), 16 - (arg));                          \
    return tail == 0;                                                         \
}                                                                             \
static __always_inline void vinbero_csid_##format##_shift(__u8 *da)            \
{                                                                             \
    __u8 tail[16 - (arg)];                                                    \
    __builtin_memcpy(tail, da + (arg), sizeof(tail));                         \
    __builtin_memcpy(da + (block), tail, sizeof(tail));                       \
    __builtin_memset(da + (block) + sizeof(tail), 0, (arg) - (block));        \
}

VINBERO_CSID_FUNCTIONS(f3216, 4, 8)
VINBERO_CSID_FUNCTIONS(f4816, 6, 10)
VINBERO_CSID_FUNCTIONS(f3232, 4, 12)

#undef VINBERO_CSID_FUNCTIONS
#endif
