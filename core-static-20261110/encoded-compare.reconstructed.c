/* Analyst reconstruction of FUN_184a3a0ed, not original developer source.
 * Source SHA256 8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef
 * Entry VA 0x184a3a0ed, file offset 22931693.
 * Evidence CORE10-BODY-184a3a0ed.
 * Names and types below are analyst assignments based on byte accesses.
 * Describes the comparison result for valid readable input strings.
 * Omits register-noise operations and does not reproduce their incidental state.
 * Static semantic reconstruction. No execution of the original function.
 */
#include <stdint.h>
#include <stddef.h>

uint64_t recovered_encoded_ascii_compare(const uint8_t *encoded,
                                        const uint8_t *plain)
{
    size_t index = 0;
    for (;;) {
        unsigned shift = (unsigned)(index & 31);
        uint32_t key = UINT32_C(0x9a16bf2f);
        /* ROL EAX,CL at VA 0x184a3a193, file offset 22931859. */
        uint32_t rotated = (key << shift) | (key >> ((32 - shift) & 31));
        uint8_t mask = (uint8_t)(rotated + index);
        /* ADD AL,SIL and XOR BL,AL at offsets 22931870 and 22931881. */
        uint8_t left = encoded[index] ^ mask;
        uint8_t right = plain[index];
        if (left >= 'A' && left <= 'Z') {
            left += 'a' - 'A';
        }
        if (right >= 'A' && right <= 'Z') {
            right += 'a' - 'A';
        }
        if (left == 0 || left != right) {
            if (left < right) {
                /* OR EAX,0xffffffff zero-extends RAX on x86-64. */
                return UINT32_MAX;
            }
            return left > right;
        }
        index++;
    }
}
