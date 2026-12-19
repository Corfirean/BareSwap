; SPDX-License-Identifier: MIT OR Apache-2.0
;
; MASM64 stub for AMD-V `vmmcall` (MSVC x64 does not support inline assembly).

.code

PUBLIC bareswap_vmmcall

bareswap_vmmcall PROC
    vmmcall
    ret
bareswap_vmmcall ENDP

END
