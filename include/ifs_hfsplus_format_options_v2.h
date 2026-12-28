/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IFS_HFSPLUS_FORMAT_OPTIONS_V2_H
#define IFS_HFSPLUS_FORMAT_OPTIONS_V2_H
#include <stdint.h>
/* Provider-specific payload for Common V2 host.options_format_id="hfsplus".
 * This is host-side configuration, never an on-disk structure. Zero journal
 * size selects the provider default. No options means non-journalled format. */
/* Explicit journalled HFS+ format selector for the Common V2 default
 * profile. The native version on disk remains HFS+ 4. Existing direct
 * selectors 4 and 5 retain their caller-controlled journal options. */
#define IFS_HFSPLUS_JOURNALLED_V4 UINT32_C(0x10004)
/* Self-contained host selectors for HFSX. They produce version 5 media.
 * Direct selector 5 remains available for caller-defined options. */
#define IFS_HFSPLUS_JOURNALLED_V5 UINT32_C(0x10005)
#define IFS_HFSPLUS_CASEFOLD_V5 UINT32_C(0x20005)
#define IFS_HFSPLUS_JOURNALLED_CASEFOLD_V5 UINT32_C(0x30005)
#define IFS_HFSPLUS_FORMAT_JOURNALLED UINT32_C(1)
#define IFS_HFSPLUS_FORMAT_HFSX_CASEFOLD UINT32_C(2)
typedef struct {
    uint32_t structure_bytes,flags;
    uint64_t journal_bytes;
    /* Zero selects 4096 bytes. Powers of two from 512 to 65536 are supported. */
    uint32_t allocation_block_bytes,reserved;
} IfsHfsPlusFormatOptionsV2;
#endif
