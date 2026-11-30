/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IFS_HFSPLUS_FORMAT_OPTIONS_V2_H
#define IFS_HFSPLUS_FORMAT_OPTIONS_V2_H
#include <stdint.h>
/* Provider-specific payload for Common V2 host.options_format_id="hfsplus".
 * This is host-side configuration, never an on-disk structure. Zero journal
 * size selects the provider default. No options means non-journalled format. */
#define IFS_HFSPLUS_FORMAT_JOURNALLED UINT32_C(1)
typedef struct {
    uint32_t structure_bytes,flags;
    uint64_t journal_bytes;
} IfsHfsPlusFormatOptionsV2;
#endif
