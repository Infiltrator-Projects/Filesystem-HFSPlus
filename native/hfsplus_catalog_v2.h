/* SPDX-License-Identifier: GPL-3.0-or-later
 * HFS+/HFSX catalog and fork decoder over authenticated Common V2 block I/O.
 * The same C implementation is used by hosted and UEFI builds.
 */
#ifndef IFS_HFSPLUS_CATALOG_V2_H
#define IFS_HFSPLUS_CATALOG_V2_H
#include <stdint.h>
#include <infiltratr/filesystem_module_v2.h>
typedef struct {
    uint32_t start, count;
} HfsPlusExtentV2;
typedef struct {
    uint64_t length;
    uint32_t total_blocks,owner;
    uint8_t kind;
    HfsPlusExtentV2 extents[8];
} HfsPlusForkV2;
typedef struct {
    uint64_t target,ring_offset;
    uint32_t length;
} HfsPlusJournalSpanV2;
typedef struct {
    const IfsFsHostRuntimeV2 *host;
    uint32_t block_bytes, blocks, node_bytes, node_count, leaf_head;
    uint32_t variant,free_blocks,journal_info_block,journal_header_bytes;
    uint64_t journal_offset,journal_size,journal_start,journal_end;
    HfsPlusJournalSpanV2 *journal_spans;
    uint32_t journal_count,journal_capacity;
    uint8_t case_sensitive,journalled,journal_replayed;
    HfsPlusForkV2 catalog, bitmap_fork,overflow;
    uint8_t *bitmap;
    uint32_t bitmap_bytes;
    unsigned mutation_fault,allocation_verified;
} HfsPlusCatalogV2;
int hfsplus_catalog_open_v2(const IfsFsHostRuntimeV2 *, HfsPlusCatalogV2 *);
void hfsplus_catalog_close_v2(HfsPlusCatalogV2 *);
int hfsplus_catalog_readlink_v2(const HfsPlusCatalogV2 *,const char *,char *,uint32_t,uint32_t *);
int hfsplus_catalog_label_v2(const HfsPlusCatalogV2 *,char *,uint32_t,uint32_t *);
int hfsplus_catalog_metadata_v2(const HfsPlusCatalogV2 *,const char *,IfsFsMetadataV2 *);
int hfsplus_catalog_stat_v2(const HfsPlusCatalogV2 *, const char *, IfsFsEntryV2 *);
int hfsplus_catalog_list_v2(const HfsPlusCatalogV2 *, const char *, uint32_t, IfsFsEntryV2 *);
int hfsplus_catalog_read_v2(const HfsPlusCatalogV2 *, const char *, uint64_t, void *, uint32_t);
int hfsplus_catalog_map_v2(const HfsPlusCatalogV2 *, const char *, uint64_t,
                          IfsFsExtentV2 *, uint32_t, uint32_t *);
int hfsplus_allocation_map_v2(HfsPlusCatalogV2 *,uint64_t,IfsFsAllocationRangeV2 *,
                             uint32_t,uint32_t *);
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
int hfsplus_catalog_mutable_v2(HfsPlusCatalogV2 *);
int hfsplus_catalog_encode_label_v2(const char *,uint8_t [510],uint16_t *);
int hfsplus_catalog_replay_v2(const IfsFsHostRuntimeV2 *);
int hfsplus_catalog_reserved_path_v2(const HfsPlusCatalogV2 *,const char *);
int hfsplus_catalog_get_acl_v2(HfsPlusCatalogV2 *,const char *,void *,uint32_t,uint32_t *);
int hfsplus_catalog_set_acl_v2(HfsPlusCatalogV2 *,const char *,const void *,uint32_t);
int hfsplus_catalog_get_xattr_v2(HfsPlusCatalogV2 *,const char *,const char *,void *,uint32_t,uint32_t *);
int hfsplus_catalog_set_xattr_v2(HfsPlusCatalogV2 *,const char *,const char *,const void *,uint32_t,uint32_t);
int hfsplus_catalog_plan_v2(HfsPlusCatalogV2 *,const char *,uint32_t,void **);
int hfsplus_catalog_execute_v2(HfsPlusCatalogV2 *,void *,uint64_t *);
int hfsplus_catalog_verify_v2(HfsPlusCatalogV2 *,void *);
void hfsplus_catalog_release_plan_v2(HfsPlusCatalogV2 *,void *);
int hfsplus_catalog_identity_v2(const HfsPlusCatalogV2 *,const char *,uint32_t *,uint32_t *);
int hfsplus_catalog_resolve_handle_v2(const HfsPlusCatalogV2 *,const char *,uint32_t,uint32_t *,uint32_t *,char *,uint32_t);
int hfsplus_catalog_read_id_v2(const HfsPlusCatalogV2 *,uint32_t,uint64_t,void *,uint32_t,uint32_t *);
int hfsplus_catalog_list_id_v2(const HfsPlusCatalogV2 *,uint32_t,uint32_t,IfsFsEntryV2 *);
int hfsplus_catalog_data_id_v2(HfsPlusCatalogV2 *,uint32_t,uint64_t,const void *,uint32_t,int);
int hfsplus_catalog_check_v2(HfsPlusCatalogV2 *,uint32_t,uint64_t *,int);
int hfsplus_catalog_repair_v2(HfsPlusCatalogV2 *,uint32_t,uint64_t *);
int hfsplus_catalog_trim_v2(HfsPlusCatalogV2 *,uint64_t,uint64_t);
int hfsplus_catalog_resize_v2(HfsPlusCatalogV2 *,uint64_t,uint32_t);
int hfsplus_catalog_hardlink_v2(HfsPlusCatalogV2 *,const char *,const char *);
int hfsplus_catalog_symlink_v2(HfsPlusCatalogV2 *,const char *,const char *);
int hfsplus_catalog_resource_size_v2(const HfsPlusCatalogV2 *,const char *,uint64_t *);
int hfsplus_catalog_resource_read_v2(const HfsPlusCatalogV2 *,const char *,uint64_t,void *,uint32_t,uint32_t *);
int hfsplus_catalog_set_label_v2(HfsPlusCatalogV2 *,const char *);
int hfsplus_catalog_set_metadata_v2(HfsPlusCatalogV2 *,const char *,const IfsFsMetadataV2 *);
int hfsplus_catalog_create_v2(HfsPlusCatalogV2 *,const char *,uint32_t);
int hfsplus_catalog_append_v2(HfsPlusCatalogV2 *,const char *,uint64_t,const void *,uint32_t);
int hfsplus_catalog_truncate_v2(HfsPlusCatalogV2 *,const char *,uint64_t);
int hfsplus_catalog_remove_v2(HfsPlusCatalogV2 *,const char *);
int hfsplus_catalog_remove_open_v2(HfsPlusCatalogV2 *,const char *,const char *,uint32_t *);
int hfsplus_catalog_reap_v2(HfsPlusCatalogV2 *,uint32_t);
int hfsplus_catalog_rename_v2(HfsPlusCatalogV2 *,const char *,const char *);
int hfsplus_catalog_resource_write_v2(HfsPlusCatalogV2 *,const char *,uint64_t,const void *,uint32_t);
int hfsplus_catalog_resource_truncate_v2(HfsPlusCatalogV2 *,const char *,uint64_t);
#endif
#endif
