/* SPDX-License-Identifier: GPL-3.0-or-later
 * HFS+ and HFSX Common V2 driver with native journal replay.
 */
#include <infiltratr/filesystem_module_v2.h>
#include "filesystem_partition_provider_v2.h"
#include <infiltratr/filesystem_format_choices_v2.h>
#include "hfsplus_catalog_v2.h"
#include "../include/ifs_hfsplus_format_options_v2.h"
#include <stdint.h>
#include <stdatomic.h>
#include <stddef.h>
#include <string.h>
static uint16_t be16(const unsigned char *p) {
    return (uint16_t)(((uint16_t)p[0]<<8)|(uint16_t)p[1]);
}
static uint32_t be32(const unsigned char *p) {
    return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|
           ((uint32_t)p[2]<<8)|(uint32_t)p[3];
}
static int examine(const IfsFsHostRuntimeV2 *host,uint32_t *variant,
                   IfsFsVolumeInfoV2 *details,uint64_t *embedded_base,uint64_t *embedded_bytes)
{
    unsigned char header[512];
    uint16_t sig,version;
    uint32_t block_bytes,total_blocks,free_blocks;
    if(!variant)return IFS_FS_INVALID;
    *variant=0u;
    if(!ifs_fs_host_v2_valid(host))return IFS_FS_INVALID;
    if(host->volume_bytes<1536u)return IFS_FS_NOT_FOUND;
    {
        int rc=ifs_fs_host_read_bytes_v2(host,1024u,header,
                                        (uint32_t)sizeof(header));
        if(rc!=IFS_FS_OK)return rc;
    }
    uint64_t base=0,span=host->volume_bytes;
    sig=be16(header);
    if(sig==0x4244u){
        /* A wrapper is not an ordinary HFS filesystem. Its MDB describes
         * a single embedded HFS Plus allocation extent in 512-byte units. */
        uint16_t inner_sig=be16(header+124u);
        if(inner_sig!=0x482bu&&inner_sig!=0x4858u)return IFS_FS_NOT_FOUND;
        uint32_t unit=be32(header+20u),blocks=be16(header+18u);
        uint32_t start=be16(header+126u),count=be16(header+128u);
        uint64_t allocation=(uint64_t)be16(header+28u)*512u;
        if((be16(header+10u)&0x8200u)!=0x8200u||unit<512u||unit%512u||
           allocation<1536u||!count||start>=blocks||count>blocks-start||
           allocation>host->volume_bytes||(uint64_t)blocks*unit>host->volume_bytes-allocation)
            return IFS_FS_CORRUPT;
        base=allocation+(uint64_t)start*unit;span=(uint64_t)count*unit;
        if(span<1536u||base>host->volume_bytes||span>host->volume_bytes-base)
            return IFS_FS_CORRUPT;
        int rc=ifs_fs_host_read_bytes_v2(host,base+1024u,header,sizeof(header));
        if(rc)return rc;
        sig=be16(header);
        if(sig!=inner_sig)return IFS_FS_CORRUPT;
    }
    version=be16(header+2u);
    if(sig!=UINT16_C(0x482b) && sig!=UINT16_C(0x4858))
        return IFS_FS_NOT_FOUND;
    /* Recognised native volume, unsupported revision: never let a BOOT
     * format scan mistake this for an unrelated or absent filesystem. */
    if((sig==UINT16_C(0x482b) && version!=4u) ||
       (sig==UINT16_C(0x4858) && version!=5u))
        return IFS_FS_UNSUPPORTED;
    block_bytes=be32(header+40u);
    total_blocks=be32(header+44u);
    free_blocks=be32(header+48u);
    if(block_bytes<512u || block_bytes%512u ||
       (block_bytes&(block_bytes-1u)) ||
       !total_blocks || free_blocks>total_blocks ||
       (uint64_t)total_blocks*block_bytes>span)
        return IFS_FS_CORRUPT;
    if(embedded_base)*embedded_base=base;
    if(embedded_bytes)*embedded_bytes=span;
    *variant=sig==UINT16_C(0x4858)?5u:4u;
    if(details) {
        details->structure_bytes=sizeof(*details);
        details->variant=*variant;
        details->max_name_bytes=765u; /* 255 HFS+ UTF-16 code units */
        details->block_bytes=block_bytes;
        details->total_bytes=(uint64_t)total_blocks*block_bytes;
        details->free_bytes=(uint64_t)free_blocks*block_bytes;
    }
    return IFS_FS_OK;
}
static int probe(const IfsFsHostRuntimeV2 *host, uint32_t *variant)
{
    return examine(host, variant, NULL,NULL,NULL);
}
/* Each mount owns its independent immutable format state. Opaque tokens
 * never point at reusable storage and are never recycled. */
#define HFSPLUS_MAX_SESSIONS 32u
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
#define HFSPLUS_MAX_HANDLES 128u
typedef struct {
    uintptr_t token;
    uint32_t id,type,flags,index,orphan;
    uint64_t epoch;
} HpHandle;
#endif
typedef struct {
    uintptr_t token;
    unsigned busy;
    IfsFsHostRuntimeV2 host,outer;
    uint64_t embedded_base;
    IfsFsVolumeInfoV2 info;
    HfsPlusCatalogV2 catalog;
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
    HpHandle handles[HFSPLUS_MAX_HANDLES];
    uint64_t namespace_epoch;
    unsigned replayed;
    uintptr_t plan_token;
    void *relocation_plan;
#endif
} HfsPlusSession;
/* An embedded session retains the original privileged host and uses a
 * bounded byte window. All callbacks that carry context are forwarded;
 * neither the wrapper metadata nor its outer allocation is mutated. */
static int slice_read(void *ctx,uint64_t at,void *out,uint32_t bytes)
{
    HfsPlusSession *s=ctx;
    if(at>s->host.volume_bytes||bytes>s->host.volume_bytes-at)return -1;
    return ifs_fs_host_read_bytes_v2(&s->outer,s->embedded_base+at,out,bytes);
}
static int slice_write(void *ctx,uint64_t at,const void *data,uint32_t bytes)
{
    HfsPlusSession *s=ctx;
    if(at>s->host.volume_bytes||bytes>s->host.volume_bytes-at)return -1;
    return ifs_fs_host_write_bytes_v2(&s->outer,s->embedded_base+at,data,bytes);
}
static int slice_flush(void *ctx)
{HfsPlusSession *s=ctx;return s->outer.flush(s->outer.context);}
static int slice_discard(void *ctx,uint64_t at,uint64_t bytes)
{
    HfsPlusSession *s=ctx;
    if(at>s->host.volume_bytes||bytes>s->host.volume_bytes-at)return -1;
    return s->outer.discard(s->outer.context,s->embedded_base+at,bytes);
}
static void *slice_allocate(void *ctx,size_t bytes)
{HfsPlusSession *s=ctx;return s->outer.allocate(s->outer.context,bytes);}
static void slice_release(void *ctx,void *p)
{HfsPlusSession *s=ctx;s->outer.release(s->outer.context,p);}
static void *slice_create_lock(void *ctx)
{HfsPlusSession *s=ctx;return s->outer.create_lock(s->outer.context);}
static void slice_destroy_lock(void *ctx,void *p)
{HfsPlusSession *s=ctx;s->outer.destroy_lock(s->outer.context,p);}
static void slice_lock(void *ctx,void *p)
{HfsPlusSession *s=ctx;s->outer.lock(s->outer.context,p);}
static void slice_unlock(void *ctx,void *p)
{HfsPlusSession *s=ctx;s->outer.unlock(s->outer.context,p);}
static uint64_t slice_monotonic(void *ctx)
{HfsPlusSession *s=ctx;return s->outer.monotonic_ns(s->outer.context);}
static uint64_t slice_realtime(void *ctx)
{HfsPlusSession *s=ctx;return s->outer.realtime_ns(s->outer.context);}
static int slice_cancelled(void *ctx)
{HfsPlusSession *s=ctx;return s->outer.cancelled(s->outer.context);}
static void slice_log(void *ctx,uint32_t severity,const char *message)
{HfsPlusSession *s=ctx;s->outer.log(s->outer.context,severity,message);}
static int slice_random(void *ctx,void *out,uint32_t bytes)
{HfsPlusSession *s=ctx;return s->outer.random_bytes(s->outer.context,out,bytes);}
static void make_slice(HfsPlusSession *s,uint64_t base,uint64_t span)
{
    s->embedded_base=base;
    s->outer=s->host;
    IfsFsHostRuntimeV2 *h=&s->host;
    h->context=s;h->volume_bytes=span;
    if(base%h->logical_sector_bytes||span%h->logical_sector_bytes)
        h->logical_sector_bytes=512u; /* read-only, outer host handles bounce reads */
    h->read_at=slice_read;h->allocate=slice_allocate;h->release=slice_release;
    if(h->write_at)h->write_at=slice_write;
    if(h->flush)h->flush=slice_flush;
    if(h->discard){
        if(base%h->physical_sector_bytes||span%h->physical_sector_bytes){
            h->discard=NULL;h->capabilities&=~IFS_FS_HOST_DISCARD;
        }else h->discard=slice_discard;
    }
    if(h->create_lock){h->create_lock=slice_create_lock;h->destroy_lock=slice_destroy_lock;h->lock=slice_lock;h->unlock=slice_unlock;}
    if(h->monotonic_ns){h->monotonic_ns=slice_monotonic;h->realtime_ns=slice_realtime;}
    if(h->cancelled)h->cancelled=slice_cancelled;
    if(h->log)h->log=slice_log;
    if(h->structure_bytes>=IFS_FS_HOST_V2_ENTROPY_BYTES&&h->random_bytes)h->random_bytes=slice_random;
}
static HfsPlusSession sessions[HFSPLUS_MAX_SESSIONS];
static uintptr_t token_sequence;
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
static unsigned formatting;
#endif
/* A short registry lock protects token allocation and exclusive per-volume
 * operation leases. The lock is never held across host I/O. A busy volume
 * returns BUSY rather than racing catalogue state or blocking a callback. */
static atomic_flag registry_guard=ATOMIC_FLAG_INIT;
static void lock_registry(void)
{
    while (atomic_flag_test_and_set_explicit(&registry_guard,memory_order_acquire)) {}
}
static void unlock_registry(void)
{
    atomic_flag_clear_explicit(&registry_guard,memory_order_release);
}
static int acquire_mount(void *handle,HfsPlusSession **out)
{
    int rc=IFS_FS_INVALID;
    *out=NULL;
    if (!handle) return rc;
    lock_registry();
    for (unsigned i=0;i<HFSPLUS_MAX_SESSIONS;++i) {
        if (sessions[i].token!=(uintptr_t)handle) continue;
        if (sessions[i].busy) rc=IFS_FS_BUSY;
        else {
            sessions[i].busy=1u;
            *out=&sessions[i];
            rc=IFS_FS_OK;
        }
        break;
    }
    unlock_registry();
    return rc;
}
static int release_mount(HfsPlusSession *slot,int rc)
{
    lock_registry();
    slot->busy=0u;
    unlock_registry();
    return rc;
}
static int mount_volume(const IfsFsHostRuntimeV2 *host,void **volume,
                        IfsFsVolumeInfoV2 *info)
{
    IfsFsVolumeInfoV2 measured={0};
    HfsPlusSession *slot=NULL;
    uint32_t variant=0;
    if(!volume || !info || info->structure_bytes<sizeof(*info) ||
       !ifs_fs_host_v2_valid(host))return IFS_FS_INVALID;
    *volume=NULL;
    const int writable=!(host->capabilities&IFS_FS_HOST_READ_ONLY);
#ifdef IFS_HFSPLUS_FIRMWARE_BUILD
    if(writable)return IFS_FS_ACCESS;
#else
    if(writable && (!(host->capabilities&IFS_FS_HOST_EXCLUSIVE) ||
                   !(host->capabilities&IFS_FS_HOST_DURABLE)))return IFS_FS_ACCESS;
#endif
    uint64_t base=0,span=0;
    int rc=examine(host,&variant,&measured,&base,&span);
    if (rc!=IFS_FS_OK) return rc;
    /* A write transaction may not split an outer atomic logical sector. */
    if(writable&&base&&(base%host->logical_sector_bytes||span%host->logical_sector_bytes))return IFS_FS_UNSUPPORTED;
    lock_registry();
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
    if(formatting){unlock_registry();return IFS_FS_BUSY;}
#endif
    for (unsigned i=0;i<HFSPLUS_MAX_SESSIONS;++i)
        if (!sessions[i].token && !sessions[i].busy) {
            slot=&sessions[i];
            break;
        }
    if (!slot || token_sequence==UINTPTR_MAX) {
        unlock_registry();
        return IFS_FS_BUSY;
    }
    /* Reserve the stable slot before opening the catalogue, but do not
     * publish its token until the native reader has fully initialized. */
    slot->busy=1u;
    const uintptr_t token=++token_sequence;
    unlock_registry();
    memset(&slot->host,0,sizeof(slot->host));
    size_t copied=host->structure_bytes<sizeof(slot->host)?
                  host->structure_bytes:sizeof(slot->host);
    memcpy(&slot->host,host,copied);
    slot->host.structure_bytes=(uint32_t)copied;
    slot->embedded_base=0;slot->outer=(IfsFsHostRuntimeV2){0};
    if(base)make_slice(slot,base,span);
    slot->info=measured;
    rc=hfsplus_catalog_open_v2(&slot->host,&slot->catalog);
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
    slot->replayed=0;
    if(writable&&rc==IFS_FS_UNSUPPORTED){
        rc=hfsplus_catalog_replay_v2(&slot->host);
        if(!rc)slot->replayed=1;
        if(!rc)rc=hfsplus_catalog_open_v2(&slot->host,&slot->catalog);
    }
#endif
    if (rc!=IFS_FS_OK) {
        slot->host=(IfsFsHostRuntimeV2){0};
        slot->info=(IfsFsVolumeInfoV2){0};
        return release_mount(slot,rc);
    }
    #ifndef IFS_HFSPLUS_FIRMWARE_BUILD
    if(writable) {
        rc=hfsplus_catalog_mutable_v2(&slot->catalog);
        if(!rc)rc=hfsplus_catalog_reap_v2(&slot->catalog,0);
        if(rc!=IFS_FS_OK) {
            hfsplus_catalog_close_v2(&slot->catalog);
            slot->host=(IfsFsHostRuntimeV2){0};
            slot->info=(IfsFsVolumeInfoV2){0};
            return release_mount(slot,rc);
        }
    }
    #endif
    lock_registry();
    slot->token=token;
    slot->busy=0u;
    slot->info.total_bytes=(uint64_t)slot->catalog.blocks*slot->catalog.block_bytes;
    slot->info.free_bytes=(uint64_t)slot->catalog.free_blocks*slot->catalog.block_bytes;
    *info=slot->info;
    *volume=(void *)token;
    unlock_registry();
    return IFS_FS_OK;
}
static int unmount_volume(void *volume)
{
    HfsPlusSession *slot;
    int rc=acquire_mount(volume,&slot);
    if (rc!=IFS_FS_OK) return rc;
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
    for(unsigned i=0;i<HFSPLUS_MAX_HANDLES;++i)
        if(slot->handles[i].token)return release_mount(slot,IFS_FS_BUSY);
    if(slot->relocation_plan)return release_mount(slot,IFS_FS_BUSY);
    slot->namespace_epoch=0;
#endif
    hfsplus_catalog_close_v2(&slot->catalog);
    slot->host=(IfsFsHostRuntimeV2){0};
    slot->info=(IfsFsVolumeInfoV2){0};
    lock_registry();
    slot->token=0u;
    slot->busy=0u;
    unlock_registry();
    return IFS_FS_OK;
}
static int query_volume(void *volume,IfsFsVolumeInfoV2 *info)
{
    HfsPlusSession *slot;
    if (!info || info->structure_bytes<sizeof(*info)) return IFS_FS_INVALID;
    int rc=acquire_mount(volume,&slot);
    if (rc!=IFS_FS_OK) return rc;
    if(slot->catalog.mutation_fault)return release_mount(slot,IFS_FS_IO_ERROR);
    *info=slot->info;
    return release_mount(slot,IFS_FS_OK);
}
static int stat_path(void *volume,const char *path,IfsFsEntryV2 *entry)
{
    HfsPlusSession *slot;
    int rc=acquire_mount(volume,&slot);
    if (rc!=IFS_FS_OK) return rc;
    return release_mount(slot,hfsplus_catalog_stat_v2(&slot->catalog,path,entry));
}
static int list_path(void *volume,const char *path,uint32_t index,
                     IfsFsEntryV2 *entry)
{
    HfsPlusSession *slot;
    int rc=acquire_mount(volume,&slot);
    if (rc!=IFS_FS_OK) return rc;
    return release_mount(slot,hfsplus_catalog_list_v2(&slot->catalog,path,index,entry));
}
static int read_path(void *volume,const char *path,uint64_t offset,
                     void *destination,uint32_t length)
{
    HfsPlusSession *slot;
    int rc=acquire_mount(volume,&slot);
    if (rc!=IFS_FS_OK) return rc;
    return release_mount(slot,hfsplus_catalog_read_v2(&slot->catalog,path,offset,destination,length));
}
static int map_file(void *volume,const char *path,uint64_t first,
                    IfsFsExtentV2 *out,uint32_t capacity,uint32_t *count)
{
    if(!count)return IFS_FS_INVALID;
    *count=0u;
    HfsPlusSession *slot;
    int rc=acquire_mount(volume,&slot);
    if(rc!=IFS_FS_OK)return rc;
    rc=hfsplus_catalog_map_v2(&slot->catalog,path,first,out,capacity,count);
    if(!rc&&slot->embedded_base)
        for(uint32_t i=0;i<*count;++i)
            out[i].physical_offset+=slot->embedded_base;
    return release_mount(slot,rc);
}
static int map_allocation(void *volume,uint64_t first,
                          IfsFsAllocationRangeV2 *out,uint32_t capacity,
                          uint32_t *count)
{
    if(!count)return IFS_FS_INVALID;
    *count=0u;
    HfsPlusSession *slot;
    int rc=acquire_mount(volume,&slot);
    if(rc!=IFS_FS_OK)return rc;
    if(slot->embedded_base){
        uint64_t base=slot->embedded_base,end=base+slot->host.volume_bytes;
        if(!out||!capacity||first>slot->outer.volume_bytes)
            return release_mount(slot,IFS_FS_INVALID);
        if(first==slot->outer.volume_bytes)return release_mount(slot,IFS_FS_END);
        if(first<base||first>=end){
            uint64_t limit=first<base?base:slot->outer.volume_bytes;
            out[0]=(IfsFsAllocationRangeV2){.physical_offset=first,.length=limit-first,.state=IFS_FS_SPACE_RESERVED};
            *count=1u;return release_mount(slot,IFS_FS_OK);
        }
        rc=hfsplus_allocation_map_v2(&slot->catalog,first-base,out,capacity,count);
        if(!rc)for(uint32_t i=0;i<*count;++i)out[i].physical_offset+=base;
        return release_mount(slot,rc);
    }
    return release_mount(slot,hfsplus_allocation_map_v2(&slot->catalog,
                         first,out,capacity,count));
}
static const IfsFsAllocationOpsV2 allocation_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsAllocationOpsV2),
             IFS_FS_GROUP_ALLOCATION,0u,IFS_FS_ALLOCATION_MAP},
    .map=map_allocation
};
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
static int plan_relocation(void *volume,const char *path,uint32_t policy,void **out)
{
    if(!out)return IFS_FS_INVALID;
    *out=NULL;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    if(slot->relocation_plan)return release_mount(slot,IFS_FS_BUSY);
    lock_registry();
    if(token_sequence==UINTPTR_MAX){unlock_registry();return release_mount(slot,IFS_FS_BUSY);}
    uintptr_t token=++token_sequence;unlock_registry();
    rc=hfsplus_catalog_plan_v2(&slot->catalog,path,policy,&slot->relocation_plan);
    if(!rc){slot->plan_token=token;*out=(void *)token;}
    return release_mount(slot,rc);
}
static int execute_relocation(void *volume,void *plan,uint64_t *moved)
{
    if(!moved)return IFS_FS_INVALID;
    *moved=0;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    if(!plan||slot->plan_token!=(uintptr_t)plan||!slot->relocation_plan)
        return release_mount(slot,IFS_FS_INVALID);
    rc=hfsplus_catalog_execute_v2(&slot->catalog,slot->relocation_plan,moved);
    if(!rc){
        uint8_t header[512];rc=ifs_fs_host_read_bytes_v2(&slot->host,1024u,header,sizeof(header));
        if(!rc)slot->info.free_bytes=(uint64_t)be32(header+48u)*slot->info.block_bytes;
        else slot->catalog.mutation_fault=1u;
    }
    return release_mount(slot,rc);
}
static int verify_relocation(void *volume,void *plan)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    if(!plan||slot->plan_token!=(uintptr_t)plan||!slot->relocation_plan)
        return release_mount(slot,IFS_FS_INVALID);
    return release_mount(slot,hfsplus_catalog_verify_v2(&slot->catalog,slot->relocation_plan));
}
/* Writable mount completes validated journal replay before publishing
 * a session. Report it once, only after checking the resulting volume.
 * A failed live transaction must be closed and reopened for replay. */
static int recover_relocation(void *volume,uint32_t flags,uint64_t *repaired)
{
    if(!repaired)return IFS_FS_INVALID;
    *repaired=0;
    if(flags)return IFS_FS_INVALID;
    HfsPlusSession *slot;
    int rc=acquire_mount(volume,&slot);
    if(rc)return rc;
    if(slot->host.capabilities&IFS_FS_HOST_READ_ONLY)return release_mount(slot,IFS_FS_ACCESS);
    if(slot->relocation_plan)return release_mount(slot,IFS_FS_BUSY);
    if(slot->catalog.mutation_fault)return release_mount(slot,IFS_FS_IO_ERROR);
    if(!slot->catalog.journalled)return release_mount(slot,IFS_FS_UNSUPPORTED);
    uint64_t errors=0;
    rc=hfsplus_catalog_check_v2(&slot->catalog,0,&errors,0);
    if(!rc&&errors)rc=IFS_FS_CORRUPT;
    if(!rc){*repaired=slot->replayed;slot->replayed=0;}
    return release_mount(slot,rc);
}
static void release_relocation(void *volume,void *plan)
{
    HfsPlusSession *slot;if(acquire_mount(volume,&slot))return;
    if(plan&&slot->plan_token==(uintptr_t)plan&&slot->relocation_plan){
        hfsplus_catalog_release_plan_v2(&slot->catalog,slot->relocation_plan);
        slot->relocation_plan=NULL;slot->plan_token=0;
    }
    (void)release_mount(slot,IFS_FS_OK);
}
#endif
static const IfsFsDefragOpsV2 defrag_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsDefragOpsV2),
             IFS_FS_GROUP_DEFRAG,0u,IFS_FS_DEFRAG_MAP
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
             |IFS_FS_DEFRAG_PLAN|IFS_FS_DEFRAG_EXECUTE|IFS_FS_DEFRAG_VERIFY|IFS_FS_DEFRAG_RECOVER
#endif
    },
    .map=map_file
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
    ,.plan=plan_relocation,.execute=execute_relocation,.verify=verify_relocation,.recover=recover_relocation,.release_plan=release_relocation
#endif
};
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
static int refresh_locked(HfsPlusSession *slot,int rc)
{
    if(!rc){uint8_t header[512];rc=ifs_fs_host_read_bytes_v2(&slot->host,1024u,header,sizeof(header));
        if(!rc)slot->info.free_bytes=(uint64_t)be32(header+48u)*slot->info.block_bytes;
        else slot->catalog.mutation_fault=1u;}
    return rc;
}
static int refresh_mutation(HfsPlusSession *slot,int rc)
{return release_mount(slot,refresh_locked(slot,rc));}
static int namespace_mutation(HfsPlusSession *slot,int rc)
{
    if(!rc)++slot->namespace_epoch;
    return refresh_mutation(slot,rc);
}
static int object_open(const HfsPlusSession *slot,uint32_t id)
{
    for(unsigned i=0;i<HFSPLUS_MAX_HANDLES;++i)
        if(slot->handles[i].token&&slot->handles[i].id==id)return 1;
    return 0;
}
static int create_file(void *volume,const char *path,uint32_t type)
{HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);return rc?rc:namespace_mutation(slot,hfsplus_catalog_create_v2(&slot->catalog,path,type));}
static int append_file(void *volume,const char *path,uint64_t pos,const void *data,uint32_t length)
{HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);return rc?rc:refresh_mutation(slot,hfsplus_catalog_append_v2(&slot->catalog,path,pos,data,length));}
static int truncate_file(void *volume,const char *path,uint64_t length)
{HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);return rc?rc:refresh_mutation(slot,hfsplus_catalog_truncate_v2(&slot->catalog,path,length));}
static void mark_orphan(HfsPlusSession *slot,uint32_t id)
{
    if(id)for(unsigned i=0;i<HFSPLUS_MAX_HANDLES;++i)
        if(slot->handles[i].token&&slot->handles[i].id==id)slot->handles[i].orphan=1;
}
static int remove_file(void *volume,const char *path)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    if(hfsplus_catalog_reserved_path_v2(&slot->catalog,path))return release_mount(slot,IFS_FS_ACCESS);
    uint32_t id,type;
    rc=hfsplus_catalog_identity_v2(&slot->catalog,path,&id,&type);
    if(!rc&&object_open(slot,id)){
        uint32_t orphan=0;
        rc=type==IFS_FS_ENTRY_FILE?hfsplus_catalog_remove_open_v2(&slot->catalog,path,NULL,&orphan):IFS_FS_BUSY;
        if(!rc)mark_orphan(slot,orphan);
    }else if(!rc)rc=hfsplus_catalog_remove_v2(&slot->catalog,path);
    return namespace_mutation(slot,rc);
}
static int rename_file(void *volume,const char *from,const char *to)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    if(hfsplus_catalog_reserved_path_v2(&slot->catalog,from)||hfsplus_catalog_reserved_path_v2(&slot->catalog,to))return release_mount(slot,IFS_FS_ACCESS);
    uint32_t src,dst,type,orphan=0;int defer=0;
    rc=hfsplus_catalog_identity_v2(&slot->catalog,from,&src,&type);
    if(!rc){
        rc=hfsplus_catalog_identity_v2(&slot->catalog,to,&dst,&type);
        if(!rc&&src!=dst&&object_open(slot,dst)){
            if(type==IFS_FS_ENTRY_FILE)defer=1;else rc=IFS_FS_BUSY;
        }
        if(rc==IFS_FS_NOT_FOUND)rc=IFS_FS_OK;
    }
    if(!rc)rc=defer?hfsplus_catalog_remove_open_v2(&slot->catalog,from,to,&orphan):hfsplus_catalog_rename_v2(&slot->catalog,from,to);
    if(!rc)mark_orphan(slot,orphan);
    return namespace_mutation(slot,rc);
}
#endif
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
/* Opaque tokens are globally monotonic and checked against the owning
 * mount. A cursor becomes explicitly stale after namespace mutation. */
static HpHandle *get_handle(HfsPlusSession *slot,void *token,uint32_t type)
{
    if(!token)return NULL;
    for(unsigned i=0;i<HFSPLUS_MAX_HANDLES;++i){
        HpHandle *h=&slot->handles[i];
        if(h->token==(uintptr_t)token&&h->type==type)return h;
    }
    return NULL;
}
static HpHandle *reserve_handle(HfsPlusSession *slot)
{
    HpHandle *h=NULL;
    for(unsigned i=0;i<HFSPLUS_MAX_HANDLES;++i)
        if(!slot->handles[i].token){h=&slot->handles[i];break;}
    if(!h)return NULL;
    lock_registry();
    if(token_sequence==UINTPTR_MAX){unlock_registry();return NULL;}
    *h=(HpHandle){.token=++token_sequence};
    unlock_registry();return h;
}
static int open_handle(void *volume,const char *path,uint32_t flags,void **out)
{
    if(!out)return IFS_FS_INVALID;
    *out=NULL;
    if(!path||!ifs_fs_open_flags_valid(flags))return IFS_FS_INVALID;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    if((flags&IFS_FS_OPEN_WRITE)&&(slot->host.capabilities&IFS_FS_HOST_READ_ONLY))
        return release_mount(slot,IFS_FS_ACCESS);
    HpHandle *h=reserve_handle(slot);if(!h)return release_mount(slot,IFS_FS_BUSY);
    uint32_t id=0,type=0;char resolved[4096];
    rc=hfsplus_catalog_resolve_handle_v2(&slot->catalog,path,flags,&id,&type,resolved,sizeof(resolved));
    if(rc==IFS_FS_NOT_FOUND&&(flags&IFS_FS_OPEN_CREATE)&&resolved[0]){
        rc=hfsplus_catalog_create_v2(&slot->catalog,resolved,IFS_FS_ENTRY_FILE);
        if(!rc){++slot->namespace_epoch;rc=refresh_locked(slot,0);}
        if(!rc)rc=hfsplus_catalog_identity_v2(&slot->catalog,resolved,&id,&type);
    }else if(!rc&&(flags&IFS_FS_OPEN_CREATE)&&(flags&IFS_FS_OPEN_EXCLUSIVE))rc=IFS_FS_EXISTS;
    if(!rc&&type!=IFS_FS_ENTRY_FILE)
        rc=type==IFS_FS_ENTRY_LINK&&!(flags&IFS_FS_OPEN_NOFOLLOW)?IFS_FS_UNSUPPORTED:IFS_FS_INVALID;
    if(!rc&&(flags&IFS_FS_OPEN_TRUNCATE))
        rc=refresh_locked(slot,hfsplus_catalog_data_id_v2(&slot->catalog,id,0,NULL,0,1));
    if(rc){*h=(HpHandle){0};return release_mount(slot,rc);}
    h->id=id;h->type=type;h->flags=flags;*out=(void *)h->token;
    return release_mount(slot,IFS_FS_OK);
}
static int close_handle_kind(void *volume,void *token,uint32_t type)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    HpHandle *h=get_handle(slot,token,type);
    if(!h)return release_mount(slot,IFS_FS_INVALID);
    if(h->orphan){
        unsigned others=0;
        for(unsigned i=0;i<HFSPLUS_MAX_HANDLES;++i)
            if(&slot->handles[i]!=h&&slot->handles[i].token&&slot->handles[i].id==h->id)++others;
        if(!others){
            rc=refresh_locked(slot,hfsplus_catalog_reap_v2(&slot->catalog,h->id));
            if(rc){if(slot->catalog.mutation_fault)*h=(HpHandle){0};return release_mount(slot,rc);}
        }
    }
    *h=(HpHandle){0};return release_mount(slot,IFS_FS_OK);
}
static int close_handle(void *v,void *h){return close_handle_kind(v,h,IFS_FS_ENTRY_FILE);}
static int pread_handle(void *volume,void *token,uint64_t at,void *data,uint32_t cap,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0;
    if(cap&&!data)return IFS_FS_INVALID;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    HpHandle *h=get_handle(slot,token,IFS_FS_ENTRY_FILE);
    if(!h)rc=IFS_FS_INVALID;
    else if(!(h->flags&IFS_FS_OPEN_READ))rc=IFS_FS_ACCESS;
    else rc=hfsplus_catalog_read_id_v2(&slot->catalog,h->id,at,data,cap,bytes);
    return release_mount(slot,rc);
}
static int pwrite_handle(void *volume,void *token,uint64_t at,const void *data,uint32_t n,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0;
    if(n&&!data)return IFS_FS_INVALID;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    HpHandle *h=get_handle(slot,token,IFS_FS_ENTRY_FILE);
    if(!h)rc=IFS_FS_INVALID;
    else if(!(h->flags&IFS_FS_OPEN_WRITE))rc=IFS_FS_ACCESS;
    else if(n)rc=refresh_locked(slot,hfsplus_catalog_data_id_v2(&slot->catalog,h->id,at,data,n,0));
    if(!rc)*bytes=n;
    return release_mount(slot,rc);
}
static int resize_handle(void *volume,void *token,uint64_t bytes)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    HpHandle *h=get_handle(slot,token,IFS_FS_ENTRY_FILE);
    if(!h)rc=IFS_FS_INVALID;
    else if(!(h->flags&IFS_FS_OPEN_WRITE))rc=IFS_FS_ACCESS;
    else rc=refresh_locked(slot,hfsplus_catalog_data_id_v2(&slot->catalog,h->id,bytes,NULL,0,1));
    return release_mount(slot,rc);
}
static int sync_handle(void *volume,void *token,uint32_t flags)
{
    if(flags&~IFS_FS_SYNC_ALL)return IFS_FS_INVALID;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    if(!get_handle(slot,token,IFS_FS_ENTRY_FILE))rc=IFS_FS_INVALID;
    else if(slot->catalog.mutation_fault)rc=IFS_FS_IO_ERROR;
    else if(!(slot->host.capabilities&IFS_FS_HOST_READ_ONLY))
        rc=slot->host.flush&&slot->host.flush(slot->host.context)==0?IFS_FS_OK:IFS_FS_IO_ERROR;
    return release_mount(slot,rc);
}
static int open_directory(void *volume,const char *path,void **out)
{
    if(!out)return IFS_FS_INVALID;
    *out=NULL;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    uint32_t id,type;char resolved[4096];
    rc=hfsplus_catalog_resolve_handle_v2(&slot->catalog,path,0,&id,&type,resolved,sizeof(resolved));
    if(rc)return release_mount(slot,rc);
    if(type!=IFS_FS_ENTRY_DIRECTORY)return release_mount(slot,IFS_FS_INVALID);
    HpHandle *h=reserve_handle(slot);if(!h)return release_mount(slot,IFS_FS_BUSY);
    h->id=id;h->type=type;h->epoch=slot->namespace_epoch;*out=(void *)h->token;
    return release_mount(slot,IFS_FS_OK);
}
static int next_directory(void *volume,void *token,IfsFsEntryV2 *entry)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    HpHandle *h=get_handle(slot,token,IFS_FS_ENTRY_DIRECTORY);
    if(!h)rc=IFS_FS_INVALID;
    else if(h->epoch!=slot->namespace_epoch)rc=IFS_FS_BUSY;
    else if(h->index==UINT32_MAX)rc=IFS_FS_END;
    else{
        rc=hfsplus_catalog_list_id_v2(&slot->catalog,h->id,h->index,entry);
        if(!rc)++h->index;
    }
    return release_mount(slot,rc);
}
static int close_directory(void *v,void *h){return close_handle_kind(v,h,IFS_FS_ENTRY_DIRECTORY);}
static const IfsFsHandlesV2 handles_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(handles_ops),IFS_FS_GROUP_HANDLES,0u,IFS_FS_HANDLE_ALL},
    .open=open_handle,.close=close_handle,.pread=pread_handle,.pwrite=pwrite_handle,
    .resize=resize_handle,.sync=sync_handle,.open_dir=open_directory,
    .next_dir=next_directory,.close_dir=close_directory
};

/* Use the conventional macOS resource-fork name for the V2 stream. */
static const char resource_name[]="com.apple.ResourceFork";
static int stream_list(void *volume,const char *path,uint32_t index,char *name,uint32_t capacity,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0;
    if(!name||!capacity)return IFS_FS_INVALID;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    if(rc)return rc;
    uint64_t size;
    rc=hfsplus_catalog_resource_size_v2(&slot->catalog,path,&size);
    if(rc==IFS_FS_NOT_FOUND){
        IfsFsEntryV2 e={.structure_bytes=sizeof(e)};
        char entry_name[1021];e.name=entry_name;e.name_capacity=sizeof(entry_name);
        rc=hfsplus_catalog_stat_v2(&slot->catalog,path,&e);
        if(!rc)rc=IFS_FS_END;
    }
    if(!rc&&index)rc=IFS_FS_END;
    if(!rc){
        if(capacity<sizeof(resource_name))rc=IFS_FS_NO_SPACE;
        else{memcpy(name,resource_name,sizeof(resource_name));*bytes=sizeof(resource_name)-1u;}
    }
    return release_mount(slot,rc);
}
static int stream_read(void *volume,const char *path,const char *stream,uint64_t at,void *data,uint32_t n,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0;
    if(!stream||!path||(!data&&n))return IFS_FS_INVALID;
    if(strcmp(stream,resource_name))return IFS_FS_NOT_FOUND;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    return rc?rc:release_mount(slot,hfsplus_catalog_resource_read_v2(&slot->catalog,path,at,data,n,bytes));
}
static int stream_write(void *volume,const char *path,const char *stream,uint64_t at,const void *data,uint32_t n,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0;
    if(!stream||!path||(!data&&n))return IFS_FS_INVALID;
    if(strcmp(stream,resource_name))return IFS_FS_NOT_FOUND;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    if(rc)return rc;
    rc=hfsplus_catalog_resource_write_v2(&slot->catalog,path,at,data,n);
    rc=refresh_mutation(slot,rc);if(!rc)*bytes=n;
    return rc;
}
static int stream_remove(void *volume,const char *path,const char *stream)
{
    if(!stream||!path)return IFS_FS_INVALID;
    if(strcmp(stream,resource_name))return IFS_FS_NOT_FOUND;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    if(rc)return rc;
    if(slot->host.capabilities&IFS_FS_HOST_READ_ONLY)return release_mount(slot,IFS_FS_ACCESS);
    uint64_t size;rc=hfsplus_catalog_resource_size_v2(&slot->catalog,path,&size);
    if(rc)return release_mount(slot,rc);
    return refresh_mutation(slot,hfsplus_catalog_resource_truncate_v2(&slot->catalog,path,0));
}
static const IfsFsStreamsOpsV2 streams_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(streams_ops),IFS_FS_GROUP_STREAMS,0u,IFS_FS_STREAM_ALL},
    .list=stream_list,.read=stream_read,.write=stream_write,.remove=stream_remove
};
#endif
#include "filesystem_identity_v2.h"

/* An HFS wrapper exclusively identifies its embedded HFS+ or HFSX volume. */
static int identify_format_v2(const IfsFsHostRuntimeV2 *h)
{
    uint8_t b[126];
    int rc = ifs_id_read(h, 1024u, b, sizeof b);
    if (rc) return rc;
    const uint16_t sig = ifs_id_be16(b), inner = ifs_id_be16(b+124);
    const int embedded = inner == 0x482bu || inner == 0x4858u;
    return sig == 0x482bu || sig == 0x4858u || (sig == 0x4244u && embedded) ? IFS_FS_OK : IFS_FS_NOT_FOUND;
}

static const IfsFsIdentityCoreV2 core={
    {
        .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsIdentityCoreV2),
                 IFS_FS_GROUP_CORE,0u,IFS_FS_CORE_PROBE|IFS_FS_CORE_MOUNT|
                 IFS_FS_CORE_STAT|IFS_FS_CORE_LIST|IFS_FS_CORE_READ
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
                 |IFS_FS_CORE_CREATE|IFS_FS_CORE_WRITE|IFS_FS_CORE_TRUNCATE|IFS_FS_CORE_REMOVE|IFS_FS_CORE_RENAME
#endif
        },
        .probe=probe,.mount=mount_volume,.unmount=unmount_volume,
        .stat=stat_path,.directory_entry=list_path,.read=read_path
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
        ,.create=create_file,.write=append_file,.truncate=truncate_file,.remove=remove_file,.rename=rename_file
#endif
    },
    IFS_FS_IDENTITY_TAG_V2, identify_format_v2
};
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
/* Native HFS+/HFSX formatting through the Common V2 host lease. */
enum { FORMAT_BLOCK=4096u, FORMAT_CAT_NODE=8192u, FORMAT_MIN_BLOCKS=8192u,
       FORMAT_MAX_BLOCKS=4194304u };
static void store16(uint8_t *p,uint32_t x)
{p[0]=(uint8_t)(x>>8);p[1]=(uint8_t)x;}
static void store32(uint8_t *p,uint32_t x)
{store16(p,x>>16);store16(p+2,x);}
static void store64(uint8_t *p,uint64_t x)
{store32(p,(uint32_t)(x>>32));store32(p+4,(uint32_t)x);}
static int format_write(const IfsFsHostRuntimeV2 *h,uint64_t at,const void *p,uint32_t n)
{
    if(h->cancelled && h->cancelled(h->context))return IFS_FS_BUSY;
    return ifs_fs_host_write_bytes_v2(h,at,p,n);
}
static void format_fork(uint8_t *p,uint32_t start,uint32_t blocks,uint32_t unit)
{
    store64(p,(uint64_t)blocks*unit);
    uint64_t bytes=(uint64_t)blocks*unit;
    store32(p+8,bytes>UINT32_MAX?unit:(uint32_t)bytes);
    store32(p+12,blocks);store32(p+16,start);store32(p+20,blocks);
}
/* B-tree header node: 106-byte header, 128-byte user record, and node map.
 * Catalog uses variable-length index keys. Extents use fixed-length keys. */
static void format_tree(uint8_t *p,int catalog,uint32_t size,uint32_t total,int sensitive)
{
    memset(p,0,size);
    p[8]=1u;store16(p+10,3u);
    if(catalog) {
        store16(p+14,1u);store32(p+16,1u);store32(p+20,2u);
        store32(p+24,1u);store32(p+28,1u);
    }
    store16(p+32,size);store16(p+34,catalog?516u:10u);
    store32(p+36,total);store32(p+40,total-(catalog?2u:1u));
    store32(p+46,total*size);
    p[51]=(uint8_t)(catalog?(sensitive?0xbcu:0xcfu):0u);
    store32(p+52,catalog?6u:2u);
    p[248]=catalog?0xc0u:0x80u;
    store16(p+size-2u,14u);
    store16(p+size-4u,120u);
    store16(p+size-6u,248u);
    store16(p+size-8u,size-8u);
}
static uint32_t format_key(uint8_t *p,uint32_t parent,const uint8_t *name,uint32_t n)
{
    store16(p,6u+2u*n);store32(p+2,parent);store16(p+6,n);
    if(n)memcpy(p+8,name,2u*n);
    return 8u+2u*n;
}
/* Append the native catalogue file and thread records. Journal files use
 * ordinary HFS+ data forks but are hidden and reserved by their native names. */
static uint32_t format_journal_file(uint8_t *node,uint32_t at,uint32_t index,
                                   const char *name,uint32_t id,uint32_t first,uint32_t blocks,uint32_t now,uint32_t unit,uint32_t node_bytes)
{
    uint8_t encoded[64];uint32_t n=(uint32_t)strlen(name);
    for(uint32_t i=0;i<n;++i)store16(encoded+2u*i,(unsigned char)name[i]);
    store16(node+node_bytes-2u*(index+1u),at);
    uint8_t *d=node+at+format_key(node+at,2u,encoded,n);
    store16(d,2u);store16(d+2,2u);store32(d+8,id);
    store32(d+12,now);store32(d+16,now);store32(d+20,now);store32(d+24,now);
    store16(d+42,0100600u);store16(d+56,0x4000u);
    format_fork(d+88,first,blocks,unit);
    return (uint32_t)(d-node)+248u;
}
static uint32_t format_journal_thread(uint8_t *node,uint32_t at,uint32_t index,
                                     const char *name,uint32_t id,uint32_t node_bytes)
{
    uint32_t n=(uint32_t)strlen(name);
    store16(node+node_bytes-2u*(index+1u),at);
    uint8_t *d=node+at+format_key(node+at,id,NULL,0);
    store16(d,4u);store32(d+4,2u);store16(d+8,n);
    for(uint32_t i=0;i<n;++i)store16(d+10+2u*i,(unsigned char)name[i]);
    return (uint32_t)(d-node)+10u+2u*n;
}
static int format_journal(const IfsFsHostRuntimeV2 *h,uint32_t jib,uint32_t journal,uint32_t blocks,uint32_t unit)
{
    uint8_t block[65536]={0};
    const uint64_t start=(uint64_t)journal*unit,size=(uint64_t)blocks*unit;
    store32(block,1u);store64(block+36,start);store64(block+44,size);
    int rc=format_write(h,(uint64_t)jib*unit,block,unit);if(rc)return rc;
    memset(block,0,unit);
    store32(block,0x4a4e4c78u);store32(block+4,0x12345678u);
    store64(block+8,h->logical_sector_bytes);store64(block+16,h->logical_sector_bytes);
    store64(block+24,size);store32(block+32,h->logical_sector_bytes>4096u?h->logical_sector_bytes:4096u);
    store32(block+40,h->logical_sector_bytes);
    uint32_t checksum=0;for(unsigned i=0;i<44;++i)checksum=(checksum<<8)^(checksum+block[i]);
    store32(block+36,~checksum);
    rc=format_write(h,start,block,unit);if(rc)return rc;
    memset(block,0,unit);
    for(uint32_t i=1;i<blocks;++i){
        rc=format_write(h,start+(uint64_t)i*unit,block,unit);if(rc)return rc;
    }
    return IFS_FS_OK;
}
static int format_impl(const IfsFsHostRuntimeV2 *h,uint32_t variant,
                       const uint8_t *label,uint32_t n,uint32_t journal_blocks,uint32_t unit,int sensitive)
{
    const uint32_t blocks=(uint32_t)(h->volume_bytes/unit);
    const uint32_t lead=(1536u+unit-1u)/unit,tail=(1024u+unit-1u)/unit;
    const uint32_t bitmap_blocks=(uint32_t)(((uint64_t)blocks+unit*8u-1u)/(unit*8u));
    const uint32_t enode=unit>32768u?32768u:unit>4096u?unit:4096u;
    const uint32_t cnode=unit>32768u?32768u:unit>8192u?unit:8192u;
    const uint32_t eblocks=(enode+unit-1u)/unit,cblocks=(2u*cnode+unit-1u)/unit;
    const uint32_t extents=lead+bitmap_blocks,catalog=extents+eblocks;
    const uint32_t jib=catalog+cblocks,journal=jib+1u;
    const uint64_t end=journal_blocks?(uint64_t)journal+journal_blocks:jib;
    if(end>=blocks-tail)return IFS_FS_NO_SPACE;
    const uint32_t next=(uint32_t)end,used=next+tail;
    uint32_t now=2082844800u;
    if(h->realtime_ns) {
        uint64_t t=h->realtime_ns(h->context)/1000000000ull;
        if(t<=UINT32_MAX-2082844800u)now+=(uint32_t)t;
    }
    uint8_t block[65536]={0},vh[512]={0};
    /* HFS+ stores its 64-bit volume identity in Finder info. Acquire
     * entropy before invalidating either old header or writing metadata. */
    int rc=ifs_fs_host_random_bytes_v2(h,vh+104,8u);
    if(rc!=IFS_FS_OK)return rc;
    /* Invalidate both volume headers and any boot blocks before touching
     * metadata; write the alternate then primary header only after flush. */
    rc=format_write(h,0u,block,lead*unit);
    if(rc!=IFS_FS_OK)return rc;
    rc=format_write(h,h->volume_bytes-(uint64_t)tail*unit,block,tail*unit);
    if(rc!=IFS_FS_OK)return rc;
    if(h->flush(h->context)!=0)return IFS_FS_IO_ERROR;
    for(uint32_t i=0u;i<bitmap_blocks;++i) {
        memset(block,0,sizeof(block));
        for(uint32_t bit=0u;bit<unit*8u;++bit) {
            uint64_t index=(uint64_t)i*unit*8u+bit;
            if(index<next || index>=blocks-tail)
                block[bit/8u]|=(uint8_t)(0x80u>>(bit%8u));
        }
        rc=format_write(h,(uint64_t)(i+lead)*unit,block,unit);
        if(rc!=IFS_FS_OK)return rc;
    }
    memset(block,0,sizeof(block));
    format_tree(block,0,enode,eblocks*unit/enode,0);
    rc=format_write(h,(uint64_t)extents*unit,block,eblocks*unit);
    if(rc!=IFS_FS_OK)return rc;
    format_tree(block,1,cnode,cblocks*unit/cnode,sensitive);
    if(journal_blocks)store32(block+20,6u);
    rc=format_write(h,(uint64_t)catalog*unit,block,cnode);
    if(rc!=IFS_FS_OK)return rc;
    /* Leaf: root folder (parent CNID 1, volume name) followed by its
     * folder thread (CNID 2, empty key name). Both records are mandatory. */
    memset(block,0,sizeof(block));
    block[8]=0xffu;block[9]=1u;store16(block+10,journal_blocks?6u:2u);
    uint32_t at=14u;
    store16(block+cnode-2u,at);
    uint8_t *value=block+at+format_key(block+at,1u,label,n);
    /* Directory threads are mandatory; the file-only thread-exists flag
     * must remain clear on a folder record (TN1150). */
    store16(value,1u);store32(value+4,journal_blocks?2u:0u);store32(value+8,2u);
    store32(value+12,now);store32(value+16,now);
    store32(value+20,now);store32(value+24,now);
    store16(value+42,0040755u);
    at=(uint32_t)(value-block)+88u;
    store16(block+cnode-4u,at);
    value=block+at+format_key(block+at,2u,NULL,0u);
    store16(value,3u);store32(value+4,1u);store16(value+8,n);
    memcpy(value+10u,label,2u*n);
    at=(uint32_t)(value-block)+10u+2u*n;
    if(journal_blocks){
        at=format_journal_file(block,at,2u,".journal",16u,journal,journal_blocks,now,unit,cnode);
        at=format_journal_file(block,at,3u,".journal_info_block",17u,jib,1u,now,unit,cnode);
        at=format_journal_thread(block,at,4u,".journal",16u,cnode);
        at=format_journal_thread(block,at,5u,".journal_info_block",17u,cnode);
        store16(block+cnode-14u,at);
    }else store16(block+cnode-6u,at);
    rc=format_write(h,(uint64_t)catalog*unit+cnode,block,cnode);
    if(rc!=IFS_FS_OK)return rc;
    if(journal_blocks){rc=format_journal(h,jib,journal,journal_blocks,unit);if(rc)return rc;}
    if(h->flush(h->context)!=0)return IFS_FS_IO_ERROR;
    store16(vh,variant==5u?0x4858u:0x482bu);store16(vh+2,variant);
    store32(vh+4,journal_blocks?0x2100u:0x100u);
    store32(vh+8,journal_blocks?0x4846534au:0x31302e30u);
    if(journal_blocks){store32(vh+12,jib);store32(vh+32,2u);}
    store32(vh+16,now);store32(vh+20,now);store32(vh+28,now);
    /* Folder count excludes the root folder. */
    store32(vh+40,unit);store32(vh+44,blocks);
    store32(vh+48,blocks-used);store32(vh+52,next);
    store32(vh+56,unit);store32(vh+60,unit);
    store32(vh+64,journal_blocks?18u:16u);store32(vh+68,1u);
    store64(vh+72,1u); /* MacRoman encoding bitmap */
    format_fork(vh+112,lead,bitmap_blocks,unit);
    format_fork(vh+192,extents,eblocks,unit);
    format_fork(vh+272,catalog,cblocks,unit);
    rc=format_write(h,h->volume_bytes-1024u,vh,sizeof(vh));
    if(rc!=IFS_FS_OK)return rc;
    if(h->flush(h->context)!=0)return IFS_FS_IO_ERROR;
    rc=format_write(h,1024u,vh,sizeof(vh));
    if(rc!=IFS_FS_OK)return rc;
    if(h->flush(h->context)!=0) {
        memset(vh,0,sizeof(vh));
        (void)ifs_fs_host_write_bytes_v2(h,1024u,vh,sizeof(vh));
        (void)ifs_fs_host_write_bytes_v2(h,h->volume_bytes-1024u,vh,sizeof(vh));
        (void)h->flush(h->context);
        return IFS_FS_IO_ERROR;
    }
    uint32_t observed=0u;
    rc=probe(h,&observed);
    if(rc!=IFS_FS_OK || observed!=variant)
        return rc!=IFS_FS_OK?rc:IFS_FS_CORRUPT;
    /* Verify the allocation bitmap and catalogue through the production
     * reader, not through a separate fixture interpretation. */
    HfsPlusCatalogV2 check;
    rc=hfsplus_catalog_open_v2(h,&check);
    if(rc!=IFS_FS_OK)return rc;
    hfsplus_catalog_close_v2(&check);
    return IFS_FS_OK;
}
static int format_volume(const IfsFsHostRuntimeV2 *h,uint32_t variant,
                          const char *label,uint32_t flags)
{
    if(!ifs_fs_host_v2_valid(h))return IFS_FS_INVALID;
    if((h->capabilities&IFS_FS_HOST_READ_ONLY) ||
       !(h->capabilities&IFS_FS_HOST_EXCLUSIVE) ||
       !(h->capabilities&IFS_FS_HOST_DURABLE))return IFS_FS_ACCESS;
    uint32_t preset=0;
    switch(variant){
    case IFS_HFSPLUS_JOURNALLED_V4:
        variant=4u;preset=IFS_HFSPLUS_FORMAT_JOURNALLED;break;
    case IFS_HFSPLUS_JOURNALLED_V5:
        variant=5u;preset=IFS_HFSPLUS_FORMAT_JOURNALLED;break;
    case IFS_HFSPLUS_CASEFOLD_V5:
        variant=5u;preset=IFS_HFSPLUS_FORMAT_HFSX_CASEFOLD;break;
    case IFS_HFSPLUS_JOURNALLED_CASEFOLD_V5:
        variant=5u;preset=IFS_HFSPLUS_FORMAT_JOURNALLED|IFS_HFSPLUS_FORMAT_HFSX_CASEFOLD;break;
    }
    const int journal_profile=(preset&IFS_HFSPLUS_FORMAT_JOURNALLED)!=0;
    if((variant!=4u && variant!=5u) || flags ||
       h->volume_bytes<(uint64_t)FORMAT_MIN_BLOCKS*FORMAT_BLOCK ||
       h->volume_bytes>(uint64_t)FORMAT_MAX_BLOCKS*FORMAT_BLOCK)return IFS_FS_UNSUPPORTED;
    if(!label || !*label)label="Untitled";
    uint8_t encoded[510];uint16_t units=0;
    int name_rc=hfsplus_catalog_encode_label_v2(label,encoded,&units);
    if(name_rc)return name_rc;
    uint32_t journal_blocks=0,unit=FORMAT_BLOCK;
    int sensitive=variant==5u && !(preset&IFS_HFSPLUS_FORMAT_HFSX_CASEFOLD);
    uint64_t journal_bytes=journal_profile?8ull*1024u*1024u:0;
    const void *options=NULL;uint32_t option_bytes=0;
    int option_rc=ifs_fs_host_options_v2(h,"hfsplus",&options,&option_bytes);
    if(option_rc==IFS_FS_OK){
        IfsHfsPlusFormatOptionsV2 opt={0};
        if(option_bytes!=16u&&option_bytes!=sizeof(opt))return IFS_FS_INVALID;
        memcpy(&opt,options,option_bytes);
        if(opt.structure_bytes!=option_bytes||opt.reserved||
           (opt.flags&~(IFS_HFSPLUS_FORMAT_JOURNALLED|IFS_HFSPLUS_FORMAT_HFSX_CASEFOLD)))return IFS_FS_INVALID;
        /* A caller cannot silently change the semantics of a named preset. */
        if(preset && opt.flags!=preset)return IFS_FS_INVALID;
        if(opt.allocation_block_bytes)unit=opt.allocation_block_bytes;
        if(opt.flags&IFS_HFSPLUS_FORMAT_HFSX_CASEFOLD){if(variant!=5u)return IFS_FS_INVALID;sensitive=0;}
        if(opt.flags&IFS_HFSPLUS_FORMAT_JOURNALLED)
            journal_bytes=opt.journal_bytes?opt.journal_bytes:8ull*1024u*1024u;
        else if(opt.journal_bytes||journal_profile)return IFS_FS_INVALID;
    }else if(option_rc!=IFS_FS_NOT_FOUND)return option_rc;
    if(unit<512u||unit>65536u||(unit&(unit-1u))||unit<h->logical_sector_bytes||
       h->volume_bytes%unit)return IFS_FS_UNSUPPORTED;
    if(journal_bytes){
        if(journal_bytes<256u*1024u||journal_bytes%unit||journal_bytes>h->volume_bytes/4u)return IFS_FS_INVALID;
        journal_blocks=(uint32_t)(journal_bytes/unit);
    }
    lock_registry();
    if(formatting){unlock_registry();return IFS_FS_BUSY;}
    for(unsigned i=0u;i<HFSPLUS_MAX_SESSIONS;++i)
        if(sessions[i].token || sessions[i].busy) {
            unlock_registry();return IFS_FS_BUSY;
        }
    formatting=1u;unlock_registry();
    const int rc=format_impl(h,variant,encoded,units,journal_blocks,unit,sensitive);
    lock_registry();formatting=0u;unlock_registry();
    return rc;
}
#endif

static int volume_label(void *volume,char *out,uint32_t cap,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0u;
    HfsPlusSession *slot;
    int rc=acquire_mount(volume,&slot);
    if(rc!=IFS_FS_OK)return rc;
    return release_mount(slot,hfsplus_catalog_label_v2(&slot->catalog,out,cap,bytes));
}
static int metadata_get(void *volume,const char *path,IfsFsMetadataV2 *out)
{
    HfsPlusSession *slot;
    int rc=acquire_mount(volume,&slot);
    if(rc!=IFS_FS_OK)return rc;
    return release_mount(slot,hfsplus_catalog_metadata_v2(&slot->catalog,path,out));
}
static int metadata_readlink(void *volume,const char *path,char *out,uint32_t cap,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    return rc?rc:release_mount(slot,hfsplus_catalog_readlink_v2(&slot->catalog,path,out,cap,bytes));
}
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
static int metadata_symlink(void *volume,const char *path,const char *target)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    return rc?rc:namespace_mutation(slot,hfsplus_catalog_symlink_v2(&slot->catalog,path,target));
}
static int metadata_hardlink(void *volume,const char *existing,const char *new_path)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    return rc?rc:namespace_mutation(slot,hfsplus_catalog_hardlink_v2(&slot->catalog,existing,new_path));
}
static int metadata_get_xattr(void *volume,const char *path,const char *name,void *data,uint32_t cap,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    return rc?rc:release_mount(slot,hfsplus_catalog_get_xattr_v2(&slot->catalog,path,name,data,cap,bytes));
}
static int metadata_set_xattr(void *volume,const char *path,const char *name,const void *data,uint32_t bytes,uint32_t flags)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    return rc?rc:refresh_mutation(slot,hfsplus_catalog_set_xattr_v2(&slot->catalog,path,name,data,bytes,flags));
}
static int metadata_get_acl(void *volume,const char *path,void *data,uint32_t cap,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    return rc?rc:release_mount(slot,hfsplus_catalog_get_acl_v2(&slot->catalog,path,data,cap,bytes));
}
static int metadata_set_acl(void *volume,const char *path,const void *data,uint32_t bytes)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    return rc?rc:refresh_mutation(slot,hfsplus_catalog_set_acl_v2(&slot->catalog,path,data,bytes));
}
static int metadata_set(void *volume,const char *path,const IfsFsMetadataV2 *m)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    return rc?rc:refresh_mutation(slot,hfsplus_catalog_set_metadata_v2(&slot->catalog,path,m));
}
#endif
static const IfsFsMetadataOpsV2 metadata_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(metadata_ops),IFS_FS_GROUP_METADATA,0u,
             IFS_FS_META_GET_MODE|IFS_FS_META_GET_TIMES|IFS_FS_META_READLINK
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
             |IFS_FS_META_SET_MODE|IFS_FS_META_SET_TIMES|IFS_FS_META_SYMLINK|IFS_FS_META_HARDLINK|IFS_FS_META_GET_XATTR|IFS_FS_META_SET_XATTR|IFS_FS_META_GET_ACL|IFS_FS_META_SET_ACL
#endif
    },
    .get=metadata_get,.readlink=metadata_readlink
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
    ,.set=metadata_set,.symlink=metadata_symlink,.hardlink=metadata_hardlink,.get_xattr=metadata_get_xattr,.set_xattr=metadata_set_xattr,.get_acl=metadata_get_acl,.set_acl=metadata_set_acl
#endif
};
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
static int set_volume_label(void *volume,const char *label)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    return rc?rc:refresh_mutation(slot,hfsplus_catalog_set_label_v2(&slot->catalog,label));
}
static int check_volume(void *volume,uint32_t flags,uint64_t *errors)
{
    if(!errors)return IFS_FS_INVALID;
    *errors=0;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    return rc?rc:release_mount(slot,hfsplus_catalog_check_v2(&slot->catalog,flags,errors,0));
}
static int repair_volume(void *volume,uint32_t flags,uint64_t *repairs)
{
    if(!repairs)return IFS_FS_INVALID;
    *repairs=0;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    if(rc)return rc;
    rc=hfsplus_catalog_repair_v2(&slot->catalog,flags,repairs);
    rc=refresh_mutation(slot,rc);
    if(rc)*repairs=0;
    return rc;
}
static int scrub_volume(void *volume,uint32_t flags,uint64_t *errors)
{
    if(!errors)return IFS_FS_INVALID;
    *errors=0;
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    return rc?rc:release_mount(slot,hfsplus_catalog_check_v2(&slot->catalog,flags,errors,1));
}
static int trim_volume(void *volume,uint64_t offset,uint64_t length)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    if(rc)return rc;
    if(slot->embedded_base){
        uint64_t base=slot->embedded_base,end=base+slot->host.volume_bytes;
        if(!length||offset>slot->outer.volume_bytes||length>slot->outer.volume_bytes-offset)
            return release_mount(slot,IFS_FS_INVALID);
        if(slot->host.capabilities&IFS_FS_HOST_READ_ONLY)return release_mount(slot,IFS_FS_ACCESS);
        if(!slot->host.discard)return release_mount(slot,IFS_FS_UNSUPPORTED);
        uint64_t limit=offset+length;
        if(limit<=base||offset>=end)return release_mount(slot,IFS_FS_OK);
        if(offset<base)offset=base;
        if(limit>end)limit=end;
        offset-=base;length=limit-base-offset;
    }
    return release_mount(slot,hfsplus_catalog_trim_v2(&slot->catalog,offset,length));
}
static int resize_volume(void *volume,uint64_t bytes,uint32_t flags)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);if(rc)return rc;
    if(slot->host.capabilities&IFS_FS_HOST_READ_ONLY)return release_mount(slot,IFS_FS_ACCESS);
    if(slot->embedded_base)return release_mount(slot,IFS_FS_UNSUPPORTED);
    if(slot->relocation_plan)return release_mount(slot,IFS_FS_BUSY);
    for(unsigned i=0;i<HFSPLUS_MAX_HANDLES;++i)
        if(slot->handles[i].token)return release_mount(slot,IFS_FS_BUSY);
    rc=hfsplus_catalog_resize_v2(&slot->catalog,bytes,flags);
    if(!rc){
        slot->info.total_bytes=(uint64_t)slot->catalog.blocks*slot->catalog.block_bytes;
        slot->info.free_bytes=(uint64_t)slot->catalog.free_blocks*slot->catalog.block_bytes;
        ++slot->namespace_epoch;
    }
    return release_mount(slot,rc);
}
static int sync_volume(void *volume)
{
    HfsPlusSession *slot;int rc=acquire_mount(volume,&slot);
    if(rc)return rc;
    if(slot->catalog.mutation_fault)rc=IFS_FS_IO_ERROR;
    else if(!(slot->host.capabilities&IFS_FS_HOST_READ_ONLY))
        rc=slot->host.flush&&slot->host.flush(slot->host.context)==0?IFS_FS_OK:IFS_FS_IO_ERROR;
    return release_mount(slot,rc);
}
#endif
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
static int format_profile(IfsFsFormatProfileV2 *out)
{
    if(!out||out->structure_bytes<sizeof(*out))return IFS_FS_INVALID;
    *out=(IfsFsFormatProfileV2){
        .structure_bytes=sizeof(*out),
        .flags=IFS_FS_FORMAT_ACCEPTS_LABEL|IFS_FS_FORMAT_REQUIRE_CHECK,
        .format_variant=IFS_HFSPLUS_JOURNALLED_V4,.probe_variant=4u,
        .exact_block_bytes=FORMAT_BLOCK,.layout=IFS_FS_LAYOUT_MULTI_EXTENT,
        .minimum_bytes=(uint64_t)FORMAT_MIN_BLOCKS*FORMAT_BLOCK,
        .recommended_bytes=128ull*1024u*1024u,
        .maximum_bytes=(uint64_t)FORMAT_MAX_BLOCKS*FORMAT_BLOCK
    };
    return IFS_FS_OK;
}
static int format_choice(uint32_t index,IfsFsFormatChoiceV2 *out)
{
    static const char names[][80]={
        "HFS+ journalled",
        "HFS+",
        "HFSX case-sensitive",
        "HFSX case-sensitive, journalled",
        "HFSX case-insensitive",
        "HFSX case-insensitive, journalled"
    };
    if(!out||out->structure_bytes<sizeof(*out))return IFS_FS_INVALID;
    if(index>=sizeof(names)/sizeof(names[0]))return IFS_FS_END;
    *out=(IfsFsFormatChoiceV2){.structure_bytes=sizeof(*out),
                               .profile={.structure_bytes=sizeof(out->profile)}};
    IfsFsFormatProfileV2 *p=&out->profile;
    int rc=format_profile(p);
    if(rc)return rc;
    static const uint32_t ids[]={IFS_HFSPLUS_JOURNALLED_V4,4u,5u,
        IFS_HFSPLUS_JOURNALLED_V5,IFS_HFSPLUS_CASEFOLD_V5,
        IFS_HFSPLUS_JOURNALLED_CASEFOLD_V5};
    p->format_variant=ids[index];
    p->probe_variant=index<2u?4u:5u;
    out->alternate_probe_variant=p->probe_variant;
    memcpy(out->name,names[index],sizeof(out->name));
    return IFS_FS_OK;
}
static const IfsFsFormatChoicesOpsV2 format_profile_ops={
    .base={
        .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsFormatChoicesOpsV2),
                 IFS_FS_GROUP_FORMAT_PROFILE,0,IFS_FS_FORMAT_PROFILE_DEFAULT},
        .get_default=format_profile
    },
    .get_choice=format_choice
};
#endif
static const IfsFsVolumeOpsV2 volume_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsVolumeOpsV2),
             IFS_FS_GROUP_VOLUME,0u,IFS_FS_VOLUME_QUERY|IFS_FS_VOLUME_LABEL_GET
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
             |IFS_FS_VOLUME_FORMAT|IFS_FS_VOLUME_LABEL_SET|IFS_FS_VOLUME_SYNC|IFS_FS_VOLUME_CHECK|IFS_FS_VOLUME_SCRUB|IFS_FS_VOLUME_REPAIR|IFS_FS_VOLUME_TRIM|IFS_FS_VOLUME_RESIZE
#endif
    },
    .query=query_volume,.label=volume_label
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
    ,.format=format_volume,.set_label=set_volume_label,.sync=sync_volume,.check=check_volume,.scrub=scrub_volume,.repair=repair_volume,.trim=trim_volume,.resize=resize_volume
#endif
};
static const IfsFsGroupHeaderV2 *query(
    uint32_t id,uint32_t minimum,uint32_t maximum)
{
    if(minimum>IFS_FS_GROUP_ABI_V2 || maximum<IFS_FS_GROUP_ABI_V2)return NULL;
    if(id==IFS_FS_GROUP_CORE)return &core.base.header;
    if(id==IFS_FS_GROUP_VOLUME)return &volume_ops.header;
    if(id==IFS_FS_GROUP_DEFRAG)return &defrag_ops.header;
    if(id==IFS_FS_GROUP_ALLOCATION)return &allocation_ops.header;
    if(id==IFS_FS_GROUP_METADATA)return &metadata_ops.header;
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
    if(id==IFS_FS_GROUP_STREAMS)return &streams_ops.header;
    if(id==IFS_FS_GROUP_HANDLES)return &handles_ops.header;
    if(id==IFS_FS_GROUP_FORMAT_PROFILE)return &format_profile_ops.base.header;
#endif
    return NULL;
}
__attribute__((used,retain,section(".ifsmeta")))
static const char identity[]="IFS-MODULE:hfsplus:common2";
static const IfsPartitionModuleV2 descriptor = {
    {
    .abi_version=IFS_FS_COMMON_ABI_V2,
    .structure_bytes=sizeof(IfsPartitionModuleV2),
    .format_id="hfsplus",
    #ifdef IFS_HFSPLUS_FIRMWARE_BUILD
    .runtime_profiles=IFS_FS_PROFILE_FREESTANDING|IFS_FS_PROFILE_FIRMWARE,
#else
    .runtime_profiles=(IFS_FS_PROFILE_HOSTED | IFS_FS_PROFILE_FREESTANDING | IFS_FS_PROFILE_FIRMWARE),
#endif
    .group_mask=IFS_FS_GROUP_BIT(IFS_FS_GROUP_CORE)|
                IFS_FS_GROUP_BIT(IFS_FS_GROUP_VOLUME)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_METADATA)|
                IFS_FS_GROUP_BIT(IFS_FS_GROUP_DEFRAG)|
                IFS_FS_GROUP_BIT(IFS_FS_GROUP_ALLOCATION)
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
                |IFS_FS_GROUP_BIT(IFS_FS_GROUP_STREAMS)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_HANDLES)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_FORMAT_PROFILE)
#endif
                ,
    .query_group=query
},
    IFS_PARTITION_PROVIDER_V2
};
__attribute__((visibility("default")))
const IfsFsModuleApiV2 *infiltrator_filesystem_api_v2(void) {
    return &descriptor.base;
}
