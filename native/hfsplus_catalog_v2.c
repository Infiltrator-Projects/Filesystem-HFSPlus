/* SPDX-License-Identifier: GPL-3.0-or-later
 * HFS+/HFSX Common V2 B-tree decoder, allocation file, data forks.
 * Native HFS+ structures and offsets follow Apple's on-media format.
 * No host filesystem paths, POSIX file descriptors or kernel VFS.
 */
#include "hfsplus_catalog_v2.h"
#include "hfsplus_names.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
/* Use exactly the same Apple decomposed Unicode encoding for new volume
 * names as for catalogue mutations and pathname lookup. */
int hfsplus_catalog_encode_label_v2(const char *label,uint8_t encoded[510],uint16_t *units)
{
    if(!label||!encoded||!units)return IFS_FS_INVALID;
    size_t n=0;
    while(label[n]){
        unsigned char c=(unsigned char)label[n];
        if(n>=1020u)return IFS_FS_NO_SPACE;
        if(c<32u||c==':'||c=='/')return IFS_FS_INVALID;
        ++n;
    }
    if(!n)return IFS_FS_INVALID;
    return hp_name_encode(label,n,encoded,units);
}
#endif
#define HFSPLUS_ROOT_CNID 2u
#define HFSPLUS_FIRSTUSER_CNID 16u
#define HFSPLUS_MAX_NODE_BYTES 32768u
static uint16_t rd16(const uint8_t *p)
{ return (uint16_t)((uint16_t)p[0]<<8 | p[1]); }
static uint32_t rd32(const uint8_t *p)
{ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static uint64_t rd64(const uint8_t *p)
{ return ((uint64_t)rd32(p)<<32)|rd32(p+4); }

static int read_bytes(const IfsFsHostRuntimeV2 *h,uint64_t offset,
                      void *out,uint32_t n)
{
    if(!h || (!out && n) || offset>h->volume_bytes ||
       n>h->volume_bytes-offset)return IFS_FS_CORRUPT;
    if(!n)return IFS_FS_OK;
    return ifs_fs_host_read_bytes_v2(h,offset,out,n);
}
/* Ring offsets are journal-relative, and wrap immediately past the
 * journal header. Replay spans retain their on-media source offsets;
 * only the index, not the entire journal payload, occupies memory. */
static uint64_t journal_advance(const HfsPlusCatalogV2 *v,uint64_t pos,uint64_t n)
{
    uint64_t tail=v->journal_size-pos;
    return n<tail?pos+n:v->journal_header_bytes+(n-tail);
}
static int journal_ring_read(const HfsPlusCatalogV2 *v,uint64_t pos,void *out,uint32_t n)
{
    if(pos<v->journal_header_bytes||pos>=v->journal_size||
       n>v->journal_size-v->journal_header_bytes)return IFS_FS_CORRUPT;
    uint8_t *p=out;
    while(n){
        uint64_t tail=v->journal_size-pos;
        uint32_t take=tail<n?(uint32_t)tail:n;
        int rc=read_bytes(v->host,v->journal_offset+pos,p,take);
        if(rc)return rc;
        p+=take;n-=take;pos=journal_advance(v,pos,take);
    }
    return IFS_FS_OK;
}
static int catalog_read_bytes(const HfsPlusCatalogV2 *v,uint64_t offset,void *out,uint32_t n)
{
    int rc=read_bytes(v->host,offset,out,n);
    if(rc||!n)return rc;
    uint64_t end=offset+n;
    /* Chronological application makes later journal records supersede
     * earlier writes to the same physical region. */
    for(uint32_t i=0;i<v->journal_count;++i){
        const HfsPlusJournalSpanV2 *s=&v->journal_spans[i];
        uint64_t lo=offset>s->target?offset:s->target;
        uint64_t hi=end<s->target+s->length?end:s->target+s->length;
        if(lo>=hi)continue;
        rc=journal_ring_read(v,journal_advance(v,s->ring_offset,lo-s->target),
                              (uint8_t*)out+(size_t)(lo-offset),(uint32_t)(hi-lo));
        if(rc)return rc;
    }
    return IFS_FS_OK;
}
static void parse_fork(const uint8_t *p,HfsPlusForkV2 *f)
{
    memset(f,0,sizeof(*f));
    f->length=rd64(p);
    f->total_blocks=rd32(p+12);
    for(uint32_t i=0;i<8u;++i) {
        f->extents[i].start=rd32(p+16+8*i);
        f->extents[i].count=rd32(p+20+8*i);
    }
}
static int fork_read_inline(const HfsPlusCatalogV2 *v,
                         const HfsPlusForkV2 *f,uint64_t off,void *out,uint32_t n)
{
    uint8_t *dst=out;
    if(!v || !f || (!out && n) || off>f->length ||
       n>f->length-off)return IFS_FS_INVALID;
    if(!n)return IFS_FS_OK;
    const uint64_t target=off+n;
    uint64_t logical=0;
    uint32_t accounted=0;
    for(uint32_t i=0;i<8u;++i) {
        const HfsPlusExtentV2 *e=&f->extents[i];
        if(e->start>v->blocks || e->count>v->blocks-e->start ||
           (e->count==0u && e->start!=0u))
            return IFS_FS_CORRUPT;
        if(e->count>UINT32_MAX-accounted)return IFS_FS_CORRUPT;
        accounted+=e->count;
        uint64_t span=(uint64_t)e->count*v->block_bytes;
        if(off>=logical && off<logical+span) {
            uint64_t chunk=logical+span-off;
            if(chunk>target-off)chunk=target-off;
            uint64_t physical=(uint64_t)e->start*v->block_bytes+(off-logical);
            int rc=catalog_read_bytes(v,physical,dst,(uint32_t)chunk);
            if(rc!=IFS_FS_OK)return rc;
            off+=chunk;dst+=chunk;
            if(off==target)return IFS_FS_OK;
        }
        logical+=span;
    }
    return IFS_FS_UNSUPPORTED; /* requires extents-overflow B-tree */
}
/* HFS+ overflow records carry an exact logical allocation-block key.
 * Bootstrap the extent file from its volume-header descriptors; each
 * continuation supplies eight additional native 32-bit extents. */
static int overflow_record(const HfsPlusCatalogV2 *v,uint32_t owner,uint8_t kind,uint32_t logical,HfsPlusExtentV2 out[8])
{
    if(!owner||owner==3u||v->overflow.length<512u)return IFS_FS_CORRUPT;
    uint8_t head[64];int rc=fork_read_inline(v,&v->overflow,0,head,sizeof(head));if(rc)return rc;
    uint32_t bytes=rd16(head+32),nodes=rd32(head+36),cur=rd32(head+24);
    if(head[8]!=1u||bytes<512u||bytes>HFSPLUS_MAX_NODE_BYTES||(bytes&(bytes-1u))||
       !nodes||(uint64_t)bytes*nodes>v->overflow.length||!cur||cur>=nodes)return IFS_FS_CORRUPT;
    uint8_t *node=v->host->allocate(v->host->context,bytes);if(!node)return IFS_FS_NO_MEMORY;
    uint32_t prev=0;unsigned found=0;
    for(uint32_t visit=0;cur&&visit<nodes;++visit){
        rc=fork_read_inline(v,&v->overflow,(uint64_t)cur*bytes,node,bytes);if(rc)goto done;
        uint32_t count=rd16(node+10);
        if(node[8]!=0xffu||rd32(node+4)!=prev||!count||2u*(count+1u)>bytes-14u){rc=IFS_FS_CORRUPT;goto done;}
        for(uint32_t i=0;i<count;++i){
            uint32_t a=rd16(node+bytes-2u*(i+1u)),b=rd16(node+bytes-2u*(i+2u));
            if(a<14u||b<a||b>bytes-2u*(count+1u)||b-a!=76u||rd16(node+a)!=10u){rc=IFS_FS_CORRUPT;goto done;}
            const uint8_t *k=node+a;
            if(rd32(k+4)==owner&&k[2]==kind&&rd32(k+8)==logical){
                if(found++){rc=IFS_FS_CORRUPT;goto done;}
                for(unsigned j=0;j<8;++j)out[j]=(HfsPlusExtentV2){rd32(k+12+8*j),rd32(k+16+8*j)};
            }
        }
        uint32_t next=rd32(node);if(next>=nodes||next==cur){rc=IFS_FS_CORRUPT;goto done;}
        prev=cur;cur=next;
    }
    rc=!cur&&found==1?IFS_FS_OK:IFS_FS_CORRUPT;
done:v->host->release(v->host->context,node);return rc;
}
/* Collect and validate the complete fork before exposing any data or map.
 * Grow by the number of extents, not by the file's physical block count.
 * The extents-overflow file itself must be bootstrappable from the VH. */
static int collect_fork(const HfsPlusCatalogV2 *v,const HfsPlusForkV2 *f,HfsPlusExtentV2 **out,uint32_t *count,int allocated)
{
    *out=NULL;*count=0;
    if(f->total_blocks>v->blocks||f->length>(uint64_t)f->total_blocks*v->block_bytes)return IFS_FS_CORRUPT;
    HfsPlusExtentV2 part[8];memcpy(part,f->extents,sizeof part);
    HfsPlusExtentV2 *all=NULL;uint32_t n=0,cap=0,total=0;int rc=IFS_FS_OK;
    for(;;){
        int ended=0;uint32_t before=total;
        for(unsigned i=0;i<8;++i){
            HfsPlusExtentV2 e=part[i];
            if(!e.count){if(e.start){rc=IFS_FS_CORRUPT;goto done;}ended=1;continue;}
            if(ended||e.start>=v->blocks||e.count>v->blocks-e.start||e.count>f->total_blocks-total){rc=IFS_FS_CORRUPT;goto done;}
            for(uint32_t j=0;j<n;++j)if(e.start<all[j].start+all[j].count&&all[j].start<e.start+e.count){rc=IFS_FS_CORRUPT;goto done;}
            if(allocated){
                if(!v->bitmap){rc=IFS_FS_INVALID;goto done;}
                for(uint32_t b=e.start;b<e.start+e.count;++b)
                    if(b/8u>=v->bitmap_bytes||!(v->bitmap[b/8u]&(uint8_t)(0x80u>>(b&7u)))){rc=IFS_FS_CORRUPT;goto done;}
            }
            if(n&&all[n-1].start+all[n-1].count==e.start)all[n-1].count+=e.count;
            else{
                if(n==cap){
                    uint32_t next=cap?cap*2u:8u;
                    if(next<cap||next>UINT32_MAX/sizeof(*all)){rc=IFS_FS_NO_MEMORY;goto done;}
                    HfsPlusExtentV2 *p=v->host->allocate(v->host->context,(size_t)next*sizeof(*p));
                    if(!p){rc=IFS_FS_NO_MEMORY;goto done;}
                    if(all){memcpy(p,all,(size_t)n*sizeof(*p));v->host->release(v->host->context,all);}
                    all=p;cap=next;
                }
                all[n++]=e;
            }
            total+=e.count;
        }
        if(total==f->total_blocks)break;
        if(ended||before==total){rc=IFS_FS_CORRUPT;goto done;}
        rc=overflow_record(v,f->owner,f->kind,total,part);if(rc)goto done;
    }
    *out=all;*count=n;all=NULL;
done:if(all)v->host->release(v->host->context,all);
    return rc;
}
static int fork_read_raw(const HfsPlusCatalogV2 *v,const HfsPlusForkV2 *f,uint64_t off,void *out,uint32_t bytes)
{
    if(!v||!f||(!out&&bytes)||off>f->length||bytes>f->length-off)return IFS_FS_INVALID;
    if(!bytes)return IFS_FS_OK;
    HfsPlusExtentV2 *all=NULL;uint32_t n=0;int rc=collect_fork(v,f,&all,&n,0);if(rc)return rc;
    uint64_t logical=0;uint8_t *dst=out;uint32_t remain=bytes;
    for(uint32_t i=0;i<n&&remain;++i){
        uint64_t span=(uint64_t)all[i].count*v->block_bytes;
        if(off>=logical&&off-logical<span){
            uint64_t take=span-(off-logical);if(take>remain)take=remain;
            rc=catalog_read_bytes(v,(uint64_t)all[i].start*v->block_bytes+off-logical,dst,(uint32_t)take);if(rc)break;
            off+=take;dst+=take;remain-=(uint32_t)take;
        }
        logical+=span;
    }
    if(!rc&&remain)rc=IFS_FS_CORRUPT;
    if(all)v->host->release(v->host->context,all);
    return rc;
}
static int validate_extent_allocation(const HfsPlusCatalogV2 *v,const HfsPlusForkV2 *fork)
{
    HfsPlusExtentV2 *all=NULL;uint32_t n=0;int rc=collect_fork(v,fork,&all,&n,1);
    if(all)v->host->release(v->host->context,all);
    return rc;
}
/* Apple TN1150: the journal header is native-endian and has an
 * independent checksum. A clean volume flag alone is insufficient. */
static uint32_t journal_u32(const uint8_t *p,int little)
{return little?((uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24)):rd32(p);}
static uint64_t journal_u64(const uint8_t *p,int little)
{return little?((uint64_t)journal_u32(p+4,1)<<32)|journal_u32(p,1):rd64(p);}
static uint32_t journal_checksum_v2(const uint8_t *p,uint32_t n,uint32_t field)
{
    uint32_t sum=0;
    for(uint32_t i=0;i<n;++i){
        uint8_t b=i>=field&&i-field<4u?0:p[i];
        sum=(sum<<8)^(sum+b);
    }
    return ~sum;
}
static uint16_t journal_u16(const uint8_t *p,int little)
{return little?(uint16_t)((uint16_t)p[0]|((uint16_t)p[1]<<8)):rd16(p);}
static int journal_add_span(HfsPlusCatalogV2 *v,uint64_t target,uint64_t pos,uint32_t length)
{
    if(v->journal_count==v->journal_capacity){
        uint32_t cap=v->journal_capacity?v->journal_capacity*2u:64u;
        size_t bytes=(size_t)cap*sizeof(HfsPlusJournalSpanV2);
        if(cap<v->journal_capacity||bytes/sizeof(HfsPlusJournalSpanV2)!=cap)return IFS_FS_NO_MEMORY;
        HfsPlusJournalSpanV2 *a=v->host->allocate(v->host->context,bytes);
        if(!a)return IFS_FS_NO_MEMORY;
        if(v->journal_count)memcpy(a,v->journal_spans,(size_t)v->journal_count*sizeof(*a));
        if(v->journal_spans)v->host->release(v->host->context,v->journal_spans);
        v->journal_spans=a;v->journal_capacity=cap;
    }
    v->journal_spans[v->journal_count++]=(HfsPlusJournalSpanV2){target,pos,length};
    return IFS_FS_OK;
}
static int journal_data_checksum(const HfsPlusCatalogV2 *v,uint64_t pos,uint32_t bytes,uint32_t expected)
{
    uint32_t sum=0;uint8_t chunk[512];
    while(bytes){
        if(v->host->cancelled&&v->host->cancelled(v->host->context))return IFS_FS_BUSY;
        uint32_t n=bytes<sizeof(chunk)?bytes:sizeof(chunk);
        int rc=journal_ring_read(v,pos,chunk,n);if(rc)return rc;
        for(uint32_t i=0;i<n;++i)sum=(sum<<8)^(sum+chunk[i]);
        pos=journal_advance(v,pos,n);bytes-=n;
    }
    return ~sum==expected?IFS_FS_OK:IFS_FS_CORRUPT;
}
/* Validate the complete advertised active ring before any catalogue data
 * are returned. No writes occur. The index supports circular records,
 * overlapping transactions, killed blocks and native data checksums. */
static int journal_parse_replay(HfsPlusCatalogV2 *v,uint64_t start,uint64_t end,
                                uint32_t list,int little)
{
    uint64_t remaining=end>=start?end-start:v->journal_size-start+end-v->journal_header_bytes;
    uint64_t pos=start,fs_bytes=v->host->volume_bytes;
    uint64_t info=(uint64_t)v->journal_info_block*v->block_bytes;
    uint32_t previous=0;
    int first=1;
    while(remaining){
        if(v->host->cancelled&&v->host->cancelled(v->host->context))return IFS_FS_BUSY;
        if(remaining<list)return IFS_FS_CORRUPT;
        uint8_t hdr[32],entry[16];
        int rc=journal_ring_read(v,pos,hdr,sizeof(hdr));if(rc)return rc;
        uint32_t num=journal_u16(hdr+2,little),used=journal_u32(hdr+4,little),
                 flags=journal_u32(hdr+12,little),seq=journal_u32(hdr+28,little);
        if(!num||num>(list-16u)/16u||used<list||used>remaining||
           used%v->journal_header_bytes||journal_checksum_v2(hdr,sizeof(hdr),8)!=journal_u32(hdr+8,little))
            return IFS_FS_CORRUPT;
        if(flags&~3u)return IFS_FS_UNSUPPORTED;
        /* Modern journal block lists use the first-record marker and
         * sequence; old lists may leave both fields zero. */
        if(seq&&first&&!(flags&2u))return IFS_FS_CORRUPT;
        if(previous&&seq){
            if(flags&2u){if(seq!=previous+1u)return IFS_FS_CORRUPT;}
            else if(seq!=previous)return IFS_FS_CORRUPT;
        }
        if(seq)previous=seq;
        first=0;
        uint64_t data=journal_advance(v,pos,list);
        uint32_t accounted=list;
        for(uint32_t i=1;i<num;++i){
            rc=journal_ring_read(v,journal_advance(v,pos,16u+16u*i),entry,sizeof(entry));
            if(rc)return rc;
            uint64_t block=journal_u64(entry,little);
            uint32_t bytes=journal_u32(entry+8,little),sum=journal_u32(entry+12,little);
            if(!bytes||bytes%512u||bytes>used-accounted)return IFS_FS_CORRUPT;
            if(block!=UINT64_MAX){
                if(block>fs_bytes/v->journal_header_bytes)return IFS_FS_CORRUPT;
                uint64_t at=block*v->journal_header_bytes;
                if(at>fs_bytes||bytes>fs_bytes-at)return IFS_FS_CORRUPT;
                uint64_t stop=at+bytes;
                if((at<v->journal_offset+v->journal_size&&stop>v->journal_offset)||
                   (at<info+v->block_bytes&&stop>info))return IFS_FS_CORRUPT;
                if((flags&1u)&&sum){
                    rc=journal_data_checksum(v,data,bytes,sum);if(rc)return rc;
                }
                rc=journal_add_span(v,at,data,bytes);if(rc)return rc;
            }
            accounted+=bytes;data=journal_advance(v,data,bytes);
        }
        if(accounted!=used)return IFS_FS_CORRUPT;
        pos=journal_advance(v,pos,used);remaining-=used;
    }
    return pos==end?IFS_FS_OK:IFS_FS_CORRUPT;
}
static int journal_prepare(HfsPlusCatalogV2 *v,const uint8_t *vh)
{
    if(!(rd32(vh+4)&(1u<<13)))return IFS_FS_OK;
    const uint64_t fs_bytes=(uint64_t)v->blocks*v->block_bytes;
    uint32_t jib=rd32(vh+12);
    if(jib>=v->blocks||fs_bytes<2048u)return IFS_FS_CORRUPT;
    uint64_t info=(uint64_t)jib*v->block_bytes;
    if(info<1536u||info+v->block_bytes>fs_bytes-1024u)return IFS_FS_CORRUPT;
    uint8_t raw[44],jinfo[52];
    int rc=read_bytes(v->host,info,jinfo,sizeof(jinfo));if(rc)return rc;
    uint32_t flags=rd32(jinfo);
    if((flags&~7u)||!(flags&1u)||(flags&2u))return IFS_FS_UNSUPPORTED;
    uint64_t at=rd64(jinfo+36),size=rd64(jinfo+44);
    if(at<1536u||at%v->block_bytes||size<1024u||at>fs_bytes-1024u||
       size>fs_bytes-1024u-at||size%512u)return IFS_FS_CORRUPT;
    uint64_t first=at/v->block_bytes,last=(at+size-1u)/v->block_bytes;
    if(jib>=first&&jib<=last)return IFS_FS_CORRUPT;
    v->journalled=1;v->journal_info_block=jib;v->journal_offset=at;v->journal_size=size;
    if(!(flags&4u)){
        rc=read_bytes(v->host,at,raw,sizeof(raw));if(rc)return rc;
        int little=journal_u32(raw+4,1)==0x12345678u;
        if(!little&&rd32(raw+4)!=0x12345678u)return IFS_FS_CORRUPT;
        uint32_t magic=journal_u32(raw,little),header=journal_u32(raw+40,little),
                 list=journal_u32(raw+32,little);
        uint64_t start=journal_u64(raw+8,little),end=journal_u64(raw+16,little);
        if(magic!=0x4a4e4c78u&&magic!=0x4a484452u)return IFS_FS_CORRUPT;
        if(journal_u64(raw+24,little)!=size||header<512u||header>65536u||
           (header&(header-1u))||header>=size||size%header||
           list<32u||list>size-header||list%header||
           start<header||start>=size||end<header||end>=size||
           start%header||end%header)return IFS_FS_CORRUPT;
        if(magic==0x4a4e4c78u&&journal_checksum_v2(raw,sizeof(raw),36)!=journal_u32(raw+36,little))
            return IFS_FS_CORRUPT;
        v->journal_header_bytes=header;v->journal_start=start;v->journal_end=end;
        if(start!=end){
            /* TN1150 forbids replay when the last writer is not known
             * to implement this journal format. Physical replay is a
             * separate write-path contract. */
            if(magic!=0x4a4e4c78u||rd32(vh+8)!=0x4846534au||
               !(v->host->capabilities&IFS_FS_HOST_READ_ONLY))return IFS_FS_UNSUPPORTED;
            rc=journal_parse_replay(v,start,end,list,little);if(rc)return rc;
            uint8_t after[44];
            rc=read_bytes(v->host,at,after,sizeof(after));if(rc)return rc;
            if(memcmp(raw,after,sizeof(raw)))return IFS_FS_BUSY;
            v->journal_replayed=1;
        }
    }
    return IFS_FS_OK;
}
/* The ring is initially parsed within the host lease, since a committed
 * grow may reference sectors beyond the pre-replay volume. Once the
 * overlaid primary header is known, narrow that authority to the union
 * of the old and new geometries. After a shrink's primary header reaches
 * home, the only legitimate outlying patch is its retired alternate
 * header sector. Verify that patch changes no unrelated byte. */
static int journal_resize_bounds(HfsPlusCatalogV2 *v,uint32_t before,const uint8_t *vh)
{
    uint64_t limit=(uint64_t)(before>v->blocks?before:v->blocks)*v->block_bytes;
    unsigned retired=0;int rc=IFS_FS_OK;
    for(uint32_t i=0;i<v->journal_count;++i){
        const HfsPlusJournalSpanV2 *s=&v->journal_spans[i];
        if(s->target<=limit&&s->length<=limit-s->target)continue;
        if(s->target<limit||s->length!=v->journal_header_bytes||
           s->target%s->length||++retired>1u)return IFS_FS_CORRUPT;
        uint8_t *old=v->host->allocate(v->host->context,2u*s->length);
        if(!old)return IFS_FS_NO_MEMORY;
        uint8_t *next=old+s->length;
        rc=read_bytes(v->host,s->target,old,s->length);
        if(!rc)rc=journal_ring_read(v,s->ring_offset,next,s->length);
        unsigned valid=0;
        if(!rc)for(uint32_t off=0;off+512u<=s->length;off+=512u){
            uint64_t prior=s->target+off+1024u;
            if(prior<=limit||prior>v->host->volume_bytes||prior%v->block_bytes)continue;
            unsigned zero=1,oldzero=1;
            for(uint32_t k=0;k<512u;++k){if(next[off+k])zero=0;if(old[off+k])oldzero=0;}
            if(!zero||memcmp(old,next,off)||
               memcmp(old+off+512u,next+off+512u,s->length-off-512u))continue;
            if(oldzero||(rd16(old+off)==rd16(vh)&&rd16(old+off+2)==rd16(vh+2)&&
               rd32(old+off+40)==v->block_bytes&&
               (uint64_t)rd32(old+off+44)*v->block_bytes==prior&&
               !memcmp(old+off+104,vh+104,8))){valid=1;break;}
        }
        v->host->release(v->host->context,old);
        if(rc)return rc;
        if(!valid)return IFS_FS_CORRUPT;
    }
    if(before!=v->blocks||retired){
        uint8_t alternate[512];
        uint64_t end=(uint64_t)v->blocks*v->block_bytes;
        if(end<4096u)return IFS_FS_CORRUPT;
        rc=catalog_read_bytes(v,end-1024u,alternate,sizeof(alternate));
        if(rc)return rc;
        if(memcmp(vh,alternate,sizeof(alternate)))return IFS_FS_CORRUPT;
    }
    return IFS_FS_OK;
}
static int journal_validate_allocation(const HfsPlusCatalogV2 *v)
{
    if(!v->journalled)return IFS_FS_OK;
    uint32_t jib=v->journal_info_block;
    if(!(v->bitmap[jib>>3]&(uint8_t)(0x80u>>(jib&7u))))return IFS_FS_CORRUPT;
    uint64_t first=v->journal_offset/v->block_bytes,
             last=(v->journal_offset+v->journal_size-1u)/v->block_bytes;
    for(uint64_t b=first;b<=last;++b){
        if(v->host->cancelled&&v->host->cancelled(v->host->context))return IFS_FS_BUSY;
        if(!(v->bitmap[b>>3]&(uint8_t)(0x80u>>(b&7u))))return IFS_FS_CORRUPT;
    }
    return IFS_FS_OK;
}
void hfsplus_catalog_close_v2(HfsPlusCatalogV2 *v)
{
    if(!v)return;
    if(v->bitmap && v->host)
        v->host->release(v->host->context,v->bitmap);
    if(v->journal_spans&&v->host)v->host->release(v->host->context,v->journal_spans);
    memset(v,0,sizeof(*v));
}
int hfsplus_catalog_open_v2(const IfsFsHostRuntimeV2 *host,HfsPlusCatalogV2 *v)
{
    uint8_t vh[512],head[64];
    if(!host || !v || !ifs_fs_host_v2_valid(host))
        return IFS_FS_INVALID;
    memset(v,0,sizeof(*v));
    int rc=read_bytes(host,1024u,vh,sizeof(vh));
    if(rc!=IFS_FS_OK)return rc;
    uint16_t sig=rd16(vh),version=rd16(vh+2);
    if(sig!=0x482bu && sig!=0x4858u) return IFS_FS_NOT_FOUND;
    if((sig==0x482bu && version!=4u) ||
       (sig==0x4858u && version!=5u)) return IFS_FS_UNSUPPORTED;
    v->host=host;
    v->variant=sig==0x4858u?5u:4u;
    v->block_bytes=rd32(vh+40);
    v->blocks=rd32(vh+44);
    uint32_t free_blocks=rd32(vh+48),attrib=rd32(vh+4);
    if(v->block_bytes<512u || v->block_bytes>65536u ||
       (v->block_bytes&(v->block_bytes-1u)) ||
       !v->blocks || free_blocks>v->blocks ||
       (uint64_t)v->blocks*v->block_bytes>host->volume_bytes)
        return IFS_FS_CORRUPT;
    /* A dirty journalled volume needs replay. Never read an uncommitted
     * catalogue snapshot as though it were clean. */
    if(attrib&(1u<<11))return IFS_FS_CORRUPT; /* inconsistent volume */
    rc=journal_prepare(v,vh);if(rc)goto fail;
    if(v->journal_replayed){
        uint32_t before=v->blocks;uint8_t identity[8];memcpy(identity,vh+104,8);
        rc=catalog_read_bytes(v,1024u,vh,sizeof(vh));if(rc)goto fail;
        attrib=rd32(vh+4);free_blocks=rd32(vh+48);
        if(rd16(vh)!=sig||rd16(vh+2)!=version||
           rd32(vh+40)!=v->block_bytes||
           rd32(vh+12)!=v->journal_info_block||!(attrib&(1u<<13))||
           (attrib&(1u<<11))||rd32(vh+8)!=0x4846534au){
            rc=IFS_FS_CORRUPT;goto fail;
        }
        v->blocks=rd32(vh+44);
        uint64_t end=(uint64_t)v->blocks*v->block_bytes;
        if(!v->blocks||free_blocks>v->blocks||end>host->volume_bytes||end<4096u||
           v->journal_info_block>=v->blocks||
           (uint64_t)(v->journal_info_block+1ull)*v->block_bytes>end-1024u||
           v->journal_offset>end-1024u||v->journal_size>end-1024u-v->journal_offset||
           (before!=v->blocks&&memcmp(identity,vh+104,8))){
            rc=IFS_FS_CORRUPT;goto fail;
        }
        rc=journal_resize_bounds(v,before,vh);if(rc)goto fail;
    }
    if(v->journalled&&!(attrib&(1u<<8))&&!v->journal_replayed){rc=IFS_FS_UNSUPPORTED;goto fail;}
    v->free_blocks=free_blocks;
    parse_fork(vh+112,&v->bitmap_fork);v->bitmap_fork.owner=6;
    parse_fork(vh+192,&v->overflow);v->overflow.owner=3;
    parse_fork(vh+272,&v->catalog);v->catalog.owner=4;
    if(!v->bitmap_fork.length || !v->catalog.length){rc=IFS_FS_UNSUPPORTED;goto fail;}
    v->bitmap_bytes=v->blocks/8u+(v->blocks%8u!=0u);
    if(v->bitmap_fork.length<v->bitmap_bytes){rc=IFS_FS_CORRUPT;goto fail;}
    v->bitmap=host->allocate(host->context,v->bitmap_bytes);
    if(!v->bitmap){rc=IFS_FS_NO_MEMORY;goto fail;}
    rc=fork_read_raw(v,&v->bitmap_fork,0,v->bitmap,v->bitmap_bytes);
    if(rc!=IFS_FS_OK)goto fail;
    rc=validate_extent_allocation(v,&v->bitmap_fork);
    if(rc!=IFS_FS_OK)goto fail;
    rc=validate_extent_allocation(v,&v->catalog);
    if(rc!=IFS_FS_OK)goto fail;
    uint64_t counted_free=0;
    for(uint32_t i=0;i<v->blocks;++i)
        if(!(v->bitmap[i>>3u]&(uint8_t)(0x80u>>(i&7u))))++counted_free;
    if(counted_free!=free_blocks){rc=IFS_FS_CORRUPT;goto fail;}
    rc=journal_validate_allocation(v);if(rc)goto fail;
    rc=fork_read_raw(v,&v->catalog,0,head,sizeof(head));
    if(rc!=IFS_FS_OK)goto fail;
    if(head[8]!=1u || rd16(head+10u)<1u) {
        rc=IFS_FS_CORRUPT;goto fail;
    }
    v->node_bytes=rd16(head+32);
    v->node_count=rd32(head+36);
    v->leaf_head=rd32(head+24);
    if(v->node_bytes<512u || v->node_bytes>HFSPLUS_MAX_NODE_BYTES ||
       (v->node_bytes&(v->node_bytes-1u)) || !v->node_count ||
       (uint64_t)v->node_count*v->node_bytes>v->catalog.length ||
       (v->leaf_head && v->leaf_head>=v->node_count)) {
        rc=IFS_FS_CORRUPT;goto fail;
    }
    if(v->variant==5u && head[51]!=0xbcu && head[51]!=0xcfu) {
        rc=IFS_FS_UNSUPPORTED;goto fail;
    }
    v->case_sensitive=v->variant==5u && head[51]==0xbcu;
    return IFS_FS_OK;
fail:
    hfsplus_catalog_close_v2(v);
    return rc;
}
typedef struct {
    uint32_t parent,id,owner,group,created,modified,accessed,changed;
    uint16_t mode,utf16_length;
    uint8_t utf16[510];
    uint32_t type,special,stub,compressed;
    HfsPlusForkV2 fork,resource;
} HfsPlusEntry;
/* The BSD mode selects the native catalogue file kind. A missing
 * type in a classic Mac OS record remains an ordinary legacy file. */
static uint32_t hp_entry_kind(uint16_t mode)
{
    switch(mode&0170000u){
    case 0:case 0100000u:return IFS_FS_ENTRY_FILE;
    case 0120000u:return IFS_FS_ENTRY_LINK;
    case 0020000u:return IFS_FS_ENTRY_CHAR_DEVICE;
    case 0060000u:return IFS_FS_ENTRY_BLOCK_DEVICE;
    case 0010000u:return IFS_FS_ENTRY_FIFO;
    case 0140000u:return IFS_FS_ENTRY_SOCKET;
    default:return 0;
    }
}
static int decode_record(const uint8_t *node,uint32_t node_bytes,
                         uint32_t begin,uint32_t finish,HfsPlusEntry *e)
{
    if(begin<14u || finish>node_bytes || finish<=begin ||
       finish-begin<10u)return IFS_FS_CORRUPT;
    const uint8_t *key=node+begin;
    uint32_t key_len=rd16(key);
    if(key_len<6u || key_len>516u || key_len+2u>finish-begin)
        return IFS_FS_CORRUPT;
    uint16_t name_len=rd16(key+6);
    if(name_len>255u || key_len!=6u+2u*name_len)
        return IFS_FS_CORRUPT;
    uint32_t data_offset=begin+2u+key_len;
    if(data_offset+2u>finish)return IFS_FS_CORRUPT;
    const uint8_t *data=node+data_offset;
    uint32_t left=finish-data_offset;
    memset(e,0,sizeof(*e));
    e->parent=rd32(key+2);
    e->utf16_length=name_len;
    memcpy(e->utf16,key+8,2u*name_len);
    uint16_t type=rd16(data);
    if(type==1u) {
        if(left<88u)return IFS_FS_CORRUPT;
        e->type=IFS_FS_ENTRY_DIRECTORY;
        e->id=rd32(data+8);
        if(e->id<2u)return IFS_FS_CORRUPT;
    } else if(type==2u) {
        if(left<248u)return IFS_FS_CORRUPT;
        e->type=IFS_FS_ENTRY_FILE;
        e->id=rd32(data+8);
        if(e->id<HFSPLUS_FIRSTUSER_CNID)return IFS_FS_CORRUPT;
        /* HFS+ compressed files store their actual contents in decmpfs
         * attributes; hardlinks redirect to the private inode directory.
         * Neither can safely be treated as an ordinary data fork without
         * the matching native attribute/hardlink engine. */
        e->compressed=(data[41u]&0x20u)!=0;
        e->stub=rd32(data+48u)==0x686c6e6bu && rd32(data+52u)==0x6866732bu;
        e->special=rd32(data+44u);
        if(e->stub){
            if(!e->special)return IFS_FS_CORRUPT;
            for(unsigned i=88;i<248;++i)if(data[i])return IFS_FS_CORRUPT;
        }
        e->type=hp_entry_kind(rd16(data+42u));
        if(!e->type)return IFS_FS_UNSUPPORTED;
        parse_fork(data+88,&e->fork);e->fork.owner=e->id;
        parse_fork(data+168,&e->resource);e->resource.owner=e->id;e->resource.kind=255u;
        if(e->type!=IFS_FS_ENTRY_FILE&&e->type!=IFS_FS_ENTRY_LINK&&
           (e->fork.length||e->fork.total_blocks||e->compressed||e->stub))return IFS_FS_CORRUPT;
    } else if(type==3u || type==4u) {
        e->type=0u; /* catalog thread, never returned as child */
    } else return IFS_FS_CORRUPT;
    if(e->type) {
        /* HFSPlusBSDInfo at offset 32 in both file and folder records. */
        e->owner=rd32(data+32u);e->group=rd32(data+36u);
        e->mode=rd16(data+42u);
        e->created=rd32(data+12u);e->modified=rd32(data+16u);
        e->changed=rd32(data+20u);e->accessed=rd32(data+24u);
    }
    return IFS_FS_OK;
}
/* Native HFS+ catalogue keys are UTF-16BE, not ASCII. Convert all valid
 * code points, including supplementary-plane surrogate pairs, to UTF-8
 * without a locale or host library. HFS+ allows CR in a filename: do not
 * mistake a genuine on-disk entry for an unsupported filesystem feature.
 * Name comparison remains separately limited until Unicode collation is
 * fully qualified; this only implements truthful directory enumeration. */
static int simple_name(const HfsPlusEntry *e,char *dst,uint32_t capacity,
                       uint32_t *name_bytes)
{
    if(!e || !dst || !name_bytes || !capacity)return IFS_FS_INVALID;
    /* First validate the entire UTF-16BE sequence and its UTF-8 size.
     * Neither a trailing malformed surrogate nor insufficient capacity
     * may leave a partially written Common V2 directory name. */
    uint32_t required=0u;
    for(uint32_t i=0u;i<e->utf16_length;++i) {
        uint32_t cp=rd16(e->utf16+2u*i);
        if(cp>=0xd800u && cp<=0xdbffu) {
            if(++i>=e->utf16_length)return IFS_FS_CORRUPT;
            const uint32_t low=rd16(e->utf16+2u*i);
            if(low<0xdc00u || low>0xdfffu)return IFS_FS_CORRUPT;
            cp=0x10000u+((cp-0xd800u)<<10)+(low-0xdc00u);
        } else if(cp>=0xdc00u && cp<=0xdfffu) {
            return IFS_FS_CORRUPT;
        }
        if(!cp)return IFS_FS_CORRUPT;
        required+=cp<0x80u?1u:cp<0x800u?2u:cp<0x10000u?3u:4u;
    }
    if(required>=capacity)return IFS_FS_NO_SPACE;
    uint32_t used=0u;
    for(uint32_t i=0u;i<e->utf16_length;++i) {
        uint32_t cp=rd16(e->utf16+2u*i);
        if(cp>=0xd800u && cp<=0xdbffu) {
            if(++i>=e->utf16_length)return IFS_FS_CORRUPT;
            uint32_t low=rd16(e->utf16+2u*i);
            if(low<0xdc00u || low>0xdfffu)return IFS_FS_CORRUPT;
            cp=0x10000u+((cp-0xd800u)<<10)+(low-0xdc00u);
        } else if(cp>=0xdc00u && cp<=0xdfffu) {
            return IFS_FS_CORRUPT;
        }
        if(!cp)return IFS_FS_CORRUPT;
        uint32_t length=cp<0x80u?1u:cp<0x800u?2u:cp<0x10000u?3u:4u;
        if(length>=capacity-used)return IFS_FS_NO_SPACE;
        if(length==1u)dst[used++]=(char)(cp=='/'?':':cp);
        else if(length==2u) {
            dst[used++]=(char)(0xc0u|(cp>>6));
            dst[used++]=(char)(0x80u|(cp&0x3fu));
        } else if(length==3u) {
            dst[used++]=(char)(0xe0u|(cp>>12));
            dst[used++]=(char)(0x80u|((cp>>6)&0x3fu));
            dst[used++]=(char)(0x80u|(cp&0x3fu));
        } else {
            dst[used++]=(char)(0xf0u|(cp>>18));
            dst[used++]=(char)(0x80u|((cp>>12)&0x3fu));
            dst[used++]=(char)(0x80u|((cp>>6)&0x3fu));
            dst[used++]=(char)(0x80u|(cp&0x3fu));
        }
    }
    dst[used]=0;
    *name_bytes=used;
    return IFS_FS_OK;
}
/* Apple's HFS+ hard-link metadata lives in a deliberately hidden root
 * directory named four U+0000 code units plus "HFS+ Private Data".
 * Those NUL units are a documented on-disk sentinel, not a normal POSIX
 * pathname. Ignore only this exact private catalogue entry during public
 * namespace enumeration; do not mask arbitrary embedded NUL corruption.
 * Source: HFS Plus Volume Format TN1150, hard-link metadata directory. */
static int is_private_metadata_directory(const HfsPlusEntry *e)
{
    static const char suffix[]="HFS+ Private Data";
    const uint32_t suffix_length=(uint32_t)(sizeof(suffix)-1u);
    if(e->parent!=HFSPLUS_ROOT_CNID ||
       e->type!=IFS_FS_ENTRY_DIRECTORY ||
       e->utf16_length!=4u+suffix_length)return 0;
    for(uint32_t i=0u;i<4u;++i)
        if(rd16(e->utf16+2u*i)!=0u)return 0;
    for(uint32_t i=0u;i<suffix_length;++i)
        if(rd16(e->utf16+2u*(i+4u))!=(uint8_t)suffix[i])
            return 0;
    return 1;
}
/* Journal storage is native internal metadata, not a normal stream.
 * Hide only the root entries describing the authenticated JIB and journal
 * ranges; a mismatching record is corruption rather than a hidden file. */
static int journal_record(const HfsPlusCatalogV2 *v,const HfsPlusEntry *e)
{
    if(!v->journalled||e->parent!=HFSPLUS_ROOT_CNID||e->type!=IFS_FS_ENTRY_FILE)return 0;
    static const char journal[]=".journal",info[]=".journal_info_block";
    const char *name=NULL;
    if(e->utf16_length==sizeof(journal)-1u)name=journal;
    else if(e->utf16_length==sizeof(info)-1u)name=info;
    if(!name)return 0;
    for(uint32_t i=0;i<e->utf16_length;++i)
        if(rd16(e->utf16+2u*i)!=(uint8_t)name[i])return 0;
    uint64_t offset=name==journal?v->journal_offset:(uint64_t)v->journal_info_block*v->block_bytes;
    uint64_t size=name==journal?v->journal_size:v->block_bytes;
    uint64_t blocks=size/v->block_bytes+(size%v->block_bytes!=0);
    if(e->fork.extents[0].start!=offset/v->block_bytes||
       e->fork.extents[0].count!=blocks||e->fork.total_blocks!=blocks||
       e->fork.length!=size||e->resource.total_blocks)return -1;
    for(unsigned i=1;i<8;++i)if(e->fork.extents[i].start||e->fork.extents[i].count)return -1;
    return 1;
}
typedef struct {
    uint32_t parent,wanted,count,cnid;
    const char *name;
    uint32_t name_bytes;
    HfsPlusEntry result;
    int found,unsupported,root_record,verify_allocation,private_dir;
} HfsPlusScan;
static int matches(const HfsPlusCatalogV2 *v,const HfsPlusEntry *e,
                   const HfsPlusScan *s)
{
    if(s->private_dir)return is_private_metadata_directory(e);
    if(s->root_record)return e->type==IFS_FS_ENTRY_DIRECTORY &&
        e->parent==1u && e->id==HFSPLUS_ROOT_CNID;
    if(s->cnid)return e->type&&e->id==s->cnid;
    if(!e->type || e->parent!=s->parent)return 0;
    if(!s->name)return 1;
    uint8_t encoded[510];uint16_t count=0;
    int rc=hp_name_encode(s->name,s->name_bytes,encoded,&count);
    if(rc!=IFS_FS_OK)return -1;
    return hp_name_compare(e->utf16,e->utf16_length,encoded,count,v->case_sensitive)==0;
}
static int catalog_scan(const HfsPlusCatalogV2 *v,HfsPlusScan *scan)
{
    if(!v || !scan || !v->host)return IFS_FS_INVALID;
    if(!v->leaf_head)return IFS_FS_NOT_FOUND;
    uint8_t *node=v->host->allocate(v->host->context,v->node_bytes);
    if(!node)return IFS_FS_NO_MEMORY;
    uint32_t current=v->leaf_head,previous=0;
    int rc=IFS_FS_NOT_FOUND;
    for(uint32_t visited=0;visited<v->node_count;++visited) {
        rc=fork_read_raw(v,&v->catalog,(uint64_t)current*v->node_bytes,
                         node,v->node_bytes);
        if(rc!=IFS_FS_OK)break;
        uint32_t count=rd16(node+10);
        if(node[8]!=0xffu || rd32(node+4)!=previous ||
           (count+1u)*2u>v->node_bytes-14u){
            rc=IFS_FS_CORRUPT;break;
        }
        for(uint32_t index=0;index<count;++index) {
            uint32_t begin=rd16(node+v->node_bytes-2u*(index+1u));
            uint32_t finish=rd16(node+v->node_bytes-2u*(index+2u));
            if(finish>v->node_bytes-2u*(count+1u) || begin>=finish) {
                rc=IFS_FS_CORRUPT;goto done;
            }
            HfsPlusEntry record;
            rc=decode_record(node,v->node_bytes,begin,finish,&record);
            if(rc!=IFS_FS_OK)goto done;
            if(scan->verify_allocation) {
                if(record.type&&record.type!=IFS_FS_ENTRY_DIRECTORY) {
                    rc=validate_extent_allocation(v,&record.fork);
                    if(rc!=IFS_FS_OK)goto done;
                    rc=validate_extent_allocation(v,&record.resource);
                    if(rc!=IFS_FS_OK)goto done;
                }
                continue;
            }
            int internal=journal_record(v,&record);
            if(internal<0){rc=IFS_FS_CORRUPT;goto done;}
            if(internal||(!scan->private_dir&&is_private_metadata_directory(&record)))
                continue;
            int eq=matches(v,&record,scan);
            if(eq<0){rc=eq==-2?IFS_FS_CORRUPT:IFS_FS_UNSUPPORTED;goto done;}
            if(eq>0) {
                if(scan->name || scan->root_record || scan->cnid || scan->private_dir) {
                    /* The on-disk parent/name catalogue key is unique.
                     * Check subsequent leaves as well as the current leaf;
                     * accepting the first duplicate conceals corruption. */
                    if(scan->found){rc=IFS_FS_CORRUPT;goto done;}
                    scan->result=record;scan->found=1;
                } else if(scan->count++==scan->wanted) {
                    scan->result=record;scan->found=1;rc=IFS_FS_OK;goto done;
                }
            }
        }
        uint32_t next=rd32(node);
        if(!next){
            rc=scan->verify_allocation ||
                ((scan->name || scan->root_record || scan->cnid || scan->private_dir) && scan->found)?IFS_FS_OK:IFS_FS_NOT_FOUND;
            goto done;
        }
        if(next>=v->node_count || next==current) {
            rc=IFS_FS_CORRUPT;goto done;
        }
        previous=current;current=next;
    }
    if(rc==IFS_FS_OK)rc=IFS_FS_CORRUPT;
done:
    v->host->release(v->host->context,node);
    return rc;
}
/* Publish only the native allocation file of a clean snapshot. Verify
 * the volume's special forks, both reserved header regions, and every
 * catalogued data/resource fork. Overflow extents and live journal
 * transactions require the missing native replay/overflow engine.
 */
static int validate_allocation_snapshot(HfsPlusCatalogV2 *v)
{
    uint8_t header[512];
    int rc=catalog_read_bytes(v,1024u,header,sizeof(header));
    if(rc!=IFS_FS_OK)return rc;
    const uint32_t attrs=rd32(header+4u);
    if((!(attrs&(1u<<8))&&!v->journal_replayed) || (attrs&(1u<<11)))return IFS_FS_CORRUPT;
    if((attrs&(1u<<13))||rd32(header+364u)){
#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
        uint64_t errors=0;
        return hfsplus_catalog_check_v2(v,0,&errors,0);
#else
        /* The hosted attribute ownership walker is not in this profile. */
        return IFS_FS_UNSUPPORTED;
#endif
    }
    if(rd32(header+40u)!=v->block_bytes || rd32(header+44u)!=v->blocks)
        return IFS_FS_CORRUPT;
    for(unsigned offset=112u;offset<=432u;offset+=80u) {
        HfsPlusForkV2 fork;
        parse_fork(header+offset,&fork);
        static const uint32_t owners[]={6,3,4,8,7};fork.owner=owners[(offset-112u)/80u];
        rc=validate_extent_allocation(v,&fork);
        if(rc!=IFS_FS_OK)return rc;
    }
    const uint64_t fs_bytes=(uint64_t)v->blocks*v->block_bytes;
    if(fs_bytes<2048u)return IFS_FS_CORRUPT;
    for(uint32_t b=0u;b<1536u/v->block_bytes+(1536u%v->block_bytes!=0u);++b)
        if(!(v->bitmap[b>>3u]&(uint8_t)(0x80u>>(b&7u))))return IFS_FS_CORRUPT;
    for(uint64_t b=(fs_bytes-1024u)/v->block_bytes;b<v->blocks;++b)
        if(!(v->bitmap[b>>3u]&(uint8_t)(0x80u>>(b&7u))))return IFS_FS_CORRUPT;
    HfsPlusScan scan={.verify_allocation=1};
    rc=catalog_scan(v,&scan);
    if(rc==IFS_FS_NOT_FOUND)return IFS_FS_CORRUPT;
    return rc;
}
int hfsplus_allocation_map_v2(HfsPlusCatalogV2 *v,uint64_t first,
                             IfsFsAllocationRangeV2 *out,uint32_t capacity,
                             uint32_t *written)
{
    if(!written)return IFS_FS_INVALID;
    *written=0u;
    if(!v||!v->host||!v->bitmap||!out||!capacity||capacity>64u||
       first>v->host->volume_bytes)return IFS_FS_INVALID;
    if(v->mutation_fault)return IFS_FS_IO_ERROR;
    if(!first||!v->allocation_verified) {
        int rc=validate_allocation_snapshot(v);
        if(rc!=IFS_FS_OK)return rc;
        v->allocation_verified=1u;
    }
    const uint64_t limit=v->host->volume_bytes;
    if(first==limit)return IFS_FS_END;
    IfsFsAllocationRangeV2 page[64]={{0}};
    uint64_t at=first;
    uint32_t count=0u,scanned=0u;
    while(at<limit && scanned<65536u) {
        if(v->host->cancelled && v->host->cancelled(v->host->context))
            return IFS_FS_BUSY;
        uint64_t block=at/v->block_bytes,end;
        uint32_t state;
        if(block>=v->blocks) {
            state=IFS_FS_SPACE_RESERVED;end=limit;
        } else {
            state=(v->bitmap[block>>3u]&(uint8_t)(0x80u>>(block&7u)))?
                IFS_FS_SPACE_ALLOCATED:IFS_FS_SPACE_FREE;
            end=(block+1u)*v->block_bytes;
        }
        if(count && page[count-1u].state==state)page[count-1u].length+=end-at;
        else {
            if(count==capacity)break;
            page[count++]=(IfsFsAllocationRangeV2){
                .physical_offset=at,.length=end-at,.state=state};
        }
        at=end;++scanned;
    }
    memcpy(out,page,count*sizeof(*page));*written=count;
    return IFS_FS_OK;
}
/* A public regular-file hardlink is a catalogue stub. Its data and BSD
 * metadata belong to the unique native private iNode record. */
static unsigned hp_link_name(uint32_t ref,char out[16])
{
    char rev[10];unsigned n=0;
    do{rev[n++]=(char)('0'+ref%10u);ref/=10u;}while(ref);
    memcpy(out,"iNode",5);
    for(unsigned i=0;i<n;++i)out[5+i]=rev[n-1-i];
    out[5+n]=0;return 5+n;
}
static int resolve_hardlink(const HfsPlusCatalogV2 *v,HfsPlusEntry *e)
{
    if(!e->stub)return IFS_FS_OK;
    HfsPlusScan hidden={.private_dir=1};
    int rc=catalog_scan(v,&hidden);
    if(rc)return rc==IFS_FS_NOT_FOUND?IFS_FS_CORRUPT:rc;
    if(e->created!=hidden.result.created){
        HfsPlusScan root={.root_record=1};
        rc=catalog_scan(v,&root);
        if(rc)return rc==IFS_FS_NOT_FOUND?IFS_FS_CORRUPT:rc;
        if(e->created!=root.result.created)return IFS_FS_CORRUPT;
    }
    char name[16];unsigned n=hp_link_name(e->special,name);
    HfsPlusScan backing={.parent=hidden.result.id,.name=name,.name_bytes=n};
    rc=catalog_scan(v,&backing);
    if(rc)return rc==IFS_FS_NOT_FOUND?IFS_FS_CORRUPT:rc;
    HfsPlusEntry *b=&backing.result;
    if(b->stub||b->type!=IFS_FS_ENTRY_FILE||
       (b->mode&0170000u)!=0100000u||!b->special)return IFS_FS_CORRUPT;
    /* Keep the directory entry's name, but use the shared inode identity. */
    b->parent=e->parent;b->utf16_length=e->utf16_length;
    memcpy(b->utf16,e->utf16,sizeof(e->utf16));
    *e=*b;return IFS_FS_OK;
}
static int lookup(const HfsPlusCatalogV2 *v,const char *path,HfsPlusEntry *e)
{
    if(!v || !path || *path!='/')return IFS_FS_INVALID;
    if(v->mutation_fault)return IFS_FS_IO_ERROR;
    memset(e,0,sizeof(*e));
    e->type=IFS_FS_ENTRY_DIRECTORY;e->id=HFSPLUS_ROOT_CNID;
    if(!path[1])return IFS_FS_OK;
    const char *part=path+1;
    uint32_t parent=HFSPLUS_ROOT_CNID;
    for(uint32_t depth=0;depth<64u;++depth) {
        const char *end=part;
        while(*end && *end!='/')++end;
        size_t length=(size_t)(end-part);
        if(length==0 || length>4u*255u || (length==1u && part[0]=='.') ||
           (length==2u && part[0]=='.' && part[1]=='.'))
            return IFS_FS_INVALID;
        /* HFS+ permits U+000D in on-disk names. LIST emits it, so
         * STAT and READ must accept that same canonical UTF-8 path.
         * Other ASCII control codes remain invalid. */
        for(size_t i=0;i<length;++i)
            if((uint8_t)part[i]<32u && part[i]!='\r')
                return IFS_FS_INVALID;
        uint8_t encoded[510];uint16_t units=0;
        int name_rc=hp_name_encode(part,length,encoded,&units);
        if(name_rc!=IFS_FS_OK)return name_rc;
        HfsPlusScan s={.parent=parent,.name=part,.name_bytes=(uint32_t)length};
        int rc=catalog_scan(v,&s);
        if(rc!=IFS_FS_OK)return rc;
        *e=s.result;
        if(!*end)return resolve_hardlink(v,e);
        if(e->type!=IFS_FS_ENTRY_DIRECTORY)return IFS_FS_NOT_FOUND;
        parent=e->id;part=end+1;
    }
    return IFS_FS_INVALID;
}
#include "hfsplus_decmpfs.h"
/* Read the native inline decmpfs attribute directly from the attribute
 * B-tree. Journal overlay reads and native overflow extents are shared
 * with the ordinary catalogue reader. */
static int hp_decmpfs_attr(const HfsPlusCatalogV2 *v,uint32_t id,uint8_t *out,uint32_t *bytes)
{
    *bytes=0;
    uint8_t vh[512],head[64];int rc=catalog_read_bytes(v,1024,vh,sizeof(vh));if(rc)return rc;
    HfsPlusForkV2 f;parse_fork(vh+352,&f);f.owner=8;
    if(f.length<512u)return IFS_FS_CORRUPT;
    rc=validate_extent_allocation(v,&f);if(rc)return rc;
    rc=fork_read_raw(v,&f,0,head,sizeof(head));if(rc)return rc;
    uint32_t size=rd16(head+32),nodes=rd32(head+36),cur=rd32(head+24),prev=0;
    if(head[8]!=1u||size<512u||size>32768u||(size&(size-1u))||
       !nodes||(uint64_t)nodes*size>f.length||!cur||cur>=nodes)return IFS_FS_CORRUPT;
    uint8_t *node=v->host->allocate(v->host->context,size);if(!node)return IFS_FS_NO_MEMORY;
    static const char name[]="com.apple.decmpfs";
    uint32_t found=0;
    for(uint32_t seen=0;cur;++seen){
        if(v->host->cancelled&&v->host->cancelled(v->host->context)){rc=IFS_FS_BUSY;break;}
        if(seen>=nodes||cur>=nodes){rc=IFS_FS_CORRUPT;break;}
        rc=fork_read_raw(v,&f,(uint64_t)cur*size,node,size);if(rc)break;
        uint32_t count=rd16(node+10);
        if(node[8]!=0xffu||node[9]!=1u||rd32(node+4)!=prev||!count||
           (count+1u)*2u>size-14u){rc=IFS_FS_CORRUPT;break;}
        for(uint32_t j=0;j<count;++j){
            uint32_t a=rd16(node+size-2u*(j+1u)),z=rd16(node+size-2u*(j+2u));
            if(a<14u||z<=a||z>size-2u*(count+1u)||z-a<30u){rc=IFS_FS_CORRUPT;break;}
            const uint8_t *r=node+a;uint32_t key=2u+rd16(r),units=rd16(r+12);
            if(rd16(r+2)||!units||units>127u||key!=14u+2u*units||key+16u>z-a){rc=IFS_FS_CORRUPT;break;}
            if(rd32(r+4)!=id||units!=sizeof(name)-1u)continue;
            unsigned equal=1;
            for(unsigned k=0;k<sizeof(name)-1u;++k)if(rd16(r+14u+2u*k)!=(uint8_t)name[k]){equal=0;break;}
            if(!equal)continue;
            if(found++){rc=IFS_FS_CORRUPT;break;}
            const uint8_t *d=r+key;
            if(rd32(d)!=0x10u){rc=IFS_FS_UNSUPPORTED;break;}
            uint32_t n=rd32(d+12);
            if(rd32(r+8)||rd32(d+4)||rd32(d+8)||n<16u||n>3802u||
               n>z-a-key-16u||z-a-key-16u-n!=(n&1u)){rc=IFS_FS_CORRUPT;break;}
            memcpy(out,d+16,n);*bytes=n;
        }
        if(rc)break;
        prev=cur;cur=rd32(node);
    }
    v->host->release(v->host->context,node);
    if(!rc&&!found)rc=IFS_FS_CORRUPT;
    if(rc)*bytes=0;
    return rc;
}
/* Native type 4: Resource Manager data area contains a big-endian
 * resource length, then a little-endian chunk table. Chunk offsets
 * are relative to the count field, not the beginning of the fork.
 * Only the requested chunks are inflated; memory use is independent
 * of the logical size. Validate the entire table before copying data. */
static int hp_decmpfs_resource(const HfsPlusCatalogV2 *v,const HfsPlusEntry *e,
                              uint64_t logical,uint64_t offset,void *dst,uint32_t n,int read)
{
    if(read&&(offset>logical||n>logical-offset||(!dst&&n)))return IFS_FS_INVALID;
    const HfsPlusForkV2 *f=&e->resource;
    int rc=validate_extent_allocation(v,f);if(rc)return rc;
    if(f->length<20u)return IFS_FS_CORRUPT;
    uint8_t header[16],word[8];
    rc=fork_read_raw(v,f,0,header,sizeof(header));if(rc)return rc;
    uint64_t data_at=rd32(header),map_at=rd32(header+4),data_len=rd32(header+8),map_len=rd32(header+12);
    if(data_at<16u||data_at>f->length||data_len<8u||data_len>f->length-data_at||
       map_at<data_at+data_len||map_at>f->length||map_len>f->length-map_at)return IFS_FS_CORRUPT;
    rc=fork_read_raw(v,f,data_at,word,sizeof(word));if(rc)return rc;
    uint64_t base=data_at+4u,resource_len=rd32(word),count=journal_u32(word+4,1);
    uint64_t expected=logical/65536u+(logical%65536u!=0u);
    if(resource_len>data_len-4u||resource_len<4u||count!=expected||
       count>(resource_len-4u)/8u)return IFS_FS_CORRUPT;
    uint64_t previous=4u+8u*count;
    for(uint64_t i=0;i<count;++i){
        if(v->host->cancelled&&v->host->cancelled(v->host->context))return IFS_FS_BUSY;
        rc=fork_read_raw(v,f,base+4u+8u*i,word,sizeof(word));if(rc)return rc;
        uint64_t at=journal_u32(word,1),bytes=journal_u32(word+4,1);
        if(at<previous||at>resource_len||!bytes||bytes>65536u+1024u||
           bytes>resource_len-at)return IFS_FS_CORRUPT;
        previous=at+bytes;
    }
    if(!read||!n)return IFS_FS_OK;
    uint8_t *packed=v->host->allocate(v->host->context,65536u+1024u);
    uint8_t *decoded=v->host->allocate(v->host->context,65536u);
    if(!packed||!decoded)rc=IFS_FS_NO_MEMORY;
    uint8_t *out=dst;
    while(!rc&&n){
        if(v->host->cancelled&&v->host->cancelled(v->host->context)){rc=IFS_FS_BUSY;break;}
        uint64_t i=offset/65536u,chunk_start=i*65536u;
        uint32_t size=logical-chunk_start>65536u?65536u:(uint32_t)(logical-chunk_start);
        rc=fork_read_raw(v,f,base+4u+8u*i,word,sizeof(word));if(rc)break;
        uint32_t at=journal_u32(word,1),bytes=journal_u32(word+4,1);
        if(!bytes||bytes>65536u+1024u||at>resource_len||bytes>resource_len-at){rc=IFS_FS_CORRUPT;break;}
        rc=fork_read_raw(v,f,base+at,packed,bytes);if(rc)break;
        const uint8_t *plain=decoded;
        if((packed[0]&15u)==15u){
            if(bytes!=size+1u){rc=IFS_FS_CORRUPT;break;}
            plain=packed+1;
        }else rc=hp_zlib(packed,bytes,decoded,size);
        if(rc)break;
        uint32_t within=(uint32_t)(offset-chunk_start),take=size-within;
        if(take>n)take=n;
        memcpy(out,plain+within,take);out+=take;offset+=take;n-=take;
    }
    if(packed)v->host->release(v->host->context,packed);
    if(decoded)v->host->release(v->host->context,decoded);
    return rc;
}
/* LZVN/raw/LZFSE resource-fork chunks use an absolute little-endian
 * offset array, not the classic Resource Manager layout of type 4. */
static int hp_decmpfs_offsets(const HfsPlusCatalogV2 *v,const HfsPlusEntry *e,uint32_t type,
                             uint64_t logical,uint64_t offset,void *dst,uint32_t n,int read)
{
    if(read&&(offset>logical||n>logical-offset||(!dst&&n)))return IFS_FS_INVALID;
    const HfsPlusForkV2 *f=&e->resource;
    int rc=validate_extent_allocation(v,f);if(rc)return rc;
    uint64_t count=logical/65536u+(logical%65536u!=0u),table=(count+1u)*4u;
    if(table>UINT32_MAX||table>f->length)return IFS_FS_CORRUPT;
    uint8_t word[8];rc=fork_read_raw(v,f,0,word,4);if(rc)return rc;
    uint32_t previous=journal_u32(word,1);
    if(previous!=table)return IFS_FS_CORRUPT;
    for(uint64_t i=1;i<=count;++i){
        if(v->host->cancelled&&v->host->cancelled(v->host->context))return IFS_FS_BUSY;
        rc=fork_read_raw(v,f,i*4u,word,4);if(rc)return rc;
        uint32_t next=journal_u32(word,1);
        if(next<=previous||(uint64_t)next>f->length||next-previous>65536u+1024u)return IFS_FS_CORRUPT;
        previous=next;
    }
    if(!read||!n)return IFS_FS_OK;
    uint8_t *packed=v->host->allocate(v->host->context,65536u+1024u);
    uint8_t *decoded=v->host->allocate(v->host->context,65536u);
    if(!packed||!decoded)rc=IFS_FS_NO_MEMORY;
    uint8_t *out=dst;
    while(!rc&&n){
        if(v->host->cancelled&&v->host->cancelled(v->host->context)){rc=IFS_FS_BUSY;break;}
        uint64_t i=offset/65536u,chunk_start=i*65536u;
        uint32_t size=logical-chunk_start>65536u?65536u:(uint32_t)(logical-chunk_start);
        rc=fork_read_raw(v,f,i*4u,word,sizeof(word));if(rc)break;
        uint32_t at=journal_u32(word,1),end=journal_u32(word+4,1);
        if(at<table||end<=at||(uint64_t)end>f->length||end-at>65536u+1024u){rc=IFS_FS_CORRUPT;break;}
        rc=fork_read_raw(v,f,at,packed,end-at);if(rc)break;
        rc=hp_apple_chunk(v->host,type,packed,end-at,decoded,size);if(rc)break;
        uint32_t within=(uint32_t)(offset-chunk_start),take=size-within;
        if(take>n)take=n;
        memcpy(out,decoded+within,take);out+=take;offset+=take;n-=take;
    }
    if(packed)v->host->release(v->host->context,packed);
    if(decoded)v->host->release(v->host->context,decoded);
    return rc;
}
static int hp_decmpfs(const HfsPlusCatalogV2 *v,const HfsPlusEntry *e,
                      uint64_t offset,void *dst,uint32_t n,uint64_t *size,int read)
{
    if(e->type!=IFS_FS_ENTRY_FILE||e->fork.length||e->fork.total_blocks)return IFS_FS_CORRUPT;
    uint8_t *attr=v->host->allocate(v->host->context,3802u);
    if(!attr)return IFS_FS_NO_MEMORY;
    uint32_t bytes=0;int rc=hp_decmpfs_attr(v,e->id,attr,&bytes);
    uint64_t logical=0;
    if(!rc){
        if(journal_u32(attr,1)!=0x636d7066u)rc=IFS_FS_CORRUPT;
        else{
            uint32_t type=journal_u32(attr+4,1);logical=journal_u64(attr+8,1);
            const uint8_t *data=attr+16;uint32_t payload=bytes-16u;
            if(type==1u||(type==3u&&payload&&(data[0]&15u)==15u)){
                if(type==3u){++data;--payload;}
                if(logical!=payload)rc=IFS_FS_CORRUPT;
                else if(read){
                    if(offset>logical||n>logical-offset||(!dst&&n))rc=IFS_FS_INVALID;
                    else if(n)memcpy(dst,data+(size_t)offset,n);
                }
            }else if(type==3u){
                /* A 3802-byte inline DEFLATE stream cannot legitimately
                 * expand beyond 4 MiB (maximum 258-byte match per two bits). */
                if(logical>4u*1024u*1024u||payload<6u)rc=IFS_FS_CORRUPT;
                else if(read){
                    if(offset>logical||n>logical-offset||(!dst&&n))rc=IFS_FS_INVALID;
                    else{
                        uint8_t *decoded=v->host->allocate(v->host->context,logical?(size_t)logical:1u);
                        if(!decoded)rc=IFS_FS_NO_MEMORY;
                        else{
                            rc=hp_zlib(data,payload,decoded,(uint32_t)logical);
                            if(!rc&&n)memcpy(dst,decoded+(size_t)offset,n);
                            v->host->release(v->host->context,decoded);
                        }
                    }
                }
            }else if(type==4u){
                if(payload)rc=IFS_FS_CORRUPT;
                else rc=hp_decmpfs_resource(v,e,logical,offset,dst,n,read);
            }else if(type==7u||type==9u||type==11u){
                if(!payload||logical>4u*1024u*1024u)rc=IFS_FS_CORRUPT;
                else if(type==9u&&(data[0]!=0xccu||logical!=payload-1u))rc=IFS_FS_CORRUPT;
                else if(read){
                    if(offset>logical||n>logical-offset||(!dst&&n))rc=IFS_FS_INVALID;
                    else{
                        uint8_t *decoded=v->host->allocate(v->host->context,logical?(size_t)logical:1u);
                        if(!decoded)rc=IFS_FS_NO_MEMORY;
                        else{
                            rc=hp_apple_chunk(v->host,type,data,payload,decoded,(uint32_t)logical);
                            if(!rc&&n)memcpy(dst,decoded+(size_t)offset,n);
                            v->host->release(v->host->context,decoded);
                        }
                    }
                }
            }else if(type==8u||type==10u||type==12u){
                if(payload)rc=IFS_FS_CORRUPT;
                else rc=hp_decmpfs_offsets(v,e,type,logical,offset,dst,n,read);
            }else rc=IFS_FS_UNSUPPORTED;
        }
    }
    v->host->release(v->host->context,attr);
    if(!rc&&size)*size=logical;
    return rc;
}
static int emit(const HfsPlusCatalogV2 *v,const HfsPlusEntry *e,IfsFsEntryV2 *dst)
{
    if(!dst || dst->structure_bytes<sizeof(*dst) ||
       !dst->name)return IFS_FS_INVALID;
    uint64_t logical=e->fork.length;
    if(e->compressed){int rc=hp_decmpfs(v,e,0,NULL,0,&logical,0);if(rc)return rc;}
    uint32_t written=0u;
    int rc=simple_name(e,dst->name,dst->name_capacity,&written);
    if(rc!=IFS_FS_OK)return rc;
    dst->type=e->type;
    dst->name_bytes=written;
    dst->size_bytes=(e->type==IFS_FS_ENTRY_FILE||e->type==IFS_FS_ENTRY_LINK)?logical:0u;
    dst->attributes=0;
    return IFS_FS_OK;
}
/* HFS+ stores the volume name in the root folder's catalog key,
 * not the volume header. Resolve the real CNID 2 record uniquely. */
static int root_record(const HfsPlusCatalogV2 *v,HfsPlusEntry *record)
{
    if(!v || v->mutation_fault)return IFS_FS_IO_ERROR;
    HfsPlusScan scan={.root_record=1};
    int rc=catalog_scan(v,&scan);
    if(rc==IFS_FS_OK)*record=scan.result;
    return rc;
}
int hfsplus_catalog_label_v2(const HfsPlusCatalogV2 *v,char *out,uint32_t cap,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0u;
    if(!out || !cap)return IFS_FS_INVALID;
    HfsPlusEntry record;
    int rc=root_record(v,&record);
    return rc==IFS_FS_OK?simple_name(&record,out,cap,bytes):rc;
}
int hfsplus_catalog_metadata_v2(const HfsPlusCatalogV2 *v,const char *path,IfsFsMetadataV2 *out)
{
    if(!path || !out || out->structure_bytes<sizeof(*out))return IFS_FS_INVALID;
    HfsPlusEntry record;
    int rc=(path[0]=='/' && !path[1])?root_record(v,&record):lookup(v,path,&record);
    if(rc!=IFS_FS_OK)return rc;
    /* An unset BSD mode is not a real POSIX mode. Do not fabricate one
     * for older Mac OS-created records. */
    *out=(IfsFsMetadataV2){.structure_bytes=sizeof(*out),
        .mask=IFS_FS_METADATA_CREATED|IFS_FS_METADATA_MODIFIED|IFS_FS_METADATA_ACCESSED|IFS_FS_METADATA_CHANGED,
        .created_ns=((int64_t)record.created-2082844800LL)*1000000000LL,
        .modified_ns=((int64_t)record.modified-2082844800LL)*1000000000LL,
        .accessed_ns=((int64_t)record.accessed-2082844800LL)*1000000000LL,
        .changed_ns=((int64_t)record.changed-2082844800LL)*1000000000LL};
    if(record.mode){
        out->mask|=IFS_FS_METADATA_MODE|IFS_FS_METADATA_OWNER|IFS_FS_METADATA_GROUP;
        out->mode=record.mode;out->owner=record.owner;out->group=record.group;
    }
    return IFS_FS_OK;
}
int hfsplus_catalog_stat_v2(const HfsPlusCatalogV2 *v,const char *path,
                            IfsFsEntryV2 *out)
{
    HfsPlusEntry record;
    int rc=lookup(v,path,&record);
    if(rc!=IFS_FS_OK)return rc;
    if(!path[1]) {
        record.utf16[0]=0;record.utf16[1]='/';
        record.utf16_length=1;
    }
    return emit(v,&record,out);
}
int hfsplus_catalog_list_v2(const HfsPlusCatalogV2 *v,const char *path,
                            uint32_t index,IfsFsEntryV2 *out)
{
    HfsPlusEntry directory;
    int rc=lookup(v,path,&directory);
    if(rc!=IFS_FS_OK)return rc;
    if(directory.type!=IFS_FS_ENTRY_DIRECTORY)return IFS_FS_INVALID;
    HfsPlusScan scan={.parent=directory.id,.wanted=index};
    rc=catalog_scan(v,&scan);
    if(rc==IFS_FS_NOT_FOUND)return IFS_FS_END;
    if(!rc)rc=resolve_hardlink(v,&scan.result);
    return rc==IFS_FS_OK?emit(v,&scan.result,out):rc;
}
int hfsplus_catalog_read_v2(const HfsPlusCatalogV2 *v,const char *path,
                            uint64_t offset,void *dst,uint32_t n)
{
    HfsPlusEntry file;
    int rc=lookup(v,path,&file);
    if(rc!=IFS_FS_OK)return rc;
    if(file.type!=IFS_FS_ENTRY_FILE)return IFS_FS_INVALID;
    if(file.compressed)return hp_decmpfs(v,&file,offset,dst,n,NULL,1);
    rc=validate_extent_allocation(v,&file.fork);
    if(rc!=IFS_FS_OK)return rc;
    return fork_read_raw(v,&file.fork,offset,dst,n);
}

/* Native symbolic links are catalogue files with BSD S_IFLNK and a
 * target stored as uninterpreted bytes in the data fork. Never resolve
 * the target implicitly or return a partial target to the caller. */
int hfsplus_catalog_readlink_v2(const HfsPlusCatalogV2 *v,const char *path,char *out,uint32_t cap,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0;
    if(!out||!cap)return IFS_FS_INVALID;
    HfsPlusEntry e;int rc=lookup(v,path,&e);
    if(rc)return rc;
    if(e.type!=IFS_FS_ENTRY_LINK)return IFS_FS_INVALID;
    if(!e.fork.length||e.fork.length>UINT32_MAX)return IFS_FS_CORRUPT;
    if(e.fork.length>=cap)return IFS_FS_NO_SPACE;
    rc=validate_extent_allocation(v,&e.fork);if(rc)return rc;
    uint32_t n=(uint32_t)e.fork.length;
    char *target=v->host->allocate(v->host->context,n);
    if(!target)return IFS_FS_NO_MEMORY;
    rc=fork_read_raw(v,&e.fork,0,target,n);
    if(!rc)for(uint32_t i=0;i<n;++i)if(!target[i]){rc=IFS_FS_CORRUPT;break;}
    if(!rc){memcpy(out,target,n);out[n]=0;*bytes=n;}
    v->host->release(v->host->context,target);return rc;
}

/* Map the actual data fork using the same validated allocation file and
 * pathname traversal as READ. An incomplete overflow fork is unsupported,
 * not EOF. Validate all physical allocations before returning any page. */
int hfsplus_catalog_map_v2(const HfsPlusCatalogV2 *v,const char *path,
                          uint64_t first,IfsFsExtentV2 *out,
                          uint32_t capacity,uint32_t *count)
{
    if(!count)return IFS_FS_INVALID;
    *count=0u;
    if(!v || !out || !capacity)return IFS_FS_INVALID;
    HfsPlusEntry file;
    int rc=lookup(v,path,&file);
    if(rc!=IFS_FS_OK)return rc;
    if(file.type!=IFS_FS_ENTRY_FILE)return IFS_FS_INVALID;
    if(file.compressed)return IFS_FS_UNSUPPORTED;
    rc=validate_extent_allocation(v,&file.fork);
    if(rc!=IFS_FS_OK)return rc;
    HfsPlusExtentV2 *all=NULL;uint32_t n=0;
    rc=collect_fork(v,&file.fork,&all,&n,1);if(rc)return rc;
    uint64_t logical=0,index=0;
    for(uint32_t i=0;i<n&&logical<file.fork.length;++i){
        uint64_t length=(uint64_t)all[i].count*v->block_bytes;
        if(length>file.fork.length-logical)length=file.fork.length-logical;
        if(index++>=first&&*count<capacity)out[(*count)++]=(IfsFsExtentV2){
            .logical_offset=logical,.physical_offset=(uint64_t)all[i].start*v->block_bytes,.length=length};
        logical+=length;
    }
    if(all)v->host->release(v->host->context,all);
    if(logical!=file.fork.length){*count=0;return IFS_FS_CORRUPT;}
    return *count?IFS_FS_OK:IFS_FS_END;
}

#ifndef IFS_HFSPLUS_FIRMWARE_BUILD
/* A CNID is stable across catalogue-key and parent changes. The hosted
 * handle layer never stores a pathname as the identity of an open file. */
static int hp_lookup_id(const HfsPlusCatalogV2 *v,uint32_t id,HfsPlusEntry *e)
{
    if(!v||!id||!e)return IFS_FS_INVALID;
    if(v->mutation_fault)return IFS_FS_IO_ERROR;
    if(id==2)return root_record(v,e);
    HfsPlusScan scan={.cnid=id};
    int rc=catalog_scan(v,&scan);if(!rc)*e=scan.result;return rc;
}
int hfsplus_catalog_identity_v2(const HfsPlusCatalogV2 *v,const char *path,uint32_t *id,uint32_t *type)
{
    if(!id||!type)return IFS_FS_INVALID;
    *id=*type=0;
    HfsPlusEntry e;int rc=lookup(v,path,&e);
    if(!rc){*id=e.id;*type=e.type;}return rc;
}
/* Resolve the native symlink data fork component by component. Relative
 * targets start in the containing directory, absolute targets at CNID 2.
 * Keep the canonical traversed path for CREATE after a dangling link, and
 * never follow links through an exclusive create or NOFOLLOW. */
int hfsplus_catalog_resolve_handle_v2(const HfsPlusCatalogV2 *v,const char *path,
                                       uint32_t flags,uint32_t *id,uint32_t *type,
                                       char *resolved,uint32_t capacity)
{
    enum { LIMIT=4096, DEPTH=64, LINKS=40 };
    if(!v||!v->host||!path||path[0]!='/'||!id||!type||!resolved||capacity<LIMIT)
        return IFS_FS_INVALID;
    *id=*type=0;resolved[0]=0;
    if(v->mutation_fault)return IFS_FS_IO_ERROR;
    size_t initial=0;while(path[initial]){if(initial==LIMIT-1)return IFS_FS_NO_SPACE;++initial;}
    char *work=v->host->allocate(v->host->context,2u*LIMIT);
    if(!work)return IFS_FS_NO_MEMORY;
    char *target=work+LIMIT;
    memcpy(work,path,initial+1);
    uint32_t parents[DEPTH+1]={2},lengths[DEPTH+1]={1},depth=0,links=0;
    resolved[0]='/';resolved[1]=0;
    char *part=work;int rc=IFS_FS_OK,creatable=0;
    while(1){
        while(*part=='/')++part;
        if(!*part){*id=parents[depth];*type=IFS_FS_ENTRY_DIRECTORY;break;}
        char *end=part;while(*end&&*end!='/')++end;
        size_t n=(size_t)(end-part);
        if(n==1&&part[0]=='.'){part=end;continue;}
        if(n==2&&part[0]=='.'&&part[1]=='.'){
            if(depth)--depth;
            resolved[lengths[depth]]=0;part=end;continue;
        }
        if(n>1020u){rc=IFS_FS_INVALID;break;}
        for(size_t i=0;i<n;++i)if((uint8_t)part[i]<32u&&part[i]!='\r'){rc=IFS_FS_INVALID;break;}
        if(rc)break;
        uint8_t key[510];uint16_t units;
        rc=hp_name_encode(part,n,key,&units);if(rc)break;
        HfsPlusScan scan={.parent=parents[depth],.name=part,.name_bytes=(uint32_t)n};
        rc=catalog_scan(v,&scan);
        /* Only a missing final component can be created; do not create
         * a replacement for a missing intermediate directory. */
        if(rc&&!(rc==IFS_FS_NOT_FOUND&&!*end&&(flags&IFS_FS_OPEN_CREATE)))break;
        if(!rc&&scan.result.type==IFS_FS_ENTRY_LINK){
            if(!*end&&(flags&IFS_FS_OPEN_CREATE)&&(flags&IFS_FS_OPEN_EXCLUSIVE)){rc=IFS_FS_EXISTS;break;}
            if(flags&IFS_FS_OPEN_NOFOLLOW){rc=IFS_FS_INVALID;break;}
            if(++links>LINKS){rc=IFS_FS_INVALID;break;}
            HfsPlusForkV2 *f=&scan.result.fork;
            if(!f->length||f->length>=LIMIT){rc=IFS_FS_CORRUPT;break;}
            rc=validate_extent_allocation(v,f);if(rc)break;
            uint32_t bytes=(uint32_t)f->length;
            rc=fork_read_raw(v,f,0,target,bytes);if(rc)break;
            for(uint32_t i=0;i<bytes;++i)if(!target[i]){rc=IFS_FS_CORRUPT;break;}
            if(rc)break;
            size_t rest=strlen(end);
            if(bytes+rest>=LIMIT){rc=IFS_FS_NO_SPACE;break;}
            memmove(work+bytes,end,rest+1);memcpy(work,target,bytes);
            if(work[0]=='/'){depth=0;resolved[1]=0;}
            part=work;continue;
        }
        uint32_t len=lengths[depth],sep=depth?1u:0u;
        if((uint64_t)len+sep+n>=capacity){rc=IFS_FS_NO_SPACE;break;}
        if(sep)resolved[len++]='/';
        memcpy(resolved+len,part,n);len+=(uint32_t)n;resolved[len]=0;
        if(rc==IFS_FS_NOT_FOUND){creatable=1;break;}
        HfsPlusEntry e=scan.result;
        rc=resolve_hardlink(v,&e);if(rc)break;
        if(!*end){*id=e.id;*type=e.type;break;}
        if(e.type!=IFS_FS_ENTRY_DIRECTORY){rc=IFS_FS_NOT_FOUND;break;}
        if(depth==DEPTH){rc=IFS_FS_INVALID;break;}
        ++depth;parents[depth]=e.id;lengths[depth]=len;part=end;
    }
    /* A failed intermediate lookup must not supply a create destination. */
    if(rc&&!creatable)resolved[0]=0;
    v->host->release(v->host->context,work);return rc;
}
int hfsplus_catalog_read_id_v2(const HfsPlusCatalogV2 *v,uint32_t id,uint64_t off,void *data,uint32_t cap,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0;
    if(cap&&!data)return IFS_FS_INVALID;
    HfsPlusEntry e;int rc=hp_lookup_id(v,id,&e);if(rc)return rc;
    if(e.type!=IFS_FS_ENTRY_FILE)return IFS_FS_INVALID;
    uint64_t length=e.fork.length;
    if(e.compressed){rc=hp_decmpfs(v,&e,0,NULL,0,&length,0);if(rc)return rc;}
    if(off>=length||!cap)return IFS_FS_OK;
    if(cap>length-off)cap=(uint32_t)(length-off);
    if(e.compressed){rc=hp_decmpfs(v,&e,off,data,cap,NULL,1);if(!rc)*bytes=cap;return rc;}
    rc=validate_extent_allocation(v,&e.fork);
    if(!rc)rc=fork_read_raw(v,&e.fork,off,data,cap);
    if(!rc)*bytes=cap;
    return rc;
}
int hfsplus_catalog_list_id_v2(const HfsPlusCatalogV2 *v,uint32_t id,uint32_t index,IfsFsEntryV2 *out)
{
    HfsPlusEntry e;int rc=hp_lookup_id(v,id,&e);if(rc)return rc;
    if(e.type!=IFS_FS_ENTRY_DIRECTORY)return IFS_FS_INVALID;
    HfsPlusScan scan={.parent=id,.wanted=index};rc=catalog_scan(v,&scan);
    if(rc==IFS_FS_NOT_FOUND)return IFS_FS_END;
    if(!rc)rc=resolve_hardlink(v,&scan.result);
    return rc?rc:emit(v,&scan.result,out);
}

/* Native resource forks have their own extent chain, including
 * overflow keys with fork type 0xff. They are not data-fork aliases. */
int hfsplus_catalog_resource_size_v2(const HfsPlusCatalogV2 *v,const char *path,uint64_t *size)
{
    if(!size)return IFS_FS_INVALID;
    *size=0;
    HfsPlusEntry e;int rc=lookup(v,path,&e);
    if(rc)return rc;
    if(e.type!=IFS_FS_ENTRY_FILE)return IFS_FS_INVALID;
    if(e.compressed)return IFS_FS_UNSUPPORTED;
    rc=validate_extent_allocation(v,&e.resource);if(rc)return rc;
    if(!e.resource.length&&!e.resource.total_blocks)return IFS_FS_NOT_FOUND;
    *size=e.resource.length;return IFS_FS_OK;
}
int hfsplus_catalog_resource_read_v2(const HfsPlusCatalogV2 *v,const char *path,
                                    uint64_t offset,void *dst,uint32_t n,uint32_t *read_bytes)
{
    if(!read_bytes)return IFS_FS_INVALID;
    *read_bytes=0;
    if(n&&!dst)return IFS_FS_INVALID;
    HfsPlusEntry e;int rc=lookup(v,path,&e);
    if(rc)return rc;
    if(e.type!=IFS_FS_ENTRY_FILE)return IFS_FS_INVALID;
    if(e.compressed)return IFS_FS_UNSUPPORTED;
    rc=validate_extent_allocation(v,&e.resource);if(rc)return rc;
    if(!e.resource.length&&!e.resource.total_blocks)return IFS_FS_NOT_FOUND;
    if(offset>=e.resource.length||!n)return IFS_FS_OK;
    if(n>e.resource.length-offset)n=(uint32_t)(e.resource.length-offset);
    rc=fork_read_raw(v,&e.resource,offset,dst,n);
    if(!rc)*read_bytes=n;
    return rc;
}
#include "hfsplus_mutation.h"
#endif
