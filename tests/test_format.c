/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <infiltratr/filesystem_module_v2.h>
#include <infiltratr/filesystem_format_choices_v2.h>
#include "../include/ifs_hfsplus_format_options_v2.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <sys/random.h>
#include <sys/wait.h>
typedef struct {int fd;uint32_t sector;uint64_t bytes;unsigned writes,discards,fail_discard;
    uint64_t discard_at,discard_bytes,journal_at,journal_length;
    unsigned journal_published,fail_home,fail_retire;uint64_t base;} Media;
static int rd(void *ctx,uint64_t at,void *p,uint32_t n)
{
    Media *m=ctx;
    if(at%m->sector || n%m->sector || n>m->sector || at>m->bytes || n>m->bytes-at)return -1;
    return pread(m->fd,p,n,(off_t)(m->base+at))==(ssize_t)n?0:-1;
}
static uint64_t test_get64(const uint8_t *p)
{uint64_t n=0;for(unsigned i=0;i<8;++i)n=(n<<8)|p[i];return n;}
static void test_put32(uint8_t *p,uint32_t n)
{for(unsigned i=0;i<4;++i)p[i]=(uint8_t)(n>>(24u-8u*i));}
static void test_put64(uint8_t *p,uint64_t n)
{test_put32(p,(uint32_t)(n>>32));test_put32(p+4,(uint32_t)n);}
static int wr(void *ctx,uint64_t at,const void *p,uint32_t n)
{
    Media *m=ctx;
    if(at%m->sector || n%m->sector || n>m->sector || at>m->bytes || n>m->bytes-at)return -1;
    if(m->journal_at){
        if(at==m->journal_at&&n>=44u){
            const uint8_t *b=p;
            if(b[0]==0x4a&&b[1]==0x4e&&b[2]==0x4c&&b[3]==0x78){
                unsigned active=test_get64(b+8)!=test_get64(b+16);
                if(m->fail_retire&&m->journal_published&&!active)return -1;
                m->journal_published=active;
            }
        }
        if(m->fail_home&&m->journal_published&&
           (at<m->journal_at||at>=m->journal_at+m->journal_length))return -1;
    }
    ++m->writes;
    return pwrite(m->fd,p,n,(off_t)(m->base+at))==(ssize_t)n?0:-1;
}
static int flush(void *ctx){return fsync(((Media*)ctx)->fd);}
/* Independent inspection of the formatter's allocation bitmap: the host
 * rejects any request that overlaps an allocated native block. */
static int discard_free(void *ctx,uint64_t at,uint64_t n)
{
    Media *m=ctx;
    if(!n||at%4096u||n%4096u||at>m->bytes||n>m->bytes-at)return -1;
    for(uint64_t b=at/4096u;b<(at+n)/4096u;++b){
        unsigned char bit;
        if(pread(m->fd,&bit,1,(off_t)(4096u+b/8u))!=1||
           (bit&(0x80u>>(b%8u))))return -1;
    }
    ++m->discards;m->discard_at=at;m->discard_bytes=n;
    return m->fail_discard?-1:0;
}
static void *allocate(void *ctx,size_t n){(void)ctx;return malloc(n);}
static void release(void *ctx,void *p){(void)ctx;free(p);}
static int entropy(void *ctx,void *p,uint32_t n)
{(void)ctx;return getrandom(p,n,0)==(ssize_t)n?0:-1;}
static int fail_entropy(void *ctx,void *p,uint32_t n)
{(void)ctx;(void)p;(void)n;return -1;}
#define CHECK(x) do {if(!(x)){fprintf(stderr,"HFS+ format line %d: %s\n",__LINE__,#x);goto done;}}while(0)
int main(int argc,char **argv)
{
    if(argc!=5)return 2;
    void *lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);
    if(!lib){fprintf(stderr,"%s\n",dlerror());return 2;}
    IfsFsModuleApiEntryV2 get=NULL;
    void *symbol=dlsym(lib,IFS_FS_COMMON_EXPORT_V2);
    if(!symbol || sizeof(get)!=sizeof(symbol))return 2;
    memcpy(&get,&symbol,sizeof(get));
    const IfsFsModuleApiV2 *api=get();
    if(!ifs_fs_api_v2_valid(api,"hfsplus"))return 2;
    const IfsFsCoreOpsV2 *core=(const void*)ifs_fs_group_v2(api,IFS_FS_GROUP_CORE);
    const IfsFsVolumeOpsV2 *vol=(const void*)ifs_fs_group_v2(api,IFS_FS_GROUP_VOLUME);
    if(!core || !vol || !vol->format)return 2;
    Media m={.sector=(uint32_t)strtoul(argv[4],NULL,10),.bytes=128ull*1024u*1024u};
    uint32_t variant=(uint32_t)strtoul(argv[3],NULL,10);
    m.fd=open(argv[2],O_CREAT|O_EXCL|O_NOFOLLOW|O_RDWR,0600);
    if(m.fd<0)return 2;
    int result=1;
    CHECK(ftruncate(m.fd,(off_t)m.bytes)==0);
    IfsFsHostRuntimeV2 h={
        .abi_version=IFS_FS_HOST_ABI_V2,.structure_bytes=sizeof(h),
        .capabilities=IFS_FS_HOST_EXCLUSIVE|IFS_FS_HOST_DURABLE,
        .volume_bytes=m.bytes,.logical_sector_bytes=m.sector,
        .physical_sector_bytes=m.sector,.maximum_transfer_bytes=m.sector,
        .context=&m,.read_at=rd,.write_at=wr,.flush=flush,
        .allocate=allocate,.release=release,.random_bytes=entropy
    },ro=h;
    ro.capabilities=IFS_FS_HOST_READ_ONLY;ro.write_at=NULL;ro.flush=NULL;
    CHECK(vol->format(&ro,variant,"NativeHFS",0u)==IFS_FS_ACCESS);
    CHECK(vol->format(&h,3u,"NativeHFS",0u)==IFS_FS_UNSUPPORTED);
    CHECK(vol->format(&h,variant,"Invalid:Name",0u)==IFS_FS_INVALID);
    CHECK(vol->format(&h,variant,"\xc0\x80",0u)==IFS_FS_INVALID);
    char overlong[257];memset(overlong,'x',256);overlong[256]=0;
    CHECK(vol->format(&h,variant,overlong,0u)==IFS_FS_NO_SPACE);
    CHECK(!m.writes);
    const IfsFsFormatProfileOpsV2 *fp=(const void *)ifs_fs_group_v2(api,IFS_FS_GROUP_FORMAT_PROFILE);
    IfsFsFormatProfileV2 profile={.structure_bytes=sizeof(profile)};
    CHECK(fp&&fp->get_default&&fp->get_default(&profile)==IFS_FS_OK);
    CHECK(ifs_fs_format_profile_v2_valid(&profile)&&profile.exact_block_bytes==4096u&&
          profile.format_variant==IFS_HFSPLUS_JOURNALLED_V4&&profile.probe_variant==4u&&
          profile.minimum_bytes==32ull*1024u*1024u&&
          profile.maximum_bytes==16ull*1024u*1024u*1024u);
    const IfsFsFormatChoicesOpsV2 *choices=ifs_fs_format_choices_v2(api);
    IfsFsFormatChoiceV2 choice={0};
    CHECK(choices&&choices->get_choice(0,NULL)==IFS_FS_INVALID);
    CHECK(choices->get_choice(0,&choice)==IFS_FS_INVALID);
    choice.structure_bytes=sizeof choice;
    const uint32_t presets[]={0x10004,4,5,0x10005,0x20005,0x30005};
    for(unsigned i=0;i<6;++i){
        CHECK(choices->get_choice(i,&choice)==IFS_FS_OK);
        CHECK(ifs_fs_format_choice_v2_valid(&choice)&&choice.profile.format_variant==presets[i]);
        const uint32_t version=i<2?4:5;
        CHECK(choice.profile.probe_variant==version&&choice.alternate_probe_variant==version);
        if(variant!=version)continue;
        CHECK(vol->format(&h,presets[i],"Choice",0)==IFS_FS_OK);
        uint8_t vh[8];
        CHECK(pread(m.fd,vh,sizeof vh,1024)==(ssize_t)sizeof vh);
        CHECK(vh[0]=='H'&&vh[1]==(version==4?'+':'X')&&vh[2]==0&&vh[3]==version);
        CHECK(!!(vh[6]&0x20u)==(i==0||i==3||i==5));
        uint32_t seen=0;
        CHECK(core->probe(&ro,&seen)==IFS_FS_OK&&seen==version);
        void *session=NULL;
        IfsFsVolumeInfoV2 vi={.structure_bytes=sizeof vi};
        CHECK(core->mount(&h,&session,&vi)==IFS_FS_OK);
        CHECK(core->create(session,"/Case",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
        CHECK(core->unmount(session)==IFS_FS_OK);
        session=NULL;
        CHECK(core->mount(&ro,&session,&vi)==IFS_FS_OK);
        char leaf[32];IfsFsEntryV2 item={.structure_bytes=sizeof item,.name=leaf,.name_capacity=sizeof leaf};
        CHECK(core->stat(session,"/Case",&item)==IFS_FS_OK);
        CHECK(core->stat(session,"/case",&item)==((i==2||i==3)?IFS_FS_NOT_FOUND:IFS_FS_OK));
        CHECK(core->unmount(session)==IFS_FS_OK);
    }
    CHECK(choices->get_choice(6,&choice)==IFS_FS_END);
    CHECK(choices->get_choice(UINT32_MAX,&choice)==IFS_FS_END);
    {
        IfsHfsPlusFormatOptionsV2 opt={.structure_bytes=sizeof opt,.flags=IFS_HFSPLUS_FORMAT_JOURNALLED};
        IfsFsHostRuntimeV2 conflict=h;
        conflict.options_format_id="hfsplus";conflict.options_data=&opt;conflict.options_bytes=sizeof opt;
        unsigned before=m.writes;
        CHECK(vol->format(&conflict,IFS_HFSPLUS_CASEFOLD_V5,"Conflict",0)==IFS_FS_INVALID);
        CHECK(vol->format(&h,0x40005,"Unknown",0)==IFS_FS_UNSUPPORTED&&m.writes==before);
    }
    CHECK(vol->format(&h,variant,"Caf\xc3\xa9-\xf0\x9f\x8c\x8f",0u)==IFS_FS_OK);
    void *unicode_mount=NULL;
    IfsFsVolumeInfoV2 unicode_info={.structure_bytes=sizeof(unicode_info)};
    char unicode_label[64];uint32_t unicode_bytes=0;
    CHECK(core->mount(&ro,&unicode_mount,&unicode_info)==IFS_FS_OK);
    CHECK(vol->label(unicode_mount,unicode_label,sizeof(unicode_label),&unicode_bytes)==IFS_FS_OK&&
          !strcmp(unicode_label,"Cafe\xcc\x81-\xf0\x9f\x8c\x8f"));
    CHECK(core->unmount(unicode_mount)==IFS_FS_OK);
    /* Losing access to entropy must leave a pre-existing volume intact. */
    CHECK(vol->format(&h,variant,"NativeHFS",0u)==IFS_FS_OK);
    uint8_t previous[512],after[512];
    CHECK(pread(m.fd,previous,sizeof(previous),1024)==(ssize_t)sizeof(previous));
    const unsigned initial_writes=m.writes;
    h.random_bytes=NULL;
    CHECK(vol->format(&h,variant,"NativeHFS",0u)==IFS_FS_UNSUPPORTED);
    h.random_bytes=fail_entropy;
    CHECK(vol->format(&h,variant,"NativeHFS",0u)==IFS_FS_IO_ERROR);
    CHECK(m.writes==initial_writes);
    CHECK(pread(m.fd,after,sizeof(after),1024)==(ssize_t)sizeof(after));
    CHECK(!memcmp(previous,after,sizeof(previous)));
    h.random_bytes=entropy;
    CHECK(vol->format(&h,variant,"NativeHFS",0u)==IFS_FS_OK);
    CHECK(pread(m.fd,after,sizeof(after),1024)==(ssize_t)sizeof(after));
    CHECK(memcmp(previous+104u,after+104u,8u)!=0);
    uint32_t detected=0;void *mount=NULL;
    IfsFsVolumeInfoV2 info={.structure_bytes=sizeof(info)};
    char name[128];
    IfsFsEntryV2 entry={.structure_bytes=sizeof(entry),.name=name,.name_capacity=sizeof(name)};
    CHECK(core->probe(&ro,&detected)==IFS_FS_OK && detected==variant);
    CHECK(core->mount(&ro,&mount,&info)==IFS_FS_OK && mount);
    CHECK(info.variant==variant && info.total_bytes==m.bytes &&
          info.free_bytes==m.bytes-8u*4096u);
    char label[128],tiny[2]={'X','X'};
    uint32_t label_bytes=UINT32_MAX;
    CHECK(vol->label && vol->set_label && vol->sync &&
          vol->label(mount,label,sizeof(label),&label_bytes)==IFS_FS_OK &&
          label_bytes==9u && !strcmp(label,"NativeHFS"));
    CHECK(vol->label(mount,tiny,sizeof(tiny),&label_bytes)==IFS_FS_NO_SPACE &&
          !label_bytes && tiny[0]=='X' && tiny[1]=='X');
    const IfsFsMetadataOpsV2 *meta=(const void *)ifs_fs_group_v2(api,IFS_FS_GROUP_METADATA);
    IfsFsMetadataV2 metadata={.structure_bytes=sizeof(metadata)};
    CHECK(meta && meta->get && meta->get(mount,"/",&metadata)==IFS_FS_OK &&
          metadata.mode==0040755u && !metadata.owner && !metadata.group &&
          (metadata.mask&IFS_FS_METADATA_MODE) && (metadata.mask&IFS_FS_METADATA_CREATED));
    CHECK(core->stat(mount,"/",&entry)==IFS_FS_OK && entry.type==IFS_FS_ENTRY_DIRECTORY);
    CHECK(core->directory_entry(mount,"/",0u,&entry)==IFS_FS_END);
    CHECK(vol->format(&h,variant,"NativeHFS",0u)==IFS_FS_BUSY);
    CHECK(vol->resize&&vol->resize(mount,m.bytes/2,0)==IFS_FS_ACCESS);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&h,&mount,&info)==IFS_FS_OK);
    unsigned resize_writes=m.writes;
    CHECK(vol->resize(mount,m.bytes/2+1,0)==IFS_FS_INVALID&&m.writes==resize_writes);
    CHECK(vol->resize(mount,m.bytes+4096,0)==IFS_FS_INVALID&&m.writes==resize_writes);
    CHECK(vol->resize(mount,m.bytes/2,0)==IFS_FS_OK);
    CHECK(vol->query(mount,&info)==IFS_FS_OK&&info.total_bytes==m.bytes/2&&info.free_bytes==m.bytes/2-8u*4096u);
    uint8_t resize_header[512],resize_alt[512],retired[512];
    CHECK(pread(m.fd,resize_header,sizeof(resize_header),1024)==(ssize_t)sizeof(resize_header));
    CHECK(pread(m.fd,resize_alt,sizeof(resize_alt),(off_t)(m.bytes/2-1024))==(ssize_t)sizeof(resize_alt));
    CHECK(!memcmp(resize_header,resize_alt,sizeof(resize_header)));
    CHECK(pread(m.fd,retired,sizeof(retired),(off_t)(m.bytes-1024))==(ssize_t)sizeof(retired));
    for(unsigned i=0;i<sizeof(retired);++i)CHECK(!retired[i]);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&h,&mount,&info)==IFS_FS_OK&&info.total_bytes==m.bytes/2);
    uint64_t resize_errors=0;
    CHECK(vol->check(mount,0,&resize_errors)==IFS_FS_OK&&!resize_errors);
    CHECK(vol->resize(mount,m.bytes,0)==IFS_FS_OK);
    CHECK(vol->query(mount,&info)==IFS_FS_OK&&info.total_bytes==m.bytes&&info.free_bytes==m.bytes-8u*4096u);
    CHECK(vol->check(mount,0,&resize_errors)==IFS_FS_OK&&!resize_errors);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    /* Inject independently visible stale redundant counters while unmounted.
     * The clean namespace and complete allocation ownership remain intact. */
    unsigned char bogus[4]={0,0,0,99};
    CHECK(pwrite(m.fd,bogus,4,1024+32)==4);
    CHECK(pwrite(m.fd,bogus,4,1024+36)==4);
    CHECK(pwrite(m.fd,bogus,4,(off_t)(m.bytes-1024u+32u))==4);
    CHECK(pwrite(m.fd,bogus,4,(off_t)(m.bytes-1024u+36u))==4);
    /* Native formatter places the root record in the second catalogue node:
     * catalogue begins at block 3, node size 8192, record starts at 14,
     * key is 8+2*9 bytes and folder valence is four bytes into its value. */
    CHECK(pwrite(m.fd,bogus,4,3u*4096u+8192u+14u+26u+4u)==4);
    /* Simulate a lost root reverse thread while preserving the forward
     * root record and the self-consistent single-record leaf structure. */
    const unsigned char one_record[4]={0,0,0,1};
    CHECK(pwrite(m.fd,one_record,4,3u*4096u+20u)==4);
    CHECK(pwrite(m.fd,one_record+2,2,3u*4096u+8192u+10u)==2);
    CHECK(fsync(m.fd)==0);
    uint64_t repaired=UINT64_MAX,repair_errors=0;
    CHECK(vol->repair&&vol->trim);
    CHECK(core->mount(&ro,&mount,&info)==IFS_FS_OK);
    CHECK(vol->check(mount,0,&repair_errors)==IFS_FS_CORRUPT && repair_errors);
    CHECK(vol->repair(mount,0,&repaired)==IFS_FS_ACCESS && !repaired);
    CHECK(vol->trim(mount,0,m.bytes)==IFS_FS_ACCESS && !m.discards);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&h,&mount,&info)==IFS_FS_OK && mount);
    CHECK(vol->repair(mount,1,&repaired)==IFS_FS_INVALID && !repaired);
    CHECK(vol->repair(mount,0,&repaired)==IFS_FS_OK && repaired==4);
    CHECK(vol->check(mount,0,&repair_errors)==IFS_FS_OK && !repair_errors);
    const unsigned repair_writes=m.writes;
    CHECK(vol->repair(mount,0,&repaired)==IFS_FS_OK && !repaired && m.writes==repair_writes);
    CHECK(vol->trim(mount,0,m.bytes)==IFS_FS_UNSUPPORTED && !m.discards);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    h.capabilities|=IFS_FS_HOST_DISCARD;h.discard=discard_free;
    CHECK(core->mount(&h,&mount,&info)==IFS_FS_OK && mount);
    CHECK(vol->check(mount,0,&repair_errors)==IFS_FS_OK && !repair_errors);
    CHECK(vol->trim(mount,m.bytes,1)==IFS_FS_INVALID && !m.discards);
    CHECK(vol->trim(mount,0,4096)==IFS_FS_OK && !m.discards);
    CHECK(vol->trim(mount,0,m.bytes)==IFS_FS_OK && m.discards==1 &&
          m.discard_at==7u*4096u && m.discard_bytes==m.bytes-8u*4096u);
    CHECK(vol->trim(mount,7u*4096u+1u,8192u)==IFS_FS_OK && m.discards==2 &&
          m.discard_at==8u*4096u && m.discard_bytes==4096u);
    m.fail_discard=1;
    CHECK(vol->trim(mount,0,m.bytes)==IFS_FS_IO_ERROR && m.discards==3);
    m.fail_discard=0;
    CHECK(m.writes==repair_writes);
    CHECK(core->create && core->write);
    CHECK(meta->set);
    const IfsFsStreamsOpsV2 *streams=(const void *)ifs_fs_group_v2(api,IFS_FS_GROUP_STREAMS);
    CHECK(streams&&streams->list&&streams->read&&streams->write&&streams->remove);
    CHECK(vol->set_label(mount,"RenamedHFS")==IFS_FS_OK);
    CHECK(vol->label(mount,label,sizeof(label),&label_bytes)==IFS_FS_OK && !strcmp(label,"RenamedHFS"));
    CHECK(vol->set_label(mount,"")==IFS_FS_INVALID);
    CHECK(vol->sync(mount)==IFS_FS_OK);
    uint64_t errors=UINT64_MAX;
    CHECK(vol->check&&vol->scrub);
    CHECK(vol->check(mount,0,&errors)==IFS_FS_OK && !errors);
    CHECK(vol->check(mount,1,&errors)==IFS_FS_INVALID && !errors);
    IfsFsMetadataV2 change={.structure_bytes=sizeof(change),
        .mask=IFS_FS_METADATA_MODE|IFS_FS_METADATA_OWNER|IFS_FS_METADATA_GROUP|IFS_FS_METADATA_MODIFIED,
        .mode=0700u,.owner=123u,.group=456u,.modified_ns=1700000000000000000LL};
    CHECK(meta->set(mount,"/",&change)==IFS_FS_OK);
    CHECK(meta->get(mount,"/",&metadata)==IFS_FS_OK &&
          metadata.mode==0040700u && metadata.owner==123u && metadata.group==456u &&
          metadata.modified_ns==change.modified_ns);
    change.mask=IFS_FS_METADATA_MODE;change.mode=0100644u;
    CHECK(meta->set(mount,"/",&change)==IFS_FS_INVALID);
    change.mask=IFS_FS_METADATA_MODIFIED;change.modified_ns=INT64_MAX;
    CHECK(meta->set(mount,"/",&change)==IFS_FS_INVALID);
    char path[32];uint8_t payload[4096],actual[4096];
    for(unsigned i=0u;i<16u;++i) {
        snprintf(path,sizeof(path),"/test%02u.bin",i);
        CHECK(core->create(mount,path,IFS_FS_ENTRY_FILE)==IFS_FS_OK);
        CHECK(core->create(mount,path,IFS_FS_ENTRY_FILE)==IFS_FS_EXISTS);
    }
    for(unsigned phase=0u;phase<2u;++phase)
        for(unsigned i=0u;i<16u;++i) {
            snprintf(path,sizeof(path),"/test%02u.bin",i);
            memset(payload,(int)(i+phase*32u),sizeof(payload));
            CHECK(core->write(mount,path,(uint64_t)phase*sizeof(payload),
                              payload,sizeof(payload))==IFS_FS_OK);
        }
    /* The independent host bitmap check must still pass after real file
     * allocation and fragmentation. */
    unsigned before_discard=m.discards;
    CHECK(vol->trim(mount,0,m.bytes)==IFS_FS_OK && m.discards>before_discard);
    const char resource[]="com.apple.ResourceFork";
    char stream_name[64];uint32_t stream_bytes=0;
    CHECK(streams->list(mount,"/test00.bin",0,stream_name,sizeof(stream_name),&stream_bytes)==IFS_FS_END);
    CHECK(streams->write(mount,"/test00.bin",resource,4096,"fork",4,&stream_bytes)==IFS_FS_OK && stream_bytes==4);
    CHECK(streams->list(mount,"/test00.bin",0,stream_name,sizeof(stream_name),&stream_bytes)==IFS_FS_OK &&
          !strcmp(stream_name,resource) && stream_bytes==sizeof(resource)-1);
    CHECK(streams->list(mount,"/test00.bin",1,stream_name,sizeof(stream_name),&stream_bytes)==IFS_FS_END);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&ro,&mount,&info)==IFS_FS_OK && mount);
    memset(actual,1,sizeof(actual));
    CHECK(streams->read(mount,"/test00.bin",resource,0,actual,sizeof(actual),&stream_bytes)==IFS_FS_OK && stream_bytes==4096);
    for(unsigned i=0;i<4096;++i)CHECK(actual[i]==0);
    CHECK(streams->read(mount,"/test00.bin",resource,4096,actual,sizeof(actual),&stream_bytes)==IFS_FS_OK &&
          stream_bytes==4 && !memcmp(actual,"fork",4));
    CHECK(streams->remove(mount,"/test00.bin",resource)==IFS_FS_ACCESS);
    CHECK(meta->get(mount,"/",&metadata)==IFS_FS_OK && metadata.mode==0040700u &&
          metadata.owner==123u && metadata.group==456u &&
          metadata.modified_ns==1700000000000000000LL);
    CHECK(meta->set(mount,"/",&change)==IFS_FS_ACCESS);
    CHECK(vol->label(mount,label,sizeof(label),&label_bytes)==IFS_FS_OK && !strcmp(label,"RenamedHFS"));
    CHECK(vol->set_label(mount,"Denied")==IFS_FS_ACCESS);
    const IfsFsDefragOpsV2 *map=(const void *)ifs_fs_group_v2(api,IFS_FS_GROUP_DEFRAG);
    CHECK(map && map->map);
    const IfsFsAllocationOpsV2 *allocation=(const void*)
        ifs_fs_group_v2(api,IFS_FS_GROUP_ALLOCATION);
    CHECK(allocation && allocation->map);
    uint64_t at=0u,unknown=0u,free_bytes=0u,used_bytes=0u;
    for(;;) {
        IfsFsAllocationRangeV2 ranges[3]={{0}};
        uint64_t next=at;uint32_t count=99u;
        int rc=allocation->map(mount,at,ranges,3u,&count);
        CHECK(ifs_fs_allocation_page_v2_valid(m.bytes,at,rc,ranges,3u,count,&next,&unknown));
        if(rc==IFS_FS_END)break;
        for(uint32_t j=0u;j<count;++j) {
            if(ranges[j].state==IFS_FS_SPACE_FREE)free_bytes+=ranges[j].length;
            else if(ranges[j].state==IFS_FS_SPACE_ALLOCATED ||
                    ranges[j].state==IFS_FS_SPACE_RESERVED)used_bytes+=ranges[j].length;
        }
        CHECK(next>at);at=next;
    }
    CHECK(at==m.bytes && !unknown && free_bytes==info.free_bytes &&
          used_bytes && free_bytes+used_bytes==m.bytes);
    for(unsigned i=0u;i<16u;++i) {
        snprintf(path,sizeof(path),"/test%02u.bin",i);
        CHECK(core->stat(mount,path,&entry)==IFS_FS_OK && entry.size_bytes==8192u);
        IfsFsExtentV2 ext[2]={{0}};uint32_t count=0u;
        CHECK(map->map(mount,path,0u,ext,2u,&count)==IFS_FS_OK && count==2u);
        CHECK(ext[0].length==4096u && ext[1].length==4096u &&
              ext[0].physical_offset+4096u!=ext[1].physical_offset);
        CHECK(map->map(mount,path,2u,ext,2u,&count)==IFS_FS_END && count==0u);
        for(unsigned phase=0u;phase<2u;++phase) {
            memset(payload,(int)(i+phase*32u),sizeof(payload));
            CHECK(core->read(mount,path,(uint64_t)phase*sizeof(payload),
                             actual,sizeof(actual))==IFS_FS_OK);
            CHECK(!memcmp(payload,actual,sizeof(payload)));
        }
    }
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&h,&mount,&info)==IFS_FS_OK);
    CHECK(streams->remove(mount,"/test00.bin",resource)==IFS_FS_OK);
    CHECK(streams->list(mount,"/test00.bin",0,stream_name,sizeof(stream_name),&stream_bytes)==IFS_FS_END);
    CHECK(streams->read(mount,"/test00.bin",resource,0,actual,sizeof(actual),&stream_bytes)==IFS_FS_NOT_FOUND);
    CHECK(core->create(mount,"/nested",IFS_FS_ENTRY_DIRECTORY)==IFS_FS_OK);
    CHECK(core->create(mount,"/nested/child",IFS_FS_ENTRY_DIRECTORY)==IFS_FS_OK);
    CHECK(core->create(mount,"/target",IFS_FS_ENTRY_DIRECTORY)==IFS_FS_OK);
    const char *special_paths[]={"/target/char","/target/block","/target/fifo","/target/socket"};
    const uint32_t special_types[]={IFS_FS_ENTRY_CHAR_DEVICE,IFS_FS_ENTRY_BLOCK_DEVICE,IFS_FS_ENTRY_FIFO,IFS_FS_ENTRY_SOCKET};
    const uint32_t special_modes[]={0020000u,0060000u,0010000u,0140000u};
    for(unsigned i=0;i<4;++i){
        CHECK(core->create(mount,special_paths[i],special_types[i])==IFS_FS_OK);
        CHECK(core->stat(mount,special_paths[i],&entry)==IFS_FS_OK&&entry.type==special_types[i]&&!entry.size_bytes);
        CHECK(meta->get(mount,special_paths[i],&metadata)==IFS_FS_OK&&(metadata.mode&0170000u)==special_modes[i]);
        CHECK(core->write(mount,special_paths[i],0,"x",1)==IFS_FS_INVALID);
        CHECK(core->truncate(mount,special_paths[i],1)==IFS_FS_INVALID);
        CHECK(core->read(mount,special_paths[i],0,actual,1)==IFS_FS_INVALID);
    }
    IfsFsDeviceNumberV2 dev={.major_number=3,.minor_number=0x12345},observed_dev={0};
    uint32_t dev_bytes=0;
    CHECK(meta->set_xattr(mount,special_paths[0],IFS_FS_DEVICE_PROPERTY,&dev,sizeof(dev),0)==IFS_FS_OK);
    CHECK(meta->set_xattr(mount,special_paths[1],IFS_FS_DEVICE_PROPERTY,&dev,sizeof(dev),2)==IFS_FS_OK);
    CHECK(meta->get_xattr(mount,special_paths[0],IFS_FS_DEVICE_PROPERTY,NULL,0,&dev_bytes)==IFS_FS_OK&&dev_bytes==sizeof(dev));
    CHECK(meta->get_xattr(mount,special_paths[0],IFS_FS_DEVICE_PROPERTY,&observed_dev,sizeof(observed_dev),&dev_bytes)==IFS_FS_OK&&
          !memcmp(&dev,&observed_dev,sizeof(dev)));
    CHECK(meta->get_xattr(mount,special_paths[2],IFS_FS_DEVICE_PROPERTY,&observed_dev,sizeof(observed_dev),&dev_bytes)==IFS_FS_NOT_FOUND);
    CHECK(meta->set_xattr(mount,special_paths[2],IFS_FS_DEVICE_PROPERTY,&dev,sizeof(dev),0)==IFS_FS_INVALID);
    dev.major_number=256;
    CHECK(meta->set_xattr(mount,special_paths[0],IFS_FS_DEVICE_PROPERTY,&dev,sizeof(dev),0)==IFS_FS_INVALID);
    dev.major_number=3;
    for(unsigned i=0;i<64u;++i){
        snprintf(path,sizeof(path),"/nested/child/f%03u",i);
        CHECK(core->create(mount,path,IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    }
    for(unsigned i=0;i<12u;++i){
        memset(payload,(int)(i+1u),sizeof(payload));
        CHECK(core->write(mount,"/nested/child/f000",(uint64_t)i*sizeof(payload),payload,sizeof(payload))==IFS_FS_OK);
        CHECK(core->write(mount,"/nested/child/f001",(uint64_t)i*sizeof(payload),payload,sizeof(payload))==IFS_FS_OK);
    }
    IfsFsExtentV2 many[32]={{0}};uint32_t many_count=0;
    CHECK(map->map(mount,"/nested/child/f000",0,many,32,&many_count)==IFS_FS_OK && many_count>8u);
    CHECK(map->plan&&map->execute&&map->verify&&map->release_plan);
    void *plan=NULL;uint64_t moved=0;
    CHECK(core->unmount(mount)==IFS_FS_OK);
    const unsigned preflight_writes=m.writes;
    CHECK(core->mount(&ro,&mount,&info)==IFS_FS_OK);
    for(uint32_t policy=0;policy<=10;policy+=10){
        CHECK(map->plan(mount,"/nested/child/f000",policy,&plan)==IFS_FS_OK && plan);
        CHECK(map->execute(mount,plan,&moved)==IFS_FS_ACCESS && !moved);
        map->release_plan(mount,plan);plan=NULL;
    }
    CHECK(core->unmount(mount)==IFS_FS_OK && m.writes==preflight_writes);
    CHECK(core->mount(&h,&mount,&info)==IFS_FS_OK);
    CHECK(map->plan(mount,"/nested/child/f000",10,&plan)==IFS_FS_OK && plan);
    CHECK(map->verify(mount,plan)==IFS_FS_INVALID);
    CHECK(map->execute(mount,plan,&moved)==IFS_FS_OK && moved>=12u*4096u);
    CHECK(map->verify(mount,plan)==IFS_FS_OK);
    CHECK(map->map(mount,"/nested/child/f000",0,many,32,&many_count)==IFS_FS_OK && many_count==1u);
    map->release_plan(mount,plan);
    CHECK(map->execute(mount,plan,&moved)==IFS_FS_INVALID && !moved);
    CHECK(core->remove(mount,"/nested/child")!=IFS_FS_OK);
    CHECK(core->rename(mount,"/nested","/nested/child/cycle")!=IFS_FS_OK);
    CHECK(core->rename(mount,"/nested/child","/target/moved")==IFS_FS_OK);
    CHECK(core->rename(mount,"/target/moved/f000","/target/moved/f001")==IFS_FS_OK);
    CHECK(core->stat(mount,"/target/moved/f000",&entry)==IFS_FS_NOT_FOUND);
    CHECK(core->stat(mount,"/target/moved/f001",&entry)==IFS_FS_OK && entry.size_bytes==12u*4096u);
    for(unsigned i=0;i<12u;++i){
        memset(payload,(int)(i+1u),sizeof(payload));
        CHECK(core->read(mount,"/target/moved/f001",(uint64_t)i*sizeof(payload),actual,sizeof(actual))==IFS_FS_OK);
        CHECK(!memcmp(payload,actual,sizeof(actual)));
    }
    CHECK(core->truncate(mount,"/target/moved/f001",4097u)==IFS_FS_OK);
    CHECK(core->write(mount,"/target/moved/f001",8192u,"end",3u)==IFS_FS_OK);
    CHECK(core->read(mount,"/target/moved/f001",4097u,actual,4095u)==IFS_FS_OK);
    for(unsigned i=0;i<4095u;++i)CHECK(actual[i]==0);
    CHECK(core->write(mount,"/target/moved/f001",0,"new",3u)==IFS_FS_OK);
    CHECK(core->create(mount,"/target/caf\xc3\xa9",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->stat(mount,"/target/cafe\xcc\x81",&entry)==IFS_FS_OK);
    CHECK(core->create(mount,"/target/a\xcc\x80\xcc\xa3",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->stat(mount,"/target/a\xcc\xa3\xcc\x80",&entry)==IFS_FS_OK);
    CHECK(core->create(mount,"/target/a\xcc\xa3\xcc\x80",IFS_FS_ENTRY_FILE)==IFS_FS_EXISTS);
    CHECK(core->create(mount,"/target/\xe1\xbe\x82",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->stat(mount,"/target/\xce\xb1\xcc\x93\xcc\x80\xcd\x85",&entry)==IFS_FS_OK);
    CHECK(core->create(mount,"/target/\xc8\x98",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->stat(mount,"/target/S\xcc\xa6",&entry)==IFS_FS_OK);
    CHECK(core->create(mount,"/target/\xce\x86",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->stat(mount,"/target/\xce\x91\xcc\x81",&entry)==IFS_FS_OK);
    CHECK(core->create(mount,"/target/\xd3\x94",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->create(mount,"/target/\xc3\x86",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(meta->symlink&&meta->readlink);
    CHECK(meta->symlink(mount,"/target/link","../missing")==IFS_FS_OK);
    CHECK(meta->symlink(mount,"/target/link","/different")==IFS_FS_EXISTS);
    CHECK(core->stat(mount,"/target/link",&entry)==IFS_FS_OK && entry.type==IFS_FS_ENTRY_LINK && entry.size_bytes==10);
    CHECK(core->write(mount,"/target/link",0,"x",1)==IFS_FS_INVALID);
    CHECK(core->truncate(mount,"/target/link",0)==IFS_FS_INVALID);
    CHECK(meta->get(mount,"/target/link",&metadata)==IFS_FS_OK && metadata.mode==0120777u);
    CHECK(core->rename(mount,"/target/link","/target/moved/link")==IFS_FS_OK);
    char link_target[64];uint32_t link_bytes=0;
    CHECK(meta->readlink(mount,"/target/moved/link",link_target,2,&link_bytes)==IFS_FS_NO_SPACE && !link_bytes);
    CHECK(meta->readlink(mount,"/target/moved/link",link_target,sizeof(link_target),&link_bytes)==IFS_FS_OK &&
          link_bytes==10 && !strcmp(link_target,"../missing"));
    const IfsFsHandlesV2 *handles=(const void *)ifs_fs_group_v2(api,IFS_FS_GROUP_HANDLES);
    CHECK(handles&&handles->open&&handles->pread&&handles->pwrite&&handles->resize&&handles->sync);
    void *file=NULL,*cursor=NULL,*other=NULL;uint32_t transferred=0;
    CHECK(handles->open(mount,"/target/handle",IFS_FS_OPEN_READ|IFS_FS_OPEN_WRITE|IFS_FS_OPEN_CREATE|IFS_FS_OPEN_EXCLUSIVE,&file)==IFS_FS_OK && file);
    CHECK(handles->open(mount,"/target/handle",IFS_FS_OPEN_WRITE|IFS_FS_OPEN_CREATE|IFS_FS_OPEN_EXCLUSIVE,&other)==IFS_FS_EXISTS && !other);
    CHECK(handles->pwrite(mount,file,0,"handle",6,&transferred)==IFS_FS_OK && transferred==6);
    CHECK(core->rename(mount,"/target/handle","/target/moved/handle")==IFS_FS_OK);
    CHECK(handles->pread(mount,file,0,actual,sizeof(actual),&transferred)==IFS_FS_OK && transferred==6 && !memcmp(actual,"handle",6));
    CHECK(handles->pread(mount,file,100,actual,sizeof(actual),&transferred)==IFS_FS_OK && !transferred);
    /* Separate open-unlink test retains the handle used by subsequent tests. */
    void *orphan_a=NULL,*orphan_b=NULL;
    CHECK(handles->open(mount,"/target/open-unlink",IFS_FS_OPEN_CREATE|IFS_FS_OPEN_READ|IFS_FS_OPEN_WRITE,&orphan_a)==IFS_FS_OK);
    CHECK(handles->pwrite(mount,orphan_a,0,"orphan",6,&transferred)==IFS_FS_OK&&transferred==6);
    CHECK(handles->open(mount,"/target/open-unlink",IFS_FS_OPEN_READ,&orphan_b)==IFS_FS_OK);
    CHECK(core->remove(mount,"/target/open-unlink")==IFS_FS_OK);
    CHECK(core->stat(mount,"/target/open-unlink",&entry)==IFS_FS_NOT_FOUND);
    CHECK(handles->pwrite(mount,orphan_a,0,"retain",6,&transferred)==IFS_FS_OK&&transferred==6);
    CHECK(handles->close(mount,orphan_a)==IFS_FS_OK);
    CHECK(handles->pread(mount,orphan_b,0,actual,sizeof(actual),&transferred)==IFS_FS_OK&&transferred==6&&!memcmp(actual,"retain",6));
    CHECK(handles->close(mount,orphan_b)==IFS_FS_OK);
    CHECK(handles->open(mount,"/target/replace-open",IFS_FS_OPEN_CREATE|IFS_FS_OPEN_READ|IFS_FS_OPEN_WRITE,&orphan_a)==IFS_FS_OK);
    CHECK(handles->pwrite(mount,orphan_a,0,"old",3,&transferred)==IFS_FS_OK&&transferred==3);
    CHECK(core->create(mount,"/target/replacement",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->write(mount,"/target/replacement",0,"new",3)==IFS_FS_OK);
    CHECK(core->rename(mount,"/target/replacement","/target/replace-open")==IFS_FS_OK);
    CHECK(core->read(mount,"/target/replace-open",0,actual,3)==IFS_FS_OK&&!memcmp(actual,"new",3));
    CHECK(handles->pread(mount,orphan_a,0,actual,sizeof(actual),&transferred)==IFS_FS_OK&&transferred==3&&!memcmp(actual,"old",3));
    CHECK(handles->close(mount,orphan_a)==IFS_FS_OK);
    CHECK(core->remove(mount,"/target/replace-open")==IFS_FS_OK);
    CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
    CHECK(handles->resize(mount,file,3)==IFS_FS_OK);
    CHECK(handles->sync(mount,file,0)==IFS_FS_OK);
    CHECK(core->unmount(mount)==IFS_FS_BUSY);
    CHECK(handles->close(mount,file)==IFS_FS_OK);
    CHECK(handles->pread(mount,file,0,actual,sizeof(actual),&transferred)==IFS_FS_INVALID && !transferred);
    CHECK(meta->symlink(mount,"/target/handlelink","moved/handle")==IFS_FS_OK);
    CHECK(meta->symlink(mount,"/target/dirlink","/target/moved")==IFS_FS_OK);
    CHECK(handles->open(mount,"/target/handlelink",IFS_FS_OPEN_READ,&file)==IFS_FS_OK);
    CHECK(handles->pread(mount,file,0,actual,sizeof(actual),&transferred)==IFS_FS_OK && transferred==3 && !memcmp(actual,"han",3));
    CHECK(handles->close(mount,file)==IFS_FS_OK);
    CHECK(handles->open(mount,"/target/dirlink/handle",IFS_FS_OPEN_READ,&file)==IFS_FS_OK);
    CHECK(handles->close(mount,file)==IFS_FS_OK);
    CHECK(handles->open(mount,"/target/dirlink/handle",IFS_FS_OPEN_READ|IFS_FS_OPEN_NOFOLLOW,&file)==IFS_FS_INVALID && !file);
    CHECK(handles->open(mount,"/target/handlelink",IFS_FS_OPEN_READ|IFS_FS_OPEN_NOFOLLOW,&file)==IFS_FS_INVALID && !file);
    CHECK(handles->open(mount,"/target/handlelink",IFS_FS_OPEN_WRITE|IFS_FS_OPEN_CREATE|IFS_FS_OPEN_EXCLUSIVE,&file)==IFS_FS_EXISTS && !file);
    CHECK(handles->open_dir(mount,"/target/dirlink",&cursor)==IFS_FS_OK);
    CHECK(handles->close_dir(mount,cursor)==IFS_FS_OK);
    CHECK(meta->symlink(mount,"/target/create-link","moved/../created-by-link")==IFS_FS_OK);
    CHECK(handles->open(mount,"/target/create-link",IFS_FS_OPEN_WRITE|IFS_FS_OPEN_CREATE|IFS_FS_OPEN_EXCLUSIVE,&file)==IFS_FS_EXISTS && !file);
    CHECK(handles->open(mount,"/target/create-link",IFS_FS_OPEN_WRITE|IFS_FS_OPEN_CREATE,&file)==IFS_FS_OK);
    CHECK(handles->close(mount,file)==IFS_FS_OK);
    CHECK(core->stat(mount,"/target/created-by-link",&entry)==IFS_FS_OK && entry.type==IFS_FS_ENTRY_FILE);
    CHECK(meta->symlink(mount,"/target/loop","loop")==IFS_FS_OK);
    CHECK(handles->open(mount,"/target/loop",IFS_FS_OPEN_READ,&file)==IFS_FS_INVALID && !file);
    CHECK(handles->open(mount,"/target/absent/child",IFS_FS_OPEN_WRITE|IFS_FS_OPEN_CREATE,&file)==IFS_FS_NOT_FOUND && !file);
    CHECK(core->remove(mount,"/target/loop")==IFS_FS_OK);
    CHECK(core->remove(mount,"/target/create-link")==IFS_FS_OK);
    CHECK(core->remove(mount,"/target/created-by-link")==IFS_FS_OK);
    CHECK(core->remove(mount,"/target/dirlink")==IFS_FS_OK);
    CHECK(core->remove(mount,"/target/handlelink")==IFS_FS_OK);
    CHECK(meta->get_xattr&&meta->set_xattr);
    const char attr[]="user.native";
    const char binary_attr[]={0,1,0,3,4};
    uint32_t attr_bytes=0;
    CHECK(meta->set_xattr(mount,"/target/moved/handle",attr,binary_attr,sizeof(binary_attr),1)==IFS_FS_OK);
    CHECK(meta->set_xattr(mount,"/target/moved/handle",attr,binary_attr,sizeof(binary_attr),1)==IFS_FS_EXISTS);
    CHECK(meta->get_xattr(mount,"/target/moved/handle",attr,NULL,0,&attr_bytes)==IFS_FS_OK && attr_bytes==sizeof(binary_attr));
    CHECK(meta->get_xattr(mount,"/target/moved/handle",attr,actual,2,&attr_bytes)==IFS_FS_NO_SPACE && !attr_bytes);
    CHECK(meta->get_xattr(mount,"/target/moved/handle",attr,actual,sizeof(actual),&attr_bytes)==IFS_FS_OK && attr_bytes==sizeof(binary_attr) && !memcmp(actual,binary_attr,attr_bytes));
    CHECK(meta->set_xattr(mount,"/target/moved/handle",attr,"replacement",11,2)==IFS_FS_OK);
    uint8_t bigattr[12345],bigactual[12345];
    for(unsigned a=0;a<sizeof(bigattr);++a)bigattr[a]=(uint8_t)(a*37u+(a>>8));
    CHECK(meta->set_xattr(mount,"/target/moved/handle","user.fork",bigattr,sizeof(bigattr),1)==IFS_FS_OK);
    CHECK(meta->get_xattr(mount,"/target/moved/handle","user.fork",NULL,0,&attr_bytes)==IFS_FS_OK && attr_bytes==sizeof(bigattr));
    CHECK(meta->get_xattr(mount,"/target/moved/handle","user.fork",bigactual,sizeof(bigactual),&attr_bytes)==IFS_FS_OK &&
          attr_bytes==sizeof(bigattr) && !memcmp(bigattr,bigactual,sizeof(bigattr)));
    CHECK(meta->set_xattr(mount,"/target/moved/handle","user.convert",bigattr,sizeof(bigattr),0)==IFS_FS_OK);
    CHECK(meta->set_xattr(mount,"/target/moved/handle","user.convert","inline",6,2)==IFS_FS_OK);
    CHECK(meta->get_xattr(mount,"/target/moved/handle","user.convert",actual,sizeof(actual),&attr_bytes)==IFS_FS_OK &&
          attr_bytes==6 && !memcmp(actual,"inline",6));
    CHECK(meta->set_xattr(mount,"/target/moved/handle","user.convert",bigattr,sizeof(bigattr),2)==IFS_FS_OK);
    CHECK(meta->set_xattr(mount,"/target/moved/handle","user.convert",NULL,0,0)==IFS_FS_OK);
    CHECK(meta->get_xattr(mount,"/target/moved/handle","user.convert",NULL,0,&attr_bytes)==IFS_FS_NOT_FOUND);
    CHECK(meta->set_xattr(mount,"/target/moved/handle","user.empty","",0,1)==IFS_FS_OK);
    CHECK(meta->get_xattr(mount,"/target/moved/handle","user.empty",actual,sizeof(actual),&attr_bytes)==IFS_FS_OK && !attr_bytes);
    CHECK(meta->set_xattr(mount,"/target/moved/handle","user.empty",NULL,0,0)==IFS_FS_OK);
    CHECK(meta->get_xattr(mount,"/target/moved/handle","user.empty",actual,sizeof(actual),&attr_bytes)==IFS_FS_NOT_FOUND);
    CHECK(meta->set_xattr(mount,"/","user.root","root",4,0)==IFS_FS_OK);
    memset(payload,0x6a,3802);
    for(unsigned a=0;a<7;++a){
        snprintf(path,sizeof(path),"user.large%u",a);
        CHECK(meta->set_xattr(mount,"/target/moved/handle",path,payload,3802,0)==IFS_FS_OK);
    }
    CHECK(core->create(mount,"/target/deleteattr",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(meta->set_xattr(mount,"/target/deleteattr",attr,bigattr,sizeof(bigattr),0)==IFS_FS_OK);
    CHECK(core->remove(mount,"/target/deleteattr")==IFS_FS_OK);
    uint8_t finder[32]={0};memcpy(finder,"TEXTttxt",8);
    CHECK(meta->set_xattr(mount,"/target/moved/handle","com.apple.FinderInfo",finder,32,0)==IFS_FS_OK);
    CHECK(meta->get_xattr(mount,"/target/moved/handle","com.apple.FinderInfo",actual,sizeof(actual),&attr_bytes)==IFS_FS_OK && attr_bytes==32 && !memcmp(actual,finder,32));
    CHECK(handles->open_dir(mount,"/target/moved",&cursor)==IFS_FS_OK);
    CHECK(handles->next_dir(mount,cursor,&entry)==IFS_FS_OK);
    CHECK(core->create(mount,"/target/Case",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(handles->next_dir(mount,cursor,&entry)==IFS_FS_BUSY);
    CHECK(handles->close_dir(mount,cursor)==IFS_FS_OK);
    CHECK(map->plan(mount,"/",0,&plan)==IFS_FS_OK);
    CHECK(core->create(mount,"/stale-plan",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(map->execute(mount,plan,&moved)==IFS_FS_BUSY && !moved);
    map->release_plan(mount,plan);
    CHECK(map->plan(mount,"/",0,&plan)==IFS_FS_OK);
    CHECK(map->execute(mount,plan,&moved)==IFS_FS_OK);
    CHECK(map->verify(mount,plan)==IFS_FS_OK);
    map->release_plan(mount,plan);
    CHECK(core->create(mount,"/target/case",IFS_FS_ENTRY_FILE)==(variant==5u?IFS_FS_OK:IFS_FS_EXISTS));
    CHECK(meta->hardlink);
    CHECK(core->create(mount,"/shared",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->write(mount,"/shared",0,"shared",6)==IFS_FS_OK);
    CHECK(meta->set_xattr(mount,"/shared","user.shared","same",4,0)==IFS_FS_OK);
    CHECK(handles->open(mount,"/shared",IFS_FS_OPEN_READ|IFS_FS_OPEN_WRITE,&file)==IFS_FS_OK);
    CHECK(meta->hardlink(mount,"/shared","/target/alias")==IFS_FS_OK);
    CHECK(handles->pread(mount,file,0,actual,6,&transferred)==IFS_FS_OK && transferred==6 && !memcmp(actual,"shared",6));
    CHECK(handles->close(mount,file)==IFS_FS_OK);
    CHECK(meta->hardlink(mount,"/target/alias","/alias2")==IFS_FS_OK);
    CHECK(meta->hardlink(mount,"/shared","/alias2")==IFS_FS_EXISTS);
    CHECK(core->write(mount,"/alias2",0,"SHARED",6)==IFS_FS_OK);
    CHECK(core->read(mount,"/shared",0,actual,6)==IFS_FS_OK && !memcmp(actual,"SHARED",6));
    CHECK(meta->get_xattr(mount,"/alias2","user.shared",actual,sizeof(actual),&attr_bytes)==IFS_FS_OK && attr_bytes==4 && !memcmp(actual,"same",4));
    CHECK(core->rename(mount,"/shared","/alias2")==IFS_FS_OK);
    CHECK(core->remove(mount,"/shared")==IFS_FS_OK);
    CHECK(core->remove(mount,"/alias2")==IFS_FS_OK);
    CHECK(core->read(mount,"/target/alias",0,actual,6)==IFS_FS_OK && !memcmp(actual,"SHARED",6));
    CHECK(meta->get_acl&&meta->set_acl);
    uint8_t acl[68]={0x01,0x2c,0xc1,0x6d};
    acl[39]=1;acl[43]=2;acl[44]=0xab;acl[63]=1;acl[67]=2;
    CHECK(meta->set_acl(mount,"/target/alias",acl,sizeof(acl)-1)==IFS_FS_INVALID);
    CHECK(meta->set_acl(mount,"/target/alias",acl,sizeof(acl))==IFS_FS_OK);
    CHECK(meta->get_acl(mount,"/target/alias",NULL,0,&attr_bytes)==IFS_FS_OK && attr_bytes==sizeof(acl));
    CHECK(meta->get_acl(mount,"/target/alias",actual,4,&attr_bytes)==IFS_FS_NO_SPACE && !attr_bytes);
    CHECK(meta->get_acl(mount,"/target/alias",actual,sizeof(actual),&attr_bytes)==IFS_FS_OK && attr_bytes==sizeof(acl) && !memcmp(actual,acl,sizeof(acl)));
    CHECK(meta->set_acl(mount,"/target/alias",NULL,0)==IFS_FS_OK);
    CHECK(meta->get_acl(mount,"/target/alias",NULL,0,&attr_bytes)==IFS_FS_NOT_FOUND);
    CHECK(meta->set_acl(mount,"/target/alias",acl,sizeof(acl))==IFS_FS_OK);
    CHECK(vol->check(mount,0,&errors)==IFS_FS_OK && !errors);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&ro,&mount,&info)==IFS_FS_OK);
    CHECK(core->read(mount,"/target/moved/f001",0,actual,3)==IFS_FS_OK && !memcmp(actual,"new",3));
    CHECK(core->read(mount,"/target/moved/f001",8192u,actual,3)==IFS_FS_OK && !memcmp(actual,"end",3));
    CHECK(core->stat(mount,"/target/moved/f063",&entry)==IFS_FS_OK);
    for(unsigned i=0;i<4;++i)
        CHECK(core->stat(mount,special_paths[i],&entry)==IFS_FS_OK&&entry.type==special_types[i]&&!entry.size_bytes);
    CHECK(meta->get_xattr(mount,special_paths[0],IFS_FS_DEVICE_PROPERTY,&observed_dev,sizeof(observed_dev),&dev_bytes)==IFS_FS_OK&&
          !memcmp(&dev,&observed_dev,sizeof(dev)));
    CHECK(meta->readlink(mount,"/target/moved/link",link_target,sizeof(link_target),&link_bytes)==IFS_FS_OK &&
          link_bytes==10 && !strcmp(link_target,"../missing"));
    CHECK(meta->symlink(mount,"/denied","/target")==IFS_FS_ACCESS);
    CHECK(core->read(mount,"/target/alias",0,actual,6)==IFS_FS_OK && !memcmp(actual,"SHARED",6));
    CHECK(meta->hardlink(mount,"/target/alias","/denied-alias")==IFS_FS_ACCESS);
    CHECK(meta->get_acl(mount,"/target/alias",actual,sizeof(actual),&attr_bytes)==IFS_FS_OK && attr_bytes==sizeof(acl) && !memcmp(actual,acl,sizeof(acl)));
    CHECK(meta->set_acl(mount,"/target/alias",NULL,0)==IFS_FS_ACCESS);
    CHECK(handles->open(mount,"/target/moved/handle",IFS_FS_OPEN_WRITE,&file)==IFS_FS_ACCESS && !file);
    CHECK(handles->open(mount,"/target/moved/handle",IFS_FS_OPEN_READ,&file)==IFS_FS_OK);
    CHECK(handles->pread(mount,file,0,actual,sizeof(actual),&transferred)==IFS_FS_OK && transferred==3 && !memcmp(actual,"han",3));
    CHECK(handles->pwrite(mount,file,0,"x",1,&transferred)==IFS_FS_ACCESS && !transferred);
    CHECK(handles->close(mount,file)==IFS_FS_OK);
    CHECK(meta->get_xattr(mount,"/target/moved/handle",attr,actual,sizeof(actual),&attr_bytes)==IFS_FS_OK &&
          attr_bytes==11 && !memcmp(actual,"replacement",11));
    CHECK(meta->get_xattr(mount,"/","user.root",actual,sizeof(actual),&attr_bytes)==IFS_FS_OK && attr_bytes==4 && !memcmp(actual,"root",4));
    CHECK(meta->get_xattr(mount,"/target/moved/handle","user.large6",actual,sizeof(actual),&attr_bytes)==IFS_FS_OK && attr_bytes==3802);
    for(unsigned a=0;a<3802;++a)CHECK(actual[a]==0x6a);
    CHECK(meta->get_xattr(mount,"/target/moved/handle","user.fork",bigactual,sizeof(bigactual),&attr_bytes)==IFS_FS_OK &&
          attr_bytes==sizeof(bigattr) && !memcmp(bigattr,bigactual,sizeof(bigattr)));
    CHECK(meta->set_xattr(mount,"/target/moved/handle",attr,"denied",6,0)==IFS_FS_ACCESS);
    CHECK(vol->check(mount,0,&errors)==IFS_FS_OK && !errors);
    CHECK(vol->scrub(mount,0,&errors)==IFS_FS_OK && !errors);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    unsigned char primary[512],alternate[512];
    CHECK(pread(m.fd,primary,sizeof(primary),1024)==(ssize_t)sizeof(primary));
    CHECK(pread(m.fd,alternate,sizeof(alternate),(off_t)(m.bytes-1024u))==(ssize_t)sizeof(alternate));
    CHECK(!memcmp(primary,alternate,sizeof(primary)));
    puts("HFS+/HFSX native format, allocation, catalogue and alternate header PASS");
    /* Build a disposable native journal fixture using real catalogue
     * records and extents, then exercise durable journal publication. */
    char journal_path[]="/tmp/hfsplus-journal-XXXXXX";
    Media j={.sector=m.sector,.bytes=m.bytes};
    j.fd=mkstemp(journal_path);CHECK(j.fd>=0);unlink(journal_path);
    CHECK(ftruncate(j.fd,(off_t)j.bytes)==0);
    IfsFsHostRuntimeV2 jhost=h,jro=ro;jhost.context=&j;jro.context=&j;
    IfsHfsPlusFormatOptionsV2 journal_options={.structure_bytes=sizeof(journal_options),
        .flags=IFS_HFSPLUS_FORMAT_JOURNALLED,.journal_bytes=1};
    jhost.options_format_id="hfsplus";jhost.options_data=&journal_options;
    jhost.options_bytes=sizeof(journal_options);
    CHECK(vol->format(&jhost,variant,"JournalHFS",0)==IFS_FS_INVALID&&!j.writes);
    journal_options.journal_bytes=1024u*1024u;
    CHECK(vol->format(&jhost,variant,"NativeJournal",0)==IFS_FS_OK);
    CHECK(core->mount(&jhost,&mount,&info)==IFS_FS_OK);
    CHECK(core->stat(mount,"/.journal",&entry)==IFS_FS_NOT_FOUND);
    CHECK(core->stat(mount,"/.journal_info_block",&entry)==IFS_FS_NOT_FOUND);
    CHECK(core->create(mount,"/direct",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->write(mount,"/direct",0,"native journal",14)==IFS_FS_OK);
    CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&jro,&mount,&info)==IFS_FS_OK);
    CHECK(core->read(mount,"/direct",0,actual,14)==IFS_FS_OK&&!memcmp(actual,"native journal",14));
    CHECK(core->unmount(mount)==IFS_FS_OK);
    jhost.options_format_id=NULL;jhost.options_data=NULL;jhost.options_bytes=0;
    CHECK(vol->format(&jhost,variant,"JournalHFS",0)==IFS_FS_OK);
    CHECK(core->mount(&jhost,&mount,&info)==IFS_FS_OK);
    CHECK(core->create(mount,"/.journal_info_block",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->truncate(mount,"/.journal_info_block",4096u)==IFS_FS_OK);
    CHECK(core->create(mount,"/.journal",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->truncate(mount,"/.journal",256u*1024u)==IFS_FS_OK);
    IfsFsExtentV2 je[2]={{0}};uint32_t jc=0;
    CHECK(map->map(mount,"/.journal_info_block",0,je,2,&jc)==IFS_FS_OK&&jc==1&&je[0].length==4096u);
    uint64_t jib_at=je[0].physical_offset;
    CHECK(map->map(mount,"/.journal",0,je,2,&jc)==IFS_FS_OK&&jc==1&&je[0].length==256u*1024u);
    j.journal_at=je[0].physical_offset;j.journal_length=je[0].length;
    CHECK(core->unmount(mount)==IFS_FS_OK);
    uint8_t jheader[4096]={0},jib[4096]={0},vh[512];
    CHECK(j.sector<=sizeof(jheader));
    test_put32(jib,1u);test_put64(jib+36,j.journal_at);test_put64(jib+44,j.journal_length);
    CHECK(pwrite(j.fd,jib,sizeof(jib),(off_t)jib_at)==(ssize_t)sizeof(jib));
    test_put32(jheader,0x4a4e4c78u);test_put32(jheader+4,0x12345678u);
    test_put64(jheader+8,j.sector);test_put64(jheader+16,j.sector);
    test_put64(jheader+24,j.journal_length);test_put32(jheader+32,4096u);
    test_put32(jheader+40,j.sector);test_put32(jheader+44,10u);
    uint32_t jck=0;for(unsigned i=0;i<44;++i)jck=(jck<<8)^(jck+jheader[i]);
    test_put32(jheader+36,~jck);
    CHECK(pwrite(j.fd,jheader,j.sector,(off_t)j.journal_at)==(ssize_t)j.sector);
    CHECK(pread(j.fd,vh,sizeof(vh),1024)==(ssize_t)sizeof(vh));
    test_put32(vh+4,0x2100u);test_put32(vh+8,0x4846534au);test_put32(vh+12,(uint32_t)(jib_at/4096u));
    CHECK(pwrite(j.fd,vh,sizeof(vh),1024)==(ssize_t)sizeof(vh));
    CHECK(pwrite(j.fd,vh,sizeof(vh),(off_t)(j.bytes-1024u))==(ssize_t)sizeof(vh));
    CHECK(fsync(j.fd)==0);
    CHECK(core->mount(&jhost,&mount,&info)==IFS_FS_OK);
    CHECK(core->stat(mount,"/.journal",&entry)==IFS_FS_NOT_FOUND);
    CHECK(core->remove(mount,"/.journal")==IFS_FS_ACCESS);
    CHECK(core->rename(mount,"/.journal","/other")==IFS_FS_ACCESS);
    CHECK(core->write(mount,"/.journal_info_block",0,"x",1)==IFS_FS_ACCESS);
    CHECK(core->create(mount,"/journalled",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->write(mount,"/journalled",0,"durable",7)==IFS_FS_OK);
    CHECK(core->rename(mount,"/journalled","/committed")==IFS_FS_OK);
    CHECK(core->read(mount,"/committed",0,actual,7)==IFS_FS_OK&&!memcmp(actual,"durable",7));
    CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
    CHECK(!j.journal_published);
    CHECK(pread(j.fd,jheader,j.sector,(off_t)j.journal_at)==(ssize_t)j.sector);
    CHECK(test_get64(jheader+8)==test_get64(jheader+16));
    /* Inject failure after journal publication, before any home-sector
     * write. The read-only native replay must recover the transaction. */
    j.fail_home=1;
    CHECK(core->create(mount,"/crash",IFS_FS_ENTRY_FILE)==IFS_FS_IO_ERROR);
    CHECK(j.journal_published);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    j.fail_home=0;
    CHECK(core->mount(&jro,&mount,&info)==IFS_FS_OK);
    CHECK(core->stat(mount,"/crash",&entry)==IFS_FS_OK);
    CHECK(core->read(mount,"/committed",0,actual,7)==IFS_FS_OK&&!memcmp(actual,"durable",7));
    CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(j.journal_published);
    j.fail_home=1;
    CHECK(core->mount(&jhost,&mount,&info)==IFS_FS_IO_ERROR);
    CHECK(j.journal_published);
    j.fail_home=0;
    CHECK(core->mount(&jhost,&mount,&info)==IFS_FS_OK);
    CHECK(!j.journal_published);
    repaired=0;
    CHECK(map->recover&&map->recover(mount,0,&repaired)==IFS_FS_OK&&repaired==1);
    CHECK(map->recover(mount,0,&repaired)==IFS_FS_OK&&!repaired);
    CHECK(map->recover(mount,1,&repaired)==IFS_FS_INVALID&&!repaired);
    CHECK(core->stat(mount,"/crash",&entry)==IFS_FS_OK);
    CHECK(core->read(mount,"/committed",0,actual,7)==IFS_FS_OK&&!memcmp(actual,"durable",7));
    CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
    CHECK(core->write(mount,"/crash",0,"restored",8)==IFS_FS_OK);
    CHECK(core->rename(mount,"/crash","/.journal")==IFS_FS_ACCESS);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&jro,&mount,&info)==IFS_FS_OK);
    CHECK(core->read(mount,"/crash",0,actual,8)==IFS_FS_OK&&!memcmp(actual,"restored",8));
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&jhost,&mount,&info)==IFS_FS_OK);
    /* Failure before any home sector is written: shrink is visible via
     * the journal overlay and must be physically replayable. */
    j.fail_home=1;
    CHECK(vol->resize(mount,j.bytes/2,0)==IFS_FS_IO_ERROR&&j.journal_published);
    CHECK(core->unmount(mount)==IFS_FS_OK);j.fail_home=0;
    CHECK(core->mount(&jro,&mount,&info)==IFS_FS_OK&&info.total_bytes==j.bytes/2);
    CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
    CHECK(core->read(mount,"/crash",0,actual,8)==IFS_FS_OK&&!memcmp(actual,"restored",8));
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&jhost,&mount,&info)==IFS_FS_OK&&info.total_bytes==j.bytes/2&&!j.journal_published);
    /* Interrupted growth references the new alternate beyond the old
     * geometry. Replay must validate the committed larger header. */
    j.fail_home=1;
    CHECK(vol->resize(mount,j.bytes,0)==IFS_FS_IO_ERROR&&j.journal_published);
    CHECK(core->unmount(mount)==IFS_FS_OK);j.fail_home=0;
    CHECK(core->mount(&jro,&mount,&info)==IFS_FS_OK&&info.total_bytes==j.bytes);
    CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&jhost,&mount,&info)==IFS_FS_OK&&info.total_bytes==j.bytes&&!j.journal_published);
    /* Failure after all home writes but before retiring the journal:
     * the old alternate lies outside both now-visible geometries. */
    j.fail_retire=1;
    CHECK(vol->resize(mount,j.bytes/2,0)==IFS_FS_IO_ERROR&&j.journal_published);
    CHECK(core->unmount(mount)==IFS_FS_OK);j.fail_retire=0;
    CHECK(core->mount(&jro,&mount,&info)==IFS_FS_OK&&info.total_bytes==j.bytes/2);
    CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&jhost,&mount,&info)==IFS_FS_OK&&info.total_bytes==j.bytes/2&&!j.journal_published);
    CHECK(vol->resize(mount,j.bytes,0)==IFS_FS_OK);
    CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
    CHECK(core->read(mount,"/crash",0,actual,8)==IFS_FS_OK&&!memcmp(actual,"restored",8));
    CHECK(core->unmount(mount)==IFS_FS_OK);
    close(j.fd);
    /* Construct a real inline-compressed record independently: write an
     * ordinary attribute, then change its disk key and BSD compressed bit.
     * The public xattr setter must not permit manufacturing decmpfs. */
    char compression_path[]="/tmp/hfsplus-compression-XXXXXX";
    Media cm={.sector=m.sector,.bytes=m.bytes};
    cm.fd=mkstemp(compression_path);CHECK(cm.fd>=0);unlink(compression_path);
    CHECK(ftruncate(cm.fd,(off_t)cm.bytes)==0);
    IfsFsHostRuntimeV2 ch=h,cr=ro;ch.context=&cm;cr.context=&cm;
    CHECK(vol->format(&ch,variant,"Compression",0)==IFS_FS_OK);
    CHECK(core->mount(&ch,&mount,&info)==IFS_FS_OK);
    CHECK(core->create(mount,"/packed",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->create(mount,"/forked",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->create(mount,"/lzvned",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->create(mount,"/stored",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->create(mount,"/lzfork",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->create(mount,"/rawfrk",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->create(mount,"/fseone",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->create(mount,"/fsetwo",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->create(mount,"/ordinary",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(core->write(mount,"/ordinary",0,"safe",4)==IFS_FS_OK);
    const uint8_t compressed[]={0x66,0x70,0x6d,0x63,3,0,0,0,0xf0,0x0a,0,0,0,0,0,0,
        120,156,243,75,44,201,44,75,85,72,206,207,45,40,74,45,46,78,77,81,240,112,11,86,8,200,41,45,214,83,240,27,149,27,149,27,149,27,149,27,149,27,149,27,149,27,149,27,149,27,149,27,226,114,0,169,166,213,10};
    CHECK(meta->set_xattr(mount,"/packed","com.apple.decmpft",compressed,sizeof(compressed),0)==IFS_FS_OK);
    const uint8_t fork_attr[]={0x66,0x70,0x6d,0x63,4,0,0,0,0xf0,0x0a,1,0,0,0,0,0};
    const uint8_t dynamic_chunk[]={120,156,237,195,1,13,0,0,8,3,160,108,215,247,207,100,16,97,35,179,141,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,239,31,223,29,131,223};
    uint8_t resource_fork[3400]={0};
    const uint32_t rsrc_len=20u+sizeof(dynamic_chunk)+2801u,rsrc_end=260u+rsrc_len;
    test_put32(resource_fork,256);test_put32(resource_fork+4,rsrc_end);
    test_put32(resource_fork+8,rsrc_end-256u);test_put32(resource_fork+12,50);
    test_put32(resource_fork+256,rsrc_len);
    resource_fork[260]=2;resource_fork[264]=20;resource_fork[268]=sizeof(dynamic_chunk);
    resource_fork[272]=20u+sizeof(dynamic_chunk);
    resource_fork[276]=0xf1;resource_fork[277]=0x0a;
    memcpy(resource_fork+280,dynamic_chunk,sizeof(dynamic_chunk));
    resource_fork[280+sizeof(dynamic_chunk)]=0xff;
    for(unsigned k=0;k<100;++k)memcpy(resource_fork+281+sizeof(dynamic_chunk)+28*k,"Native compressed HFS Plus. ",28);
    /* A classic cmpf resource-map footer matching the native resource type. */
    resource_fork[rsrc_end+25]=0x1c;resource_fork[rsrc_end+27]=0x32;
    memcpy(resource_fork+rsrc_end+30,"cmpf",4);
    resource_fork[rsrc_end+37]=0x0a;resource_fork[rsrc_end+39]=1;
    resource_fork[rsrc_end+40]=0xff;resource_fork[rsrc_end+41]=0xff;
    CHECK(streams->write(mount,"/forked","com.apple.ResourceFork",0,resource_fork,rsrc_end+50,&stream_bytes)==IFS_FS_OK&&stream_bytes==rsrc_end+50);
    CHECK(meta->set_xattr(mount,"/forked","com.apple.decmpft",fork_attr,sizeof(fork_attr),0)==IFS_FS_OK);
    /* Native LZVN literal + small-distance match + previous-distance
     * match + EOS: 12 bytes of ABCD repeated, not a stored sentinel. */
    const uint8_t lzvn[]={0xe4,'A','B','C','D',0,4,0xf5,6,0,0,0,0,0,0,0};
    uint8_t apple_attr[16+sizeof(lzvn)]={0x66,0x70,0x6d,0x63,7,0,0,0,12,0,0,0,0,0,0,0};
    memcpy(apple_attr+16,lzvn,sizeof(lzvn));
    CHECK(meta->set_xattr(mount,"/lzvned","com.apple.decmpft",apple_attr,sizeof(apple_attr),0)==IFS_FS_OK);
    apple_attr[4]=9;apple_attr[8]=5;memcpy(apple_attr+16,"\xcc""plain",6);
    CHECK(meta->set_xattr(mount,"/stored","com.apple.decmpft",apple_attr,22,0)==IFS_FS_OK);
    apple_attr[4]=8;apple_attr[8]=12;
    uint8_t apple_fork[8+sizeof(lzvn)]={8,0,0,0,8+sizeof(lzvn),0,0,0};
    memcpy(apple_fork+8,lzvn,sizeof(lzvn));
    CHECK(streams->write(mount,"/lzfork",resource,0,apple_fork,sizeof(apple_fork),&stream_bytes)==IFS_FS_OK);
    CHECK(meta->set_xattr(mount,"/lzfork","com.apple.decmpft",apple_attr,16,0)==IFS_FS_OK);
    apple_attr[4]=10;apple_attr[8]=5;apple_fork[4]=14;
    memcpy(apple_fork+8,"\xcc""plain",6);
    CHECK(streams->write(mount,"/rawfrk",resource,0,apple_fork,14,&stream_bytes)==IFS_FS_OK);
    CHECK(meta->set_xattr(mount,"/rawfrk","com.apple.decmpft",apple_attr,16,0)==IFS_FS_OK);
    const uint8_t fse_v1[]={102,112,109,99,11,0,0,0,8,0,0,0,0,0,0,0,98,118,120,49,8,0,0,0,10,0,0,0,4,0,0,0,2,0,0,0,1,0,0,0,9,0,0,0,252,255,255,255,0,0,0,2,0,0,0,2,250,255,255,255,0,0,0,0,128,0,0,0,64,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,128,0,128,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,98,118,120,36};
    const uint8_t fse_v2[]={102,112,109,99,11,0,0,0,8,0,0,0,0,0,0,0,98,118,120,50,8,0,0,0,4,0,16,0,0,2,0,48,0,0,8,0,128,9,0,16,131,0,0,0,0,0,0,8,60,10,0,0,0,0,0,60,10,0,0,0,0,143,198,163,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,60,122,143,30,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,98,118,120,36};
    CHECK(meta->set_xattr(mount,"/fseone","com.apple.decmpft",fse_v1,sizeof(fse_v1),0)==IFS_FS_OK);
    CHECK(meta->set_xattr(mount,"/fsetwo","com.apple.decmpft",fse_v2,sizeof(fse_v2),0)==IFS_FS_OK);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(pread(cm.fd,vh,512,1024)==512);
    uint64_t attr_at=((uint64_t)vh[368]<<24|(uint64_t)vh[369]<<16|(uint64_t)vh[370]<<8|vh[371])*4096u;
    uint64_t cat_at=((uint64_t)vh[288]<<24|(uint64_t)vh[289]<<16|(uint64_t)vh[290]<<8|vh[291])*4096u;
    uint8_t cn[8192];CHECK(pread(cm.fd,cn,sizeof(cn),(off_t)attr_at)==sizeof(cn));
    uint32_t leaf=(uint32_t)cn[24]<<24|(uint32_t)cn[25]<<16|(uint32_t)cn[26]<<8|cn[27];
    CHECK(leaf==1u);
    CHECK(pread(cm.fd,cn,sizeof(cn),(off_t)(attr_at+8192u))==sizeof(cn));
    uint32_t acount=(uint32_t)cn[10]<<8|cn[11];
    CHECK(acount==8u);
    for(uint32_t i=0;i<acount;++i){
        uint32_t start=(uint32_t)cn[8192-2*(i+1)]<<8|cn[8193-2*(i+1)];
        CHECK(cn[start+14+2*16+1]=='t');
        cn[start+14+2*16+1]='s';
    }
    CHECK(pwrite(cm.fd,cn,sizeof(cn),(off_t)(attr_at+8192u))==sizeof(cn));
    CHECK(pread(cm.fd,cn,sizeof(cn),(off_t)cat_at)==sizeof(cn));
    leaf=(uint32_t)cn[24]<<24|(uint32_t)cn[25]<<16|(uint32_t)cn[26]<<8|cn[27];
    CHECK(leaf==1u);
    CHECK(pread(cm.fd,cn,sizeof(cn),(off_t)(cat_at+8192u))==sizeof(cn));
    uint32_t records=(uint32_t)cn[10]<<8|cn[11],found=0;
    for(uint32_t i=0;i<records;++i){
        uint32_t at=(uint32_t)cn[8192-2*(i+1)]<<8|cn[8193-2*(i+1)];
        if(cn[at+6]||cn[at+7]!=6u)continue;
        static const char *const packed_names[]={"packed","forked","lzvned","stored","lzfork","rawfrk","fseone","fsetwo"};
        for(unsigned j=0;j<8;++j){
            unsigned equal=1;
            for(unsigned k=0;k<6;++k)
                if(cn[at+8+2*k]||cn[at+9+2*k]!=(uint8_t)packed_names[j][k])equal=0;
            if(equal){uint32_t key=2u+((uint32_t)cn[at]<<8|cn[at+1]);cn[at+key+41]|=0x20u;++found;break;}
        }
    }
    CHECK(found==8u);
    CHECK(pwrite(cm.fd,cn,sizeof(cn),(off_t)(cat_at+8192u))==sizeof(cn));
    CHECK(fsync(cm.fd)==0);
    CHECK(core->mount(&cr,&mount,&info)==IFS_FS_OK);
    CHECK(core->stat(mount,"/packed",&entry)==IFS_FS_OK&&entry.size_bytes==2800u);
    CHECK(core->stat(mount,"/lzvned",&entry)==IFS_FS_OK&&entry.size_bytes==12u);
    CHECK(core->read(mount,"/lzvned",0,actual,12)==IFS_FS_OK&&!memcmp(actual,"ABCDABCDABCD",12));
    CHECK(core->read(mount,"/lzfork",2,actual,8)==IFS_FS_OK&&!memcmp(actual,"CDABCDAB",8));
    CHECK(core->read(mount,"/stored",0,actual,5)==IFS_FS_OK&&!memcmp(actual,"plain",5));
    CHECK(core->read(mount,"/rawfrk",0,actual,5)==IFS_FS_OK&&!memcmp(actual,"plain",5));
    CHECK(core->read(mount,"/fseone",0,actual,8)==IFS_FS_OK&&!memcmp(actual,"AAAABBBB",8));
    CHECK(core->read(mount,"/fsetwo",0,actual,8)==IFS_FS_OK&&!memcmp(actual,"AAAABBBB",8));
    CHECK(core->read(mount,"/ordinary",0,actual,4)==IFS_FS_OK&&!memcmp(actual,"safe",4));
    CHECK(core->read(mount,"/packed",0,actual,2800)==IFS_FS_OK);
    for(unsigned k=0;k<100;++k)CHECK(!memcmp(actual+28*k,"Native compressed HFS Plus. ",28));
    CHECK(handles->open(mount,"/packed",IFS_FS_OPEN_READ,&file)==IFS_FS_OK);
    CHECK(handles->pread(mount,file,2790u,actual,sizeof(actual),&transferred)==IFS_FS_OK&&transferred==10u);
    CHECK(!memcmp(actual,"HFS Plus. ",10));
    CHECK(handles->close(mount,file)==IFS_FS_OK);
    CHECK(core->stat(mount,"/forked",&entry)==IFS_FS_OK&&entry.size_bytes==68336u);
    CHECK(core->read(mount,"/forked",65532u,actual,32)==IFS_FS_OK&&
          !memcmp(actual,"ABCDNative compressed HFS Plus. ",32));
    CHECK(handles->open(mount,"/forked",IFS_FS_OPEN_READ,&file)==IFS_FS_OK);
    CHECK(handles->pread(mount,file,68326u,actual,sizeof(actual),&transferred)==IFS_FS_OK&&transferred==10u);
    CHECK(!memcmp(actual,"HFS Plus. ",10));
    CHECK(handles->close(mount,file)==IFS_FS_OK);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&ch,&mount,&info)==IFS_FS_OK);
    CHECK(meta->set_xattr(mount,"/packed","user.keep","keep",4,0)==IFS_FS_OK);
    CHECK(core->write(mount,"/fsetwo",3,"xy",2)==IFS_FS_OK);
    CHECK(core->read(mount,"/fsetwo",0,actual,8)==IFS_FS_OK&&!memcmp(actual,"AAAxyBBB",8));
    CHECK(core->write(mount,"/lzvned",4,"xy",2)==IFS_FS_OK);
    CHECK(core->read(mount,"/lzvned",0,actual,12)==IFS_FS_OK&&!memcmp(actual,"ABCDxyCDABCD",12));
    CHECK(core->truncate(mount,"/lzfork",8)==IFS_FS_OK);
    CHECK(core->read(mount,"/lzfork",0,actual,8)==IFS_FS_OK&&!memcmp(actual,"ABCDABCD",8));
    CHECK(core->write(mount,"/rawfrk",4,"!",1)==IFS_FS_OK);
    CHECK(core->read(mount,"/rawfrk",0,actual,5)==IFS_FS_OK&&!memcmp(actual,"plai!",5));
    CHECK(core->write(mount,"/packed",7,"UPDATED",7)==IFS_FS_OK);
    CHECK(core->stat(mount,"/packed",&entry)==IFS_FS_OK&&entry.size_bytes==2800u);
    CHECK(core->read(mount,"/packed",0,actual,28)==IFS_FS_OK&&!memcmp(actual,"Native UPDATEDsed HFS Plus. ",28));
    CHECK(meta->get_xattr(mount,"/packed","com.apple.decmpfs",NULL,0,&attr_bytes)==IFS_FS_NOT_FOUND);
    CHECK(meta->get_xattr(mount,"/packed","user.keep",actual,sizeof(actual),&attr_bytes)==IFS_FS_OK&&attr_bytes==4&&!memcmp(actual,"keep",4));
    CHECK(core->write(mount,"/forked",65534u,"XYZ",3)==IFS_FS_OK);
    CHECK(core->stat(mount,"/forked",&entry)==IFS_FS_OK&&entry.size_bytes==68336u);
    CHECK(core->read(mount,"/forked",65532u,actual,12)==IFS_FS_OK&&!memcmp(actual,"ABXYZative c",12));
    CHECK(streams->list(mount,"/forked",0,stream_name,sizeof(stream_name),&stream_bytes)==IFS_FS_END);
    CHECK(meta->get_xattr(mount,"/forked","com.apple.decmpfs",NULL,0,&attr_bytes)==IFS_FS_NOT_FOUND);
    CHECK(core->truncate(mount,"/forked",65540u)==IFS_FS_OK);
    CHECK(core->truncate(mount,"/forked",65544u)==IFS_FS_OK);
    CHECK(core->read(mount,"/forked",65540u,actual,4)==IFS_FS_OK&&!memcmp(actual,"\0\0\0\0",4));
    CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&cr,&mount,&info)==IFS_FS_OK);
    CHECK(core->read(mount,"/forked",65532u,actual,8)==IFS_FS_OK&&!memcmp(actual,"ABXYZati",8));
    CHECK(core->read(mount,"/packed",7,actual,7)==IFS_FS_OK&&!memcmp(actual,"UPDATED",7));
    CHECK(core->unmount(mount)==IFS_FS_OK);
    close(cm.fd);
    /* Format the embedded volume through an independent fixture window,
     * then supply the entire classic-wrapper image to the HFS+ provider. */
    for(unsigned unaligned=0;unaligned<2u;++unaligned){
        char wrapper_path[]="/tmp/hfsplus-wrapper-XXXXXX";
        const uint64_t inner=m.bytes,base=8192u+unaligned*512u,outer=inner+32768u;
        Media wm={.sector=m.sector,.bytes=inner,.base=base};
        wm.fd=mkstemp(wrapper_path);CHECK(wm.fd>=0);unlink(wrapper_path);
        CHECK(ftruncate(wm.fd,(off_t)outer)==0);
        IfsFsHostRuntimeV2 wh=h;wh.context=&wm;wh.volume_bytes=inner;
        wh.capabilities&=~IFS_FS_HOST_DISCARD;wh.discard=NULL;
        CHECK(vol->format(&wh,variant,"Wrapped",0)==IFS_FS_OK);
        CHECK(core->mount(&wh,&mount,&info)==IFS_FS_OK);
        CHECK(core->create(mount,"/inside",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
        CHECK(core->write(mount,"/inside",0,"embedded",8)==IFS_FS_OK);
        IfsFsExtentV2 inner_extent={0};uint32_t got=0;
        CHECK(map->map(mount,"/inside",0,&inner_extent,1,&got)==IFS_FS_OK&&got==1);
        CHECK(core->unmount(mount)==IFS_FS_OK);
        uint8_t mdb[512]={0};mdb[0]=0x42;mdb[1]=0x44;mdb[10]=0x82;
        mdb[18]=0x80;mdb[19]=2;test_put32(mdb+20,4096);
        mdb[29]=(uint8_t)(8u+unaligned);mdb[124]=0x48;mdb[125]=variant==5u?0x58:0x2b;
        mdb[127]=1;mdb[128]=0x80;
        CHECK(pwrite(wm.fd,mdb,sizeof(mdb),1024)==sizeof(mdb));
        wm.base=0;wm.bytes=outer;wh.volume_bytes=outer;
        IfsFsHostRuntimeV2 wrh=wh;wrh.capabilities=IFS_FS_HOST_READ_ONLY;wrh.write_at=NULL;wrh.flush=NULL;
        CHECK(core->probe(&wrh,&detected)==IFS_FS_OK&&detected==variant);
        CHECK(core->mount(&wrh,&mount,&info)==IFS_FS_OK&&info.total_bytes==inner);
        CHECK(core->read(mount,"/inside",0,actual,8)==IFS_FS_OK&&!memcmp(actual,"embedded",8));
        IfsFsExtentV2 wrapped_extent={0};
        CHECK(map->map(mount,"/inside",0,&wrapped_extent,1,&got)==IFS_FS_OK&&got==1);
        CHECK(wrapped_extent.physical_offset==inner_extent.physical_offset+base);
        IfsFsAllocationRangeV2 range[1];
        CHECK(allocation->map(mount,0,range,1,&got)==IFS_FS_OK&&got==1&&
              range[0].state==IFS_FS_SPACE_RESERVED&&range[0].length==base);
        CHECK(allocation->map(mount,base,range,1,&got)==IFS_FS_OK&&got==1&&range[0].physical_offset==base);
        CHECK(allocation->map(mount,base+inner,range,1,&got)==IFS_FS_OK&&got==1&&
              range[0].state==IFS_FS_SPACE_RESERVED&&range[0].length==outer-base-inner);
        CHECK(allocation->map(mount,outer,range,1,&got)==IFS_FS_END&&!got);
        CHECK(core->unmount(mount)==IFS_FS_OK);
        if(base%wm.sector)CHECK(core->mount(&wh,&mount,&info)==IFS_FS_UNSUPPORTED);
        else{
            CHECK(core->mount(&wh,&mount,&info)==IFS_FS_OK);
            CHECK(core->write(mount,"/inside",8," write",6)==IFS_FS_OK);
            CHECK(core->read(mount,"/inside",0,actual,14)==IFS_FS_OK&&!memcmp(actual,"embedded write",14));
            CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
            CHECK(core->unmount(mount)==IFS_FS_OK);
        }
        uint8_t unchanged[512];
        CHECK(pread(wm.fd,unchanged,sizeof(unchanged),1024)==sizeof(unchanged)&&!memcmp(unchanged,mdb,sizeof(mdb)));
        mdb[128]=0xff;mdb[129]=0xff;
        CHECK(pwrite(wm.fd,mdb,sizeof(mdb),1024)==sizeof(mdb));
        CHECK(core->probe(&wrh,&detected)==IFS_FS_CORRUPT);
        close(wm.fd);
    }
    /* Independently force allocations at the end of the original
     * volume, then verify that a shrink evacuates all native forks. */
    {
        char resize_path[]="/tmp/hfsplus-tail-XXXXXX";
        Media rm={.sector=m.sector,.bytes=m.bytes};
        rm.fd=mkstemp(resize_path);CHECK(rm.fd>=0);unlink(resize_path);
        CHECK(ftruncate(rm.fd,(off_t)rm.bytes)==0);
        IfsFsHostRuntimeV2 rh=h;rh.context=&rm;
        rh.capabilities&=~IFS_FS_HOST_DISCARD;rh.discard=NULL;
        CHECK(vol->format(&rh,variant,"TailEvacuation",0)==IFS_FS_OK);
        CHECK(core->mount(&rh,&mount,&info)==IFS_FS_OK);
        CHECK(core->create(mount,"/tail",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
        CHECK(core->unmount(mount)==IFS_FS_OK);
        uint8_t header[512];
        CHECK(pread(rm.fd,header,sizeof(header),1024)==sizeof(header));
        test_put32(header+52,(uint32_t)(rm.bytes/4096u)-64u);
        CHECK(pwrite(rm.fd,header,sizeof(header),1024)==sizeof(header));
        CHECK(pwrite(rm.fd,header,sizeof(header),(off_t)(rm.bytes-1024u))==sizeof(header));
        CHECK(core->mount(&rh,&mount,&info)==IFS_FS_OK);
        memset(payload,0x5a,sizeof(payload));
        CHECK(core->write(mount,"/tail",0,payload,sizeof(payload))==IFS_FS_OK);
        CHECK(streams->write(mount,"/tail",resource,0,payload,sizeof(payload),&stream_bytes)==IFS_FS_OK);
        CHECK(meta->set_xattr(mount,"/tail","user.tail",bigattr,sizeof(bigattr),0)==IFS_FS_OK);
        IfsFsExtentV2 extent[4];uint32_t count=0;
        CHECK(map->map(mount,"/tail",0,extent,4,&count)==IFS_FS_OK&&count&&extent[0].physical_offset>rm.bytes/2);
        CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
        CHECK(vol->resize(mount,rm.bytes/2,0)==IFS_FS_OK);
        CHECK(vol->query(mount,&info)==IFS_FS_OK&&info.total_bytes==rm.bytes/2);
        CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
        CHECK(map->map(mount,"/tail",0,extent,4,&count)==IFS_FS_OK&&count&&extent[0].physical_offset+extent[0].length<=rm.bytes/2-4096u);
        CHECK(core->read(mount,"/tail",0,actual,sizeof(actual))==IFS_FS_OK&&!memcmp(actual,payload,sizeof(actual)));
        CHECK(streams->read(mount,"/tail",resource,0,actual,sizeof(actual),&stream_bytes)==IFS_FS_OK&&stream_bytes==sizeof(actual)&&!memcmp(actual,payload,sizeof(actual)));
        CHECK(meta->get_xattr(mount,"/tail","user.tail",bigactual,sizeof(bigactual),&attr_bytes)==IFS_FS_OK&&attr_bytes==sizeof(bigattr)&&!memcmp(bigactual,bigattr,sizeof(bigattr)));
        CHECK(core->unmount(mount)==IFS_FS_OK);
        CHECK(core->mount(&rh,&mount,&info)==IFS_FS_OK&&info.total_bytes==rm.bytes/2);
        CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
        CHECK(core->unmount(mount)==IFS_FS_OK);close(rm.fd);
    }
    /* Independent process exit abandons real on-media open-unlinked files,
     * without calling the provider's close or unmount hooks. A read-only
     * mount must not reclaim them, and a writable mount must reclaim both
     * data and resource forks and fork-valued extended attributes. */
    for(unsigned journalled=0;journalled<2;++journalled){
        char orphan_path[]="/tmp/hfsplus-orphan-XXXXXX";
        Media om={.sector=m.sector,.bytes=m.bytes};
        om.fd=mkstemp(orphan_path);CHECK(om.fd>=0);unlink(orphan_path);
        CHECK(ftruncate(om.fd,(off_t)om.bytes)==0);
        IfsFsHostRuntimeV2 oh=h;oh.context=&om;
        oh.capabilities&=~IFS_FS_HOST_DISCARD;oh.discard=NULL;
        IfsHfsPlusFormatOptionsV2 oo={.structure_bytes=sizeof(oo),
            .flags=journalled?IFS_HFSPLUS_FORMAT_JOURNALLED:0,
            .journal_bytes=journalled?8u*1024u*1024u:0};
        oh.options_format_id="hfsplus";oh.options_data=&oo;oh.options_bytes=sizeof(oo);
        CHECK(vol->format(&oh,variant,"OrphanRecovery",0)==IFS_FS_OK);
        pid_t child=fork();CHECK(child>=0);
        if(!child){
            void *v=NULL,*a=NULL,*b=NULL;
            IfsFsVolumeInfoV2 ci={.structure_bytes=sizeof(ci)};
            uint32_t written=0;
            if(core->mount(&oh,&v,&ci)!=IFS_FS_OK||
               handles->open(v,"/abandoned",IFS_FS_OPEN_CREATE|IFS_FS_OPEN_READ|IFS_FS_OPEN_WRITE,&a)!=IFS_FS_OK||
               handles->pwrite(v,a,0,payload,sizeof(payload),&written)!=IFS_FS_OK||
               written!=sizeof(payload)||
               streams->write(v,"/abandoned",resource,0,payload,sizeof(payload),&written)!=IFS_FS_OK||
               meta->set_xattr(v,"/abandoned","user.recovery",bigattr,sizeof(bigattr),0)!=IFS_FS_OK||
               meta->hardlink(v,"/abandoned","/last-link")!=IFS_FS_OK||
               core->remove(v,"/abandoned")!=IFS_FS_OK||
               core->remove(v,"/last-link")!=IFS_FS_OK||
               handles->open(v,"/abandoned-two",IFS_FS_OPEN_CREATE|IFS_FS_OPEN_WRITE,&b)!=IFS_FS_OK||
               handles->pwrite(v,b,0,payload,sizeof(payload),&written)!=IFS_FS_OK||
               core->remove(v,"/abandoned-two")!=IFS_FS_OK||
               handles->sync(v,a,0)!=IFS_FS_OK||handles->sync(v,b,0)!=IFS_FS_OK)_exit(1);
            _exit(0);
        }
        int status=0;CHECK(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
        IfsFsHostRuntimeV2 orh=oh;orh.capabilities=IFS_FS_HOST_READ_ONLY;orh.write_at=NULL;orh.flush=NULL;
        unsigned before=om.writes;
        CHECK(core->mount(&orh,&mount,&info)==IFS_FS_OK);
        uint64_t retained=info.free_bytes;
        CHECK(core->stat(mount,"/abandoned",&entry)==IFS_FS_NOT_FOUND);
        CHECK(core->stat(mount,"/last-link",&entry)==IFS_FS_NOT_FOUND);
        CHECK(core->stat(mount,"/abandoned-two",&entry)==IFS_FS_NOT_FOUND);
        CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
        CHECK(core->unmount(mount)==IFS_FS_OK&&om.writes==before);
        CHECK(core->mount(&oh,&mount,&info)==IFS_FS_OK);
        CHECK(info.free_bytes>retained&&info.free_bytes-retained>=3u*sizeof(payload)+sizeof(bigattr));
        CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
        uint64_t reclaimed=info.free_bytes;
        CHECK(core->unmount(mount)==IFS_FS_OK);
        before=om.writes;
        CHECK(core->mount(&oh,&mount,&info)==IFS_FS_OK&&info.free_bytes==reclaimed&&om.writes==before);
        CHECK(core->unmount(mount)==IFS_FS_OK);close(om.fd);
    }
    /* Exercise non-default native allocation geometry, including journal
     * files, writes across allocation boundaries, and HFSX case folding. */
    for(uint32_t unit=512u;unit<=65536u;unit*=2u){
        if(unit<m.sector)continue;
        char geometry_path[]="/tmp/hfsplus-geometry-XXXXXX";
        Media gm={.sector=m.sector,.bytes=m.bytes};
        gm.fd=mkstemp(geometry_path);CHECK(gm.fd>=0);unlink(geometry_path);
        CHECK(ftruncate(gm.fd,(off_t)gm.bytes)==0);
        IfsFsHostRuntimeV2 gh=h;gh.context=&gm;
        gh.capabilities&=~IFS_FS_HOST_DISCARD;gh.discard=NULL;
        IfsHfsPlusFormatOptionsV2 go={.structure_bytes=sizeof(go),
            .flags=IFS_HFSPLUS_FORMAT_JOURNALLED|(variant==5u?IFS_HFSPLUS_FORMAT_HFSX_CASEFOLD:0u),
            .journal_bytes=8u*1024u*1024u,.allocation_block_bytes=unit};
        gh.options_format_id="hfsplus";gh.options_data=&go;gh.options_bytes=sizeof(go);
        CHECK(vol->format(&gh,variant,"Geometry",0)==IFS_FS_OK);
        CHECK(core->mount(&gh,&mount,&info)==IFS_FS_OK);
        CHECK(core->create(mount,"/Case",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
        CHECK(core->write(mount,"/case",unit-2u,"cross",5)==IFS_FS_OK);
        CHECK(core->read(mount,"/CASE",unit-2u,actual,5)==IFS_FS_OK&&!memcmp(actual,"cross",5));
        CHECK(vol->check(mount,0,&errors)==IFS_FS_OK&&!errors);
        CHECK(core->unmount(mount)==IFS_FS_OK);
        uint8_t geometry_header[512];
        CHECK(pread(gm.fd,geometry_header,sizeof(geometry_header),1024)==sizeof(geometry_header));
        CHECK((((uint32_t)geometry_header[40]<<24)|((uint32_t)geometry_header[41]<<16)|
               ((uint32_t)geometry_header[42]<<8)|geometry_header[43])==unit);
        CHECK(core->mount(&gh,&mount,&info)==IFS_FS_OK);
        CHECK(core->read(mount,"/case",unit-2u,actual,5)==IFS_FS_OK&&!memcmp(actual,"cross",5));
        CHECK(core->unmount(mount)==IFS_FS_OK);close(gm.fd);
    }
    result=0;
done:
    close(m.fd);dlclose(lib);
    if(result)unlink(argv[2]);
    return result;
}
