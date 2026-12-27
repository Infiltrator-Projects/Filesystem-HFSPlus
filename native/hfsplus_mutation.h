/* SPDX-License-Identifier: GPL-3.0-or-later
 * HFS+/HFSX native clean-volume mutation. Repack native big-key B-trees
 * from ordered leaf records, retain system-fork ownership and use the
 * exact allocation file. No host filesystem operations or external tool.
 * Journalled volumes are deliberately not modified by this non-journalled
 * transaction path. A failed ordinary commit rolls back staged sectors.
 */
typedef struct {uint8_t raw[768];uint32_t len;} HpRec;
typedef struct {HpRec *r;uint32_t n,cap;} HpRecords;
typedef struct {uint8_t *raw;uint32_t len;} HpAttrRec;
typedef struct {HpAttrRec *r;uint32_t n,cap;} HpAttrs;
typedef struct {HfsPlusExtentV2 *e;uint32_t n,cap,blocks;uint64_t size;uint32_t clump;} HpFork;
typedef struct HpPatch {struct HpPatch *prev,*next,*hash;uint64_t at;uint8_t bytes[];} HpPatch;
typedef struct {uint8_t *p;uint32_t first;} HpNode;
typedef struct {HpNode *nodes;uint32_t n,cap,root,first,last,depth,size;uint8_t hdr[248];} HpTree;
typedef struct {
    HfsPlusCatalogV2 *v;const IfsFsHostRuntimeV2 *h;
    uint32_t unit,blocks,mapbytes,sector;
    uint64_t alt;
    uint8_t vh[512],old[512],oldalt[512],*map,*owned,*reserve_map;
    unsigned verify_patches,overlay_reads;
    HpRecords cat,ext;
    HpFork cf,ef,bf,af,sf;
    HpTree ct,et,at;
    HpAttrs attrs;
    unsigned attr_dirty;
    HpPatch *head,*tail,*hash[257];
} HpTxn;
static void hp16(uint8_t *p,uint32_t x){p[0]=(uint8_t)(x>>8);p[1]=(uint8_t)x;}
static void hp32(uint8_t *p,uint32_t x){hp16(p,x>>16);hp16(p+2,x);}
static void hp64(uint8_t *p,uint64_t x){hp32(p,(uint32_t)(x>>32));hp32(p+4,(uint32_t)x);}
static void *hp_alloc(HpTxn *x,size_t n){return x->h->allocate(x->h->context,n);}
static void hp_free(HpTxn *x,void *p){if(p)x->h->release(x->h->context,p);}
static int hp_read(HpTxn *x,uint64_t at,void *p,uint32_t n){return x->overlay_reads?catalog_read_bytes(x->v,at,p,n):ifs_fs_host_read_bytes_v2(x->h,at,p,n);}
static int hp_write(HpTxn *x,uint64_t at,const void *p,uint32_t n){return ifs_fs_host_write_bytes_v2(x->h,at,p,n);}
static int hp_cancel(HpTxn *x){return x->h->cancelled&&x->h->cancelled(x->h->context);}
static uint32_t hp_now(HpTxn *x){
    if(!x->h->realtime_ns)return rd32(x->vh+20);
    uint64_t n=x->h->realtime_ns(x->h->context)/UINT64_C(1000000000);
    return n>UINT32_MAX-2082844800u?UINT32_MAX:(uint32_t)n+2082844800u;
}
static int hp_reserve(HpTxn *x,void **p,uint32_t *cap,uint32_t n,size_t width)
{
    if(n<=*cap)return IFS_FS_OK;
    uint32_t k=*cap?*cap:16u;
    while(k<n){if(k>UINT32_MAX/2u){k=n;break;}k*=2u;}
    if((size_t)k>SIZE_MAX/width)return IFS_FS_NO_MEMORY;
    void *a=hp_alloc(x,(size_t)k*width);if(!a)return IFS_FS_NO_MEMORY;
    if(*p)memcpy(a,*p,(size_t)*cap*width);
    hp_free(x,*p);*p=a;*cap=k;return IFS_FS_OK;
}
static uint32_t hp_key(const HpRec *r){return 2u+rd16(r->raw);}
static uint8_t *hp_value(HpRec *r){return r->raw+hp_key(r);}
static int hp_cmp(HpTxn *x,const HpRec *a,const HpRec *b,int cat)
{
    unsigned off=cat?2u:4u;
    uint32_t ai=rd32(a->raw+off),bi=rd32(b->raw+off);
    if(ai!=bi)return ai<bi?-1:1;
    if(cat)return hp_name_compare(a->raw+8,rd16(a->raw+6),b->raw+8,rd16(b->raw+6),x->v->case_sensitive);
    if(a->raw[2]!=b->raw[2])return a->raw[2]<b->raw[2]?-1:1;
    uint32_t ab=rd32(a->raw+8),bb=rd32(b->raw+8);return ab<bb?-1:ab>bb?1:0;
}
static int hp_insert(HpTxn *x,HpRecords *v,const HpRec *r,int cat)
{
    uint32_t lo=0,hi=v->n;
    while(lo<hi){uint32_t mid=lo+(hi-lo)/2;int c=hp_cmp(x,&v->r[mid],r,cat);
        if(!c)return IFS_FS_EXISTS;
        if(c<0)lo=mid+1;else hi=mid;}
    if(v->n==UINT32_MAX)return IFS_FS_NO_SPACE;
    int rc=hp_reserve(x,(void**)&v->r,&v->cap,v->n+1,sizeof(*v->r));if(rc)return rc;
    memmove(v->r+lo+1,v->r+lo,(size_t)(v->n-lo)*sizeof(*v->r));v->r[lo]=*r;++v->n;return IFS_FS_OK;
}
static void hp_delete(HpRecords *v,uint32_t i){memmove(v->r+i,v->r+i+1,(size_t)(v->n-i-1)*sizeof(*v->r));--v->n;}
static int hp_bit(const uint8_t *p,uint32_t n){return !!(p[n/8]&(uint8_t)(0x80u>>(n&7u)));}
static void hp_set(uint8_t *p,uint32_t n,int value)
{uint8_t mask=(uint8_t)(0x80u>>(n&7u));if(value)p[n/8]|=mask;else p[n/8]&=(uint8_t)~mask;}
static int hp_available(const HpTxn *x,uint32_t b)
{return !hp_bit(x->map,b)&&(!x->reserve_map||!hp_bit(x->reserve_map,b));}
static void hp_fork_free(HpTxn *x,HpFork *f){hp_free(x,f->e);memset(f,0,sizeof(*f));}
static int hp_getfork(HpTxn *x,uint32_t id,uint8_t kind,const uint8_t *raw,HpFork *f)
{
    HfsPlusForkV2 tmp;parse_fork(raw,&tmp);tmp.owner=id;tmp.kind=kind;
    int rc=collect_fork(x->v,&tmp,&f->e,&f->n,1);if(rc)return rc;
    f->blocks=tmp.total_blocks;f->size=tmp.length;f->clump=rd32(raw+8);f->cap=f->n;return IFS_FS_OK;
}
static int hp_claim_block(HpTxn *x,uint32_t b)
{
    if(b>=x->blocks||hp_bit(x->owned,b)||!hp_bit(x->map,b))return IFS_FS_CORRUPT;
    hp_set(x->owned,b,1);return IFS_FS_OK;
}
static int hp_claim(HpTxn *x,HpFork *f)
{
    for(uint32_t i=0;i<f->n;++i)for(uint32_t b=0;b<f->e[i].count;++b){
        int rc=hp_claim_block(x,f->e[i].start+b);if(rc)return rc;
    }
    return IFS_FS_OK;
}
static int hp_block(HpFork *f,uint32_t logical,uint32_t *out)
{
    for(uint32_t i=0;i<f->n;++i){if(logical<f->e[i].count){*out=f->e[i].start+logical;return IFS_FS_OK;}logical-=f->e[i].count;}
    return IFS_FS_CORRUPT;
}
static int hp_fread(HpTxn *x,HpFork *f,uint64_t pos,void *buf,uint32_t n)
{
    uint8_t *p=buf;
    while(n){uint32_t z,off=(uint32_t)(pos%x->unit),take=x->unit-off;if(take>n)take=n;
        if(pos/x->unit>UINT32_MAX)return IFS_FS_CORRUPT;
        int rc=hp_block(f,(uint32_t)(pos/x->unit),&z);if(rc)return rc;
        rc=hp_read(x,(uint64_t)z*x->unit+off,p,take);if(rc)return rc;
        pos+=take;p+=take;n-=take;}
    return IFS_FS_OK;
}
static int hp_stage(HpTxn *x,uint64_t pos,const void *data,uint32_t n)
{
    const uint8_t *p=data;const uint32_t bs=x->sector;
    while(n){
        uint64_t at=pos-pos%bs;uint32_t off=(uint32_t)(pos-at),take=bs-off;if(take>n)take=n;
        unsigned bucket=(unsigned)((at/bs)%257u);HpPatch *q=x->hash[bucket];
        for(;q&&q->at!=at;q=q->hash){}
        if(!q){
            q=hp_alloc(x,sizeof(*q)+2u*(size_t)bs);if(!q)return IFS_FS_NO_MEMORY;
            int rc=hp_read(x,at,q->bytes,bs);if(rc){hp_free(x,q);return rc;}
            memcpy(q->bytes+bs,q->bytes,bs);q->at=at;q->prev=x->tail;q->next=NULL;
            q->hash=x->hash[bucket];x->hash[bucket]=q;
            if(x->tail)x->tail->next=q;else x->head=q;x->tail=q;
        }
        if(p){memcpy(q->bytes+bs+off,p,take);p+=take;}else memset(q->bytes+bs+off,0,take);
        pos+=take;n-=take;
    }
    return IFS_FS_OK;
}
static int hp_fstage(HpTxn *x,HpFork *f,uint64_t pos,const void *data,uint32_t n)
{
    const uint8_t *p=data;
    while(n){
        uint32_t z,off=(uint32_t)(pos%x->unit),take=x->unit-off;if(take>n)take=n;
        if(pos/x->unit>UINT32_MAX)return IFS_FS_CORRUPT;
        int rc=hp_block(f,(uint32_t)(pos/x->unit),&z);if(rc)return rc;
        rc=hp_stage(x,(uint64_t)z*x->unit+off,p,take);if(rc)return rc;
        if(p)p+=take;
        pos+=take;n-=take;
    }
    return IFS_FS_OK;
}
static int hp_resize(HpTxn *x,HpFork *f,uint32_t wanted,uint32_t max_extents,int initialize)
{
    if(wanted>x->blocks)return IFS_FS_NO_SPACE;
    while(f->blocks>wanted){
        if(!f->n)return IFS_FS_CORRUPT;
        HfsPlusExtentV2 *last=&f->e[f->n-1];uint32_t take=f->blocks-wanted;
        if(take>last->count)take=last->count;
        for(uint32_t j=0;j<take;++j)hp_set(x->map,last->start+last->count-1u-j,0);
        last->count-=take;f->blocks-=take;if(!last->count)--f->n;
    }
    while(f->blocks<wanted){
        if(hp_cancel(x))return IFS_FS_BUSY;
        uint32_t b=x->blocks;
        if(f->n){uint32_t end=f->e[f->n-1].start+f->e[f->n-1].count;
            if(end<x->blocks&&hp_available(x,end))b=end;}
        if(b==x->blocks){
            if(f->n>=max_extents)return IFS_FS_NO_SPACE;
            uint32_t start=rd32(x->vh+52);if(start>=x->blocks)start=0;
            for(uint32_t k=0;k<x->blocks;++k){uint32_t z=(uint32_t)(((uint64_t)start+k)%x->blocks);
                if(hp_available(x,z)){b=z;break;}}
            if(b==x->blocks)return IFS_FS_NO_SPACE;
        }
        if(f->n&&f->e[f->n-1].start+f->e[f->n-1].count==b)++f->e[f->n-1].count;
        else{int rc=hp_reserve(x,(void**)&f->e,&f->cap,f->n+1,sizeof(*f->e));if(rc)return rc;f->e[f->n++]=(HfsPlusExtentV2){b,1};}
        hp_set(x->map,b,1);++f->blocks;hp32(x->vh+52,b+1u<x->blocks?b+1u:0u);
        if(initialize){int rc=hp_stage(x,(uint64_t)b*x->unit,NULL,x->unit);if(rc)return rc;}
    }
    return IFS_FS_OK;
}
static int hp_putfork(HpTxn *x,uint32_t id,uint8_t kind,uint8_t *raw,HpFork *f)
{
    memset(raw,0,80);hp64(raw,f->size);hp32(raw+8,f->clump);hp32(raw+12,f->blocks);
    for(uint32_t i=0;i<x->ext.n;){
        uint8_t *p=x->ext.r[i].raw;
        if(p[2]==kind&&rd32(p+4)==id)hp_delete(&x->ext,i);else ++i;
    }
    uint32_t logical=0;
    for(uint32_t i=0;i<f->n;){
        HpRec r={0};uint8_t *d=raw+16;
        if(i){hp16(r.raw,10);r.raw[2]=kind;hp32(r.raw+4,id);hp32(r.raw+8,logical);r.len=76;d=r.raw+12;}
        for(unsigned k=0;k<8&&i<f->n;++k,++i){hp32(d+8*k,f->e[i].start);hp32(d+8*k+4,f->e[i].count);logical+=f->e[i].count;}
        if(d!=raw+16){if(id==3)return IFS_FS_NO_SPACE;int rc=hp_insert(x,&x->ext,&r,0);if(rc)return rc;}
    }
    return logical==f->blocks?IFS_FS_OK:IFS_FS_CORRUPT;
}
static int hp_loadtree(HpTxn *x,HpFork *f,HpRecords *records,HpTree *tree,int cat)
{
    uint8_t first[64];int rc=hp_fread(x,f,0,first,sizeof(first));if(rc)return rc;
    uint32_t size=rd16(first+32),nodes=rd32(first+36),cur=rd32(first+24),prev=0,expected=rd32(first+20);
    if(first[8]!=1||size<512u||size>32768u||(size&(size-1u))||!nodes||
       (uint64_t)nodes*size>f->size||(cur&&cur>=nodes))return IFS_FS_CORRUPT;
    tree->size=size;
    uint8_t *node=hp_alloc(x,size);if(!node)return IFS_FS_NO_MEMORY;
    rc=hp_fread(x,f,0,node,size);if(rc)goto done;
    if(rd16(node+10)!=3u||rd16(node+size-2)!=14u||rd16(node+size-4)!=120u||
       rd16(node+size-6)!=248u){rc=IFS_FS_CORRUPT;goto done;}
    memcpy(tree->hdr,node,sizeof(tree->hdr));
    for(uint32_t seen=0;cur;++seen){
        if(hp_cancel(x)){rc=IFS_FS_BUSY;goto done;}
        if(seen>=nodes||cur>=nodes){rc=IFS_FS_CORRUPT;goto done;}
        rc=hp_fread(x,f,(uint64_t)cur*size,node,size);if(rc)goto done;
        uint32_t n=rd16(node+10);
        if(node[8]!=0xff||node[9]!=1||rd32(node+4)!=prev||!n||(n+1u)*2u>size-14u){rc=IFS_FS_CORRUPT;goto done;}
        for(uint32_t j=0;j<n;++j){
            uint32_t a=rd16(node+size-2u*(j+1)),b=rd16(node+size-2u*(j+2));HpRec r={0};
            if(a<14||b<=a||b>size-2u*(n+1)||b-a>sizeof(r.raw)||b-a<10){rc=IFS_FS_CORRUPT;goto done;}
            r.len=b-a;memcpy(r.raw,node+a,r.len);uint32_t key=hp_key(&r);
            if(key+2u>r.len){rc=IFS_FS_CORRUPT;goto done;}
            if(cat){
                HfsPlusEntry e;rc=decode_record(node,size,a,b,&e);if(rc)goto done;
                unsigned typ=rd16(r.raw+key);
                if((typ==1&&r.len-key!=88)||(typ==2&&r.len-key!=248)||
                   ((typ==3||typ==4)&&(rd16(r.raw+6)||r.len-key<10||r.len-key<10u+2u*rd16(r.raw+key+8)||r.len-key>520u))){
                    rc=IFS_FS_CORRUPT;goto done;
                }
            }else if(rd16(r.raw)!=10||r.len!=76||r.raw[3]||(r.raw[2]!=0&&r.raw[2]!=255)){rc=IFS_FS_CORRUPT;goto done;}
            if(records->n&&hp_cmp(x,&records->r[records->n-1],&r,cat)>=0){rc=IFS_FS_CORRUPT;goto done;}
            if(records->n==UINT32_MAX){rc=IFS_FS_NO_SPACE;goto done;}
            rc=hp_reserve(x,(void**)&records->r,&records->cap,records->n+1,sizeof(*records->r));if(rc)goto done;
            records->r[records->n++]=r;
        }
        prev=cur;cur=rd32(node);
    }
    if(records->n!=expected)rc=IFS_FS_CORRUPT;
done:hp_free(x,node);return rc;
}
static uint32_t hp_id(HpRec *r){uint8_t *d=hp_value(r);return rd16(d)<=2?rd32(d+8):0;}
static HpRec *hp_byid(HpTxn *x,uint32_t id)
{for(uint32_t i=0;i<x->cat.n;++i)if(hp_id(&x->cat.r[i])==id)return &x->cat.r[i];return NULL;}
/* Regular-file aliases use the native private directory and shared inode.
 * Never interpret a stub as an independent allocated file. */
static int hp_stub(HpRec *r)
{
    uint8_t *d=hp_value(r);
    return rd16(d)==2&&rd32(d+48)==0x686c6e6bu&&rd32(d+52)==0x6866732bu;
}
static unsigned hp_private_key(uint8_t name[510])
{
    static const char suffix[]="HFS+ Private Data";
    memset(name,0,8);
    for(unsigned i=0;i<sizeof(suffix)-1;++i)hp16(name+8+2*i,(uint8_t)suffix[i]);
    return 4u+sizeof(suffix)-1u;
}
static int hp_private_record(HpRec *r)
{
    uint8_t key[510];unsigned n=hp_private_key(key);
    return rd32(r->raw+2)==2&&rd16(hp_value(r))==1&&rd16(r->raw+6)==n&&!memcmp(r->raw+8,key,2*n);
}
static HpRec *hp_private_folder(HpTxn *x)
{
    for(uint32_t i=0;i<x->cat.n;++i)if(hp_private_record(&x->cat.r[i]))return &x->cat.r[i];
    return NULL;
}
static HpRec *hp_inode_record(HpTxn *x,uint32_t parent,uint32_t ref)
{
    char name[16];unsigned n=hp_link_name(ref,name);
    for(uint32_t i=0;i<x->cat.n;++i){
        HpRec *r=&x->cat.r[i];
        if(rd32(r->raw+2)!=parent||rd16(r->raw+6)!=n||!hp_id(r))continue;
        unsigned j=0;while(j<n&&rd16(r->raw+8+2*j)==(uint8_t)name[j])++j;
        if(j==n)return r;
    }
    return NULL;
}
static int hp_resolve(HpTxn *x,HpRec **r)
{
    if(!hp_stub(*r))return IFS_FS_OK;
    uint8_t *d=hp_value(*r);HpRec *folder=hp_private_folder(x),*root=hp_byid(x,2);
    if(!folder||!root||!rd32(d+44)||
       (rd32(d+12)!=rd32(hp_value(folder)+12)&&rd32(d+12)!=rd32(hp_value(root)+12)))return IFS_FS_CORRUPT;
    HpRec *b=hp_inode_record(x,hp_id(folder),rd32(d+44));
    if(!b||hp_stub(b)||rd16(hp_value(b))!=2||
       (rd16(hp_value(b)+42)&0170000u)!=0100000u||!rd32(hp_value(b)+44))return IFS_FS_CORRUPT;
    *r=b;return IFS_FS_OK;
}
static int hp_validate_links(HpTxn *x)
{
    for(uint32_t i=0;i<x->cat.n;++i){
        HpRec *r=&x->cat.r[i];if(!hp_stub(r))continue;
        HpRec *b=r;int rc=hp_resolve(x,&b);if(rc)return rc;
        uint32_t refs=0,ref=rd32(hp_value(r)+44);
        for(uint32_t j=0;j<x->cat.n;++j)
            if(hp_stub(&x->cat.r[j])&&rd32(hp_value(&x->cat.r[j])+44)==ref)++refs;
        if(refs!=rd32(hp_value(b)+44))return IFS_FS_CORRUPT;
        for(uint32_t j=0;j<x->attrs.n;++j)
            if(rd32(x->attrs.r[j].raw+4)==hp_id(r))return IFS_FS_CORRUPT;
    }
    return IFS_FS_OK;
}
/* Attribute keys are binary Unicode, ordered by CNID, name and start
 * block. Unlike catalogue path components, attribute names are not
 * slash/colon translated. Inline records carry a 32-bit length. */
static int hp_attr_cmp(const uint8_t *a,const uint8_t *b)
{
    uint32_t ai=rd32(a+4),bi=rd32(b+4);
    if(ai!=bi)return ai<bi?-1:1;
    int c=hp_name_compare(a+14,rd16(a+12),b+14,rd16(b+12),1);
    if(c)return c;
    ai=rd32(a+8);bi=rd32(b+8);return ai==bi?0:ai<bi?-1:1;
}
static int hp_attr_key(uint8_t out[268],uint32_t id,const char *name)
{
    if(!name||!*name)return IFS_FS_INVALID;
    memset(out,0,268);hp32(out+4,id);
    const uint8_t *p=(const uint8_t *)name;unsigned n=0;
    while(*p){
        uint32_t c=*p++,min=0;unsigned extra=0;
        if(c<0x80u){}
        else if(c>=0xc2u&&c<=0xdfu){c&=31u;extra=1;min=0x80u;}
        else if(c>=0xe0u&&c<=0xefu){c&=15u;extra=2;min=0x800u;}
        else if(c>=0xf0u&&c<=0xf4u){c&=7u;extra=3;min=0x10000u;}
        else return IFS_FS_INVALID;
        for(unsigned j=0;j<extra;++j){
            uint32_t b=*p;if((b&0xc0u)!=0x80u)return IFS_FS_INVALID;
            ++p;c=(c<<6)|(b&63u);
        }
        if(c<min||c>0x10ffffu||(c>=0xd800u&&c<=0xdfffu)||!c)return IFS_FS_INVALID;
        uint16_t d[4];unsigned k=hp_decompose(c,d);
        if(k>127u-n)return IFS_FS_NO_SPACE;
        for(unsigned j=0;j<k;++j){hp16(out+14+2*n,d[j]);++n;}
    }
    hp_canonical_order(out+14,n);
    hp16(out,12+2*n);hp16(out+12,n);return IFS_FS_OK;
}
static int hp_attr_name_is(const uint8_t *raw,const char *name)
{
    size_t len=strlen(name);
    if(len!=rd16(raw+12))return 0;
    for(size_t i=0;i<len;++i)if(rd16(raw+14+2*i)!=(uint8_t)name[i])return 0;
    return 1;
}
static int hp_attr_add(HpTxn *x,uint32_t at,const uint8_t *raw,uint32_t bytes)
{
    if(x->attrs.n==UINT32_MAX||at>x->attrs.n)return IFS_FS_NO_SPACE;
    int rc=hp_reserve(x,(void**)&x->attrs.r,&x->attrs.cap,x->attrs.n+1,sizeof(*x->attrs.r));
    if(rc)return rc;
    uint8_t *copy=hp_alloc(x,bytes);if(!copy)return IFS_FS_NO_MEMORY;
    memcpy(copy,raw,bytes);
    memmove(x->attrs.r+at+1,x->attrs.r+at,(x->attrs.n-at)*sizeof(*x->attrs.r));
    x->attrs.r[at]=(HpAttrRec){copy,bytes};++x->attrs.n;return IFS_FS_OK;
}
static void hp_attr_delete(HpTxn *x,uint32_t at)
{
    hp_free(x,x->attrs.r[at].raw);
    --x->attrs.n;
    memmove(x->attrs.r+at,x->attrs.r+at+1,(x->attrs.n-at)*sizeof(*x->attrs.r));
    x->attr_dirty=1;
}
static uint32_t hp_attr_position(const HpTxn *x,const uint8_t *key,int *found)
{
    uint32_t lo=0,hi=x->attrs.n;
    while(lo<hi){
        uint32_t mid=lo+(hi-lo)/2;
        if(hp_attr_cmp(x->attrs.r[mid].raw,key)<0)lo=mid+1;
        else hi=mid;
    }
    *found=lo<x->attrs.n&&!hp_attr_cmp(x->attrs.r[lo].raw,key);return lo;
}
static void hp_attr_flags(HpTxn *x,HpRec *r)
{
    uint32_t id=hp_id(r);uint8_t *d=hp_value(r);uint32_t flags=rd16(d+2)&~12u;
    for(uint32_t i=0;i<x->attrs.n;++i)if(rd32(x->attrs.r[i].raw+4)==id){
        flags|=4u;
        if(hp_attr_name_is(x->attrs.r[i].raw,"com.apple.system.Security"))flags|=8u;
    }
    hp16(d+2,flags);
}
/* Fork-backed attributes use their own attribute-tree overflow records,
 * not CNID-only records in the ordinary extents-overflow file. */
static uint32_t hp_attr_group_end(const HpTxn *x,uint32_t at)
{
    const uint8_t *base=x->attrs.r[at].raw;
    uint32_t end=at+1u;
    while(end<x->attrs.n){
        const uint8_t *r=x->attrs.r[end].raw;
        if(rd32(base+4)!=rd32(r+4)||rd16(base+12)!=rd16(r+12)||
           memcmp(base+14,r+14,2u*rd16(base+12)))break;
        ++end;
    }
    return end;
}
static int hp_attr_extents(HpTxn *x,HpFork *f,const uint8_t *raw,uint32_t *accounted)
{
    unsigned empty=0;
    for(unsigned k=0;k<8;++k){
        uint32_t start=rd32(raw+8*k),count=rd32(raw+8*k+4);
        if(!count){if(start)return IFS_FS_CORRUPT;empty=1;continue;}
        if(empty||start>=x->blocks||count>x->blocks-start||
           *accounted>f->blocks||count>f->blocks-*accounted)return IFS_FS_CORRUPT;
        if(f->n==UINT32_MAX)return IFS_FS_NO_SPACE;
        int rc=hp_reserve(x,(void**)&f->e,&f->cap,f->n+1,sizeof(*f->e));
        if(rc)return rc;
        f->e[f->n++]=(HfsPlusExtentV2){start,count};*accounted+=count;
    }
    if(*accounted<f->blocks&&empty)return IFS_FS_CORRUPT;
    return IFS_FS_OK;
}
static int hp_attr_getfork(HpTxn *x,uint32_t at,HpFork *f)
{
    if(at>=x->attrs.n)return IFS_FS_INVALID;
    const uint8_t *r=x->attrs.r[at].raw,*d=r+2u+rd16(r);
    if(rd32(r+8)||rd32(d)!=0x20u)return IFS_FS_CORRUPT;
    f->size=rd64(d+8);f->clump=rd32(d+16);f->blocks=rd32(d+20);
    if(!f->blocks||f->blocks>x->blocks||f->size>(uint64_t)f->blocks*x->unit)return IFS_FS_CORRUPT;
    uint32_t accounted=0,end=hp_attr_group_end(x,at);
    int rc=hp_attr_extents(x,f,d+24,&accounted);
    for(uint32_t i=at+1;!rc&&i<end;++i){
        r=x->attrs.r[i].raw;d=r+2u+rd16(r);
        if(rd32(d)!=0x30u||rd32(r+8)!=accounted||accounted>=f->blocks){rc=IFS_FS_CORRUPT;break;}
        rc=hp_attr_extents(x,f,d+8,&accounted);
    }
    if(!rc&&accounted!=f->blocks)rc=IFS_FS_CORRUPT;
    return rc;
}
static int hp_attr_delete_value(HpTxn *x,uint32_t at)
{
    if(at>=x->attrs.n)return IFS_FS_INVALID;
    uint32_t end=hp_attr_group_end(x,at);
    const uint8_t *r=x->attrs.r[at].raw,*d=r+2u+rd16(r);
    if(rd32(d)==0x20u){
        HpFork f={0};int rc=hp_attr_getfork(x,at,&f);
        if(!rc)rc=hp_resize(x,&f,0,x->blocks,0);
        hp_fork_free(x,&f);if(rc)return rc;
    }else if(rd32(d)!=0x10u||end!=at+1)return IFS_FS_CORRUPT;
    while(end>at){hp_attr_delete(x,at);--end;}
    return IFS_FS_OK;
}
static int hp_attr_load(HpTxn *x)
{
    if(!x->af.blocks&&!x->af.size)return IFS_FS_OK;
    if(!x->af.blocks||x->af.size<512u)return IFS_FS_CORRUPT;
    uint8_t first[64];int rc=hp_fread(x,&x->af,0,first,sizeof(first));if(rc)return rc;
    uint32_t size=rd16(first+32),nodes=rd32(first+36),cur=rd32(first+24),prev=0,expected=rd32(first+20);
    if(first[8]!=1||size<512u||size>32768u||(size&(size-1u))||!nodes||
       (uint64_t)nodes*size>x->af.size||(cur&&cur>=nodes))return IFS_FS_CORRUPT;
    x->at.size=size;
    uint8_t *node=hp_alloc(x,size);if(!node)return IFS_FS_NO_MEMORY;
    rc=hp_fread(x,&x->af,0,node,size);if(rc)goto done;
    if(rd16(node+10)!=3u||rd16(node+size-2)!=14u||rd16(node+size-4)!=120u||
       rd16(node+size-6)!=248u){rc=IFS_FS_CORRUPT;goto done;}
    memcpy(x->at.hdr,node,sizeof(x->at.hdr));
    for(uint32_t seen=0;cur;++seen){
        if(hp_cancel(x)){rc=IFS_FS_BUSY;goto done;}
        if(seen>=nodes||cur>=nodes){rc=IFS_FS_CORRUPT;goto done;}
        rc=hp_fread(x,&x->af,(uint64_t)cur*size,node,size);if(rc)goto done;
        uint32_t n=rd16(node+10);
        if(node[8]!=0xff||node[9]!=1||rd32(node+4)!=prev||!n||(n+1u)*2u>size-14u){rc=IFS_FS_CORRUPT;goto done;}
        for(uint32_t j=0;j<n;++j){
            uint32_t a=rd16(node+size-2u*(j+1)),b=rd16(node+size-2u*(j+2));
            if(a<14||b<=a||b>size-2u*(n+1)||b-a<30){rc=IFS_FS_CORRUPT;goto done;}
            const uint8_t *r=node+a;uint32_t key=2u+rd16(r),units=rd16(r+12);
            if(rd16(r+2)||!units||units>127||key!=14u+2u*units||key+16u>b-a||
               !hp_byid(x,rd32(r+4))){rc=IFS_FS_CORRUPT;goto done;}
            for(uint32_t u=0;u<units;++u){
                uint16_t c=rd16(r+14+2*u);
                if(!c||(c>=0xdc00u&&c<=0xdfffu)){rc=IFS_FS_CORRUPT;goto done;}
                if(c>=0xd800u&&c<=0xdbffu){
                    if(++u>=units){rc=IFS_FS_CORRUPT;goto done;}
                    c=rd16(r+14+2*u);
                    if(c<0xdc00u||c>0xdfffu){rc=IFS_FS_CORRUPT;goto done;}
                }
            }
            const uint8_t *d=r+key;
            uint32_t type=rd32(d),left=b-a-key;
            if(type==0x10u){
                uint32_t bytes=rd32(d+12);
                if(rd32(r+8)||rd32(d+4)||rd32(d+8)||bytes>left-16||
                   left-16-bytes>1u||left-16-bytes!=(bytes&1u)){
                    rc=IFS_FS_CORRUPT;goto done;
                }
            }else if(type==0x20u){
                if(rd32(r+8)||left!=88u||rd32(d+4)){rc=IFS_FS_CORRUPT;goto done;}
            }else if(type==0x30u){
                if(!rd32(r+8)||left!=72u||rd32(d+4)){rc=IFS_FS_CORRUPT;goto done;}
            }else{rc=IFS_FS_UNSUPPORTED;goto done;}
            if(x->attrs.n&&hp_attr_cmp(x->attrs.r[x->attrs.n-1].raw,r)>=0){rc=IFS_FS_CORRUPT;goto done;}
            rc=hp_attr_add(x,x->attrs.n,r,b-a);if(rc)goto done;
        }
        prev=cur;cur=rd32(node);
    }
    if(x->attrs.n!=expected)rc=IFS_FS_CORRUPT;
    for(uint32_t i=0;!rc&&i<x->attrs.n;){
        const uint8_t *r=x->attrs.r[i].raw,*d=r+2u+rd16(r);
        uint32_t end=hp_attr_group_end(x,i);
        if(rd32(r+8)){rc=IFS_FS_CORRUPT;break;}
        if(rd32(d)==0x20u){
            HpFork f={0};rc=hp_attr_getfork(x,i,&f);
            if(!rc)rc=hp_claim(x,&f);
            hp_fork_free(x,&f);
        }else if(rd32(d)!=0x10u||end!=i+1u)rc=IFS_FS_CORRUPT;
        i=end;
    }
done:hp_free(x,node);return rc;
}
static int hp_journal_name(const HfsPlusCatalogV2 *v,uint32_t parent,const uint8_t *name,uint16_t n)
{
    if(!v->journalled||parent!=2)return 0;
    static const char *const names[]={".journal",".journal_info_block"};
    uint8_t key[510];
    for(unsigned i=0;i<2;++i){
        uint16_t len=0;
        if(!hp_name_encode(names[i],strlen(names[i]),key,&len)&&
           !hp_name_compare(key,len,name,n,v->case_sensitive))return (int)i+1;
    }
    return 0;
}
int hfsplus_catalog_reserved_path_v2(const HfsPlusCatalogV2 *v,const char *path)
{
    if(!v||!v->journalled||!path||path[0]!='/')return 0;
    size_t n=0;while(path[n+1]&&path[n+1]!='/'&&n<1020)++n;
    uint8_t key[510];uint16_t len=0;
    return n&&n<1020&&!hp_name_encode(path+1,n,key,&len)&&hp_journal_name(v,2,key,len);
}
static int hp_journal_reserved(HpTxn *x,HpRec *r)
{return hp_journal_name(x->v,rd32(r->raw+2),r->raw+8,rd16(r->raw+6));}
static int hp_validate_journal_files(HpTxn *x)
{
    if(!x->v->journalled)return IFS_FS_OK;
    unsigned seen=0;
    for(uint32_t i=0;i<x->cat.n;++i){
        HpRec *r=&x->cat.r[i];int which=hp_journal_reserved(x,r);
        if(!which)continue;
        if(rd16(hp_value(r))!=2||(seen&(1u<<which)))return IFS_FS_CORRUPT;
        HfsPlusEntry e={.parent=2,.id=hp_id(r),.type=IFS_FS_ENTRY_FILE,.utf16_length=rd16(r->raw+6)};
        memcpy(e.utf16,r->raw+8,2u*e.utf16_length);
        parse_fork(hp_value(r)+88,&e.fork);
        parse_fork(hp_value(r)+168,&e.resource);
        if(journal_record(x->v,&e)!=1||hp_stub(r))return IFS_FS_CORRUPT;
        seen|=1u<<which;
    }
    return seen==6u?IFS_FS_OK:IFS_FS_CORRUPT;
}
/* Preflight applies writable volume and journal checks to a read-only
 * snapshot. Only execution can require and use a durable write lease. */
enum { HP_MUTATE=0, HP_CHECK=1, HP_PREFLIGHT=2 };
static int hp_load(HpTxn *x,HfsPlusCatalogV2 *v,int mode)
{
    const int checking=mode==HP_CHECK;
    x->v=v;x->h=v->host;x->unit=v->block_bytes;x->blocks=v->blocks;x->mapbytes=v->bitmap_bytes;
    x->sector=x->h->logical_sector_bytes;x->alt=(uint64_t)x->blocks*x->unit-1024;
    if(v->mutation_fault)return IFS_FS_IO_ERROR;
    if(v->journal_replayed&&!checking)return IFS_FS_UNSUPPORTED;
    x->overlay_reads=checking&&v->journal_replayed;
    if(mode==HP_MUTATE&&((x->h->capabilities&IFS_FS_HOST_READ_ONLY)||!(x->h->capabilities&IFS_FS_HOST_EXCLUSIVE)||
       !(x->h->capabilities&IFS_FS_HOST_DURABLE)||!x->h->write_at||!x->h->flush))return IFS_FS_ACCESS;
    int rc=hp_read(x,1024,x->old,512);if(rc)return rc;
    memcpy(x->vh,x->old,512);rc=hp_read(x,x->alt,x->oldalt,512);if(rc)return rc;
    uint32_t attrs=rd32(x->vh+4);
    if(checking){
        if((attrs&(1u<<11))||(!(attrs&(1u<<8))&&!v->journal_replayed))return IFS_FS_CORRUPT;
        if(rd32(x->vh+432+12))return IFS_FS_UNSUPPORTED;
    }else if((attrs&((1u<<11)|(1u<<15)|(1u<<7)))||!(attrs&(1u<<8)))return IFS_FS_ACCESS;
    if(attrs&(1u<<13)){
        if(!v->journalled)return IFS_FS_CORRUPT;
        if(!checking){
            uint8_t j[44];
            if(v->journal_header_bytes!=x->sector||rd32(x->vh+8)!=0x4846534au)
                return IFS_FS_UNSUPPORTED;
            rc=hp_read(x,v->journal_offset,j,sizeof(j));if(rc)return rc;
            int le=journal_u32(j+4,1)==0x12345678u;
            if(journal_u32(j,le)!=0x4a4e4c78u)return IFS_FS_UNSUPPORTED;
            if(journal_u64(j+8,le)!=journal_u64(j+16,le))return IFS_FS_BUSY;
        }
    }
    if(rd16(x->oldalt)!=rd16(x->old)||rd16(x->oldalt+2)!=rd16(x->old+2)||
       rd32(x->oldalt+40)!=x->unit||rd32(x->oldalt+44)!=x->blocks||
       rd32(x->vh+64)<16u)return IFS_FS_CORRUPT;
    x->map=hp_alloc(x,x->mapbytes);x->owned=hp_alloc(x,x->mapbytes);
    if(!x->map||!x->owned)return IFS_FS_NO_MEMORY;
    memcpy(x->map,v->bitmap,x->mapbytes);memset(x->owned,0,x->mapbytes);
    for(uint32_t b=0;b<(1536u+x->unit-1u)/x->unit;++b){rc=hp_claim_block(x,b);if(rc)return rc;}
    for(uint32_t b=(uint32_t)(x->alt/x->unit);b<x->blocks;++b){rc=hp_claim_block(x,b);if(rc)return rc;}
    HpFork *fs[]={&x->bf,&x->ef,&x->cf,&x->af,&x->sf};
    const uint32_t ids[]={6,3,4,8,7};
    for(unsigned i=0;i<5;++i){rc=hp_getfork(x,ids[i],0,x->vh+112+80*i,fs[i]);if(rc)return rc;rc=hp_claim(x,fs[i]);if(rc)return rc;}
    rc=hp_loadtree(x,&x->ef,&x->ext,&x->et,0);if(rc)return rc;
    rc=hp_loadtree(x,&x->cf,&x->cat,&x->ct,1);if(rc)return rc;
    rc=hp_attr_load(x);if(rc)return rc;
    rc=hp_validate_links(x);if(rc)return rc;
    rc=hp_validate_journal_files(x);if(rc)return rc;
    for(uint32_t i=0;i<x->cat.n;++i){
        uint8_t *d=hp_value(&x->cat.r[i]);if(rd16(d)!=2)continue;
        for(unsigned k=0;k<2;++k){
            HpFork f={0};rc=hp_getfork(x,rd32(d+8),k?255:0,d+(k?168:88),&f);
            if(!rc)rc=hp_claim(x,&f);
            hp_fork_free(x,&f);if(rc)return rc;
        }
    }
    for(uint32_t i=0;i<x->ext.n;++i){
        uint8_t *d=x->ext.r[i].raw;uint32_t id=rd32(d+4);
        if(id==5){for(unsigned k=0;k<8;++k){
            uint32_t z=rd32(d+12+8*k),n=rd32(d+16+8*k);
            if(z>x->blocks||n>x->blocks-z)return IFS_FS_CORRUPT;
            for(uint32_t j=0;j<n;++j){rc=hp_claim_block(x,z+j);if(rc)return rc;}
        }}else{
            const uint8_t *raw=NULL;
            for(unsigned k=0;k<5;++k)if(id==ids[k]&&!d[2])raw=x->vh+112+80*k;
            if(!raw){HpRec *r=hp_byid(x,id);if(!r||rd16(hp_value(r))!=2)return IFS_FS_CORRUPT;raw=hp_value(r)+(d[2]?168:88);}
            uint32_t next=0;
            for(unsigned k=0;k<8;++k){uint32_t n=rd32(raw+20+8*k);if(n>UINT32_MAX-next)return IFS_FS_CORRUPT;next+=n;}
            if(i){uint8_t *prev=x->ext.r[i-1].raw;if(rd32(prev+4)==id&&prev[2]==d[2]){
                next=rd32(prev+8);for(unsigned k=0;k<8;++k){uint32_t n=rd32(prev+16+8*k);if(n>UINT32_MAX-next)return IFS_FS_CORRUPT;next+=n;}
            }}
            if(rd32(d+8)!=next||next>=rd32(raw+12))return IFS_FS_CORRUPT;
        }
    }
    /* Attribute-fork blocks were claimed by their own tree walker above;
     * exact allocator ownership includes those external payloads. */
    uint32_t free=0;
    for(uint32_t b=0;b<x->blocks;++b){if(hp_bit(x->map,b)!=hp_bit(x->owned,b))return IFS_FS_CORRUPT;if(!hp_bit(x->map,b))++free;}
    if(free!=rd32(x->vh+48))return IFS_FS_CORRUPT;
    HpRec *root=hp_byid(x,2);if(!root||rd16(hp_value(root))!=1||rd32(root->raw+2)!=1)return IFS_FS_CORRUPT;
    return IFS_FS_OK;
}
static void hp_tree_free(HpTxn *x,HpTree *t){for(uint32_t i=0;i<t->n;++i)hp_free(x,t->nodes[i].p);hp_free(x,t->nodes);}
static void hp_dispose(HpTxn *x)
{
    hp_free(x,x->map);hp_free(x,x->owned);hp_free(x,x->reserve_map);hp_free(x,x->cat.r);hp_free(x,x->ext.r);
    hp_fork_free(x,&x->bf);hp_fork_free(x,&x->cf);hp_fork_free(x,&x->ef);hp_fork_free(x,&x->af);hp_fork_free(x,&x->sf);
    hp_tree_free(x,&x->ct);hp_tree_free(x,&x->et);hp_tree_free(x,&x->at);
    for(uint32_t i=0;i<x->attrs.n;++i)hp_free(x,x->attrs.r[i].raw);
    hp_free(x,x->attrs.r);
    while(x->head){HpPatch *p=x->head;x->head=p->next;hp_free(x,p);}
}
static int hp_node(HpTxn *x,HpTree *tree,uint32_t first,uint32_t *number)
{
    if(tree->n==UINT32_MAX)return IFS_FS_NO_SPACE;
    int rc=hp_reserve(x,(void**)&tree->nodes,&tree->cap,tree->n+1,sizeof(*tree->nodes));if(rc)return rc;
    uint8_t *p=hp_alloc(x,tree->size);if(!p)return IFS_FS_NO_MEMORY;memset(p,0,tree->size);
    *number=tree->n++;tree->nodes[*number]=(HpNode){p,first};return IFS_FS_OK;
}
static int hp_record(uint8_t *p,uint32_t size,uint32_t *at,uint32_t n,const void *data,uint32_t bytes)
{
    if((n+2u)*2u>size||*at>size-2u*(n+2u)||bytes>size-2u*(n+2u)-*at)return IFS_FS_NO_SPACE;
    hp16(p+size-2u*(n+1u),*at);memcpy(p+*at,data,bytes);*at+=bytes;hp16(p+size-2u*(n+2u),*at);return IFS_FS_OK;
}
static int hp_pack(HpTxn *x,HpRecords *records,HpAttrs *attrs,HpTree *tree)
{
    uint32_t count=records?records->n:attrs->n;
    uint32_t num;int rc=hp_node(x,tree,0,&num);if(rc)return rc;
    if(!count)return IFS_FS_OK;
    uint32_t i=0,previous=0;tree->first=1;
    while(i<count){
        rc=hp_node(x,tree,i,&num);if(rc)return rc;
        uint8_t *p=tree->nodes[num].p;if(previous)hp32(tree->nodes[previous].p,num);
        hp32(p+4,previous);p[8]=0xff;p[9]=1;uint32_t at=14,n=0;
        while(i<count){
            const uint8_t *raw=records?records->r[i].raw:attrs->r[i].raw;
            uint32_t bytes=records?records->r[i].len:attrs->r[i].len;
            rc=hp_record(p,tree->size,&at,n,raw,bytes);
            if(rc==IFS_FS_NO_SPACE)break;
            if(rc)return rc;
            ++n;++i;
        }
        if(!n)return IFS_FS_NO_SPACE;
        hp16(p+10,n);previous=num;
    }
    tree->last=previous;
    uint32_t start=1,end=tree->n,level=1;
    while(end-start>1){
        uint32_t next=tree->n;previous=0;
        for(uint32_t child=start;child<end;){
            rc=hp_node(x,tree,tree->nodes[child].first,&num);if(rc)return rc;
            uint8_t *p=tree->nodes[num].p;if(previous)hp32(tree->nodes[previous].p,num);
            hp32(p+4,previous);p[9]=(uint8_t)(level+1);uint32_t n=0,at=14;
            while(child<end){
                uint8_t key[522]={0};uint32_t i=tree->nodes[child].first;
                const uint8_t *raw=records?records->r[i].raw:attrs->r[i].raw;
                uint32_t bytes=2u+rd16(raw);if(bytes>518u)return IFS_FS_CORRUPT;
                memcpy(key,raw,bytes);hp32(key+bytes,child);
                rc=hp_record(p,tree->size,&at,n,key,bytes+4);if(rc==IFS_FS_NO_SPACE)break;if(rc)return rc;++child;++n;
            }
            if(!n)return IFS_FS_NO_SPACE;
            hp16(p+10,n);previous=num;
        }
        if(tree->n-next>=end-start)return IFS_FS_NO_SPACE;
        start=next;end=tree->n;if(++level>255)return IFS_FS_CORRUPT;
    }
    tree->depth=level;tree->root=start;return IFS_FS_OK;
}
static uint32_t hp_mapnodes(uint32_t nodes,uint32_t size)
{
    uint64_t first=(uint64_t)(size-256u)*8u,per=(uint64_t)(size-18u)*8u;
    return nodes<=first?0u:(uint32_t)(((uint64_t)nodes-first+per-1)/per);
}
static int hp_tree_size(HpTxn *x,HpTree *t,HpFork *f,uint32_t maxext)
{
    uint64_t blocks=f->blocks;
    for(;;){
        uint64_t total=blocks*x->unit/t->size;
        if(total>UINT32_MAX)return IFS_FS_NO_SPACE;
        uint64_t want=(uint64_t)t->n+hp_mapnodes((uint32_t)total,t->size);
        if(total>=want)break;
        if(want>UINT32_MAX)return IFS_FS_NO_SPACE;
        blocks=(want*t->size+x->unit-1)/x->unit;
        if(blocks>x->blocks)return IFS_FS_NO_SPACE;
    }
    int rc=hp_resize(x,f,(uint32_t)blocks,maxext,0);if(!rc)f->size=(blocks*x->unit/t->size)*t->size;return rc;
}
static int hp_tree_stage(HpTxn *x,HpTree *t,HpFork *f,uint32_t records,int cat)
{
    uint32_t total=(uint32_t)(f->size/t->size),maps=hp_mapnodes(total,t->size),used=t->n+maps;
    if(used>total)return IFS_FS_CORRUPT;
    uint8_t *p=t->nodes[0].p;memcpy(p,t->hdr,248);
    hp32(p,maps?t->n:0);hp32(p+4,0);p[8]=1;p[9]=0;hp16(p+10,3);
    hp16(p+14,t->depth);hp32(p+16,t->root);hp32(p+20,records);hp32(p+24,t->first);hp32(p+28,t->last);
    hp16(p+32,t->size);hp16(p+34,cat==2?266:cat?516:10);hp32(p+36,total);hp32(p+40,total-used);
    hp32(p+52,rd32(p+52)|(cat?6u:2u));
    hp16(p+t->size-2,14);hp16(p+t->size-4,120);hp16(p+t->size-6,248);hp16(p+t->size-8,t->size-8);
    uint32_t first=(t->size-256u)*8u;
    for(uint32_t i=0;i<used&&i<first;++i)hp_set(p+248,i,1);
    for(uint32_t i=0;i<t->n;++i){int rc=hp_fstage(x,f,(uint64_t)i*t->size,t->nodes[i].p,t->size);if(rc)return rc;}
    if(maps){
        uint8_t *node=hp_alloc(x,t->size);if(!node)return IFS_FS_NO_MEMORY;
        uint64_t per=(uint64_t)(t->size-18u)*8u;
        int rc=IFS_FS_OK;
        for(uint32_t i=0;i<maps&&!rc;++i){
            memset(node,0,t->size);hp32(node,i+1<maps?t->n+i+1:0);hp32(node+4,i?t->n+i-1:0);
            node[8]=2;hp16(node+10,1);hp16(node+t->size-2,14);hp16(node+t->size-4,t->size-4);
            uint64_t off=first+(uint64_t)i*per;
            for(uint32_t j=0;j<per&&off+j<used;++j)hp_set(node+14,j,1);
            rc=hp_fstage(x,f,(uint64_t)(t->n+i)*t->size,node,t->size);
        }
        hp_free(x,node);if(rc)return rc;
    }
    /* Freed B-tree nodes must contain zeroes, not stale records. */
    for(uint32_t i=used;i<total;++i){int rc=hp_fstage(x,f,(uint64_t)i*t->size,NULL,t->size);if(rc)return rc;}
    return IFS_FS_OK;
}
static int hp_rebuild(HpTxn *x)
{
    int rc=hp_pack(x,&x->cat,NULL,&x->ct);
    if(!rc)rc=hp_tree_size(x,&x->ct,&x->cf,x->blocks);
    if(!rc)rc=hp_putfork(x,4,0,x->vh+272,&x->cf);
    if(!rc&&x->attr_dirty){
        rc=hp_pack(x,NULL,&x->attrs,&x->at);
        if(!rc)rc=hp_tree_size(x,&x->at,&x->af,x->blocks);
        if(!rc)rc=hp_putfork(x,8,0,x->vh+352,&x->af);
        if(!rc)rc=hp_tree_stage(x,&x->at,&x->af,x->attrs.n,2);
    }
    if(!rc)rc=hp_pack(x,&x->ext,NULL,&x->et);
    if(!rc)rc=hp_tree_size(x,&x->et,&x->ef,8);
    if(!rc)rc=hp_putfork(x,3,0,x->vh+192,&x->ef);
    if(!rc)rc=hp_tree_stage(x,&x->ct,&x->cf,x->cat.n,1);
    if(!rc)rc=hp_tree_stage(x,&x->et,&x->ef,x->ext.n,0);
    return rc;
}
static void hp_j16(uint8_t *p,uint32_t n,int le)
{if(le){p[0]=(uint8_t)n;p[1]=(uint8_t)(n>>8);}else hp16(p,n);}
static void hp_j32(uint8_t *p,uint32_t n,int le)
{if(le){hp_j16(p,n,1);hp_j16(p+2,n>>16,1);}else hp32(p,n);}
static void hp_j64(uint8_t *p,uint64_t n,int le)
{if(le){hp_j32(p,(uint32_t)n,1);hp_j32(p+4,(uint32_t)(n>>32),1);}else hp64(p,n);}
static int hp_jring_write(HpTxn *x,uint64_t pos,const void *data,uint32_t n)
{
    const uint8_t *p=data;
    while(n){
        uint64_t tail=x->v->journal_size-pos;
        uint32_t take=tail<n?(uint32_t)tail:n;
        int rc=hp_write(x,x->v->journal_offset+pos,p,take);
        if(rc)return rc;
        p+=take;n-=take;pos=journal_advance(x->v,pos,take);
    }
    return IFS_FS_OK;
}
static int hp_jheader_write(HpTxn *x,uint8_t *header,uint64_t start,uint64_t end,uint32_t seq,int le)
{
    hp_j64(header+8,start,le);hp_j64(header+16,end,le);hp_j32(header+44,seq,le);
    hp_j32(header+36,journal_checksum_v2(header,44,36),le);
    int rc=hp_write(x,x->v->journal_offset,header,x->sector);
    return !rc&&x->h->flush(x->h->context)?IFS_FS_IO_ERROR:rc;
}
static int hp_patch_changed(HpTxn *x,HpPatch *p)
{return memcmp(p->bytes,p->bytes+x->sector,x->sector)!=0;}
static HpPatch *hp_next_changed(HpTxn *x,HpPatch *p)
{while(p&&!hp_patch_changed(x,p))p=p->next;return p;}
/* Write-ahead protocol: complete the ring before exposing its first
 * block list; flush the committed journal before modifying home blocks;
 * retire the transaction only after a durable home-block flush. Never
 * attempt the nonjournalled rollback algorithm after publication. */
static int hp_journal_commit(HpTxn *x)
{
    HfsPlusCatalogV2 *v=x->v;
    uint8_t *header=hp_alloc(x,x->sector),*listbuf=NULL,*firstbuf=NULL,*verify=NULL;
    if(!header)return IFS_FS_NO_MEMORY;
    int rc=hp_read(x,v->journal_offset,header,x->sector),started=0;
    if(rc)goto done;
    int le=journal_u32(header+4,1)==0x12345678u;
    uint64_t start=journal_u64(header+8,le),end=journal_u64(header+16,le);
    uint32_t list=journal_u32(header+32,le),seq=journal_u32(header+44,le)+1u;
    if((!le&&rd32(header+4)!=0x12345678u)||journal_u32(header,le)!=0x4a4e4c78u||
       journal_u64(header+24,le)!=v->journal_size||journal_u32(header+40,le)!=x->sector||
       start!=end||start<x->sector||start>=v->journal_size||start%x->sector||
       list<48u||list%x->sector||list>v->journal_size-x->sector||
       journal_checksum_v2(header,44,36)!=journal_u32(header+36,le)){
        rc=IFS_FS_CORRUPT;goto done;
    }
    uint32_t per=(list-16u)/16u-1u;
    if(per>65534u)per=65534u;
    if(!per||per>(UINT32_MAX-list)/x->sector)per=(UINT32_MAX-list)/x->sector;
    if(!per){rc=IFS_FS_UNSUPPORTED;goto done;}
    uint64_t count=0,info=(uint64_t)v->journal_info_block*x->unit;
    for(HpPatch *p=hp_next_changed(x,x->head);p;p=hp_next_changed(x,p->next)){
        uint64_t stop=p->at+x->sector;
        if((p->at<v->journal_offset+v->journal_size&&stop>v->journal_offset)||
           (p->at<info+x->unit&&stop>info)){rc=IFS_FS_CORRUPT;goto done;}
        ++count;
    }
    if(!count)goto done;
    uint64_t groups=count/per+(count%per!=0),capacity=v->journal_size-x->sector;
    if(count>capacity/x->sector||groups>(capacity-count*x->sector)/list||
       count*x->sector+groups*list>=capacity){rc=IFS_FS_NO_SPACE;goto done;}
    listbuf=hp_alloc(x,list);firstbuf=hp_alloc(x,list);
    if(x->verify_patches)verify=hp_alloc(x,x->sector);
    if(!listbuf||!firstbuf||(x->verify_patches&&!verify)){rc=IFS_FS_NO_MEMORY;goto done;}
    if(hp_cancel(x)){rc=IFS_FS_BUSY;goto done;}
    /* Invalidate stale ring data at the transaction start before writing
     * its payload, including when an Apple reader scans beyond jhdr.end. */
    memset(listbuf,0,x->sector);started=1;
    rc=hp_jring_write(x,start,listbuf,x->sector);
    if(!rc&&x->h->flush(x->h->context))rc=IFS_FS_IO_ERROR;
    uint64_t pos=start,left=count;
    HpPatch *patch=hp_next_changed(x,x->head);
    for(uint64_t g=0;g<groups&&!rc;++g){
        uint32_t n=left<per?(uint32_t)left:per;
        uint8_t *buf=g?listbuf:firstbuf;
        memset(buf,0,list);
        hp_j16(buf,per+1u,le);hp_j16(buf+2,n+1u,le);
        hp_j32(buf+4,list+n*x->sector,le);hp_j32(buf+12,g?1u:3u,le);
        hp_j32(buf+28,seq,le);
        uint64_t data=journal_advance(v,pos,list);
        for(uint32_t i=0;i<n&&!rc;++i){
            if(hp_cancel(x)){rc=IFS_FS_BUSY;break;}
            uint8_t *entry=buf+32u+16u*i;
            hp_j64(entry,patch->at/x->sector,le);hp_j32(entry+8,x->sector,le);
            hp_j32(entry+12,journal_checksum_v2(patch->bytes+x->sector,x->sector,UINT32_MAX),le);
            rc=hp_jring_write(x,data,patch->bytes+x->sector,x->sector);
            data=journal_advance(v,data,x->sector);patch=hp_next_changed(x,patch->next);
        }
        if(rc)break;
        hp_j32(buf+8,journal_checksum_v2(buf,32,8),le);
        if(g)rc=hp_jring_write(x,pos,buf,list);
        pos=data;left-=n;
    }
    if(!rc&&x->h->flush(x->h->context))rc=IFS_FS_IO_ERROR;
    if(!rc)rc=hp_jring_write(x,start,firstbuf,list);
    if(!rc&&x->h->flush(x->h->context))rc=IFS_FS_IO_ERROR;
    if(!rc)rc=hp_jheader_write(x,header,start,pos,seq,le);
    /* Once the journal has been published, complete the transaction
     * despite cancellation, or leave it available for replay. */
    for(HpPatch *p=hp_next_changed(x,x->head);p&&!rc;p=hp_next_changed(x,p->next))
        rc=hp_write(x,p->at,p->bytes+x->sector,x->sector);
    if(!rc&&x->h->flush(x->h->context))rc=IFS_FS_IO_ERROR;
    if(!rc&&verify)for(HpPatch *p=hp_next_changed(x,x->head);p&&!rc;p=hp_next_changed(x,p->next)){
        rc=hp_read(x,p->at,verify,x->sector);
        if(!rc&&memcmp(verify,p->bytes+x->sector,x->sector))rc=IFS_FS_IO_ERROR;
    }
    if(!rc)rc=hp_jheader_write(x,header,pos,pos,seq,le);
done:
    if(rc&&started)v->mutation_fault=1;
    hp_free(x,verify);hp_free(x,firstbuf);hp_free(x,listbuf);hp_free(x,header);
    return rc;
}
static int hp_reload_commit(HpTxn *x)
{
    HfsPlusCatalogV2 fresh;int rc=hfsplus_catalog_open_v2(x->h,&fresh);
    if(rc){x->v->mutation_fault=1;return rc;}
    hfsplus_catalog_close_v2(x->v);*x->v=fresh;return IFS_FS_OK;
}
static int hp_commit(HpTxn *x)
{
    int rc=hp_rebuild(x);if(rc)return rc;
    uint32_t free=0;for(uint32_t b=0;b<x->blocks;++b)if(!hp_bit(x->map,b))++free;
    hp32(x->vh+48,free);hp32(x->vh+20,hp_now(x));
    if(rd32(x->vh+68)==UINT32_MAX)return IFS_FS_NO_SPACE;
    hp32(x->vh+68,rd32(x->vh+68)+1u);
    rc=hp_fstage(x,&x->bf,0,x->map,x->mapbytes);
    if(x->v->journalled){
        hp32(x->vh+8,0x4846534au);
        if(!rc)rc=hp_stage(x,x->alt,x->vh,512);
        if(!rc)rc=hp_stage(x,1024,x->vh,512);
        if(!rc)rc=hp_journal_commit(x);
        return rc?rc:hp_reload_commit(x);
    }
    uint8_t pending[512];memcpy(pending,x->vh,512);hp32(pending+4,(rd32(pending+4)&~(1u<<8))|(1u<<11));
    if(!rc)rc=hp_stage(x,x->alt,pending,512);
    if(!rc)rc=hp_stage(x,1024,pending,512);
    if(rc)return rc;
    uint8_t *verify=NULL;
    if(x->verify_patches){verify=hp_alloc(x,x->sector);if(!verify)return IFS_FS_NO_MEMORY;}
    uint8_t dirty[512];memcpy(dirty,x->old,512);hp32(dirty+4,(rd32(dirty+4)&~(1u<<8))|(1u<<11));
    rc=hp_write(x,1024,dirty,512);if(!rc)rc=hp_write(x,x->alt,dirty,512);
    if(!rc&&x->h->flush(x->h->context))rc=IFS_FS_IO_ERROR;
    HpPatch *attempted=NULL;
    if(!rc)for(HpPatch *p=x->head;p;p=p->next){
        if(hp_cancel(x)){rc=IFS_FS_BUSY;break;}attempted=p;rc=hp_write(x,p->at,p->bytes+x->sector,x->sector);if(rc)break;
    }
    if(!rc&&x->h->flush(x->h->context))rc=IFS_FS_IO_ERROR;
    if(!rc&&verify)for(HpPatch *p=x->head;p;p=p->next){
        if(hp_cancel(x)){rc=IFS_FS_BUSY;break;}
        rc=hp_read(x,p->at,verify,x->sector);if(rc)break;
        if(memcmp(verify,p->bytes+x->sector,x->sector)){rc=IFS_FS_IO_ERROR;break;}
    }
    hp_free(x,verify);
    if(!rc)rc=hp_write(x,x->alt,x->vh,512);
    if(!rc&&x->h->flush(x->h->context))rc=IFS_FS_IO_ERROR;
    if(!rc)rc=hp_write(x,1024,x->vh,512);
    if(!rc&&x->h->flush(x->h->context))rc=IFS_FS_IO_ERROR;
    if(rc){
        int bad=0;for(HpPatch *p=attempted;p;p=p->prev)if(hp_write(x,p->at,p->bytes,x->sector))bad=1;
        if(hp_write(x,1024,x->old,512))bad=1;
        if(hp_write(x,x->alt,x->oldalt,512))bad=1;
        if(x->h->flush(x->h->context))bad=1;
        if(bad){x->v->mutation_fault=1;(void)hp_write(x,1024,dirty,512);(void)x->h->flush(x->h->context);}
        return rc;
    }
    return hp_reload_commit(x);
}
static int hp_check_namespace(HpTxn *x);
static int hp_resize_extent(HpTxn *x,HpFork *f,uint32_t start,uint32_t count,uint32_t max)
{
    if(!count)return IFS_FS_OK;
    if(f->n&&f->e[f->n-1u].start+f->e[f->n-1u].count==start){
        f->e[f->n-1u].count+=count;return IFS_FS_OK;
    }
    if(f->n>=max)return IFS_FS_NO_SPACE;
    int rc=hp_reserve(x,(void **)&f->e,&f->cap,f->n+1u,sizeof(*f->e));
    if(!rc)f->e[f->n++]=(HfsPlusExtentV2){start,count};
    return rc;
}
/* Retain the part of each extent that already fits. Copy every removed
 * allocation block into a confirmed-free lower block before publishing
 * any changed extent descriptors. Source blocks remain readable until
 * the atomic journal or staged non-journalled commit. */
static int hp_evict_fork(HpTxn *x,HpFork *f,uint32_t limit,uint32_t max,int *changed)
{
    *changed=0;
    for(uint32_t i=0;i<f->n;++i)
        if(f->e[i].start+f->e[i].count>limit){*changed=1;break;}
    if(!*changed)return IFS_FS_OK;
    uint8_t *data=hp_alloc(x,x->unit);
    if(!data)return IFS_FS_NO_MEMORY;
    HpFork next={.blocks=f->blocks,.size=f->size,.clump=f->clump};
    uint32_t cursor=0;int rc=IFS_FS_OK;
    for(uint32_t i=0;i<f->n&&!rc;++i){
        uint32_t start=f->e[i].start,count=f->e[i].count;
        uint32_t kept=start<limit?limit-start:0;
        if(kept>count)kept=count;
        rc=hp_resize_extent(x,&next,start,kept,max);
        for(uint32_t j=kept;j<count&&!rc;++j){
            if(hp_cancel(x)){rc=IFS_FS_BUSY;break;}
            while(cursor<limit&&!hp_available(x,cursor)){
                ++cursor;
                if(!(cursor&4095u)&&hp_cancel(x)){rc=IFS_FS_BUSY;break;}
            }
            if(rc)break;
            if(cursor==limit){rc=IFS_FS_NO_SPACE;break;}
            rc=hp_read(x,(uint64_t)(start+j)*x->unit,data,x->unit);
            if(!rc)rc=hp_stage(x,(uint64_t)cursor*x->unit,data,x->unit);
            if(!rc)rc=hp_resize_extent(x,&next,cursor,1,max);
            if(!rc){hp_set(x->map,cursor++,1);hp_set(x->map,start+j,0);}
        }
    }
    hp_free(x,data);
    if(!rc){hp_fork_free(x,f);*f=next;memset(&next,0,sizeof(next));}
    hp_fork_free(x,&next);return rc;
}
/* A fork-valued attribute owns its continuation keys in the attributes
 * tree. Rewrite those records without deleting the newly relocated
 * allocation or changing the attribute's data or logical length. */
static int hp_resize_attr_fork(HpTxn *x,uint32_t at,HpFork *f,uint32_t *next_at)
{
    uint8_t key[268];uint32_t k=2u+rd16(x->attrs.r[at].raw);
    if(k>sizeof(key))return IFS_FS_CORRUPT;
    memcpy(key,x->attrs.r[at].raw,k);
    uint32_t end=hp_attr_group_end(x,at);
    while(end>at){hp_attr_delete(x,at);--end;}
    uint32_t logical=0;int rc=IFS_FS_OK;
    for(uint32_t i=0;i<f->n&&!rc;){
        uint8_t rec[356]={0};memcpy(rec,key,k);
        uint8_t *d=rec+k,*ext;uint32_t total;
        if(!i){
            hp32(d,0x20u);hp64(d+8,f->size);hp32(d+16,f->clump);hp32(d+20,f->blocks);
            ext=d+24;total=k+88u;
        }else{
            hp32(rec+8,logical);hp32(d,0x30u);ext=d+8;total=k+72u;
        }
        for(unsigned j=0;j<8u&&i<f->n;++j,++i){
            hp32(ext+8*j,f->e[i].start);hp32(ext+8*j+4,f->e[i].count);logical+=f->e[i].count;
        }
        rc=hp_attr_add(x,at++,rec,total);
    }
    if(!rc&&logical!=f->blocks)rc=IFS_FS_CORRUPT;
    if(!rc){*next_at=at;x->attr_dirty=1;}
    return rc;
}
static int hp_resize_evacuate(HpTxn *x,uint32_t limit)
{
    int rc=IFS_FS_OK,changed=0;
    /* The volume header contains the five native special-file forks.
     * The extents file must remain bootstrappable from eight descriptors. */
    HpFork *special[]={&x->bf,&x->ef,&x->cf,&x->af,&x->sf};
    const uint32_t ids[]={6,3,4,8,7};
    for(unsigned i=0;i<5u&&!rc;++i){
        rc=hp_evict_fork(x,special[i],limit,i==1u?8u:x->blocks,&changed);
        if(!rc&&changed)rc=hp_putfork(x,ids[i],0,x->vh+112+80*i,special[i]);
    }
    for(uint32_t i=0;i<x->cat.n&&!rc;++i){
        HpRec *r=&x->cat.r[i];uint8_t *d=hp_value(r);
        if(rd16(d)!=2||hp_journal_reserved(x,r))continue;
        for(unsigned k=0;k<2u&&!rc;++k){
            HpFork f={0};uint8_t *raw=d+(k?168:88);
            rc=hp_getfork(x,hp_id(r),k?255u:0u,raw,&f);
            if(!rc)rc=hp_evict_fork(x,&f,limit,x->blocks,&changed);
            if(!rc&&changed)rc=hp_putfork(x,hp_id(r),k?255u:0u,raw,&f);
            hp_fork_free(x,&f);
        }
    }
    for(uint32_t i=0;i<x->attrs.n&&!rc;){
        uint32_t next=hp_attr_group_end(x,i);
        uint8_t *r=x->attrs.r[i].raw,*d=r+2u+rd16(r);
        if(rd32(d)==0x20u){
            HpFork f={0};rc=hp_attr_getfork(x,i,&f);
            if(!rc)rc=hp_evict_fork(x,&f,limit,x->blocks,&changed);
            if(!rc&&changed)rc=hp_resize_attr_fork(x,i,&f,&next);
            hp_fork_free(x,&f);
        }
        i=next;
    }
    return rc;
}
/* Resize the actual allocation geometry, not the enclosing host media.
 * The old alternate header is retired and the new header and bitmap are
 * committed with the catalogue/extents transaction. Relocate ordinary
 * data, resource, special-file and attribute forks out of the removed
 * tail. Journalled volumes use native geometry-aware journal replay. */
int hfsplus_catalog_resize_v2(HfsPlusCatalogV2 *v,uint64_t bytes,uint32_t flags)
{
    if(!v||!v->host||flags||!v->block_bytes||bytes%v->block_bytes||
       bytes<4096u||bytes>v->host->volume_bytes||
       bytes/v->block_bytes>UINT32_MAX)return IFS_FS_INVALID;
    const IfsFsHostRuntimeV2 *h=v->host;
    if(h->capabilities&IFS_FS_HOST_READ_ONLY)return IFS_FS_ACCESS;
    if(v->journalled&&bytes%h->logical_sector_bytes)return IFS_FS_INVALID;
    HpTxn *x=h->allocate(h->context,sizeof(*x));if(!x)return IFS_FS_NO_MEMORY;
    memset(x,0,sizeof(*x));int rc=hp_load(x,v,0);
    const uint32_t wanted=(uint32_t)(bytes/v->block_bytes);
    if(rc||wanted==v->blocks)goto done;
    rc=hp_check_namespace(x);if(rc)goto done;
    const uint32_t oldblocks=x->blocks;
    const uint64_t oldalt=x->alt,newalt=bytes-1024u;
    const uint32_t oldtail=(uint32_t)(oldalt/x->unit),newtail=(uint32_t)(newalt/x->unit);
    const uint32_t front=(1536u+x->unit-1u)/x->unit;
    if(newtail<front){rc=IFS_FS_NO_SPACE;goto done;}
    /* Exclude only the old reserved header blocks from the tail test.
     * Evacuate owned forks first. The journal and physical bad-block
     * reservations may not be silently moved or discarded. */
    if(newtail<oldtail){
        int occupied=0;
        for(uint32_t b=newtail;b<oldtail;++b){
            if(hp_cancel(x)){rc=IFS_FS_BUSY;goto done;}
            if(hp_bit(x->map,b)){occupied=1;break;}
        }
        if(occupied){rc=hp_resize_evacuate(x,newtail);if(rc)goto done;}
        for(uint32_t b=newtail;b<oldtail;++b){
            if(hp_cancel(x)){rc=IFS_FS_BUSY;goto done;}
            if(hp_bit(x->map,b)){rc=IFS_FS_NO_SPACE;goto done;}
        }
    }
    uint32_t mapbytes=wanted/8u+(wanted%8u!=0u);
    uint8_t *map=hp_alloc(x,mapbytes);
    if(!map){rc=IFS_FS_NO_MEMORY;goto done;}
    memset(map,0,mapbytes);
    uint32_t keep=oldtail<wanted?oldtail:wanted;
    for(uint32_t b=0;b<keep;++b)if(hp_bit(x->map,b))hp_set(map,b,1);
    for(uint32_t b=newtail;b<wanted;++b)hp_set(map,b,1);
    if(wanted%8u)map[mapbytes-1u]|=(uint8_t)(0xffu>>(wanted%8u));
    hp_free(x,x->map);x->map=map;x->mapbytes=mapbytes;
    x->blocks=wanted;x->alt=newalt;hp32(x->vh+44,wanted);
    if(rd32(x->vh+52)>=wanted)hp32(x->vh+52,front);
    /* Save the pre-existing bytes at the new alternate-header position
     * for the commit rollback. The old header's sector is independently
     * covered by the staged before-image. */
    rc=hp_read(x,newalt,x->oldalt,512);
    if(!rc)rc=hp_stage(x,oldalt,NULL,512);
    if(!rc&&x->bf.size<mapbytes){
        uint32_t need=mapbytes/x->unit+(mapbytes%x->unit!=0u);
        if(need<x->bf.blocks)need=x->bf.blocks;
        rc=hp_resize(x,&x->bf,need,x->blocks,1);
        if(!rc){x->bf.size=(uint64_t)x->bf.blocks*x->unit;rc=hp_putfork(x,6,0,x->vh+112,&x->bf);}
    }
    /* Allocation-file padding is reserved, not available allocation space. */
    if(!rc&&wanted<oldblocks){
        uint8_t pad[4096];memset(pad,0xff,sizeof(pad));
        for(uint64_t at=mapbytes;at<x->bf.size&&!rc;){
            if(hp_cancel(x)){rc=IFS_FS_BUSY;break;}
            uint32_t n=x->bf.size-at>sizeof(pad)?sizeof(pad):(uint32_t)(x->bf.size-at);
            rc=hp_fstage(x,&x->bf,at,pad,n);at+=n;
        }
    }
    if(!rc){x->verify_patches=1;rc=hp_commit(x);}
done:
    hp_dispose(x);h->release(h->context,x);return rc;
}
static uint32_t hp_makekey(uint8_t *p,uint32_t parent,const uint8_t *name,uint16_t n)
{hp16(p,6u+2u*n);hp32(p+2,parent);hp16(p+6,n);if(n)memcpy(p+8,name,2u*n);return 8u+2u*n;}
static HpRec *hp_find(HpTxn *x,uint32_t parent,const uint8_t *name,uint16_t n)
{
    for(uint32_t i=0;i<x->cat.n;++i){HpRec *r=&x->cat.r[i];
        if(!hp_private_record(r)&&rd32(r->raw+2)==parent&&rd16(hp_value(r))<=2&&
           !hp_name_compare(r->raw+8,rd16(r->raw+6),name,n,x->v->case_sensitive))return r;}
    return NULL;
}
static int hp_path(HpTxn *x,const char *path,int parent_only,uint32_t *parent,uint8_t name[510],uint16_t *n,HpRec **out)
{
    if(!path||path[0]!='/'||!path[1])return IFS_FS_INVALID;
    const char *p=path+1;*parent=2;*out=NULL;
    for(;;){const char *end=p;while(*end&&*end!='/')++end;
        size_t len=(size_t)(end-p);
        if(!len||(len==1&&p[0]=='.')||(len==2&&p[0]=='.'&&p[1]=='.'))return IFS_FS_INVALID;
        int rc=hp_name_encode(p,len,name,n);if(rc)return rc;
        if(hp_journal_name(x->v,*parent,name,*n))return IFS_FS_ACCESS;
        HpRec *r=hp_find(x,*parent,name,*n);
        if(!*end){*out=r;return parent_only||r?IFS_FS_OK:IFS_FS_NOT_FOUND;}
        if(!r||rd16(hp_value(r))!=1)return IFS_FS_NOT_FOUND;
        *parent=hp_id(r);p=end+1;
    }
}
static int hp_counts(HpTxn *x)
{
    uint32_t files=0,dirs=0;
    for(uint32_t i=0;i<x->cat.n;++i){
        HpRec *r=&x->cat.r[i];uint8_t *d=hp_value(r);uint32_t id=hp_id(r),par=rd32(r->raw+2);
        if(!id)continue;
        if(id!=2){HpRec *p=hp_byid(x,par);if(!p||rd16(hp_value(p))!=1)return IFS_FS_CORRUPT;}
        if(rd16(d)==1){
            uint32_t children=0,folders=0;
            for(uint32_t k=0;k<x->cat.n;++k)if(rd32(x->cat.r[k].raw+2)==id&&hp_id(&x->cat.r[k])){
                ++children;if(rd16(hp_value(&x->cat.r[k]))==1)++folders;}
            hp32(d+4,children);if(rd16(d+2)&16u)hp32(d+84,folders);if(id!=2)++dirs;
        }else ++files;
    }
    hp32(x->vh+32,files);hp32(x->vh+36,dirs);return IFS_FS_OK;
}
static int hp_thread(HpTxn *x,uint32_t id,uint32_t parent,const uint8_t *name,uint16_t n,int dir)
{
    HpRec r={0};uint32_t key=hp_makekey(r.raw,id,NULL,0);r.len=key+10u+2u*n;
    uint8_t *d=hp_value(&r);hp16(d,dir?3:4);hp32(d+4,parent);hp16(d+8,n);if(n)memcpy(d+10,name,2u*n);
    return hp_insert(x,&x->cat,&r,1);
}
static int hp_create(HpTxn *x,const char *path,uint32_t type)
{
    uint16_t mode;
    switch(type){
    case IFS_FS_ENTRY_FILE:mode=0100644u;break;
    case IFS_FS_ENTRY_DIRECTORY:mode=0040755u;break;
    case IFS_FS_ENTRY_CHAR_DEVICE:mode=0020600u;break;
    case IFS_FS_ENTRY_BLOCK_DEVICE:mode=0060600u;break;
    case IFS_FS_ENTRY_FIFO:mode=0010644u;break;
    case IFS_FS_ENTRY_SOCKET:mode=0140600u;break;
    default:return IFS_FS_UNSUPPORTED;
    }
    uint8_t name[510];uint32_t parent;uint16_t n;HpRec *r;
    int rc=hp_path(x,path,1,&parent,name,&n,&r);if(rc)return rc;if(r)return IFS_FS_EXISTS;
    uint32_t id=rd32(x->vh+64);if(id<16||id==UINT32_MAX||hp_byid(x,id))return IFS_FS_NO_SPACE;
    HpRec rec={0};uint32_t key=hp_makekey(rec.raw,parent,name,n);uint8_t *d=rec.raw+key;
    int dir=type==IFS_FS_ENTRY_DIRECTORY;rec.len=key+(dir?88u:248u);
    hp16(d,dir?1:2);hp16(d+2,dir?0:2);hp32(d+8,id);
    uint32_t now=hp_now(x);for(unsigned i=12;i<=24;i+=4)hp32(d+i,now);
    hp16(d+42,mode);
    rc=hp_insert(x,&x->cat,&rec,1);if(!rc)rc=hp_thread(x,id,parent,name,n,dir);
    if(!rc){hp32(x->vh+64,id+1u);rc=hp_counts(x);}return rc;
}
static void hp_delete_cnid(HpTxn *x,uint32_t id)
{
    for(uint32_t i=0;i<x->cat.n;){
        HpRec *a=&x->cat.r[i];
        if(hp_id(a)==id||(!rd16(a->raw+6)&&rd32(a->raw+2)==id))hp_delete(&x->cat,i);
        else ++i;
    }
}
static int hp_new_cnid(HpTxn *x,uint32_t *id)
{
    *id=rd32(x->vh+64);
    if(*id<16u||*id==UINT32_MAX||hp_byid(x,*id))return IFS_FS_NO_SPACE;
    hp32(x->vh+64,*id+1u);return IFS_FS_OK;
}
static int hp_create_private(HpTxn *x,uint32_t *id)
{
    HpRec *folder=hp_private_folder(x);
    if(folder){*id=hp_id(folder);return IFS_FS_OK;}
    int rc=hp_new_cnid(x,id);if(rc)return rc;
    uint8_t name[510];unsigned n=hp_private_key(name);
    HpRec rec={0};uint32_t key=hp_makekey(rec.raw,2,name,(uint16_t)n);rec.len=key+88;
    uint8_t *d=hp_value(&rec);
    hp16(d,1);if(x->v->variant==5u)hp16(d+2,16);
    hp32(d+8,*id);uint32_t now=hp_now(x);
    for(unsigned i=12;i<=24;i+=4)hp32(d+i,now);
    hp16(d+42,0040700u);hp16(d+56,0x5000u);
    rc=hp_insert(x,&x->cat,&rec,1);
    if(!rc)rc=hp_thread(x,*id,2,name,(uint16_t)n,1);
    return rc;
}
static int hp_create_stub(HpTxn *x,uint32_t parent,const uint8_t *name,uint16_t n,uint32_t ref,uint32_t date)
{
    uint32_t id;int rc=hp_new_cnid(x,&id);if(rc)return rc;
    HpRec rec={0};uint32_t key=hp_makekey(rec.raw,parent,name,n);rec.len=key+248;
    uint8_t *d=hp_value(&rec);hp16(d,2);hp16(d+2,2);hp32(d+8,id);
    hp32(d+12,date);hp32(d+44,ref);
    hp32(d+48,0x686c6e6bu);hp32(d+52,0x6866732bu);hp16(d+56,0x0100u);
    rc=hp_insert(x,&x->cat,&rec,1);
    if(!rc)rc=hp_thread(x,id,parent,name,n,0);
    return rc;
}
static int hp_hardlink(HpTxn *x,const char *existing,const char *new_path)
{
    uint8_t oldname[510],name[510];uint32_t oldparent,parent;uint16_t oldn,n;
    HpRec *src,*dst;int rc=hp_path(x,existing,0,&oldparent,oldname,&oldn,&src);if(rc)return rc;
    uint32_t id=hp_id(src),ref=hp_stub(src)?rd32(hp_value(src)+44):0;
    HpRec *b=src;rc=hp_resolve(x,&b);if(rc)return rc;
    uint8_t *d=hp_value(b);
    if(rd16(d)!=2||(rd16(d+42)&0170000u)!=0100000u)return IFS_FS_UNSUPPORTED;
    if((rd16(d+2)&1u)||(d[40]&2u)||(d[41]&2u))return IFS_FS_ACCESS;
    rc=hp_path(x,new_path,1,&parent,name,&n,&dst);if(rc)return rc;if(dst)return IFS_FS_EXISTS;
    uint32_t hidden;rc=hp_create_private(x,&hidden);if(rc)return rc;
    HpRec *folder=hp_byid(x,hidden);if(!folder)return IFS_FS_CORRUPT;
    uint32_t date=rd32(hp_value(folder)+12);
    src=hp_byid(x,id);if(!src)return IFS_FS_CORRUPT;
    if(ref){
        b=src;rc=hp_resolve(x,&b);if(rc)return rc;
        d=hp_value(b);uint32_t count=rd32(d+44);
        if(count==UINT32_MAX)return IFS_FS_NO_SPACE;
        hp32(d+44,count+1);hp32(d+20,hp_now(x));
    }else{
        ref=id&0x3fffffffu;if(!ref)ref=1;
        uint32_t start=ref;
        while(hp_inode_record(x,hidden,ref)){
            ref=ref==0x3fffffffu?1u:ref+1u;
            if(ref==start)return IFS_FS_NO_SPACE;
        }
        char ascii[16];unsigned units=hp_link_name(ref,ascii);uint8_t inode_name[32];
        for(unsigned i=0;i<units;++i)hp16(inode_name+2*i,(uint8_t)ascii[i]);
        HpRec rec={0};uint32_t key=hp_makekey(rec.raw,hidden,inode_name,(uint16_t)units);rec.len=key+248;
        memcpy(hp_value(&rec),hp_value(src),248);
        hp16(hp_value(&rec)+2,rd16(hp_value(&rec)+2)|2u);
        hp32(hp_value(&rec)+44,2);hp32(hp_value(&rec)+20,hp_now(x));
        /* Keep the original CNID (fork and attribute ownership). */
        hp_delete_cnid(x,id);
        rc=hp_insert(x,&x->cat,&rec,1);
        if(!rc)rc=hp_thread(x,id,hidden,inode_name,(uint16_t)units,0);
        if(!rc)rc=hp_create_stub(x,oldparent,oldname,oldn,ref,date);
        if(rc)return rc;
    }
    rc=hp_create_stub(x,parent,name,n,ref,date);
    if(!rc)rc=hp_counts(x);
    if(!rc)rc=hp_validate_links(x);
    return rc;
}
static int hp_erase(HpTxn *x,uint32_t id)
{
    HpRec *r=hp_byid(x,id);if(!r||id==2)return IFS_FS_INVALID;
    if(hp_stub(r)){
        HpRec *b=r;int rc=hp_resolve(x,&b);if(rc)return rc;
        uint8_t *d=hp_value(b);uint32_t bid=hp_id(b),count=rd32(d+44);
        if((rd16(d+2)&1u)||(d[40]&2u)||(d[41]&2u))return IFS_FS_ACCESS;
        hp32(d+44,count-1u);hp32(d+20,hp_now(x));
        hp_delete_cnid(x,id);
        return count==1u?hp_erase(x,bid):IFS_FS_OK;
    }
    uint8_t *d=hp_value(r);unsigned type=rd16(d),flags=rd16(d+2);
    if((flags&1u)||(d[40]&2u)||(d[41]&2u))return IFS_FS_ACCESS;
    if(type==1){for(uint32_t i=0;i<x->cat.n;++i)if(rd32(x->cat.r[i].raw+2)==id&&hp_id(&x->cat.r[i]))return IFS_FS_ACCESS;}
    else if(type==2){
        for(unsigned k=0;k<2;++k){
            HpFork f={0};uint8_t *raw=d+(k?168:88);
            int rc=hp_getfork(x,id,k?255:0,raw,&f);
            if(!rc)rc=hp_resize(x,&f,0,x->blocks,0);
            if(!rc){f.size=0;rc=hp_putfork(x,id,k?255:0,raw,&f);}
            hp_fork_free(x,&f);if(rc)return rc;
        }
    }else return IFS_FS_CORRUPT;
    for(uint32_t i=0;i<x->attrs.n;){
        if(rd32(x->attrs.r[i].raw+4)==id){
            int rc=hp_attr_delete_value(x,i);if(rc)return rc;
        }else ++i;
    }
    for(uint32_t i=0;i<x->cat.n;){HpRec *a=&x->cat.r[i];if(hp_id(a)==id||(!rd16(a->raw+6)&&rd32(a->raw+2)==id))hp_delete(&x->cat,i);else ++i;}
    return IFS_FS_OK;
}
/* Apple's private metadata directory retains open-but-unlinked CNIDs
 * under temp<CNID>. Preserve fork and attribute ownership until last close. */
static uint16_t hp_temp_key(uint32_t id,uint8_t name[510])
{
    static const char prefix[]="temp";uint8_t digits[10];unsigned n=0;
    do{digits[n++]=(uint8_t)('0'+id%10u);id/=10u;}while(id);
    for(unsigned i=0;i<4u;++i)hp16(name+2*i,(uint8_t)prefix[i]);
    for(unsigned i=0;i<n;++i)hp16(name+8+2*i,digits[n-1u-i]);
    return (uint16_t)(4u+n);
}
static int hp_is_temp(uint32_t folder,HpRec *r)
{
    if(!folder||!hp_id(r)||rd32(r->raw+2)!=folder||
       rd16(hp_value(r))!=2||hp_stub(r))return 0;
    uint8_t key[510];uint16_t n=hp_temp_key(hp_id(r),key);
    return rd16(r->raw+6)==n&&!memcmp(r->raw+8,key,2u*n);
}
static int hp_defer_erase(HpTxn *x,uint32_t id,uint32_t *orphan)
{
    HpRec *r=hp_byid(x,id),*b=r;
    if(!r)return IFS_FS_NOT_FOUND;
    int rc=hp_resolve(x,&b);if(rc)return rc;
    uint8_t *d=hp_value(b);
    if(rd16(d)!=2||(rd16(d+42)&0170000u)!=0100000u)return IFS_FS_BUSY;
    if((rd16(d+2)&1u)||(d[40]&2u)||(d[41]&2u))return IFS_FS_ACCESS;
    uint32_t bid=hp_id(b);
    int stub=hp_stub(r);
    if(stub&&rd32(d+44)>1u)return hp_erase(x,id);
    uint32_t hidden;rc=hp_create_private(x,&hidden);if(rc)return rc;
    b=hp_byid(x,bid);if(!b)return IFS_FS_CORRUPT;
    uint8_t name[510];uint16_t n=hp_temp_key(bid,name);
    if(hp_find(x,hidden,name,n))return IFS_FS_CORRUPT;
    HpRec rec={0};uint32_t key=hp_makekey(rec.raw,hidden,name,n);rec.len=key+248u;
    memcpy(hp_value(&rec),hp_value(b),248u);
    d=hp_value(&rec);hp16(d+2,rd16(d+2)|2u);hp32(d+44,0);hp32(d+20,hp_now(x));
    if(stub)hp_delete_cnid(x,id);
    hp_delete_cnid(x,bid);
    rc=hp_insert(x,&x->cat,&rec,1);
    if(!rc)rc=hp_thread(x,bid,hidden,name,n,0);
    if(!rc)*orphan=bid;
    return rc;
}
static int hp_rename(HpTxn *x,const char *from,const char *to,uint32_t *orphan)
{
    uint8_t name[510],oldname[510];uint32_t parent,oldparent;uint16_t n,oldn;HpRec *src,*dst;
    int rc=hp_path(x,from,0,&oldparent,oldname,&oldn,&src);if(rc)return rc;
    uint32_t id=hp_id(src);int dir=rd16(hp_value(src))==1;
    HpRec *backing=src;rc=hp_resolve(x,&backing);if(rc)return rc;
    if((rd16(hp_value(backing)+2)&1u)||(hp_value(backing)[40]&2u)||(hp_value(backing)[41]&2u))return IFS_FS_ACCESS;
    rc=hp_path(x,to,1,&parent,name,&n,&dst);if(rc)return rc;
    if(dir){uint32_t p=parent;for(uint32_t i=0;p!=2;++i){if(p==id)return IFS_FS_INVALID;HpRec *a=hp_byid(x,p);if(!a||i>=x->cat.n)return IFS_FS_CORRUPT;p=rd32(a->raw+2);}}
    if(dst&&hp_id(dst)!=id){HpRec *other=dst;rc=hp_resolve(x,&other);if(rc)return rc;if(hp_id(other)==hp_id(backing))return IFS_FS_OK;}
    if(dst&&hp_id(dst)!=id){if(dir!=(rd16(hp_value(dst))==1))return IFS_FS_INVALID;rc=orphan?hp_defer_erase(x,hp_id(dst),orphan):hp_erase(x,hp_id(dst));if(rc)return rc;}
    src=hp_byid(x,id);if(!src)return IFS_FS_CORRUPT;
    HpRec rec={0};uint32_t key=hp_makekey(rec.raw,parent,name,n);rec.len=key+(dir?88u:248u);
    memcpy(rec.raw+key,hp_value(src),rec.len-key);if(!dir)hp16(rec.raw+key+2,rd16(rec.raw+key+2)|2u);
    for(uint32_t i=0;i<x->cat.n;){HpRec *a=&x->cat.r[i];if(hp_id(a)==id||(!rd16(a->raw+6)&&rd32(a->raw+2)==id))hp_delete(&x->cat,i);else ++i;}
    rc=hp_insert(x,&x->cat,&rec,1);if(!rc)rc=hp_thread(x,id,parent,name,n,dir);return rc?rc:hp_counts(x);
}
/* Convert a native compressed data fork to an ordinary data fork as
 * part of the same allocation/catalogue/attribute transaction as the
 * caller's write or resize. No changes reach media before commit.
 * Inline compression may coexist with a genuine resource fork; only
 * type 4 uses that fork as private compressed-data storage. */
static int hp_compressed_data(HpTxn *x,HpRec *r,uint64_t offset,const void *data,uint32_t bytes,int trunc)
{
    uint8_t *d=hp_value(r),key[268];uint32_t id=hp_id(r);
    int rc=hp_attr_key(key,id,"com.apple.decmpfs");if(rc)return rc;
    int found;uint32_t index=hp_attr_position(x,key,&found);
    if(!found)return IFS_FS_CORRUPT;
    const uint8_t *a=x->attrs.r[index].raw,*value=a+2u+rd16(a);
    if(rd32(value)!=0x10u)return IFS_FS_UNSUPPORTED;
    if(rd32(value+12)<16u||journal_u32(value+16,1)!=0x636d7066u)return IFS_FS_CORRUPT;
    uint32_t type=journal_u32(value+20,1);
    if(type!=1u&&type!=3u&&type!=4u&&(type<7u||type>12u))return IFS_FS_UNSUPPORTED;
    HfsPlusEntry e={.id=id,.type=IFS_FS_ENTRY_FILE,.compressed=1u};
    parse_fork(d+88,&e.fork);e.fork.owner=id;
    parse_fork(d+168,&e.resource);e.resource.owner=id;e.resource.kind=255u;
    uint64_t old=0;rc=hp_decmpfs(x->v,&e,0,NULL,0,&old,0);if(rc)return rc;
    uint64_t size=trunc?offset:offset+bytes>old?offset+bytes:old;
    if(size>(uint64_t)x->blocks*x->unit)return IFS_FS_NO_SPACE;
    /* Old sectors remain readable from the original mount snapshot
     * even after their allocation bits are freed in the staged map. */
    if(type==4u||type==8u||type==10u||type==12u){
        HpFork rf={0};
        rc=hp_getfork(x,id,255u,d+168,&rf);
        if(!rc)rc=hp_resize(x,&rf,0,x->blocks,0);
        if(!rc){rf.size=0;rc=hp_putfork(x,id,255u,d+168,&rf);}
        hp_fork_free(x,&rf);
        if(rc)return rc;
    }
    HpFork f={.clump=rd32(d+96)};
    uint64_t wanted=size/x->unit+(size%x->unit!=0u);
    rc=hp_resize(x,&f,(uint32_t)wanted,x->blocks,1);
    uint64_t keep=old<size?old:size;
    const uint32_t limit=1024u*1024u;
    uint32_t chunk=keep<limit?(uint32_t)keep:limit;
    uint8_t *buffer=NULL;
    if(!rc&&chunk){buffer=hp_alloc(x,chunk);if(!buffer)rc=IFS_FS_NO_MEMORY;}
    for(uint64_t at=0;!rc&&at<keep;){
        if(hp_cancel(x)){rc=IFS_FS_BUSY;break;}
        uint32_t n=keep-at<chunk?(uint32_t)(keep-at):chunk;
        rc=hp_decmpfs(x->v,&e,at,buffer,n,NULL,1);
        if(!rc)rc=hp_fstage(x,&f,at,buffer,n);
        at+=n;
    }
    hp_free(x,buffer);
    if(!rc&&!trunc)rc=hp_fstage(x,&f,offset,data,bytes);
    if(!rc){f.size=size;rc=hp_putfork(x,id,0,d+88,&f);}
    hp_fork_free(x,&f);
    if(!rc)rc=hp_attr_delete_value(x,index);
    if(!rc){
        d[41]&=(uint8_t)~0x20u;
        hp_attr_flags(x,r);
        hp32(d+16,hp_now(x));hp32(d+20,hp_now(x));
    }
    return rc;
}
static int hp_data_rec(HpTxn *x,HpRec *r,unsigned resource,uint64_t offset,const void *data,uint32_t bytes,int trunc)
{
    uint8_t *d=hp_value(r);if(rd16(d)!=2)return IFS_FS_INVALID;
    uint32_t kind=hp_entry_kind(rd16(d+42));
    if(kind!=IFS_FS_ENTRY_FILE&&kind!=IFS_FS_ENTRY_LINK)return IFS_FS_INVALID;
    if(hp_journal_reserved(x,r))return IFS_FS_ACCESS;
    if((rd16(d+2)&1u)||(d[40]&2u)||(d[41]&2u))return IFS_FS_ACCESS;
    if(!trunc&&!bytes)return IFS_FS_OK;
    if(offset>UINT64_MAX-bytes)return IFS_FS_NO_SPACE;
    if(d[41]&0x20u){
        if(resource)return IFS_FS_UNSUPPORTED;
        return hp_compressed_data(x,r,offset,data,bytes,trunc);
    }
    uint8_t *raw=d+(resource?168:88);uint64_t old=rd64(raw),size=trunc?offset:offset+bytes>old?offset+bytes:old;
    if(size>(uint64_t)x->blocks*x->unit)return IFS_FS_NO_SPACE;
    uint64_t wanted=size/x->unit+(size%x->unit!=0);
    HpFork f={0};int rc=hp_getfork(x,rd32(d+8),resource?255:0,raw,&f);if(rc)return rc;
    if(!trunc&&wanted<f.blocks)wanted=f.blocks;
    rc=hp_resize(x,&f,(uint32_t)wanted,x->blocks,1);
    if(!rc&&size>old){
        uint64_t at=old,end=trunc?size:offset;
        while(at<end){uint32_t n=end-at>UINT32_MAX?UINT32_MAX:(uint32_t)(end-at);rc=hp_fstage(x,&f,at,NULL,n);if(rc)break;at+=n;}
    }
    if(!rc&&!trunc)rc=hp_fstage(x,&f,offset,data,bytes);
    if(!rc&&trunc&&size<old&&size%x->unit)rc=hp_fstage(x,&f,size,NULL,x->unit-size%x->unit);
    if(!rc){f.size=size;rc=hp_putfork(x,rd32(d+8),resource?255:0,raw,&f);if(!rc){hp32(d+16,hp_now(x));hp32(d+20,hp_now(x));}}
    hp_fork_free(x,&f);return rc;
}
static int hp_data(HpTxn *x,const char *path,unsigned resource,uint64_t offset,const void *data,uint32_t bytes,int trunc)
{uint8_t name[510];uint32_t parent;uint16_t n;HpRec *r;int rc=hp_path(x,path,0,&parent,name,&n,&r);if(rc)return rc;
    rc=hp_resolve(x,&r);if(rc)return rc;
    if((rd16(hp_value(r)+42)&0170000u)==0120000u)return IFS_FS_INVALID;
    return hp_data_rec(x,r,resource,offset,data,bytes,trunc);}
/* Native HFS+ timestamps are unsigned seconds since 1904-01-01.
 * Reject nonrepresentable values instead of wrapping the disk field. */
static int hp_metadata_time(int64_t ns,uint32_t *out)
{
    int64_t sec=ns/1000000000LL;
    if(ns<0&&ns%1000000000LL)--sec;
    sec+=2082844800LL;
    if(sec<0||sec>UINT32_MAX)return IFS_FS_INVALID;
    *out=(uint32_t)sec;return IFS_FS_OK;
}
static int hp_metadata(HpTxn *x,const char *path,const IfsFsMetadataV2 *m)
{
    uint8_t name[510];uint32_t parent;uint16_t n;HpRec *r=NULL;
    int rc=IFS_FS_OK;
    if(path&&path[0]=='/'&&!path[1])r=hp_byid(x,2);
    else rc=hp_path(x,path,0,&parent,name,&n,&r);
    if(rc)return rc;
    if(!r)return IFS_FS_CORRUPT;
    rc=hp_resolve(x,&r);if(rc)return rc;
    uint8_t *d=hp_value(r);uint16_t type=rd16(d);
    if(type!=1&&type!=2)return IFS_FS_CORRUPT;
    if((rd16(d+2)&1u)||(d[40]&2u)||(d[41]&2u))return IFS_FS_ACCESS;
    if(m->mask&IFS_FS_METADATA_MODE){
        uint32_t original=rd16(d+42),kind=original&0170000u;
        if(!kind)kind=type==1?0040000u:0100000u;
        if(m->mode>0177777u||((m->mode&0170000u)&&(m->mode&0170000u)!=kind))
            return IFS_FS_INVALID;
        hp16(d+42,kind|(m->mode&07777u));
    }
    if(m->mask&IFS_FS_METADATA_OWNER)hp32(d+32,m->owner);
    if(m->mask&IFS_FS_METADATA_GROUP)hp32(d+36,m->group);
    const uint32_t bits[]={IFS_FS_METADATA_CREATED,IFS_FS_METADATA_MODIFIED,
                          IFS_FS_METADATA_CHANGED,IFS_FS_METADATA_ACCESSED};
    const int64_t values[]={m->created_ns,m->modified_ns,m->changed_ns,m->accessed_ns};
    for(unsigned i=0;i<4;++i)if(m->mask&bits[i]){
        uint32_t stamp;rc=hp_metadata_time(values[i],&stamp);if(rc)return rc;
        hp32(d+12+4*i,stamp);
    }
    return IFS_FS_OK;
}
/* Rename the root catalogue key and its mandatory folder thread
 * together; the volume name is not a volume-header string. */
static int hp_label(HpTxn *x,const char *label)
{
    uint8_t name[510];uint16_t n=0;size_t len=0;
    if(!label||!label[0])return IFS_FS_INVALID;
    while(label[len]){if(len>=1020u)return IFS_FS_NO_SPACE;++len;}
    int rc=hp_name_encode(label,len,name,&n);
    if(rc)return rc;
    HpRec *root=hp_byid(x,2);
    if(!root||rd16(hp_value(root))!=1||rd32(root->raw+2)!=1)return IFS_FS_CORRUPT;
    if((rd16(hp_value(root)+2)&1u)||(hp_value(root)[40]&2u)||(hp_value(root)[41]&2u))return IFS_FS_ACCESS;
    HpRec rec={0};uint32_t key=hp_makekey(rec.raw,1,name,n);rec.len=key+88u;
    memcpy(rec.raw+key,hp_value(root),88u);
    for(uint32_t i=0;i<x->cat.n;){
        HpRec *a=&x->cat.r[i];
        if(hp_id(a)==2||(!rd16(a->raw+6)&&rd32(a->raw+2)==2))hp_delete(&x->cat,i);
        else ++i;
    }
    rc=hp_insert(x,&x->cat,&rec,1);
    if(!rc)rc=hp_thread(x,2,1,name,n,1);
    return rc;
}
/* Publish the link record, thread, allocation and target in one native
 * catalogue transaction. Finder's slnk/rhap pair matches Apple's format. */
static int hp_symlink(HpTxn *x,const char *path,const char *target)
{
    if(!target||!target[0])return IFS_FS_INVALID;
    uint32_t len=0;while(target[len]){if(len==4095u)return IFS_FS_NO_SPACE;++len;}
    int rc=hp_create(x,path,IFS_FS_ENTRY_FILE);if(rc)return rc;
    uint8_t name[510];uint32_t parent;uint16_t n;HpRec *r;
    rc=hp_path(x,path,0,&parent,name,&n,&r);if(rc)return rc;
    rc=hp_data_rec(x,r,0,0,target,len,0);if(rc)return rc;
    uint8_t *d=hp_value(r);
    hp16(d+42,0120777u);hp32(d+48,0x736c6e6bu);hp32(d+52,0x72686170u);
    return IFS_FS_OK;
}
static int hp_operation(HfsPlusCatalogV2 *v,const char *path,const char *other,unsigned op,uint64_t off,const void *data,uint32_t bytes)
{
    if(!v||!v->host)return IFS_FS_INVALID;
    const IfsFsHostRuntimeV2 *host=v->host;HpTxn *x=host->allocate(host->context,sizeof(*x));if(!x)return IFS_FS_NO_MEMORY;
    memset(x,0,sizeof(*x));int rc=hp_load(x,v,0);
    if(!rc){
        if(op==0)rc=hp_create(x,path,bytes);
        else if(op==1)rc=hp_data(x,path,0,off,data,bytes,0);
        else if(op==2)rc=hp_data(x,path,0,off,NULL,0,1);
        else if(op==3){uint8_t name[510];uint32_t parent;uint16_t n;HpRec *r;rc=hp_path(x,path,0,&parent,name,&n,&r);if(!rc)rc=hp_erase(x,hp_id(r));if(!rc)rc=hp_counts(x);}
        else if(op==4)rc=hp_rename(x,path,other,NULL);
        else if(op==5)rc=hp_data(x,path,1,off,data,bytes,0);
        else if(op==6)rc=hp_data(x,path,1,off,NULL,0,1);
        else if(op==7)rc=hp_metadata(x,path,data);
        else if(op==8)rc=hp_label(x,path);
        else if(op==9)rc=hp_symlink(x,path,other);
        else if(op==10)rc=hp_hardlink(x,path,other);
        else rc=IFS_FS_INVALID;
        if(!rc)rc=hp_commit(x);
    }
    hp_dispose(x);host->release(host->context,x);return rc;
}
int hfsplus_catalog_mutable_v2(HfsPlusCatalogV2 *v)
{
    if(!v||!v->host)return IFS_FS_INVALID;
    HpTxn *x=v->host->allocate(v->host->context,sizeof(*x));if(!x)return IFS_FS_NO_MEMORY;
    memset(x,0,sizeof(*x));int rc=hp_load(x,v,0);hp_dispose(x);v->host->release(v->host->context,x);return rc;
}
/* Called only with a held writable session and a known open destination.
 * Return the orphan CNID only after durable commit. */
int hfsplus_catalog_remove_open_v2(HfsPlusCatalogV2 *v,const char *path,const char *replacement,uint32_t *orphan)
{
    if(!v||!v->host||!path||!orphan)return IFS_FS_INVALID;
    *orphan=0;
    const IfsFsHostRuntimeV2 *h=v->host;
    HpTxn *x=h->allocate(h->context,sizeof(*x));if(!x)return IFS_FS_NO_MEMORY;
    memset(x,0,sizeof(*x));int rc=hp_load(x,v,0);uint32_t pending=0;
    if(!rc){
        if(replacement)rc=hp_rename(x,path,replacement,&pending);
        else{
            uint8_t name[510];uint32_t parent;uint16_t n;HpRec *r;
            rc=hp_path(x,path,0,&parent,name,&n,&r);
            if(!rc)rc=hp_defer_erase(x,hp_id(r),&pending);
            if(!rc)rc=hp_counts(x);
        }
        if(!rc)rc=hp_validate_links(x);
        if(!rc)rc=hp_commit(x);
    }
    if(!rc)*orphan=pending;
    hp_dispose(x);h->release(h->context,x);return rc;
}
/* A zero id means recovery after a new exclusive writable mount.
 * Only exact native temporary names whose decimal suffix is their own
 * CNID are reclaimed. Read-only mounts never call this routine. */
int hfsplus_catalog_reap_v2(HfsPlusCatalogV2 *v,uint32_t id)
{
    if(!v||!v->host)return IFS_FS_INVALID;
    const IfsFsHostRuntimeV2 *h=v->host;
    HpTxn *x=h->allocate(h->context,sizeof(*x));if(!x)return IFS_FS_NO_MEMORY;
    int rc=IFS_FS_OK;
    /* Commit one orphan at a time: recovery is restartable, and never
     * requires one transaction for the entire abandoned namespace. */
    for(;;){
        memset(x,0,sizeof(*x));rc=hp_load(x,v,0);uint32_t candidate=0;
        HpRec *folder=rc?NULL:hp_private_folder(x);
        uint32_t hidden=folder?hp_id(folder):0;
        for(uint32_t i=0;hidden&&!rc&&i<x->cat.n;++i){
            if(hp_cancel(x)){rc=IFS_FS_BUSY;break;}
            HpRec *r=&x->cat.r[i];uint32_t rid=hp_id(r);
            if((!id||id==rid)&&hp_is_temp(hidden,r)){
                if(rd32(hp_value(r)+44)){rc=IFS_FS_CORRUPT;break;}
                candidate=rid;break;
            }
        }
        if(!rc&&candidate){
            rc=hp_check_namespace(x);
            if(!rc)rc=hp_erase(x,candidate);
            if(!rc)rc=hp_counts(x);
            if(!rc)rc=hp_commit(x);
        }
        hp_dispose(x);
        if(rc||id||!candidate)break;
    }
    h->release(h->context,x);return rc;
}
int hfsplus_catalog_create_v2(HfsPlusCatalogV2 *v,const char *p,uint32_t type){return hp_operation(v,p,NULL,0,0,NULL,type);}
int hfsplus_catalog_append_v2(HfsPlusCatalogV2 *v,const char *p,uint64_t at,const void *data,uint32_t n)
{if(!data&&n)return IFS_FS_INVALID;return hp_operation(v,p,NULL,1,at,data,n);}
int hfsplus_catalog_truncate_v2(HfsPlusCatalogV2 *v,const char *p,uint64_t n){return hp_operation(v,p,NULL,2,n,NULL,0);}
int hfsplus_catalog_remove_v2(HfsPlusCatalogV2 *v,const char *p){return hp_operation(v,p,NULL,3,0,NULL,0);}
int hfsplus_catalog_rename_v2(HfsPlusCatalogV2 *v,const char *a,const char *b){return hp_operation(v,a,b,4,0,NULL,0);}
int hfsplus_catalog_resource_write_v2(HfsPlusCatalogV2 *v,const char *p,uint64_t at,const void *d,uint32_t n)
{if(!d&&n)return IFS_FS_INVALID;return hp_operation(v,p,NULL,5,at,d,n);}
int hfsplus_catalog_resource_truncate_v2(HfsPlusCatalogV2 *v,const char *p,uint64_t n){return hp_operation(v,p,NULL,6,n,NULL,0);}

int hfsplus_catalog_set_metadata_v2(HfsPlusCatalogV2 *v,const char *p,const IfsFsMetadataV2 *m)
{
    const uint32_t allowed=IFS_FS_METADATA_CREATED|IFS_FS_METADATA_MODIFIED|
        IFS_FS_METADATA_CHANGED|IFS_FS_METADATA_ACCESSED|IFS_FS_METADATA_MODE|
        IFS_FS_METADATA_OWNER|IFS_FS_METADATA_GROUP;
    if(!p||!m||m->structure_bytes<sizeof(*m)||!m->mask||(m->mask&~allowed))return IFS_FS_INVALID;
    return hp_operation(v,p,NULL,7,0,m,0);
}

int hfsplus_catalog_set_label_v2(HfsPlusCatalogV2 *v,const char *label)
{return hp_operation(v,label,NULL,8,0,NULL,0);}

int hfsplus_catalog_symlink_v2(HfsPlusCatalogV2 *v,const char *path,const char *target)
{return hp_operation(v,path,target,9,0,NULL,0);}

int hfsplus_catalog_hardlink_v2(HfsPlusCatalogV2 *v,const char *existing,const char *new_path)
{return hp_operation(v,existing,new_path,10,0,NULL,0);}

/* Verify the actual native CNID graph, not a reconstructed directory
 * listing. File threads are optional only when their flag is clear;
 * folder threads are mandatory. Exact UTF-16 key bytes must match. */
/* Only redundant counters and missing, unambiguous reverse catalogue
 * threads may be reconciled here. Duplicate identities, conflicting threads,
 * unreachable parents and cycles remain fatal. */
static int hp_check_namespace_counts(HpTxn *x,uint64_t *repairs)
{
    uint32_t files=0,folders=0;
    for(uint32_t i=0;i<x->cat.n;++i){
        if(hp_cancel(x))return IFS_FS_BUSY;
        HpRec *r=&x->cat.r[i];const uint8_t *d=hp_value(r);
        uint32_t id=hp_id(r),parent=rd32(r->raw+2);uint16_t type=rd16(d);
        if(!id){
            HpRec *entry=hp_byid(x,parent);
            if(!entry||rd16(r->raw+6)||type!=(rd16(hp_value(entry))==1?3:4)||
               rd32(d+4)!=rd32(entry->raw+2)||rd16(d+8)!=rd16(entry->raw+6)||
               memcmp(d+10,entry->raw+8,2u*rd16(d+8)))return IFS_FS_CORRUPT;
            continue;
        }
        if(!rd16(r->raw+6))return IFS_FS_CORRUPT;
        for(uint32_t j=i+1;j<x->cat.n;++j)if(hp_id(&x->cat.r[j])==id)return IFS_FS_CORRUPT;
        unsigned threads=0;
        for(uint32_t j=0;j<x->cat.n;++j){
            HpRec *t=&x->cat.r[j];
            if(!hp_id(t)&&rd32(t->raw+2)==id)++threads;
        }
        if(threads>1)return IFS_FS_CORRUPT;
        if(!threads&&(type==1||(type==2&&(rd16(d+2)&2u)))&&!repairs)
            return IFS_FS_CORRUPT;
        if(id==2){if(parent!=1||type!=1)return IFS_FS_CORRUPT;}
        else{
            uint32_t p=parent;
            for(uint32_t depth=0;p!=2;++depth){
                if(depth>=x->cat.n||p==id)return IFS_FS_CORRUPT;
                HpRec *ancestor=hp_byid(x,p);
                if(!ancestor||rd16(hp_value(ancestor))!=1)return IFS_FS_CORRUPT;
                p=rd32(ancestor->raw+2);
            }
        }
        if(type==1){
            uint32_t count=0,subfolders=0;
            for(uint32_t j=0;j<x->cat.n;++j){
                HpRec *child=&x->cat.r[j];
                if(hp_id(child)&&rd32(child->raw+2)==id){
                    ++count;if(rd16(hp_value(child))==1)++subfolders;
                }
            }
            if(rd32(d+4)!=count){
                if(!repairs)return IFS_FS_CORRUPT;
                hp32(hp_value(r)+4,count);++*repairs;
            }
            if((rd16(d+2)&16u)&&rd32(d+84)!=subfolders){
                if(!repairs)return IFS_FS_CORRUPT;
                hp32(hp_value(r)+84,subfolders);++*repairs;
            }
            if(id!=2)++folders;
        }else if(type==2)++files;
        else return IFS_FS_CORRUPT;
    }
    if(files!=rd32(x->vh+32)){
        if(!repairs)return IFS_FS_CORRUPT;
        hp32(x->vh+32,files);++*repairs;
    }
    if(folders!=rd32(x->vh+36)){
        if(!repairs)return IFS_FS_CORRUPT;
        hp32(x->vh+36,folders);++*repairs;
    }
    return IFS_FS_OK;
}
static int hp_check_namespace(HpTxn *x)
{return hp_check_namespace_counts(x,NULL);}
/* Replay only a complete, validated transaction whose final volume
 * header is clean. Never assert a clean unmount on behalf of a foreign
 * writer: orphan cleanup of a dirty foreign volume is separate. Keep
 * the journal active on every failure before the home-write barrier. */
int hfsplus_catalog_replay_v2(const IfsFsHostRuntimeV2 *h)
{
    if(!ifs_fs_host_v2_valid(h)||(h->capabilities&IFS_FS_HOST_READ_ONLY))
        return IFS_FS_ACCESS;
    IfsFsHostRuntimeV2 ro={0};
    memcpy(&ro,h,h->structure_bytes<sizeof(ro)?h->structure_bytes:sizeof(ro));
    ro.capabilities=(ro.capabilities|IFS_FS_HOST_READ_ONLY)&~IFS_FS_HOST_DISCARD;
    ro.write_at=NULL;ro.flush=NULL;ro.discard=NULL;
    HfsPlusCatalogV2 v={0};
    int rc=hfsplus_catalog_open_v2(&ro,&v);
    if(rc)return rc;
    if(!v.journal_replayed||v.journal_header_bytes!=h->logical_sector_bytes){
        hfsplus_catalog_close_v2(&v);return IFS_FS_UNSUPPORTED;
    }
    HpTxn *x=h->allocate(h->context,sizeof(*x));
    if(!x){hfsplus_catalog_close_v2(&v);return IFS_FS_NO_MEMORY;}
    memset(x,0,sizeof(*x));
    rc=hp_load(x,&v,1);
    if(!rc)rc=hp_check_namespace(x);
    if(!rc&&(!(rd32(x->vh+4)&(1u<<8))||
             (rd32(x->vh+4)&((1u<<15)|(1u<<7)))))rc=IFS_FS_UNSUPPORTED;
    const uint32_t sector=h->logical_sector_bytes;
    for(uint32_t i=0;i<v.journal_count&&!rc;++i)
        if(v.journal_spans[i].target%sector||v.journal_spans[i].length%sector||
           v.journal_spans[i].ring_offset%sector)rc=IFS_FS_UNSUPPORTED;
    uint8_t *header=NULL,*data=NULL,*verify=NULL;
    if(!rc){
        header=h->allocate(h->context,sector);
        data=h->allocate(h->context,sector);
        verify=h->allocate(h->context,sector);
        if(!header||!data||!verify)rc=IFS_FS_NO_MEMORY;
    }
    int le=0;
    if(!rc){
        rc=ifs_fs_host_read_bytes_v2(h,v.journal_offset,header,sector);
        if(!rc){
            le=journal_u32(header+4,1)==0x12345678u;
            if((!le&&rd32(header+4)!=0x12345678u)||
               journal_u32(header,le)!=0x4a4e4c78u||
               journal_u64(header+8,le)!=v.journal_start||
               journal_u64(header+16,le)!=v.journal_end||
               journal_u64(header+24,le)!=v.journal_size||
               journal_u32(header+40,le)!=sector||
               journal_checksum_v2(header,44,36)!=journal_u32(header+36,le))
                rc=IFS_FS_BUSY;
        }
    }
    if(!rc&&h->cancelled&&h->cancelled(h->context))rc=IFS_FS_BUSY;
    for(uint32_t i=0;i<v.journal_count&&!rc;++i){
        const HfsPlusJournalSpanV2 *s=&v.journal_spans[i];
        for(uint32_t off=0;off<s->length&&!rc;off+=sector){
            rc=journal_ring_read(&v,journal_advance(&v,s->ring_offset,off),data,sector);
            if(!rc)rc=ifs_fs_host_write_bytes_v2(h,s->target+off,data,sector);
        }
    }
    if(!rc&&h->flush(h->context))rc=IFS_FS_IO_ERROR;
    /* Compare every home sector against the final chronological overlay,
     * including sectors touched more than once by the active ring. */
    for(uint32_t i=0;i<v.journal_count&&!rc;++i){
        const HfsPlusJournalSpanV2 *s=&v.journal_spans[i];
        for(uint32_t off=0;off<s->length&&!rc;off+=sector){
            rc=catalog_read_bytes(&v,s->target+off,data,sector);
            if(!rc)rc=ifs_fs_host_read_bytes_v2(h,s->target+off,verify,sector);
            if(!rc&&memcmp(data,verify,sector))rc=IFS_FS_IO_ERROR;
        }
    }
    if(!rc){
        hp_j64(header+8,v.journal_end,le);
        hp_j32(header+36,journal_checksum_v2(header,44,36),le);
        rc=ifs_fs_host_write_bytes_v2(h,v.journal_offset,header,sector);
        if(!rc&&h->flush(h->context))rc=IFS_FS_IO_ERROR;
    }
    if(header)h->release(h->context,header);
    if(data)h->release(h->context,data);
    if(verify)h->release(h->context,verify);
    hp_dispose(x);h->release(h->context,x);hfsplus_catalog_close_v2(&v);
    return rc;
}
/* Rebuild only mandatory reverse mappings whose forward record survived
 * and whose identity and ancestry have already been verified. Insertion
 * can move the sorted record vector, so copy the key first and restart. */
static int hp_repair_threads(HpTxn *x,uint64_t *repairs)
{
    for(uint32_t i=0;i<x->cat.n;){
        if(hp_cancel(x))return IFS_FS_BUSY;
        HpRec *r=&x->cat.r[i];
        const uint8_t *d=hp_value(r);
        uint32_t id=hp_id(r);
        uint16_t type=rd16(d);
        if(!id||(type!=1&&(type!=2||!(rd16(d+2)&2u)))){++i;continue;}
        unsigned found=0;
        for(uint32_t j=0;j<x->cat.n;++j)
            if(!hp_id(&x->cat.r[j])&&rd32(x->cat.r[j].raw+2)==id){found=1;break;}
        if(found){++i;continue;}
        uint8_t name[510];uint16_t n=rd16(r->raw+6);
        uint32_t parent=rd32(r->raw+2);
        if(!n||n>255u)return IFS_FS_CORRUPT;
        memcpy(name,r->raw+8,2u*n);
        int rc=hp_thread(x,id,parent,name,n,type==1);
        if(rc)return rc;
        ++*repairs;i=0;
    }
    return hp_check_namespace(x);
}
int hfsplus_catalog_repair_v2(HfsPlusCatalogV2 *v,uint32_t flags,uint64_t *repairs)
{
    if(!repairs)return IFS_FS_INVALID;
    *repairs=0;
    if(!v||!v->host||flags)return IFS_FS_INVALID;
    const IfsFsHostRuntimeV2 *h=v->host;
    HpTxn *x=h->allocate(h->context,sizeof(*x));
    if(!x)return IFS_FS_NO_MEMORY;
    memset(x,0,sizeof(*x));
    int rc=hp_load(x,v,0);
    uint64_t count=0;
    if(!rc&&rd32(x->vh+444))rc=IFS_FS_UNSUPPORTED;
    if(!rc)rc=hp_check_namespace_counts(x,&count);
    if(!rc)rc=hp_repair_threads(x,&count);
    if(!rc&&count){
        x->verify_patches=1;
        rc=hp_commit(x);
    }
    if(!rc)*repairs=count;
    hp_dispose(x);h->release(h->context,x);
    return rc;
}
/* Issue discard only for fully verified free allocation runs. Never
 * infer free space from catalogue absence or discard partially free
 * physical sectors. No filesystem metadata is changed. */
int hfsplus_catalog_trim_v2(HfsPlusCatalogV2 *v,uint64_t offset,uint64_t length)
{
    if(!v||!v->host)return IFS_FS_INVALID;
    const IfsFsHostRuntimeV2 *h=v->host;
    if(!length||offset>h->volume_bytes||length>h->volume_bytes-offset)return IFS_FS_INVALID;
    if(v->mutation_fault)return IFS_FS_IO_ERROR;
    if(h->capabilities&IFS_FS_HOST_READ_ONLY)return IFS_FS_ACCESS;
    if(!(h->capabilities&IFS_FS_HOST_EXCLUSIVE)||!(h->capabilities&IFS_FS_HOST_DURABLE))
        return IFS_FS_ACCESS;
    if(!(h->capabilities&IFS_FS_HOST_DISCARD)||!h->discard)return IFS_FS_UNSUPPORTED;
    HfsPlusCatalogV2 fresh={0};
    int rc=hfsplus_catalog_open_v2(h,&fresh);
    if(rc)return rc;
    HpTxn *x=h->allocate(h->context,sizeof(*x));
    if(!x){hfsplus_catalog_close_v2(&fresh);return IFS_FS_NO_MEMORY;}
    memset(x,0,sizeof(*x));
    rc=hp_load(x,&fresh,0);
    if(!rc&&rd32(x->vh+444))rc=IFS_FS_UNSUPPORTED;
    if(!rc)rc=hp_check_namespace(x);
    int issued=0;
    if(!rc){
        uint64_t first=offset/x->unit+(offset%x->unit!=0);
        uint64_t end=(offset+length)/x->unit;
        if(end>x->blocks)end=x->blocks;
        const uint64_t align=h->physical_sector_bytes;
        for(uint64_t b=first;b<end;){
            if(hp_cancel(x)){rc=IFS_FS_BUSY;break;}
            if(hp_bit(x->map,(uint32_t)b)){++b;continue;}
            uint64_t begin=b++;
            while(b<end&&!hp_bit(x->map,(uint32_t)b)){
                if(hp_cancel(x)){rc=IFS_FS_BUSY;break;}
                ++b;
            }
            if(rc)break;
            uint64_t at=begin*x->unit,limit=b*x->unit;
            at+=((align-at%align)%align);
            limit-=limit%align;
            if(at>=limit)continue;
            issued=1;
            if(h->discard(h->context,at,limit-at)){rc=IFS_FS_IO_ERROR;break;}
        }
    }
    if(issued&&h->flush(h->context)&&!rc)rc=IFS_FS_IO_ERROR;
    hp_dispose(x);h->release(h->context,x);hfsplus_catalog_close_v2(&fresh);
    return rc;
}
int hfsplus_catalog_check_v2(HfsPlusCatalogV2 *v,uint32_t flags,uint64_t *errors,int scrub)
{
    if(!errors)return IFS_FS_INVALID;
    *errors=0;
    if(!v||!v->host||flags)return IFS_FS_INVALID;
    if(v->mutation_fault)return IFS_FS_IO_ERROR;
    const IfsFsHostRuntimeV2 *h=v->host;
    HfsPlusCatalogV2 fresh={0};
    int rc=hfsplus_catalog_open_v2(h,&fresh);
    if(rc){if(rc==IFS_FS_CORRUPT)*errors=1;return rc;}
    HpTxn *x=h->allocate(h->context,sizeof(*x));
    if(!x){hfsplus_catalog_close_v2(&fresh);return IFS_FS_NO_MEMORY;}
    memset(x,0,sizeof(*x));
    rc=hp_load(x,&fresh,1);
    if(!rc)rc=hp_check_namespace(x);
    if(!rc&&scrub){
        const uint32_t chunk=x->unit<65536u?x->unit:65536u;
        uint8_t *data=hp_alloc(x,chunk);
        if(!data)rc=IFS_FS_NO_MEMORY;
        else{
            for(uint32_t b=0;b<x->blocks&&!rc;++b){
                if(hp_cancel(x)){rc=IFS_FS_BUSY;break;}
                if(!hp_bit(x->map,b))continue;
                for(uint32_t off=0;off<x->unit&&!rc;){
                    uint32_t n=x->unit-off;if(n>chunk)n=chunk;
                    rc=hp_read(x,(uint64_t)b*x->unit+off,data,n);off+=n;
                }
            }
            hp_free(x,data);
        }
    }
    if(rc==IFS_FS_CORRUPT||rc==IFS_FS_IO_ERROR)*errors=1;
    hp_dispose(x);h->release(h->context,x);hfsplus_catalog_close_v2(&fresh);
    return rc;
}

/* Handle writes resolve the native file record by CNID under the same
 * exclusive transaction as pathname writes. No pathname reconstruction. */
int hfsplus_catalog_data_id_v2(HfsPlusCatalogV2 *v,uint32_t id,uint64_t at,const void *data,uint32_t n,int trunc)
{
    if(!v||!v->host||id<16u||(!trunc&&n&&!data))return IFS_FS_INVALID;
    const IfsFsHostRuntimeV2 *h=v->host;
    HpTxn *x=h->allocate(h->context,sizeof(*x));if(!x)return IFS_FS_NO_MEMORY;
    memset(x,0,sizeof(*x));int rc=hp_load(x,v,0);
    if(!rc){
        HpRec *r=hp_byid(x,id);
        if(!r)rc=IFS_FS_NOT_FOUND;
        else if(rd16(hp_value(r))!=2||(rd16(hp_value(r)+42)&0170000u)==0120000u)rc=IFS_FS_INVALID;
        else rc=hp_data_rec(x,r,0,at,data,n,trunc);
        if(!rc)rc=hp_commit(x);
    }
    hp_dispose(x);h->release(h->context,x);return rc;
}

/* Native relocation. Plans are mount-bound and tied to the write count.
 * The selected file forks are packed around immutable metadata, with an
 * optional 10 percent unallocated tail per fork. All old source data is
 * read before any writes, including overlap/cycles between selected forks.
 * This is clean-volume staged rollback, not journal crash recovery. */
typedef struct {
    uint32_t id,kind,first,extents,blocks,target,reserve;
    uint64_t size,digest,layout;
} HpMove;
typedef struct {
    HpMove *moves;
    uint32_t count,capacity,write_count,unit;
    uint8_t identity[8];
    unsigned executed,disjoint;
} HpMovePlan;
static uint64_t hp_hash_bytes(uint64_t h,const uint8_t *p,uint32_t n)
{
    for(uint32_t i=0;i<n;++i){h^=p[i];h*=UINT64_C(1099511628211);}
    return h;
}
static uint64_t hp_layout_digest(const HpFork *f)
{
    uint64_t h=UINT64_C(14695981039346656037);
    for(uint32_t i=0;i<f->n;++i){
        uint8_t raw[8];hp32(raw,f->e[i].start);hp32(raw+4,f->e[i].count);
        h=hp_hash_bytes(h,raw,8);
    }
    return h;
}
static int hp_fork_digest(HpTxn *x,HpFork *f,uint64_t *digest)
{
    uint64_t size=(uint64_t)f->blocks*x->unit,h=UINT64_C(14695981039346656037);
    uint8_t *data=hp_alloc(x,65536u);if(!data)return IFS_FS_NO_MEMORY;
    int rc=IFS_FS_OK;
    for(uint64_t pos=0;pos<size;){
        if(hp_cancel(x)){rc=IFS_FS_BUSY;break;}
        uint32_t n=size-pos>65536u?65536u:(uint32_t)(size-pos);
        rc=hp_fread(x,f,pos,data,n);if(rc)break;
        h=hp_hash_bytes(h,data,n);pos+=n;
    }
    hp_free(x,data);if(!rc)*digest=h;
    return rc;
}
static int hp_move_fork(HpTxn *x,const HpMove *m,HpFork *f,uint8_t **raw)
{
    HpRec *r=hp_byid(x,m->id);
    if(!r||rd16(hp_value(r))!=2||hp_journal_reserved(x,r))return IFS_FS_CORRUPT;
    *raw=hp_value(r)+(m->kind?168u:88u);
    return hp_getfork(x,m->id,(uint8_t)m->kind,*raw,f);
}
static int hp_move_same(HpTxn *x,const HpMove *m,HpFork *f,int after)
{
    if(f->size!=m->size||f->blocks!=m->blocks)return IFS_FS_CORRUPT;
    if(after){
        if(f->n!=1u||f->e[0].start!=m->target||f->e[0].count!=m->blocks)return IFS_FS_CORRUPT;
    }else if(f->n!=m->extents||hp_layout_digest(f)!=m->layout)return IFS_FS_CORRUPT;
    uint64_t digest=0;int rc=hp_fork_digest(x,f,&digest);
    if(!rc&&digest!=m->digest)rc=IFS_FS_CORRUPT;
    return rc;
}
static void hp_unclaim_fork(HpTxn *x,const HpFork *f)
{
    for(uint32_t i=0;i<f->n;++i)
        for(uint32_t j=0;j<f->e[i].count;++j)hp_set(x->map,f->e[i].start+j,0);
}
static int hp_find_run(HpTxn *x,uint32_t cursor,uint32_t wanted,uint32_t *target)
{
    uint32_t run=0,start=0;
    for(uint32_t b=cursor;b<x->blocks;++b){
        if((b&4095u)==0u&&hp_cancel(x))return IFS_FS_BUSY;
        if(!hp_available(x,b)){run=0;continue;}
        if(!run)start=b;
        if(++run==wanted){*target=start;return IFS_FS_OK;}
    }
    return IFS_FS_NO_SPACE;
}
static int hp_relocation_load(HpTxn *x,HfsPlusCatalogV2 *v,int mode)
{
    int rc=hp_load(x,v,mode);
    if(!rc&&rd32(x->vh+444))rc=IFS_FS_UNSUPPORTED;
    if(!rc)rc=hp_check_namespace(x);
    return rc;
}
void hfsplus_catalog_release_plan_v2(HfsPlusCatalogV2 *v,void *plan)
{
    if(!v||!v->host||!plan)return;
    HpMovePlan *p=plan;const IfsFsHostRuntimeV2 *h=v->host;
    if(p->moves)h->release(h->context,p->moves);
    h->release(h->context,p);
}
int hfsplus_catalog_plan_v2(HfsPlusCatalogV2 *v,const char *path,uint32_t policy,void **out)
{
    if(!out)return IFS_FS_INVALID;
    *out=NULL;
    if(!v||!v->host||!path||(policy!=0u&&policy!=10u))return IFS_FS_INVALID;
    const IfsFsHostRuntimeV2 *h=v->host;
    HpTxn *x=h->allocate(h->context,sizeof(*x));if(!x)return IFS_FS_NO_MEMORY;
    memset(x,0,sizeof(*x));int rc=hp_relocation_load(x,v,HP_PREFLIGHT);
    HpMovePlan *p=NULL;
    if(!rc){p=hp_alloc(x,sizeof(*p));if(!p)rc=IFS_FS_NO_MEMORY;else memset(p,0,sizeof(*p));}
    uint32_t selected=0;
    if(!rc&&!(path[0]=='/'&&!path[1])){
        uint8_t name[510];uint32_t parent;uint16_t n;HpRec *r;
        rc=hp_path(x,path,0,&parent,name,&n,&r);
        if(!rc)rc=hp_resolve(x,&r);
        if(!rc&&(rd16(hp_value(r))!=2||
           (hp_entry_kind(rd16(hp_value(r)+42))!=IFS_FS_ENTRY_FILE&&
            hp_entry_kind(rd16(hp_value(r)+42))!=IFS_FS_ENTRY_LINK)))rc=IFS_FS_INVALID;
        if(!rc)selected=hp_id(r);
    }
    if(!rc){
        /* A journal need only hold the allocation and catalogue changes
         * when replacement data goes exclusively to previously free space.
         * Never repurpose a live source block before the journal commits. */
        p->disjoint=v->journalled;
        p->write_count=rd32(x->vh+68);p->unit=x->unit;
        memcpy(p->identity,x->vh+104,8);
        for(uint32_t i=0;i<x->cat.n&&!rc;++i){
            HpRec *r=&x->cat.r[i];uint8_t *d=hp_value(r);uint32_t id=hp_id(r);
            if(rd16(d)!=2||hp_journal_reserved(x,r)||(selected&&id!=selected))continue;
            for(unsigned k=0;k<2&&!rc;++k){
                HpFork f={0};rc=hp_getfork(x,id,k?255u:0u,d+(k?168u:88u),&f);
                if(!rc&&f.blocks){
                    HpMove m={.id=id,.kind=k?255u:0u,.first=f.e[0].start,.extents=f.n,
                              .blocks=f.blocks,.size=f.size,.layout=hp_layout_digest(&f)};
                    m.reserve=policy?f.blocks/10u+(f.blocks%10u!=0u):0u;
                    rc=hp_fork_digest(x,&f,&m.digest);
                    if(!rc&&p->count==UINT32_MAX)rc=IFS_FS_NO_SPACE;
                    if(!rc)rc=hp_reserve(x,(void**)&p->moves,&p->capacity,p->count+1u,sizeof(m));
                    if(!rc){
                        uint32_t j=p->count++;
                        while(j&&p->moves[j-1u].first>m.first){p->moves[j]=p->moves[j-1u];--j;}
                        p->moves[j]=m;if(!p->disjoint)hp_unclaim_fork(x,&f);
                    }
                }
                hp_fork_free(x,&f);
            }
        }
        uint32_t cursor=0;
        for(uint32_t i=0;i<p->count&&!rc;++i){
            HpMove *m=&p->moves[i];
            if(m->blocks>x->blocks||m->reserve>x->blocks-m->blocks){rc=IFS_FS_NO_SPACE;break;}
            uint32_t want=m->blocks+m->reserve;
            rc=hp_find_run(x,cursor,want,&m->target);
            if(!rc){
                for(uint32_t j=0;j<want;++j)hp_set(x->map,m->target+j,1);
                cursor=m->target+want;
            }
        }
    }
    if(!rc){*out=p;p=NULL;}
    if(p)hfsplus_catalog_release_plan_v2(v,p);
    hp_dispose(x);h->release(h->context,x);return rc;
}
int hfsplus_catalog_execute_v2(HfsPlusCatalogV2 *v,void *plan,uint64_t *moved)
{
    if(!moved)return IFS_FS_INVALID;
    *moved=0;
    HpMovePlan *p=plan;
    if(!v||!v->host||!p||p->executed)return IFS_FS_INVALID;
    const IfsFsHostRuntimeV2 *h=v->host;
    HpTxn *x=h->allocate(h->context,sizeof(*x));if(!x)return IFS_FS_NO_MEMORY;
    memset(x,0,sizeof(*x));int rc=hp_relocation_load(x,v,HP_MUTATE);
    if(!rc&&(p->unit!=x->unit||memcmp(p->identity,x->vh+104,8)||p->write_count!=rd32(x->vh+68)))rc=IFS_FS_BUSY;
    if(!rc){
        x->reserve_map=hp_alloc(x,x->mapbytes);
        if(!x->reserve_map)rc=IFS_FS_NO_MEMORY;else memset(x->reserve_map,0,x->mapbytes);
    }
    for(uint32_t i=0;!rc&&i<p->count;++i){
        HpMove *m=&p->moves[i];HpFork f={0};uint8_t *raw=NULL;
        rc=hp_move_fork(x,m,&f,&raw);if(!rc)rc=hp_move_same(x,m,&f,0);
        if(!rc&&!p->disjoint)hp_unclaim_fork(x,&f);
        hp_fork_free(x,&f);
    }
    for(uint32_t i=0;!rc&&i<p->count;++i){
        HpMove *m=&p->moves[i];
        if(m->target>=x->blocks||m->blocks>x->blocks-m->target||
           m->reserve>x->blocks-m->target-m->blocks){rc=IFS_FS_CORRUPT;break;}
        for(uint32_t j=0;j<m->blocks+m->reserve;++j){
            uint32_t b=m->target+j;
            if(!hp_available(x,b)){rc=IFS_FS_CORRUPT;break;}
            hp_set(j<m->blocks?x->map:x->reserve_map,b,1);
        }
    }
    uint64_t copied=0;
    uint8_t *data=NULL;
    if(!rc&&p->count){data=hp_alloc(x,p->disjoint?131072u:65536u);if(!data)rc=IFS_FS_NO_MEMORY;}
    for(uint32_t i=0;!rc&&i<p->count;++i){
        HpMove *m=&p->moves[i];
        if(m->extents==1u&&m->first==m->target)continue;
        HpFork f={0};uint8_t *raw=NULL;rc=hp_move_fork(x,m,&f,&raw);
        uint64_t size=(uint64_t)m->blocks*x->unit;
        for(uint64_t pos=0;!rc&&pos<size;){
            if(hp_cancel(x)){rc=IFS_FS_BUSY;break;}
            uint32_t n=size-pos>65536u?65536u:(uint32_t)(size-pos);
            rc=hp_fread(x,&f,pos,data,n);
            uint64_t dst=(uint64_t)m->target*x->unit+pos;
            if(!rc&&p->disjoint){
                rc=hp_write(x,dst,data,n);
                if(!rc)rc=hp_read(x,dst,data+65536u,n);
                if(!rc&&memcmp(data,data+65536u,n))rc=IFS_FS_IO_ERROR;
            }else if(!rc)rc=hp_stage(x,dst,data,n);
            pos+=n;
        }
        if(!rc){
            /* The in-memory bitmap is published only after journal
             * invalidation has flushed all replacement writes. */
            if(p->disjoint)hp_unclaim_fork(x,&f);
            f.e[0]=(HfsPlusExtentV2){m->target,m->blocks};f.n=1;
            rc=hp_putfork(x,m->id,(uint8_t)m->kind,raw,&f);
            if(!rc)copied+=size;
        }
        hp_fork_free(x,&f);
    }
    hp_free(x,data);
    if(!rc&&copied){
        x->verify_patches=1u;
        rc=hp_commit(x);
        if(!rc)p->write_count=rd32(x->vh+68);
    }
    if(!rc){p->executed=1;*moved=copied;}
    hp_dispose(x);h->release(h->context,x);return rc;
}
int hfsplus_catalog_verify_v2(HfsPlusCatalogV2 *v,void *plan)
{
    HpMovePlan *p=plan;
    if(!v||!v->host||!p||!p->executed)return IFS_FS_INVALID;
    const IfsFsHostRuntimeV2 *h=v->host;
    HfsPlusCatalogV2 fresh={0};int rc=hfsplus_catalog_open_v2(h,&fresh);
    if(rc)return rc;
    HpTxn *x=h->allocate(h->context,sizeof(*x));
    if(!x){hfsplus_catalog_close_v2(&fresh);return IFS_FS_NO_MEMORY;}
    memset(x,0,sizeof(*x));rc=hp_relocation_load(x,&fresh,1);
    if(!rc&&(p->unit!=x->unit||p->write_count!=rd32(x->vh+68)||memcmp(p->identity,x->vh+104,8)))rc=IFS_FS_BUSY;
    for(uint32_t i=0;!rc&&i<p->count;++i){
        HpMove *m=&p->moves[i];HpFork f={0};uint8_t *raw=NULL;
        rc=hp_move_fork(x,m,&f,&raw);
        if(!rc)rc=hp_move_same(x,m,&f,1);
        if(!rc)for(uint32_t j=0;j<m->reserve;++j)
            if(hp_bit(x->map,m->target+m->blocks+j)){rc=IFS_FS_CORRUPT;break;}
        hp_fork_free(x,&f);
    }
    hp_dispose(x);h->release(h->context,x);hfsplus_catalog_close_v2(&fresh);
    return rc;
}

/* Attributes are native catalogue FinderInfo or native attribute B-tree
 * entries. For the Common V2 setter, flags 1/2 mean create/replace;
 * a NULL value with length zero removes, while a non-NULL zero-length
 * value stores an actual empty attribute. Resource forks have their
 * independent Common V2 STREAMS interface. */
static int hp_attr_object(HpTxn *x,const char *path,HpRec **out)
{
    if(!path)return IFS_FS_INVALID;
    if(path[0]=='/'&&!path[1]){
        *out=hp_byid(x,2);return *out?IFS_FS_OK:IFS_FS_CORRUPT;
    }
    uint8_t name[510];uint32_t parent;uint16_t n;
    int rc=hp_path(x,path,0,&parent,name,&n,out);
    return rc?rc:hp_resolve(x,out);
}
static int hp_attr_copy(const void *value,uint32_t len,void *data,uint32_t cap,uint32_t *bytes)
{
    if(!data&&!cap){*bytes=len;return IFS_FS_OK;}
    if(len>cap)return IFS_FS_NO_SPACE;
    if(len)memcpy(data,value,len);
    *bytes=len;return IFS_FS_OK;
}
int hfsplus_catalog_get_xattr_v2(HfsPlusCatalogV2 *v,const char *path,const char *name,void *data,uint32_t cap,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0;
    if(!v||!v->host||!path||!name||(!data&&cap))return IFS_FS_INVALID;
    if(!strcmp(name,"com.apple.ResourceFork"))return IFS_FS_UNSUPPORTED;
    const IfsFsHostRuntimeV2 *h=v->host;
    HpTxn *x=h->allocate(h->context,sizeof(*x));if(!x)return IFS_FS_NO_MEMORY;
    memset(x,0,sizeof(*x));int rc=hp_load(x,v,1);HpRec *r=NULL;
    if(!rc)rc=hp_attr_object(x,path,&r);
    if(!rc&&!strcmp(name,IFS_FS_DEVICE_PROPERTY)){
        uint8_t *d=hp_value(r);uint32_t kind=rd16(d)==2?hp_entry_kind(rd16(d+42)):0;
        if(kind!=IFS_FS_ENTRY_CHAR_DEVICE&&kind!=IFS_FS_ENTRY_BLOCK_DEVICE)rc=IFS_FS_NOT_FOUND;
        else{
            /* Apple Darwin dev_t: major in the high eight bits, minor
             * in the low 24 bits of HFSPlusBSDInfo.special.rawDevice. */
            uint32_t raw=rd32(d+44);
            IfsFsDeviceNumberV2 dev={.major_number=raw>>24,.minor_number=raw&0xffffffu};
            rc=hp_attr_copy(&dev,sizeof(dev),data,cap,bytes);
        }
    }else if(!rc&&!strcmp(name,"com.apple.FinderInfo"))
        rc=hp_attr_copy(hp_value(r)+48,32,data,cap,bytes);
    else if(!rc){
        uint8_t key[268];rc=hp_attr_key(key,hp_id(r),name);
        if(!rc){
            int found;uint32_t at=hp_attr_position(x,key,&found);
            if(!found)rc=IFS_FS_NOT_FOUND;
            else{
                const uint8_t *raw=x->attrs.r[at].raw;
                const uint8_t *d=raw+2u+rd16(raw);
                if(rd32(d)==0x10u)rc=hp_attr_copy(d+16,rd32(d+12),data,cap,bytes);
                else{
                    HpFork f={0};rc=hp_attr_getfork(x,at,&f);
                    if(!rc){
                        if(f.size>UINT32_MAX)rc=IFS_FS_UNSUPPORTED;
                        else if(!data&&!cap)*bytes=(uint32_t)f.size;
                        else if(f.size>cap)rc=IFS_FS_NO_SPACE;
                        else{
                            rc=hp_fread(x,&f,0,data,(uint32_t)f.size);
                            if(!rc)*bytes=(uint32_t)f.size;
                        }
                    }
                    hp_fork_free(x,&f);
                }
            }
        }
    }
    hp_dispose(x);h->release(h->context,x);return rc;
}
static int hp_attr_store(HpTxn *x,uint32_t at,const uint8_t *key,const void *data,uint32_t bytes)
{
    uint32_t k=2u+rd16(key);
    if(!x->at.size){
        x->at.size=8192u;x->af.clump=8192u;hp32(x->at.hdr+46,8192u);
    }
    int rc=IFS_FS_OK;
    if(bytes<=3802u&&k+16u+bytes+(bytes&1u)<=x->at.size-18u){
        uint32_t total=k+16u+bytes+(bytes&1u);
        uint8_t *rec=hp_alloc(x,total);if(!rec)return IFS_FS_NO_MEMORY;
        memset(rec,0,total);memcpy(rec,key,k);
        hp32(rec+k,0x10u);hp32(rec+k+12,bytes);
        if(bytes)memcpy(rec+k+16,data,bytes);
        rc=hp_attr_add(x,at,rec,total);hp_free(x,rec);
    }else{
        if(!bytes||k+88u>x->at.size-18u)return IFS_FS_NO_SPACE;
        HpFork f={.size=bytes};
        uint32_t wanted=bytes/x->unit+(bytes%x->unit!=0u);
        rc=hp_resize(x,&f,wanted,x->blocks,1);
        if(!rc)rc=hp_fstage(x,&f,0,data,bytes);
        uint32_t logical=0;
        for(uint32_t i=0;!rc&&i<f.n;){
            uint8_t rec[356]={0};memcpy(rec,key,k);
            uint8_t *d=rec+k,*ext;
            uint32_t total;
            if(!i){
                hp32(d,0x20u);hp64(d+8,f.size);hp32(d+16,f.clump);hp32(d+20,f.blocks);
                ext=d+24;total=k+88u;
            }else{
                hp32(rec+8,logical);hp32(d,0x30u);ext=d+8;total=k+72u;
            }
            for(unsigned j=0;j<8&&i<f.n;++j,++i){
                hp32(ext+8*j,f.e[i].start);hp32(ext+8*j+4,f.e[i].count);
                logical+=f.e[i].count;
            }
            rc=hp_attr_add(x,at++,rec,total);
        }
        if(!rc&&logical!=f.blocks)rc=IFS_FS_CORRUPT;
        hp_fork_free(x,&f);
    }
    if(!rc)x->attr_dirty=1;
    return rc;
}
/* Apple XNU kauth_filesec disk representation: 44-byte fixed header
 * (magic, two GUIDs, ACE count and ACL flags), 24 bytes per ACE.
 * Source: https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/kauth.h
 * Preserve GUIDs, private flags and ordered ACEs exactly. Authorization
 * against credentials belongs to the caller's security policy. */
static int hp_filesec_valid(const void *data,uint32_t bytes)
{
    const uint8_t *p=data;
    if(!p||bytes<44u||rd32(p)!=0x012cc16du)return 0;
    uint32_t n=rd32(p+36);
    if(n==UINT32_MAX)return bytes==44u;
    return n<=128u&&bytes==44u+n*24u;
}
int hfsplus_catalog_set_xattr_v2(HfsPlusCatalogV2 *v,const char *path,const char *name,const void *data,uint32_t bytes,uint32_t flags)
{
    if(!v||!v->host||!path||!name||(!data&&bytes)||flags>2u||(!data&&flags))return IFS_FS_INVALID;
    if(!strcmp(name,"com.apple.ResourceFork")||!strcmp(name,"com.apple.decmpfs"))return IFS_FS_UNSUPPORTED;
    if(!strcmp(name,"com.apple.system.Security")&&data&&!hp_filesec_valid(data,bytes))return IFS_FS_INVALID;
    const IfsFsHostRuntimeV2 *h=v->host;
    HpTxn *x=h->allocate(h->context,sizeof(*x));if(!x)return IFS_FS_NO_MEMORY;
    memset(x,0,sizeof(*x));int rc=hp_load(x,v,0);HpRec *r=NULL;
    if(!rc)rc=hp_attr_object(x,path,&r);
    if(!rc){
        uint8_t *d=hp_value(r);
        if((rd16(d+2)&1u)||(d[40]&2u)||(d[41]&2u))rc=IFS_FS_ACCESS;
    }
    if(!rc&&!strcmp(name,IFS_FS_DEVICE_PROPERTY)){
        uint8_t *d=hp_value(r);uint32_t kind=rd16(d)==2?hp_entry_kind(rd16(d+42)):0;
        if(kind!=IFS_FS_ENTRY_CHAR_DEVICE&&kind!=IFS_FS_ENTRY_BLOCK_DEVICE)rc=IFS_FS_INVALID;
        else if(flags==1u)rc=IFS_FS_EXISTS;
        else if(!data||bytes!=sizeof(IfsFsDeviceNumberV2))rc=IFS_FS_INVALID;
        else{
            IfsFsDeviceNumberV2 dev;memcpy(&dev,data,sizeof(dev));
            if(dev.major_number>255u||dev.minor_number>0xffffffu)rc=IFS_FS_INVALID;
            else hp32(d+44,(dev.major_number<<24)|dev.minor_number);
        }
    }else if(!rc&&!strcmp(name,"com.apple.FinderInfo")){
        uint8_t *d=hp_value(r);int exists=0;
        for(unsigned i=0;i<32;++i)if(d[48+i])exists=1;
        if(flags==1&&exists)rc=IFS_FS_EXISTS;
        else if(flags==2&&!exists)rc=IFS_FS_NOT_FOUND;
        else if(data&&bytes!=32)rc=IFS_FS_INVALID;
        else if(!data&&!exists)rc=IFS_FS_NOT_FOUND;
        else{
            uint8_t info[32]={0};if(data)memcpy(info,data,32);
            if(rd16(d)==2){
                int symlink=(rd16(d+42)&0170000u)==0120000u;
                int marker=rd32(info)==0x736c6e6bu&&rd32(info+4)==0x72686170u;
                int hardlink=rd32(info)==0x686c6e6bu&&rd32(info+4)==0x6866732bu;
                if(symlink!=marker||hardlink)rc=IFS_FS_INVALID;
            }
            if(!rc)memcpy(d+48,info,32);
        }
    }else if(!rc){
        uint8_t key[268];rc=hp_attr_key(key,hp_id(r),name);
        if(!rc){
            int found;uint32_t at=hp_attr_position(x,key,&found);
            if(flags==1&&found)rc=IFS_FS_EXISTS;
            else if((flags==2||!data)&&!found)rc=IFS_FS_NOT_FOUND;
            else{
                if(found)rc=hp_attr_delete_value(x,at);
                if(!rc&&data)rc=hp_attr_store(x,at,key,data,bytes);
            }
            if(!rc)hp_attr_flags(x,r);
        }
    }
    if(!rc){hp32(hp_value(r)+20,hp_now(x));rc=hp_commit(x);}
    hp_dispose(x);h->release(h->context,x);return rc;
}

/* Return native file security bytes, never a fabricated POSIX ACL.
 * A size query also checks the structure, and a short buffer is unchanged. */
int hfsplus_catalog_get_acl_v2(HfsPlusCatalogV2 *v,const char *path,void *data,uint32_t cap,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0;
    if(!v||!v->host||!path||(!data&&cap))return IFS_FS_INVALID;
    uint8_t buf[44u+128u*24u];uint32_t n=0;
    int rc=hfsplus_catalog_get_xattr_v2(v,path,"com.apple.system.Security",buf,sizeof(buf),&n);
    if(rc==IFS_FS_NO_SPACE)return IFS_FS_CORRUPT;
    if(rc)return rc;
    if(!hp_filesec_valid(buf,n))return IFS_FS_CORRUPT;
    return hp_attr_copy(buf,n,data,cap,bytes);
}
int hfsplus_catalog_set_acl_v2(HfsPlusCatalogV2 *v,const char *path,const void *data,uint32_t bytes)
{
    if((!data&&bytes)||(data&&!hp_filesec_valid(data,bytes)))return IFS_FS_INVALID;
    return hfsplus_catalog_set_xattr_v2(v,path,"com.apple.system.Security",data,bytes,0);
}
