/* SPDX-License-Identifier: GPL-3.0-or-later
 * Native bounded RFC 1950/1951 decoder, shared by hosted and firmware.
 * No libc compression library or platform filesystem services.
 */
typedef struct {const uint8_t *p;uint32_t n,bit;} HpBits;
typedef struct {uint16_t count[16],symbol[288];} HpHuff;
static int hp_bits(HpBits *b,unsigned n,uint32_t *value)
{
    if(n>16u||b->bit>b->n*8u||n>b->n*8u-b->bit)return IFS_FS_CORRUPT;
    uint32_t x=0;
    for(unsigned i=0;i<n;++i,++b->bit)x|=((b->p[b->bit/8u]>>(b->bit%8u))&1u)<<i;
    *value=x;return IFS_FS_OK;
}
static int hp_huff(HpHuff *h,const uint8_t *lengths,unsigned n)
{
    memset(h,0,sizeof(*h));
    for(unsigned i=0;i<n;++i){if(lengths[i]>15u)return IFS_FS_CORRUPT;++h->count[lengths[i]];}
    int left=1;
    for(unsigned i=1;i<=15u;++i){left=2*left-h->count[i];if(left<0)return IFS_FS_CORRUPT;}
    uint16_t at[16]={0};
    for(unsigned i=2;i<=15u;++i)at[i]=at[i-1]+h->count[i-1];
    for(unsigned i=0;i<n;++i)if(lengths[i])h->symbol[at[lengths[i]]++]=(uint16_t)i;
    return IFS_FS_OK;
}
static int hp_huff_symbol(HpBits *b,const HpHuff *h,uint32_t *symbol)
{
    unsigned code=0,first=0,index=0;
    for(unsigned len=1;len<=15u;++len){
        uint32_t bit;int rc=hp_bits(b,1,&bit);if(rc)return rc;
        code=(code<<1)|bit;
        if(code>=first&&code-first<h->count[len]){*symbol=h->symbol[index+code-first];return IFS_FS_OK;}
        index+=h->count[len];first=(first+h->count[len])<<1;
    }
    return IFS_FS_CORRUPT;
}
static int hp_dynamic(HpBits *b,HpHuff *literal,HpHuff *distance)
{
    uint32_t nl,nd,nc,x;int rc=hp_bits(b,5,&nl);if(rc)return rc;
    rc=hp_bits(b,5,&nd);if(rc)return rc;
    rc=hp_bits(b,4,&nc);if(rc)return rc;
    nl+=257u;nd+=1u;nc+=4u;if(nl>286u||nd>32u)return IFS_FS_CORRUPT;
    static const uint8_t order[]={16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
    uint8_t cl[19]={0},lens[320]={0};HpHuff code;
    for(uint32_t i=0;i<nc;++i){rc=hp_bits(b,3,&x);if(rc)return rc;cl[order[i]]=(uint8_t)x;}
    rc=hp_huff(&code,cl,19);if(rc)return rc;
    for(uint32_t i=0;i<nl+nd;){
        rc=hp_huff_symbol(b,&code,&x);if(rc)return rc;
        if(x<16u){lens[i++]=(uint8_t)x;continue;}
        uint32_t count=0;uint8_t value=0;
        if(x==16u){if(!i)return IFS_FS_CORRUPT;value=lens[i-1];rc=hp_bits(b,2,&count);count+=3;}
        else if(x==17u){rc=hp_bits(b,3,&count);count+=3;}
        else if(x==18u){rc=hp_bits(b,7,&count);count+=11;}
        else return IFS_FS_CORRUPT;
        if(rc)return rc;
        if(count>nl+nd-i)return IFS_FS_CORRUPT;
        while(count--)lens[i++]=value;
    }
    if(!lens[256])return IFS_FS_CORRUPT;
    rc=hp_huff(literal,lens,nl);return rc?rc:hp_huff(distance,lens+nl,nd);
}
static int hp_zlib(const uint8_t *src,uint32_t n,uint8_t *out,uint32_t expected)
{
    if(n<6u||(src[0]&15u)!=8u||(src[0]>>4)>7u||
       (((unsigned)src[0]<<8)|src[1])%31u||(src[1]&32u))return IFS_FS_CORRUPT;
    HpBits b={src+2,n-6,0};uint32_t pos=0,last=0;
    static const uint16_t length_base[]={3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
    static const uint8_t length_extra[]={0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
    static const uint16_t dist_base[]={1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
    static const uint8_t dist_extra[]={0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
    do{
        uint32_t type;int rc=hp_bits(&b,1,&last);if(rc)return rc;
        rc=hp_bits(&b,2,&type);if(rc)return rc;
        if(type==0){
            b.bit=(b.bit+7u)&~7u;uint32_t count,inv;
            rc=hp_bits(&b,16,&count);if(rc)return rc;
            rc=hp_bits(&b,16,&inv);if(rc)return rc;
            if((count^inv)!=65535u||count>expected-pos||count>(b.n*8u-b.bit)/8u)return IFS_FS_CORRUPT;
            memcpy(out+pos,b.p+b.bit/8u,count);pos+=count;b.bit+=count*8u;continue;
        }
        HpHuff lit,dist;
        if(type==1){
            uint8_t lengths[288],dl[32];
            for(unsigned i=0;i<288u;++i)lengths[i]=i<144u?8u:i<256u?9u:i<280u?7u:8u;
            memset(dl,5,sizeof(dl));rc=hp_huff(&lit,lengths,288);
            if(!rc)rc=hp_huff(&dist,dl,32);
        }else if(type==2)rc=hp_dynamic(&b,&lit,&dist);
        else return IFS_FS_CORRUPT;
        if(rc)return rc;
        for(;;){
            uint32_t sym;rc=hp_huff_symbol(&b,&lit,&sym);if(rc)return rc;
            if(sym<256u){if(pos==expected)return IFS_FS_CORRUPT;out[pos++]=(uint8_t)sym;continue;}
            if(sym==256u)break;
            if(sym>285u)return IFS_FS_CORRUPT;
            sym-=257u;uint32_t extra;
            rc=hp_bits(&b,length_extra[sym],&extra);if(rc)return rc;
            uint32_t length=length_base[sym]+extra;
            rc=hp_huff_symbol(&b,&dist,&sym);if(rc)return rc;
            if(sym>=30u)return IFS_FS_CORRUPT;
            rc=hp_bits(&b,dist_extra[sym],&extra);if(rc)return rc;
            uint32_t back=dist_base[sym]+extra;
            if(back>pos||back>(1u<<((src[0]>>4)+8u))||length>expected-pos)return IFS_FS_CORRUPT;
            while(length--){out[pos]=out[pos-back];++pos;}
        }
    }while(!last);
    if(pos!=expected||(b.bit+7u)/8u!=b.n)return IFS_FS_CORRUPT;
    uint32_t a=1,c=0;
    for(uint32_t i=0;i<pos;++i){a=(a+out[i])%65521u;c=(c+a)%65521u;}
    return ((c<<16)|a)==rd32(src+n-4u)?IFS_FS_OK:IFS_FS_CORRUPT;
}

/* LZVN instruction format: decode literals and backwards matches with
 * exact source/destination bounds. Unlike a streaming decoder, this
 * routine accepts only a complete native chunk including its EOS token. */
static int hp_lzvn(const uint8_t *src,uint32_t n,uint8_t *out,uint32_t expected)
{
    uint32_t in=0,pos=0,distance=0;
    while(in<n){
        uint32_t op=src[in++],literal=0,match=0;
        if(op==6u)return n-in==7u&&pos==expected?IFS_FS_OK:IFS_FS_CORRUPT;
        if(op==14u||op==22u)continue;
        if(op>=240u){
            match=op&15u;
            if(!match){if(in==n)return IFS_FS_CORRUPT;match=16u+src[in++];}
        }else if(op>=224u){
            literal=op&15u;
            if(!literal){if(in==n)return IFS_FS_CORRUPT;literal=16u+src[in++];}
        }else if(op>=160u&&op<192u){
            if(n-in<2u)return IFS_FS_CORRUPT;
            uint32_t tail=(uint32_t)src[in]|((uint32_t)src[in+1u]<<8);in+=2;
            literal=(op>>3)&3u;match=3u+((op&7u)<<2)+(tail&3u);distance=tail>>2;
        }else{
            if((op>=112u&&op<128u)||op>=208u)return IFS_FS_CORRUPT;
            literal=op>>6;match=3u+((op>>3)&7u);
            uint32_t kind=op&7u;
            if(kind<6u){
                if(in==n)return IFS_FS_CORRUPT;
                distance=(kind<<8)|src[in++];
            }else if(kind==7u){
                if(n-in<2u)return IFS_FS_CORRUPT;
                distance=(uint32_t)src[in]|((uint32_t)src[in+1u]<<8);in+=2;
            }else if(op<64u)return IFS_FS_CORRUPT;
        }
        if(literal>n-in||literal>expected-pos)return IFS_FS_CORRUPT;
        if(literal){memcpy(out+pos,src+in,literal);pos+=literal;in+=literal;}
        if(match){
            if(!distance||distance>pos||match>expected-pos)return IFS_FS_CORRUPT;
            while(match--){out[pos]=out[pos-distance];++pos;}
        }
    }
    return IFS_FS_CORRUPT;
}
/* LZFSE finite-state entropy blocks: explicit little-endian fields,
 * bounded reverse bit streams, and exact decoded block sizes. Format
 * reference: https://github.com/lzfse/lzfse (block headers and FSE model).
 * Scratch is obtained from Common V2, not the firmware stack. */
typedef struct {uint16_t next;uint8_t bits,symbol;} HpFseEntry;
typedef struct {
    HpFseEntry literal[1024],l[64],m[64],d[256];
    uint8_t literals[40000];
    uint16_t freq[360];
} HpFseScratch;
typedef struct {const uint8_t *p;uint32_t remaining;} HpReverseBits;
static uint32_t hp_le32(const uint8_t *p)
{return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static uint64_t hp_le64(const uint8_t *p)
{return (uint64_t)hp_le32(p)|((uint64_t)hp_le32(p+4)<<32);}
static uint16_t hp_le16(const uint8_t *p)
{return (uint16_t)((uint16_t)p[0]|((uint16_t)p[1]<<8));}
static int hp_reverse_init(HpReverseBits *b,const uint8_t *p,uint32_t bytes,unsigned padding)
{
    if(bytes>UINT32_MAX/8u||padding>7u||padding>bytes*8u)return IFS_FS_CORRUPT;
    if(padding&&p[bytes-1u]>>(8u-padding))return IFS_FS_CORRUPT;
    b->p=p;b->remaining=bytes*8u-padding;return IFS_FS_OK;
}
static int hp_reverse_pull(HpReverseBits *b,unsigned bits,uint32_t *x)
{
    if(bits>24u||bits>b->remaining)return IFS_FS_CORRUPT;
    b->remaining-=bits;*x=0;
    for(unsigned i=0;i<bits;++i){uint32_t at=b->remaining+i;*x|=((uint32_t)((b->p[at/8u]>>(at%8u))&1u))<<i;}
    return IFS_FS_OK;
}
static int hp_fse_table(HpFseEntry *t,unsigned states,const uint16_t *f,unsigned symbols)
{
    unsigned offset=0;
    for(unsigned s=0;s<symbols;++s){
        unsigned count=f[s];if(!count)continue;
        if(count>states-offset)return IFS_FS_CORRUPT;
        unsigned k=0,scaled=count;
        while(scaled<states){scaled*=2u;++k;}
        unsigned split=(2u*states>>k)-count;
        for(unsigned j=0;j<count;++j){
            unsigned bits=k,next;
            if(j<split)next=((count+j)<<k)-states;
            else{if(!k)return IFS_FS_CORRUPT;bits=k-1u;next=(j-split)<<bits;}
            if(next>=states||(1u<<bits)>states-next)return IFS_FS_CORRUPT;
            t[offset++]=(HpFseEntry){(uint16_t)next,(uint8_t)bits,(uint8_t)s};
        }
    }
    return offset==states?IFS_FS_OK:IFS_FS_CORRUPT;
}
static int hp_fse_symbol(HpReverseBits *b,const HpFseEntry *t,unsigned states,unsigned *state,
                         const uint8_t *extra,const uint32_t *base,uint32_t *value)
{
    if(*state>=states)return IFS_FS_CORRUPT;
    HpFseEntry e=t[*state];unsigned n=extra?extra[e.symbol]:0u;uint32_t bits;
    int rc=hp_reverse_pull(b,e.bits+n,&bits);if(rc)return rc;
    *state=e.next+(bits>>n);
    if(*state>=states)return IFS_FS_CORRUPT;
    *value=base?base[e.symbol]+(bits&((1u<<n)-1u)):e.symbol;
    return IFS_FS_OK;
}
static int hp_fse_freq(const uint8_t *p,uint32_t bytes,uint16_t *freq)
{
    if(bytes>720u)return IFS_FS_CORRUPT;
    HpBits b={p,bytes,0};
    for(unsigned i=0;i<360u;++i){
        uint32_t v=0,x;int rc=hp_bits(&b,1,&x);if(rc)return rc;
        if(!x){rc=hp_bits(&b,1,&v);}
        else{
            rc=hp_bits(&b,1,&x);if(rc)return rc;
            if(!x){rc=hp_bits(&b,1,&v);v+=2u;}
            else{
                rc=hp_bits(&b,1,&x);if(rc)return rc;
                if(!x){rc=hp_bits(&b,2,&v);v+=4u;}
                else{
                    rc=hp_bits(&b,1,&x);if(rc)return rc;
                    if(!x){rc=hp_bits(&b,4,&v);v+=8u;}
                    else{rc=hp_bits(&b,10,&v);v+=24u;}
                }
            }
        }
        if(rc)return rc;
        freq[i]=(uint16_t)v;
    }
    return (b.bit+7u)/8u==bytes?IFS_FS_OK:IFS_FS_CORRUPT;
}
static int hp_fse_block(HpFseScratch *w,const uint8_t *p,uint32_t bytes,uint8_t *out,
                        uint32_t expected,uint32_t *position,uint32_t *consumed)
{
    static const uint8_t le[20]={0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,3,5,8};
    static const uint8_t me[20]={0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3,5,8,11};
    static const uint32_t lb[20]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,20,28,60};
    static const uint32_t mb[20]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,24,56,312};
    uint8_t de[64];uint32_t db[64];
    for(unsigned i=0;i<64u;++i){de[i]=(uint8_t)(i/4u);db[i]=((4u+i%4u)<<de[i])-4u;}
    uint32_t header,nlit,nmatch,litbytes,lmdbytes,raw=hp_le32(p+4);
    unsigned ls[4],l,m,d,lp,mp;
    if(p[3]=='1'){
        header=772u;if(bytes<header)return IFS_FS_CORRUPT;
        nlit=hp_le32(p+12);nmatch=hp_le32(p+16);litbytes=hp_le32(p+20);lmdbytes=hp_le32(p+24);
        if((uint64_t)litbytes+lmdbytes!=hp_le32(p+8))return IFS_FS_CORRUPT;
        lp=0u-hp_le32(p+28);mp=0u-hp_le32(p+40);
        for(unsigned i=0;i<4u;++i)ls[i]=hp_le16(p+32u+2u*i);
        l=hp_le16(p+44);m=hp_le16(p+46);d=hp_le16(p+48);
        for(unsigned i=0;i<360u;++i)w->freq[i]=hp_le16(p+50u+2u*i);
    }else{
        if(bytes<32u)return IFS_FS_CORRUPT;
        uint64_t a=hp_le64(p+8),b=hp_le64(p+16),c=hp_le64(p+24);
        header=(uint32_t)c;
        if(header<32u||header>bytes)return IFS_FS_CORRUPT;
        nlit=(uint32_t)(a&0xfffffu);litbytes=(uint32_t)((a>>20)&0xfffffu);nmatch=(uint32_t)((a>>40)&0xfffffu);
        lmdbytes=(uint32_t)((b>>40)&0xfffffu);lp=7u-(unsigned)((a>>60)&7u);mp=7u-(unsigned)((b>>60)&7u);
        for(unsigned i=0;i<4u;++i)ls[i]=(unsigned)((b>>(10u*i))&1023u);
        l=(unsigned)((c>>32)&1023u);m=(unsigned)((c>>42)&1023u);d=(unsigned)((c>>52)&1023u);
        int rc=hp_fse_freq(p+32,header-32u,w->freq);if(rc)return rc;
    }
    if(raw>expected-*position||nlit>40000u||(nlit&3u)||nmatch>10000u||lp>7u||mp>7u||
       litbytes>bytes-header||lmdbytes>bytes-header-litbytes||lmdbytes<8u)return IFS_FS_CORRUPT;
    int rc=hp_fse_table(w->l,64,w->freq,20);if(rc)return rc;
    rc=hp_fse_table(w->m,64,w->freq+20,20);if(rc)return rc;
    rc=hp_fse_table(w->d,256,w->freq+40,64);if(rc)return rc;
    rc=hp_fse_table(w->literal,1024,w->freq+104,256);if(rc)return rc;
    HpReverseBits bits;rc=hp_reverse_init(&bits,p+header,litbytes,lp);if(rc)return rc;
    for(uint32_t i=0;i<nlit;++i){
        uint32_t value;rc=hp_fse_symbol(&bits,w->literal,1024,&ls[i&3u],NULL,NULL,&value);if(rc)return rc;
        w->literals[i]=(uint8_t)value;
    }
    if(bits.remaining||ls[0]||ls[1]||ls[2]||ls[3])return IFS_FS_CORRUPT;
    const uint8_t *matches=p+header+litbytes;
    for(unsigned i=0;i<8u;++i)if(matches[i])return IFS_FS_CORRUPT;
    rc=hp_reverse_init(&bits,matches+8,lmdbytes-8u,mp);if(rc)return rc;
    uint32_t li=0,pos=*position,limit=pos+raw,back=0;
    for(uint32_t i=0;i<nmatch;++i){
        uint32_t literal,match,distance;
        rc=hp_fse_symbol(&bits,w->l,64,&l,le,lb,&literal);if(rc)return rc;
        rc=hp_fse_symbol(&bits,w->m,64,&m,me,mb,&match);if(rc)return rc;
        rc=hp_fse_symbol(&bits,w->d,256,&d,de,db,&distance);if(rc)return rc;
        if(distance)back=distance;
        if(literal>nlit-li||literal>limit-pos)return IFS_FS_CORRUPT;
        if(literal){memcpy(out+pos,w->literals+li,literal);pos+=literal;li+=literal;}
        if(match>limit-pos||(match&&(!back||back>pos)))return IFS_FS_CORRUPT;
        while(match--){out[pos]=out[pos-back];++pos;}
    }
    if(pos!=limit||nlit-li>3u||bits.remaining||l||m||d)return IFS_FS_CORRUPT;
    *position=pos;*consumed=header+litbytes+lmdbytes;return IFS_FS_OK;
}
static int hp_lzfse(const IfsFsHostRuntimeV2 *host,const uint8_t *src,uint32_t n,uint8_t *out,uint32_t expected)
{
    uint32_t in=0,pos=0;HpFseScratch *w=NULL;int rc=IFS_FS_CORRUPT;
    while(n-in>=4u){
        const uint8_t *p=src+in;
        if(p[0]!='b'||p[1]!='v'||p[2]!='x')break;
        if(p[3]=='const uint8_t *src,uint32_t n,uint8_t *out,uint32_t expected)
{
    if(!n)return IFS_FS_CORRUPT;
    unsigned marker=type==7u||type==8u?6u:type==9u||type==10u?0xccu:0xffu;
    if(src[0]==marker){
        if(n-1u!=expected)return IFS_FS_CORRUPT;
        if(expected)memcpy(out,src+1,expected);
        return IFS_FS_OK;
    }
    if(type==7u||type==8u)return hp_lzvn(src,n,out,expected);
    if(type==9u||type==10u)return IFS_FS_CORRUPT;
    return hp_lzfse(host,src,n,out,expected);
}
){if(n-in==4u&&pos==expected)rc=IFS_FS_OK;break;}
        if(n-in<8u)break;
        uint32_t raw=hp_le32(p+4);if(raw>expected-pos)break;
        if(p[3]=='-'){
            if(raw>n-in-8u)break;
            memcpy(out+pos,p+8,raw);pos+=raw;in+=8u+raw;
        }else if(p[3]=='n'){
            if(n-in<12u)break;
            uint32_t size=hp_le32(p+8);if(size>n-in-12u)break;
            int result=hp_lzvn(p+12,size,out+pos,raw);if(result){rc=result;break;}
            pos+=raw;in+=12u+size;
        }else if(p[3]=='1'||p[3]=='2'){
            if(!w){w=host->allocate(host->context,sizeof(*w));if(!w){rc=IFS_FS_NO_MEMORY;break;}}
            uint32_t used;int result=hp_fse_block(w,p,n-in,out,expected,&pos,&used);
            if(result){rc=result;break;}in+=used;
        }else break;
    }
    if(w)host->release(host->context,w);
    return rc;
}
static int hp_apple_chunk(const IfsFsHostRuntimeV2 *host,uint32_t type,const uint8_t *src,uint32_t n,uint8_t *out,uint32_t expected)
{
    if(!n)return IFS_FS_CORRUPT;
    unsigned marker=type==7u||type==8u?6u:type==9u||type==10u?0xccu:0xffu;
    if(src[0]==marker){
        if(n-1u!=expected)return IFS_FS_CORRUPT;
        if(expected)memcpy(out,src+1,expected);
        return IFS_FS_OK;
    }
    if(type==7u||type==8u)return hp_lzvn(src,n,out,expected);
    if(type==9u||type==10u)return IFS_FS_CORRUPT;
    return IFS_FS_UNSUPPORTED; /* non-stored LZFSE remains unimplemented */
}
