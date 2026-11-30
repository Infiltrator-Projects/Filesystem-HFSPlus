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
