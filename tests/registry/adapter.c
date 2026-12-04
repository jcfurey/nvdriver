#define _POSIX_C_SOURCE 200809L
#define NV_RS_REGISTRY_FIXTURE
#include "../../kernel-open/nvidia/registry_adapter.c"
#include <assert.h>
#include <stdio.h>
static bool process=true;
bool nv_rs_clock_store_process_context(void){return process;}
int main(void)
{
    struct nv_rs_registry *ctx;
    u32 status=0xdead,value=0x12345678,data=42;
    unsigned char binary[]={1,2,3,4,5};
    registry_dwords=" RMFermiBigPageSize = 0x20000 ; broken; =9; x=; x=1=2; NumericTail=13junk; Overflow=0x100000001;Duplicate=1;duplicate=2;Negative=-1;Plus=+1;Huge=0x10000000000000001;Octal=010;BadOctal=09";
    assert(nv_rs_registry_open(&ctx)==0);
    assert(nv_rs_registry_read(ctx,"rmfermibigpagesize",&status,&value)==0&&status==0&&value==0x20000);
    assert(nv_rs_registry_read(ctx,"NumericTail",&status,&value)==0&&status==0&&value==13);
    assert(nv_rs_registry_read(ctx,"Overflow",&status,&value)==0&&status==0&&value==1);
    assert(nv_rs_registry_read(ctx,"Duplicate",&status,&value)==0&&status==0&&value==2);
    assert(nv_rs_registry_read(ctx,"Negative",&status,&value)==0&&status==0&&value==0);
    assert(nv_rs_registry_read(ctx,"Plus",&status,&value)==0&&status==0&&value==0);
    assert(nv_rs_registry_read(ctx,"Huge",&status,&value)==0&&status==0&&value==1);
    assert(nv_rs_registry_read(ctx,"Octal",&status,&value)==0&&status==0&&value==8);
    assert(nv_rs_registry_read(ctx,"BadOctal",&status,&value)==0&&status==0&&value==0);
    value=0x12345678;
    assert(nv_rs_registry_read(ctx,"missing",&status,&value)==0&&status==0xffff&&value==0x12345678);
    assert(nv_rs_registry_write(ctx,false,"key",1,&data,4)==0);
    assert(nv_rs_registry_write(ctx,true,"key",2,binary,5)==0);
    assert(nv_rs_registry_read(ctx,"KEY",&status,&value)==0&&status==0&&value==42); /* global DWORD before local binary */
    data=99;assert(nv_rs_registry_write(ctx,true,"key",1,&data,4)==0);
    assert(nv_rs_registry_read(ctx,"key",&status,&value)==0&&status==0&&value==99);
    assert(nv_rs_registry_write(ctx,true,"binary",2,binary,3)==0);value=0xdead;
    assert(nv_rs_registry_read(ctx,"binary",&status,&value)==0&&status==0xffff&&value==0xdead);
    assert(nv_rs_registry_write(ctx,true,"binary",2,binary,5)==0);
    assert(nv_rs_registry_read(ctx,"binary",&status,&value)==0&&status==0&&value==0x04030201);
    {
        unsigned char buffer[32];u32 bytes;
        memset(buffer,0xa5,sizeof(buffer));bytes=sizeof(buffer);
        assert(!nv_rs_registry_read_string(ctx,"missing",&status,buffer,&bytes)&&status==0xffff&&bytes==0&&buffer[0]==0&&buffer[1]==0xa5);
        assert(!nv_rs_registry_write(ctx,false,"SuppressClassList",3,"c36f 2080",10));
        assert(!nv_rs_registry_write(ctx,true,"SuppressClassList",2,binary,sizeof(binary)));
        bytes=sizeof(buffer);assert(!nv_rs_registry_read_string(ctx,"suppressclasslist",&status,buffer,&bytes)&&status==0&&bytes==10&&!memcmp(buffer,"c36f 2080",10));
        assert(!nv_rs_registry_write(ctx,true,"SuppressClassList",3,"90f1",5));
        bytes=1;memset(buffer,0xa5,sizeof(buffer));assert(!nv_rs_registry_read_string(ctx,"SUPPRESSCLASSLIST",&status,buffer,&bytes)&&status==0x3a&&bytes==0&&buffer[0]==0&&buffer[1]==0xa5);
        bytes=0;buffer[0]=0xa5;assert(!nv_rs_registry_read_string(ctx,"SuppressClassList",&status,buffer,&bytes)&&status==0x3a&&bytes==0&&buffer[0]==0xa5);
        bytes=32;assert(!nv_rs_registry_read_string(ctx,"SuppressClassList",&status,buffer,&bytes)&&status==0&&bytes==5&&!memcmp(buffer,"90f1",5));
        bytes=7;buffer[0]=0xa5;assert(!nv_rs_registry_read_string(ctx,NULL,&status,buffer,&bytes)&&status==0x1f&&bytes==7&&buffer[0]==0xa5);
        assert(!nv_rs_registry_write(ctx,true,"zero",3,NULL,0));bytes=32;assert(!nv_rs_registry_read_string(ctx,"zero",&status,buffer,&bytes)&&status==0&&bytes==0&&buffer[0]==0);
        assert(nv_rs_registry_write(ctx,true,"huge",3,buffer,0x100000000ULL)==-EINVAL);
        process=false;bytes=32;buffer[0]=0xa5;assert(nv_rs_registry_read_string(ctx,"zero",&status,buffer,&bytes)==-EWOULDBLOCK&&bytes==32&&buffer[0]==0xa5);process=true;
    }
    process=false;assert(nv_rs_registry_close(ctx)==-EWOULDBLOCK);
    assert(nv_rs_registry_read(ctx,"key",&status,&value)==-EWOULDBLOCK);
    process=true;assert(nv_rs_registry_close(ctx)==0);
    puts("actual C registry: configuration, scope/type precedence, unchanged failures, retained cleanup passed");
}
