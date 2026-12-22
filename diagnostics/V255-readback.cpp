#include <windows.h>
#include <d3d10.h>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#define STEP(s,x) do { printf("BEGIN %s\n",s); fflush(stdout); HRESULT h=(x); printf("END %s %08lx\n",s,(unsigned long)h); fflush(stdout); if(FAILED(h)) return 1; } while(0)
int main(){
 ID3D10Device *d=nullptr;
 STEP("device",D3D10CreateDevice(nullptr,D3D10_DRIVER_TYPE_HARDWARE,nullptr,0,D3D10_SDK_VERSION,&d));
 for(unsigned w: {16u,1360u}){
 D3D10_TEXTURE2D_DESC t={}; t.Width=w;t.Height=w==16?16:768;t.MipLevels=1;t.ArraySize=1;t.Format=DXGI_FORMAT_B8G8R8A8_UNORM;t.SampleDesc.Count=1;t.Usage=D3D10_USAGE_DEFAULT;t.BindFlags=D3D10_BIND_RENDER_TARGET;
 ID3D10Texture2D *a=nullptr,*b=nullptr; ID3D10RenderTargetView *v=nullptr;
 STEP("texture",d->CreateTexture2D(&t,nullptr,&a));
 STEP("rtv",d->CreateRenderTargetView(a,nullptr,&v));
 t.Usage=D3D10_USAGE_STAGING;t.BindFlags=0;t.CPUAccessFlags=D3D10_CPU_ACCESS_READ;
 STEP("staging",d->CreateTexture2D(&t,nullptr,&b));
 float c[4]={1,0,0,1};
 puts("BEGIN clear");fflush(stdout);d->ClearRenderTargetView(v,c);puts("END clear");fflush(stdout);
 puts("BEGIN copy");fflush(stdout);d->CopyResource(b,a);puts("END copy");fflush(stdout);
 D3D10_QUERY_DESC qd={D3D10_QUERY_EVENT,0};ID3D10Query *q=nullptr;
 STEP("query",d->CreateQuery(&qd,&q));q->End();puts("BEGIN flush");fflush(stdout);d->Flush();puts("END flush");fflush(stdout);
 BOOL ready=FALSE;DWORD start=GetTickCount();HRESULT h;
 do {h=q->GetData(&ready,sizeof(ready),0);if(FAILED(h))return 2;if(GetTickCount()-start>15000)return 3;Sleep(10);}while(h!=S_OK||!ready);
 D3D10_MAPPED_TEXTURE2D m={};STEP("map",b->Map(0,D3D10_MAP_READ,0,&m));
 unsigned char *p=(unsigned char*)m.pData;bool ok=m.RowPitch>=w*4;
 if(ok)for(unsigned y=0;y<t.Height;y++)for(unsigned x=0;x<w;x++){auto z=p+y*m.RowPitch+x*4; if(z[0]!=0||z[1]!=0||z[2]!=255||z[3]!=255)ok=false;}
 printf("PIXELS %ux%u pitch=%u %s\n",w,t.Height,m.RowPitch,ok?"PASS":"FAIL");fflush(stdout);b->Unmap(0);q->Release();v->Release();b->Release();a->Release();if(!ok)return 4;
 }d->Release();return 0;
}
