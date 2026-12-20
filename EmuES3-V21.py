#!/usr/bin/env python3
"""EmuLift 0.21: verified tail transfers and interprocedural input fixtures."""
import math, struct, argparse, collections, json, pathlib, re, shutil, subprocess, tempfile, ctypes, random, platform
P=pathlib.Path
REGS={}
for n,(r,w,l,h) in enumerate(zip('eax ecx edx ebx esp ebp esi edi'.split(),'ax cx dx bx sp bp si di'.split(),['al','cl','dl','bl',None,None,None,None],['ah','ch','dh','bh',None,None,None,None])):
    REGS[r]=(n,32,0); REGS[w]=(n,16,0)
    if l: REGS[l]=(n,8,0); REGS[h]=(n,8,8)
class Unsupported(ValueError): pass
def u(v): return f'UINT32_C({v & 0xffffffff})'
def num(s):
    try: return int(s,0)
    except ValueError: raise Unsupported('immediate: '+s)
def addr(s):
    s=s.replace(' ','')
    if not s.startswith('[') or not s.endswith(']'): raise Unsupported('address: '+s)
    result=[]
    for term in re.findall(r'[+-]?[^+-]+',s[1:-1]):
        sign=-1 if term.startswith('-') else 1
        t=term.lstrip('+-'); parts=t.split('*')
        if parts[0] in REGS and REGS[parts[0]][1]==32:
            if len(parts)>2: raise Unsupported('scale: '+t)
            scale=num(parts[1]) if len(parts)==2 else 1
            if scale not in (1,2,4,8): raise Unsupported('scale: '+t)
            result.append(f'({u(sign*scale)}*s->r[{REGS[parts[0]][0]}])')
        elif len(parts)==1: result.append(u(sign*num(t)))
        else: raise Unsupported('address: '+t)
    if not result: raise Unsupported('empty address')
    return '('+'+'.join(result)+')'
def operand(s):
    s=s.strip().lower()
    if s in REGS: return ('r',*REGS[s])
    fs=re.fullmatch(r'(byte|word|dword) ptr fs:(\[.*\])',s)
    if fs: return ('m',f'fsaddr(s,{addr(fs[2])})',{'byte':8,'word':16,'dword':32}[fs[1]],0)
    m=re.fullmatch(r'(byte|word|dword) ptr (\[.*\])',s)
    if m: return ('m',addr(m[2]),{'byte':8,'word':16,'dword':32}[m[1]],0)
    return ('i',num(s),0,0)
def width(a): return a[2]
def read(a):
    k,v,w,b=a
    return f'getr(s,{v},{w},{b})' if k=='r' else f'load(s,{v},{w})' if k=='m' else u(v)
def write(a,v):
    k,p,w,b=a
    if k=='i': raise Unsupported('immediate destination')
    return f'{"setr" if k=="r" else "store"}(s,{p},{w},'+(f'{b},' if k=='r' else '')+v+');'
def binary(a,b):
    if not width(a) or (width(b) and width(a)!=width(b)): raise Unsupported('operand width')
def emit(i):
    op=i['op']; raw=i['args']; args=[x.strip() for x in raw.split(',')] if raw else []
    if op=='nop' and not args: return ''
    if op=='ret' and len(args)<=1:
        extra=num(args[0]) if args else 0
        if not 0<=extra<=65535: raise Unsupported('ret immediate')
        return f's->eip=load(s,s->r[4],32); if(s->fault)return -1; s->r[4]+={4+extra}u; return 0;'
    if op=='lea' and len(args)==2:
        a=operand(args[0]); b=re.sub(r'^\w+ ptr ','',args[1])
        if a[0]!='r' or width(a)!=32: raise Unsupported('lea destination')
        return write(a,addr(b))
    if op.startswith('f'): return emit_fpu(op,args)
    if op in SSE_OPS and (op!='movsd' or any(is_xmm(a) for a in args)):return emit_sse(op,args)
    if op in ('rep movsd','rep stosd','rep movsb','rep movsw','rep stosb','rep stosw','movsb','movsw','movsd','stosb','stosw','stosd'):
        basic=op.removeprefix('rep ');w={'b':8,'w':16,'d':32}[basic[-1]]
        sz={8:'byte',16:'word',32:'dword'}[w];copy=basic.startswith('movs')
        expected=[sz+' ptr es:[edi]',sz+' ptr [esi]' if copy else {8:'al',16:'ax',32:'eax'}[w]]
        if args!=expected:raise Unsupported('string operand form')
        return f'stringop(s,{int(copy)},{w},{int(op.startswith("rep "))});'
    if op=='sahf' and not args:return 'flag(s,s->r[0]>>8,SF|ZF|AF|PF|CF,SF|ZF|AF|PF|CF);'
    if op=='lahf' and not args:return 'if((s->defined&(SF|ZF|AF|PF|CF))!=(SF|ZF|AF|PF|CF)){s->fault=3;return -1;}setr(s,0,8,8,(s->flags&(SF|ZF|AF|PF|CF))|2u);'
    if op=='cwde' and not args:return 's->r[0]=sext(s->r[0],16);'
    if op=='cdq' and not args: return 's->r[2]=(s->r[0]&0x80000000u)?UINT32_MAX:0;'
    if op in ('div','idiv','imul','mul') and len(args)==1:
        a=operand(args[0])
        if width(a)!=32: raise Unsupported('wide multiply/divide width')
        return f'v={read(a)}; if(s->fault)return -1; wideop(s,v,{["mul","imul","div","idiv"].index(op)});'
    conditions={'sete':0,'setz':0,'setne':1,'setnz':1,'setl':2,'setge':3,'setle':4,'setg':5,'setb':6,'setae':7,'setbe':8,'seta':9,'sets':10,'setns':11,'seto':12,'setno':13,'setp':14,'setpe':14,'setnp':15,'setpo':15,'setc':6,'setnae':6,'setnb':7,'setnc':7,'setna':8,'setnbe':9,'setnge':2,'setnl':3,'setng':4,'setnle':5}
    if op in conditions and len(args)==1:
        a=operand(args[0])
        if width(a)!=8: raise Unsupported('setcc width')
        return f'v=condition(s,{conditions[op]}); if(s->fault)return -1; '+write(a,'v')
    if op in ('shld','shrd') and len(args)==3:
        a,b,c=map(operand,args)
        if width(a)!=32 or b[0]!='r' or width(b)!=32 or (c[0]!='i' and c!=('r',1,8,0)): raise Unsupported('double shift form')
        return f'v={read(a)}; q={read(b)}; n={read(c)}&31u; if(s->fault)return -1; if(n){{v=dshift(s,v,q,n,{int(op=="shrd")}); '+write(a,'v')+'}'

    if op.startswith('cmov') and 'set'+op[4:] in conditions and len(args)==2:
        a,b=map(operand,args);binary(a,b)
        if a[0]!='r' or b[0]=='i' or width(a) not in (16,32):raise Unsupported('cmov form')
        return f'v={read(b)}; if(s->fault)return -1; q=condition(s,{conditions["set"+op[4:]]}); if(s->fault)return -1; if(q){{'+write(a,'v')+'}'
    if op=='xchg' and len(args)==2:
        a,b=map(operand,args);binary(a,b)
        if a[0]!='r' or b[0]!='r':raise Unsupported('xchg memory form')
        return f'v={read(a)};q={read(b)};'+write(a,'q')+write(b,'v')
    if op in ('adc','sbb') and len(args)==2:
        a,b=map(operand,args);binary(a,b)
        return f'v={read(a)}; q={read(b)}; if(s->fault)return -1; v=carryalu(s,v,q,{width(a)},{int(op=="sbb")}); if(s->fault)return -1; '+write(a,'v')
    if op in ('rol','ror','rcl','rcr') and len(args)==2:
        a,b=map(operand,args);w=width(a)
        if not w or b[0] not in ('r','i') or (b[0]=='r' and b!=('r',1,8,0)):raise Unsupported('rotate operands')
        return f'v={read(a)}; q={read(b)}; if(s->fault)return -1; if(q&31u){{v=rotate(s,v,q,{w},{["rol","ror","rcl","rcr"].index(op)});if(s->fault)return -1; '+write(a,'v')+'}'
    allowed={'mov','movzx','movsx','push','pop','add','sub','and','or','xor','cmp','test','inc','dec','neg','not','imul','shl','shr','sar'}
    if op not in allowed: raise Unsupported('opcode: '+op)
    p=list(map(operand,args))
    if op in ('mov','movzx','movsx') and len(p)==2:
        a,b=p
        if op=='mov': binary(a,b); v=read(b)
        else:
            if a[0]!='r' or width(b) not in (8,16) or width(a)<=width(b): raise Unsupported('extension width')
            v=read(b)
            if op=='movsx': v=f'sext({v},{width(b)})'
        return f'v={v}; if(s->fault)return -1; '+write(a,'v')
    if op=='push' and len(p)==1 and width(p[0]) in (0,32):
        return f'v={read(p[0])}; if(s->fault)return -1; store(s,s->r[4]-4u,32,v); if(s->fault)return -1; s->r[4]-=4u;'
    if op=='pop' and len(p)==1 and width(p[0])==32:
        return 'v=load(s,s->r[4],32); if(s->fault)return -1; s->r[4]+=4u; '+write(p[0],'v')
    if op=='imul' and len(p) in (2,3):
        a=p[0]; b,c=(a,p[1]) if len(p)==2 else (p[1],p[2])
        binary(a,b); binary(a,c)
        if a[0]!='r': raise Unsupported('imul destination')
        return f'v={read(b)}; q={read(c)}; if(s->fault)return -1; v=mul(s,v,q,{width(a)}); '+write(a,'v')
    if op in ('inc','dec','neg','not') and len(p)==1:
        a=p[0]; w=width(a)
        if not w: raise Unsupported('unary width')
        prefix=f'v={read(a)}; if(s->fault)return -1; '
        if op=='not': return prefix+write(a,'~v')
        if op=='neg': expr=f'alu(s,0,v,{w},1,0)'
        else: expr=f'alu(s,v,1,{w},{int(op=="dec")},1)'
        return prefix+f'v={expr}; '+write(a,'v')
    if op in ('shl','shr','sar') and len(p)==2:
        a,b=p; w=width(a)
        if not w or b[0] not in ('r','i') or (b[0]=='r' and b!=('r',1,8,0)): raise Unsupported('shift operands')
        return f'v={read(a)}; q={read(b)}; if(s->fault)return -1; if(q&31u){{v=shift(s,v,q,{w},{["shl","shr","sar"].index(op)}); '+write(a,'v')+'}'
    if op in ('add','sub','cmp','and','or','xor','test') and len(p)==2:
        a,b=p; binary(a,b); w=width(a)
        ix={'add':0,'sub':1,'cmp':1,'and':2,'test':2,'or':3,'xor':4}[op]
        return f'v={read(a)}; q={read(b)}; if(s->fault)return -1; v=alu(s,v,q,{w},{ix},0); '+('' if op in ('cmp','test') else write(a,'v'))
    raise Unsupported('form: '+op+' '+raw)
def is_xmm(s):return bool(re.fullmatch(r'xmm[0-7]',s))
def xmm(s):
    m=re.fullmatch(r'xmm([0-7])',s)
    if not m: raise Unsupported('xmm register: '+s)
    return int(m[1])
SSE_ARITH={'addss','subss','mulss','divss','addsd','subsd','mulsd','divsd'}
SSE_CMP={'comiss','ucomiss','comisd','ucomisd'}
SSE_CONVERT={'cvtsi2ss','cvtsi2sd','cvttss2si','cvttsd2si'}
SSE_PACK={'movaps','movups','movapd','movupd','movdqa','movdqu','xorps','xorpd','pxor'}
SSE_OPS=SSE_ARITH|SSE_CMP|SSE_CONVERT|SSE_PACK|{'movss','movsd','movq','movd'}
def ssemem(s,w):
    m=re.fullmatch(r'(dword|qword|xmmword|oword) ptr (\[.*\])',s)
    if not m or {'dword':32,'qword':64,'xmmword':128,'oword':128}[m[1]]!=w:raise Unsupported('sse memory width')
    return addr(m[2])
def sseread(s,w):
    if is_xmm(s):return f's->xmm[{xmm(s)}][0]'
    return f'load64(s,{ssemem(s,w)},{w})'
def sse_set_scalar(x,w,val):
    return f's->xmm[{x}][0]='+ (f'(s->xmm[{x}][0]&UINT64_C(0xffffffff00000000))|(uint32_t)({val});' if w==32 else f'{val};')
def emit_sse(op,args):
    if len(args)!=2:raise Unsupported('sse form')
    a,b=args
    if op in SSE_PACK:
        aligned=int(op in ('movaps','movapd','movdqa','xorps','xorpd','pxor'))
        logical=int(op in ('xorps','xorpd','pxor'))
        if is_xmm(a):
            x=xmm(a)
            if is_xmm(b):
                y=xmm(b);q='^=' if logical else '='
                return f's->xmm[{x}][0]{q}s->xmm[{y}][0];s->xmm[{x}][1]{q}s->xmm[{y}][1];'
            return f'sse128_load(s,{x},{ssemem(b,128)},{aligned},{logical});'
        if logical:raise Unsupported('sse logical destination')
        return f'sse128_store(s,{xmm(b)},{ssemem(a,128)},{aligned});'
    if op in SSE_ARITH|SSE_CMP:
        x=xmm(a);w=32 if op.endswith(('ss','iss')) else 64
        code=f'wide={sseread(b,w)};if(s->fault)return -1;'
        if op in SSE_CMP:return code+f'sse_cmp(s,s->xmm[{x}][0],wide,{w});'
        kind={'add':0,'sub':1,'mul':2,'div':3}[op[:3]]
        return code+f'wide=sse_binary(s,s->xmm[{x}][0],wide,{w},{kind});if(s->fault)return -1;'+sse_set_scalar(x,w,'wide')
    if op in ('cvtsi2ss','cvtsi2sd'):
        x=xmm(a);w=32 if op.endswith('ss') else 64;src=operand(b)
        if width(src)!=32:raise Unsupported('sse integer source width')
        return f'v={read(src)};if(s->fault)return -1;wide=sse_fromint(s,v,{w});if(s->fault)return -1;'+sse_set_scalar(x,w,'wide')
    if op in ('cvttss2si','cvttsd2si'):
        dst=operand(a);w=32 if op=='cvttss2si' else 64
        if dst[0]!='r' or width(dst)!=32:raise Unsupported('sse integer destination width')
        return f'wide={sseread(b,w)};if(s->fault)return -1;v=sse_toint(s,wide,{w});if(s->fault)return -1;'+write(dst,'v')
    if op=='movd':
        if is_xmm(a):
            x=xmm(a);src=operand(b)
            if width(src)!=32:raise Unsupported('movd source')
            return f'v={read(src)};if(s->fault)return -1;s->xmm[{x}][0]=v;s->xmm[{x}][1]=0;'
        dst=operand(a);x=xmm(b)
        if width(dst)!=32:raise Unsupported('movd destination')
        return write(dst,f'(uint32_t)s->xmm[{x}][0]')
    w=32 if op=='movss' else 64
    if is_xmm(a) and is_xmm(b):
        x,y=xmm(a),xmm(b)
        if op=='movq':return f's->xmm[{x}][0]=s->xmm[{y}][0];s->xmm[{x}][1]=0;'
        return sse_set_scalar(x,w,f's->xmm[{y}][0]')
    if is_xmm(a):
        x=xmm(a)
        return f'wide=load64(s,{ssemem(b,w)},{w});if(s->fault)return -1;s->xmm[{x}][0]=wide;s->xmm[{x}][1]=0;'
    return f'store64(s,{ssemem(a,w)},{w},s->xmm[{xmm(b)}][0]);'
def fpreg(s):
    m=re.fullmatch(r'st\(([0-7])\)',s)
    if not m: raise Unsupported('x87 register: '+s)
    return int(m[1])
def fpmem(s):
    m=re.fullmatch(r'(word|dword|qword) ptr (\[.*\])',s)
    if not m: raise Unsupported('x87 memory: '+s)
    return addr(m[2]),{'word':16,'dword':32,'qword':64}[m[1]]
def fpread(s,integer=False):
    if s.startswith('st('):
        if integer: raise Unsupported('x87 integer register')
        return f'fpget(s,{fpreg(s)})'
    a,w=fpmem(s)
    if integer: return f'fploadi(s,{a},{w})'
    if w not in (32,64): raise Unsupported('x87 float width')
    return f'fpload(s,{a},{w})'
FP_COMPARE={'fcom','fcomp','fcompp','fucom','fucomp','fucompp','fcomi','fcomip','fucomi','fucomip'}
def emit_fpu(op,args):
    if op in FP_COMPARE:
        if op in ('fcompp','fucompp'):
            if args:raise Unsupported('x87 double pop form')
            rhs='fpget(s,1)';pop=2
        elif op in ('fcomi','fcomip','fucomi','fucomip'):
            if len(args)!=2 or fpreg(args[0])!=0:raise Unsupported('x87 compare flag form')
            rhs=f'fpget(s,{fpreg(args[1])})';pop=int(op.endswith('p'))
        else:
            if len(args)>1:raise Unsupported('x87 compare form')
            if op.startswith('fu') and args and not args[0].startswith('st('):raise Unsupported('x87 unordered memory form')
            rhs=fpread(args[0]) if args else 'fpget(s,1)';pop=int(op.endswith('p'))
        return f't=fpget(s,0);z={rhs};if(s->fault)return -1;fpcompare(s,t,z,{pop},{int("i" in op)});'
    if op in ('fnstsw','fstsw') and len(args)==1:
        a=operand(args[0])
        if width(a)!=16 or (a[0]=='r' and a!=('r',0,16,0)):raise Unsupported('x87 status destination')
        return 'v=fpstatus(s);if(s->fault)return -1;'+write(a,'v')
    if op in ('fnclex','fclex') and not args:return 's->fp_sw=0;s->fp_exc_unknown=0;s->fp_cc_valid=0;'
    code=emit_fpu_legacy(op,args)
    return ('s->fp_cc_valid=0;'+code) if op not in ('fnstcw','fldcw') else code
def emit_fpu_legacy(op,args):
    if op in ('fnstcw','fldcw','fistp') and len(args)==1:
        a,w=fpmem(args[0])
        if op=='fnstcw' and w==16: return f'store(s,{a},16,cw(s));'
        if op=='fldcw' and w==16: return f'v=load(s,{a},16); if(s->fault)return -1; setcw(s,v);'
        if op=='fistp' and w==32: return f'fist32(s,{a});'
        raise Unsupported('x87 control width')
    if op in ('fld1','fldz') and not args: return f'fppush(s,{1 if op=="fld1" else 0}.0L);'
    if op in ('fld','fild') and len(args)==1:
        return f't={fpread(args[0],op=="fild")}; if(s->fault)return -1; fppush(s,t);'
    if op in ('fst','fstp') and len(args)==1:
        x=args[0]; code='t=fpget(s,0); if(s->fault)return -1; '
        if x.startswith('st('): code+=f'fpset(s,{fpreg(x)},t);'
        else:
            a,w=fpmem(x)
            if w not in (32,64): raise Unsupported('x87 float width')
            code+=f'fpstore(s,{a},{w},t);'
        if op=='fstp': code+=' if(s->fault)return -1; fppop(s);'
        return code
    if op=='fxch' and len(args)==1:
        i=fpreg(args[0])
        return f't=fpget(s,0); z=fpget(s,{i}); if(s->fault)return -1; fpset(s,0,z); fpset(s,{i},t);'
    if op in ('fchs','fabs') and not args:
        return 't=fpget(s,0); if(s->fault)return -1; fpset(s,0,'+('-t' if op=='fchs' else 'fabsl(t)')+');'
    kinds={'add':0,'mul':1,'sub':2,'subr':3,'div':4,'divr':5}
    integer=op.startswith('fi'); k=op[2:] if integer else op[1:]
    pop=k.endswith('p')
    if pop: k=k[:-1]
    if k not in kinds or (integer and pop): raise Unsupported('opcode: '+op)
    if pop:
        if len(args)==1: i=fpreg(args[0])
        elif len(args)==2 and fpreg(args[1])==0: i=fpreg(args[0])
        else: raise Unsupported('x87 pop operands')
        if i==0: raise Unsupported('x87 pop destination')
        rhs='fpget(s,0)'
    elif len(args)==1:
        i=0;rhs=fpread(args[0],integer)
    elif len(args)==2 and not integer:
        i=fpreg(args[0]); rhs=f'fpget(s,{fpreg(args[1])})'
    else: raise Unsupported('x87 arithmetic form')
    return f't=fpget(s,{i}); z={rhs}; if(s->fault)return -1; t=fpalu(s,t,z,{kinds[k]}); if(s->fault)return -1; fpset(s,{i},t);'+(' if(s->fault)return -1; fppop(s);' if pop else '')
HEADER=r'''
#include <stdint.h>
#include <stddef.h>
#include <math.h>
#include <float.h>
#include <string.h>
#include <fenv.h>
_Static_assert(LDBL_MANT_DIG>=64 && LDBL_MAX_EXP>=16384, "extended precision host required");
// r order: EAX ECX EDX EBX ESP EBP ESI EDI. Flat little-endian guest memory.
typedef struct { uint32_t r[8], eip, flags, defined, fault; uint8_t *mem; uint32_t base,size; long double fp[8]; uint32_t fp_count; uint32_t fp_cw,fs_base,fs_enabled; uint64_t xmm[8][2]; uint32_t fp_sw,fp_cc_valid,fp_exc_unknown,sse_pe; } State;
enum { CF=1,PF=4,AF=16,ZF=64,SF=128,OF=2048,AR=2261 };
static uint32_t mask(unsigned w){return w==32?UINT32_MAX:((1u<<w)-1);}
static uint32_t sext(uint32_t x,unsigned w){uint32_t t=1u<<(w-1);return ((x&mask(w))^t)-t;}
static uint32_t getr(State*s,unsigned i,unsigned w,unsigned b){return (s->r[i]>>b)&mask(w);}
static void setr(State*s,unsigned i,unsigned w,unsigned b,uint32_t v){uint32_t m=mask(w)<<b;s->r[i]=(s->r[i]&~m)|((v<<b)&m);}
static int ok(State*s,uint32_t a,unsigned w){return a>=s->base&&(uint64_t)a+w/8u<=(uint64_t)s->base+s->size&&(uint64_t)a+w/8u<=UINT64_C(0x100000000);}
static uint32_t load(State*s,uint32_t a,unsigned w){uint32_t v=0;if(s->fault||!ok(s,a,w)){s->fault=1;return 0;}for(unsigned j=0;j<w/8;j++)v|=(uint32_t)s->mem[a-s->base+j]<<(8*j);return v;}
static void store(State*s,uint32_t a,unsigned w,uint32_t v){if(s->fault||!ok(s,a,w)){s->fault=1;return;}for(unsigned j=0;j<w/8;j++)s->mem[a-s->base+j]=(uint8_t)(v>>(8*j));}
static uint32_t szp(uint32_t r,unsigned w){unsigned p=0;for(unsigned i=0;i<8;i++)p^=(r>>i)&1u;return (r==0?ZF:0)|(r&(1u<<(w-1))?SF:0)|(p?0:PF);}
static void flag(State*s,uint32_t f,uint32_t d,uint32_t changed){s->flags=(s->flags&~changed)|(f&changed);s->defined=(s->defined&~changed)|(d&changed);}
static uint32_t alu(State*s,uint32_t a,uint32_t b,unsigned w,unsigned op,int preserve_cf){
 uint32_t m=mask(w),sign=1u<<(w-1),r,f=0,d=AR,changed=AR;a&=m;b&=m;
 if(op==0){r=(a+b)&m;if((uint64_t)a+b>m)f|=CF;if((~(a^b)&(a^r)&sign))f|=OF;}
 else if(op==1){r=(a-b)&m;if(a<b)f|=CF;if(((a^b)&(a^r)&sign))f|=OF;}
 else{r=op==2?a&b:op==3?a|b:a^b;d&=~AF;}
 if(op<2&&((a^b^r)&16))f|=AF;
 if(preserve_cf)changed&=~CF;
 flag(s,f|szp(r,w),d,changed);return r;
}
static int64_t signedv(uint32_t x,unsigned w){uint32_t m=mask(w);x&=m;return (x&(1u<<(w-1)))?(int64_t)x-(INT64_C(1)<<w):x;}
static uint32_t carryalu(State*s,uint32_t a,uint32_t b,unsigned w,int sub){
 if(!(s->defined&CF)){s->fault=3;return 0;}
 uint32_t c=!!(s->flags&CF),m=mask(w),r,f=0;
 a&=m;b&=m;
 uint64_t rhs=(uint64_t)b+c;
 int64_t sv=sub?signedv(a,w)-signedv(b,w)-c:signedv(a,w)+signedv(b,w)+c;
 r=(uint32_t)(sub?(uint64_t)a-rhs:(uint64_t)a+rhs)&m;
 if(sub?(uint64_t)a<rhs:(uint64_t)a+rhs>m)f|=CF;
 if(sv<-(INT64_C(1)<<(w-1))||sv>(INT64_C(1)<<(w-1))-1)f|=OF;
 if((a^b^r)&16)f|=AF;
 flag(s,f|szp(r,w),AR,AR);return r;
}
static uint32_t rotate(State*s,uint32_t a,uint32_t n,unsigned w,unsigned op){
 n&=31;a&=mask(w);if(!n)return a;
 unsigned k=n%(w+(op>=2)),cf=!!(s->flags&CF),sign=1u<<(w-1);
 if(op>=2&&!k)return a;
 if(op>=2&&!(s->defined&CF)){s->fault=3;return 0;}
 uint32_t r=a;
 if(op<2&&!k)cf=op==0?r&1u:!!(r&sign);
 for(unsigned i=0;i<k;i++){
  unsigned old=cf;
  if(op==0||op==2){cf=!!(r&sign);r=((r<<1)&mask(w))|(op==0?cf:old);}
  else{cf=r&1u;r=(r>>1)|((op==1?cf:old)?sign:0);}
 }
 uint32_t f=cf?CF:0,d=CF;
 if(n==1){d|=OF;unsigned of=(op==0||op==2)?(!!(r&sign)^cf):(!!(r&sign)^!!(r&(sign>>1)));if(of)f|=OF;}
 flag(s,f,d,CF|OF);return r;
}
static uint32_t mul(State*s,uint32_t a,uint32_t b,unsigned w){int64_t t=signedv(a,w)*signedv(b,w);uint32_t r=(uint32_t)t&mask(w);flag(s,t!=signedv(r,w)?CF|OF:0,CF|OF,AR);return r;}
static uint32_t shift(State*s,uint32_t a,uint32_t n,unsigned w,unsigned op){
 n&=31;a&=mask(w);if(!n)return a;uint32_t r=a,cf=0,sign=1u<<(w-1);
 for(unsigned i=0;i<n;i++){if(op==0){cf=(r&sign)!=0;r=(r<<1)&mask(w);}else{cf=r&1;r=(r>>1)|(op==2?(r&sign):0);}}
 uint32_t d=SF|ZF|PF,f=szp(r,w);if(n<w||op==2){d|=CF;if(cf)f|=CF;}
 if(n==1){d|=OF;if((op==0&&(((r&sign)!=0)!=cf))||(op==1&&(a&sign)))f|=OF;}
 flag(s,f,d,AR);return r;
}
// Restricted x87 logical stack: finite values, round-to-nearest, no tag holes.
// The host operation may double-round when long double is wider than x87.
static long double fpget(State*s,unsigned i){if(i>=s->fp_count||i>=8){s->fault=2;return 0;}return s->fp[i];}
static void fpset(State*s,unsigned i,long double v){if(i>=s->fp_count||i>=8||!isfinite(v)){s->fault=2;return;}s->fp[i]=v;}
static void fppush(State*s,long double v){if(s->fp_count>=8||!isfinite(v)){s->fault=2;return;}for(unsigned i=s->fp_count;i>0;i--)s->fp[i]=s->fp[i-1];s->fp[0]=v;s->fp_count++;}
static void fppop(State*s){if(!s->fp_count||s->fp_count>8){s->fault=2;return;}for(unsigned i=1;i<s->fp_count;i++)s->fp[i-1]=s->fp[i];s->fp_count--;}
static uint64_t load64(State*s,uint32_t a,unsigned w){uint64_t v=0;if(s->fault||!ok(s,a,w)){s->fault=1;return 0;}for(unsigned j=0;j<w/8;j++)v|=(uint64_t)s->mem[a-s->base+j]<<(8*j);return v;}
static void store64(State*s,uint32_t a,unsigned w,uint64_t v){if(s->fault||!ok(s,a,w)){s->fault=1;return;}for(unsigned j=0;j<w/8;j++)s->mem[a-s->base+j]=(uint8_t)(v>>(8*j));}
// Restricted SSE scalar execution: default MXCSR rounding, finite normal/zero operands.
static int sse_operand_ok(uint64_t a,unsigned w){
 if(w==32){uint32_t e=(uint32_t)a&0x7f800000u,m=(uint32_t)a&0x7fffffu;return e!=0x7f800000u&&(e||!m);}
 uint64_t e=a&UINT64_C(0x7ff0000000000000),m=a&UINT64_C(0xfffffffffffff);
 return e!=UINT64_C(0x7ff0000000000000)&&(e||!m);
}
static long double sse_number(uint64_t a,unsigned w){
 if(w==32){uint32_t b=(uint32_t)a;float f;memcpy(&f,&b,4);return f;}
 double f;memcpy(&f,&a,8);return f;
}
static void sse128_load(State*s,unsigned x,uint32_t a,int aligned,int xoring){
 if(s->fault||!ok(s,a,128)||(aligned&&(a&15))){s->fault=1;return;}
 uint64_t lo=load64(s,a,64),hi=load64(s,a+8u,64);
 if(s->fault)return;
 if(xoring){s->xmm[x][0]^=lo;s->xmm[x][1]^=hi;}
 else{s->xmm[x][0]=lo;s->xmm[x][1]=hi;}
}
static void sse128_store(State*s,unsigned x,uint32_t a,int aligned){
 if(s->fault||!ok(s,a,128)||(aligned&&(a&15))){s->fault=1;return;}
 store64(s,a,64,s->xmm[x][0]);store64(s,a+8u,64,s->xmm[x][1]);
}
static uint64_t sse_binary(State*s,uint64_t a,uint64_t b,unsigned w,unsigned op){
 if(!sse_operand_ok(a,w)||!sse_operand_ok(b,w)){s->fault=8;return 0;}
 fenv_t env;if(feholdexcept(&env)){s->fault=8;return 0;}
 uint64_t result=0;
 if(w==32){uint32_t ab=(uint32_t)a,bb=(uint32_t)b,rb;float av,bv,r;memcpy(&av,&ab,4);memcpy(&bv,&bb,4);
 volatile float x=av,y=bv,z=op==0?x+y:op==1?x-y:op==2?x*y:x/y;r=z;memcpy(&rb,&r,4);result=rb;}
 else{double av,bv,r;memcpy(&av,&a,8);memcpy(&bv,&b,8);
 volatile double x=av,y=bv,z=op==0?x+y:op==1?x-y:op==2?x*y:x/y;r=z;memcpy(&result,&r,8);}
 int raised=fetestexcept(FE_ALL_EXCEPT);if(fesetenv(&env)){s->fault=8;return 0;}
 if((raised&~FE_INEXACT)||!sse_operand_ok(result,w)){s->fault=8;return 0;}
 if(raised&FE_INEXACT)s->sse_pe=1;
 return result;
}
static void sse_cmp(State*s,uint64_t a,uint64_t b,unsigned w){
 if(!sse_operand_ok(a,w)||!sse_operand_ok(b,w)){s->fault=8;return;}
 long double x=sse_number(a,w),y=sse_number(b,w);
 flag(s,x<y?CF:x==y?ZF:0,AR,AR);
}
static uint64_t sse_fromint(State*s,uint32_t a,unsigned w){
 int64_t x=signedv(a,32);uint64_t result=0;long double back;fenv_t env;if(feholdexcept(&env)){s->fault=8;return 0;}
 if(w==32){volatile int32_t n=(int32_t)x;float f=(float)n;uint32_t b;memcpy(&b,&f,4);result=b;back=f;}
 else{double f=(double)x;memcpy(&result,&f,8);back=f;}
 if(fesetenv(&env)){s->fault=8;return 0;}if(back!=(long double)x)s->sse_pe=1;
 return result;
}
static uint32_t sse_toint(State*s,uint64_t a,unsigned w){
 if(!sse_operand_ok(a,w)){s->fault=8;return 0;}
 fenv_t env;if(feholdexcept(&env)){s->fault=8;return 0;}long double x=sse_number(a,w),y=truncl(x);if(fesetenv(&env)){s->fault=8;return 0;}
 if(y<INT32_MIN||y>INT32_MAX){s->fault=8;return 0;}
 if(x!=y)s->sse_pe=1;
 return (uint32_t)(int32_t)y;
}
static long double fpload(State*s,uint32_t a,unsigned w){uint64_t bits=load64(s,a,w);long double v;
 if(s->fault)return 0;
 if(w==32){if(!(bits&UINT64_C(0x7f800000))&&(bits&UINT64_C(0x7fffff)))s->fp_sw|=2;}
 else if(!(bits&UINT64_C(0x7ff0000000000000))&&(bits&UINT64_C(0xfffffffffffff)))s->fp_sw|=2;if(w==32){uint32_t b=(uint32_t)bits;float f;memcpy(&f,&b,4);v=f;}else{double f;memcpy(&f,&bits,8);v=f;}if(!isfinite(v))s->fault=2;return v;}
static long double fploadi(State*s,uint32_t a,unsigned w){uint64_t v=load64(s,a,w);if(!(v&(UINT64_C(1)<<(w-1))))return (long double)v;uint64_t m=w==64?UINT64_MAX:((UINT64_C(1)<<w)-1);return -(long double)((~v&m)+1);}
static uint32_t cw(State*s);
static void fpstore(State*s,uint32_t a,unsigned w,long double v){s->fp_exc_unknown=1;if((cw(s)&0xc00u)!=0){s->fault=2;return;}if(!isfinite(v)){s->fault=2;return;}if(w==32){float f=(float)v;uint32_t b;if(!isfinite(f)){s->fault=2;return;}memcpy(&b,&f,4);store64(s,a,32,b);}else{double f=(double)v;uint64_t b;if(!isfinite(f)){s->fault=2;return;}memcpy(&b,&f,8);store64(s,a,64,b);}}
static uint32_t cw(State*s){return s->fp_cw?s->fp_cw:0x37fu;}
static long double fpalu(State*s,long double a,long double b,unsigned op){
 s->fp_exc_unknown=1; // extended rounding and sticky exceptions not fully modeled
 if((cw(s)&0xf00u)!=0x300u){s->fault=2;return 0;}
 if(!isfinite(a)||!isfinite(b)||((op==4&&b==0)||(op==5&&a==0))){s->fault=2;return 0;}
 long double v=op==0?a+b:op==1?a*b:op==2?a-b:op==3?b-a:op==4?a/b:b/a;
 if(!isfinite(v)||(v!=0&&fabsl(v)<LDBL_MIN)){s->fault=2;return 0;}
 #if LDBL_MANT_DIG>64
 if(v!=0){int e;long double m=frexpl(v,&e);v=ldexpl(nearbyintl(ldexpl(m,64)),e-64);}
 #endif
 if(!isfinite(v)){s->fault=2;return 0;}return v;
}

static void fpcompare(State*s,long double a,long double b,unsigned pop,int integer_flags){
 if(s->fault||!isfinite(a)||!isfinite(b)||s->fp_count<pop){s->fault=2;return;}
 if(integer_flags){flag(s,a<b?CF:a==b?ZF:0,AR,AR);s->fp_cc_valid=0;}
 else{s->fp_sw=(s->fp_sw&~0x4700u)|(a<b?0x0100u:a==b?0x4000u:0);s->fp_cc_valid=1;}
 for(unsigned i=0;i<pop;i++)fppop(s);
}
static uint32_t fpstatus(State*s){
 // State word is observable in full. Do not invent unknown condition or exception bits.
 if(!s->fp_cc_valid||s->fp_exc_unknown){s->fault=7;return 0;}
 return s->fp_sw|(((8u-s->fp_count)&7u)<<11);
}
static uint32_t fsaddr(State*s,uint32_t a){if(!s->fs_enabled){s->fault=3;return 0;}return s->fs_base+a;}
static void stringop(State*s,int copy,unsigned w,int repeat){
 uint32_t n=repeat?s->r[1]:1,step=w/8u;if(s->flags&1024u)step=0u-step;
 if(n>1000000u){s->fault=3;return;}
 while(n--){uint32_t v=copy?load(s,s->r[6],w):s->r[0];if(s->fault)return;
 store(s,s->r[7],w,v);if(s->fault)return;
 s->r[7]+=step;if(copy)s->r[6]+=step;if(repeat)s->r[1]--;}
}
static uint32_t condition(State*s,unsigned op){
 uint32_t f=s->flags;
 if(op>=10){uint32_t bit=op<12?SF:op<14?OF:PF;if(!(s->defined&bit)){s->fault=3;return 0;}return (!!(f&bit))^(op&1u);}
 uint32_t need=op<2?ZF:op<4?SF|OF:op<6?ZF|SF|OF:op<8?CF:CF|ZF;
 if((s->defined&need)!=need){s->fault=3;return 0;}
 unsigned less=!!(f&SF)!=!!(f&OF),base=op<2?!!(f&ZF):op<4?less:op<6?(less||!!(f&ZF)):op<8?!!(f&CF):!!(f&(CF|ZF));
 return base^(op&1u);
}
static uint32_t dshift(State*s,uint32_t a,uint32_t b,unsigned n,int right){
 uint32_t r=right?(a>>n)|(b<<(32-n)):(a<<n)|(b>>(32-n));
 uint32_t cf=right?(a>>(n-1))&1u:(a>>(32-n))&1u;
 uint32_t f=szp(r,32)|(cf?CF:0),d=SF|ZF|PF|CF;
 if(n==1){d|=OF;if((a^r)&0x80000000u)f|=OF;}
 flag(s,f,d,AR);return r;
}
static void wideop(State*s,uint32_t b,unsigned op){
 if(op<2){uint64_t t=op==0?(uint64_t)s->r[0]*b:(uint64_t)(signedv(s->r[0],32)*signedv(b,32));
 uint32_t lo=(uint32_t)t,hi=(uint32_t)(t>>32);s->r[0]=lo;s->r[2]=hi;
 int overflow=op==0?hi!=0:hi!=((lo&0x80000000u)?UINT32_MAX:0);
 flag(s,overflow?OF|CF:0,OF|CF,AR);return;}
 uint64_t raw=((uint64_t)s->r[2]<<32)|s->r[0];if(!b){s->fault=3;return;}
 if(op==2){uint64_t quot=raw/b;if(quot>UINT32_MAX){s->fault=3;return;}s->r[0]=(uint32_t)quot;s->r[2]=(uint32_t)(raw%b);}
 else{int64_t a=(raw>>63)?(-1-(int64_t)(~raw)):(int64_t)raw,divisor=signedv(b,32);
 if(a==INT64_MIN&&divisor==-1){s->fault=3;return;}int64_t quot=a/divisor;
 if(quot<INT32_MIN||quot>INT32_MAX){s->fault=3;return;}s->r[0]=(uint32_t)quot;s->r[2]=(uint32_t)(a%divisor);}
 flag(s,0,0,AR);
}
static void setcw(State*s,uint32_t v){if((v&0x33fu)!=0x33fu){s->fault=2;return;}s->fp_cw=v&0xffffu;}
static void fist32(State*s,uint32_t a){
 s->fp_exc_unknown=1;
 long double t=fpget(s,0);if(s->fault)return;
 switch((cw(s)>>10)&3u){case 0:t=nearbyintl(t);break;case 1:t=floorl(t);break;case 2:t=ceill(t);break;case 3:t=truncl(t);break;}
 if(!isfinite(t)||t<INT32_MIN||t>INT32_MAX){s->fault=2;return;}
 store(s,a,32,(uint32_t)(int32_t)t);if(!s->fault)fppop(s);
}

'''
def lift(f):
    a=int(f['address'],16); ins=f['instructions']
    if not ins or int(ins[0]['address'],16)!=a: raise Unsupported('entry mismatch')
    addresses=[int(i['address'],16) for i in ins]
    if addresses!=sorted(set(addresses)) or not all(a<=j<a+f['size'] for j in addresses): raise Unsupported('address range')
    if ins[-1]['op']!='ret' or any(i['op']=='ret' for i in ins[:-1]): raise Unsupported('nonlinear exit')
    end=addresses[-1]+(3 if ins[-1]['args'] else 1)
    if end!=a+f['size']: raise Unsupported('size mismatch')
    lines=[]
    for i in ins:
        try: lines.append(emit(i))
        except Unsupported as e: raise Unsupported(str(e)) from None
    return f'int lift_{a:08x}(State*s){{uint32_t v=0,q=0,n=0;uint64_t wide=0;long double t=0,z=0;if(s->fault)return -1;if(s->fp_count>8||fegetround()!=FE_TONEAREST){{s->fault=2;return -1;}}\n'+'\n'.join(x+'\nif(s->fault)return -1;' for x in lines)+'\nreturn -2;}\n'
def compile_c(source, output, cc):
    subprocess.run([cc,'-std=c11','-O2','-ffp-contract=off','-fPIC','-shared',str(source),'-o',str(output),'-lm'],check=True)
class State(ctypes.Structure):
    _fields_=[('r',ctypes.c_uint32*8),('eip',ctypes.c_uint32),('flags',ctypes.c_uint32),('defined',ctypes.c_uint32),('fault',ctypes.c_uint32),('mem',ctypes.POINTER(ctypes.c_uint8)),('base',ctypes.c_uint32),('size',ctypes.c_uint32),('fp',ctypes.c_longdouble*8),('fp_count',ctypes.c_uint32),('fp_cw',ctypes.c_uint32),('fs_base',ctypes.c_uint32),('fs_enabled',ctypes.c_uint32),('xmm',(ctypes.c_uint64*2)*8),('fp_sw',ctypes.c_uint32),('fp_cc_valid',ctypes.c_uint32),('fp_exc_unknown',ctypes.c_uint32),('sse_pe',ctypes.c_uint32)]
def fixture(ops):
    return 'int demo(State*s){uint32_t v=0,q=0,n=0;uint64_t wide=0;long double t=0,z=0;\n'+'\n'.join(emit(dict(op=o,args=a))+'\nif(s->fault)return -1;' for o,a in ops)+'\nreturn 0;}'
def selftest(cc):
    ops=[('push','ebp'),('mov','ebp, esp'),('mov','eax, dword ptr [ebp + 8]'),('imul','eax, eax, 7'),('add','eax, 3'),('mov','byte ptr [ecx + 1], ah'),('movzx','edx, byte ptr [ecx + 1]'),('pop','ebp'),('ret','4')]
    with tempfile.TemporaryDirectory() as d:
        src=P(d)/'test.c'; so=P(d)/'test.so';fops=[('fld','dword ptr [eax]'),('fld','dword ptr [eax + 4]'),('fsubp','st(1)'),('fld1',''),('faddp','st(1)'),('fld','st(0)'),('fmulp','st(1)'),('fstp','qword ptr [eax + 8]')]
        fops2=[('fild','dword ptr [eax]'),('fld1',''),('fdivrp','st(1)'),('fstp','qword ptr [eax + 8]')]
        src.write_text(HEADER+fixture(ops)+fixture(fops).replace('int demo(', 'int fpdemo(')+fixture(fops2).replace('int demo(', 'int fpdiv('));
        compile_c(src,so,cc)
        fn=ctypes.CDLL(str(so)).demo;fn.argtypes=[ctypes.POINTER(State)];fn.restype=ctypes.c_int
        rng=random.Random(10)
        for _ in range(10000):
            x=rng.getrandbits(32); mem=(ctypes.c_uint8*256)();s=State();s.mem=mem;s.size=256;s.r[4]=128;s.r[5]=77;s.r[1]=16
            mem[128:132]=(0x12345678).to_bytes(4,'little');mem[132:136]=x.to_bytes(4,'little')
            expected=(x*7+3)&0xffffffff
            assert fn(ctypes.byref(s))==0 and s.r[0]==expected and s.r[2]==(expected>>8)&255 and mem[17]==s.r[2] and s.r[4]==136 and s.r[5]==77 and s.eip==0x12345678
        s.r[4]=0; assert fn(ctypes.byref(s))==-1 and s.fault
        lib=ctypes.CDLL(str(so)); fp=lib.fpdemo; fp.argtypes=[ctypes.POINTER(State)]; fp.restype=ctypes.c_int
        dv=lib.fpdiv; dv.argtypes=fp.argtypes; dv.restype=ctypes.c_int
        for _ in range(10000):
            x=rng.randint(-10000,10000)/16; y=rng.randint(-10000,10000)/16
            mem=(ctypes.c_uint8*64)(); s=State(); s.mem=mem;s.size=64
            mem[:8]=struct.pack('<ff',x,y)
            assert fp(ctypes.byref(s))==0 and s.fp_count==0 and struct.unpack('<d',bytes(mem[8:16]))[0]==(x-y+1)**2
        for i in (-8,-4,-2,1,2,4,8):
            mem=(ctypes.c_uint8*64)(); s=State();s.mem=mem;s.size=64;mem[:4]=struct.pack('<i',i)
            assert dv(ctypes.byref(s))==0 and s.fp_count==0 and struct.unpack('<d',bytes(mem[8:16]))[0]==1/i
        s.fp_count=8; assert fp(ctypes.byref(s))==-1 and s.fault==2
        s=State();s.mem=mem;s.size=64;mem[:4]=struct.pack('<I',0x7f800000);assert fp(ctypes.byref(s))==-1 and s.fault==2
    return 20010
def extra_tests(cc):
    programs={
       'copy': [('rep movsd','dword ptr es:[edi], dword ptr [esi]')],
       'calc': [('cdq',''),('idiv','ecx'),('cmp','eax, 0'),('setl','bl')],
       'shift': [('shld','eax, edx, 7')],
       'segment': [('mov','eax, dword ptr fs:[0]')],
       'simd': [('movq','xmm0, qword ptr [eax]'),('xorps','xmm1, xmm1'),('movss','xmm1, xmm0'),('movq','qword ptr [eax + 8], xmm1')],
       'convert': [('fld','dword ptr [eax]'),('fnstcw','word ptr [eax + 4]'),('fldcw','word ptr [eax + 6]'),('fistp','dword ptr [eax + 8]'),('fldcw','word ptr [eax + 4]')]
    }
    with tempfile.TemporaryDirectory() as d:
        src=P(d)/'extra.c'; so=P(d)/'extra.so'
        src.write_text(HEADER+''.join(fixture(ops).replace('int demo(',f'int test_{name}(') for name,ops in programs.items()))
        compile_c(src,so,cc); lib=ctypes.CDLL(str(so)); funcs={}
        for name in programs:
            fn=getattr(lib,'test_'+name);fn.argtypes=[ctypes.POINTER(State)];fn.restype=ctypes.c_int;funcs[name]=fn
        def state():
            mem=(ctypes.c_uint8*128)(); st=State();st.mem=mem;st.size=128;return st,mem
        rng=random.Random(12)
        for _ in range(5000):
            x=rng.randint(-2**31+1,2**31-1);y=rng.randint(1,2**31-1)
            st,mem=state();st.r[0]=x&0xffffffff;st.r[1]=y
            q=(abs(x)//y)*(-1 if x<0 else 1);r=x-q*y
            assert funcs['calc'](ctypes.byref(st))==0 and st.r[0]==q&0xffffffff and st.r[2]==r&0xffffffff and st.r[3]&255==(q<0)
            st,mem=state();a=rng.getrandbits(32);b=rng.getrandbits(32);st.r[0]=a;st.r[2]=b
            assert funcs['shift'](ctypes.byref(st))==0 and st.r[0]==((a<<7)|(b>>25))&0xffffffff
        st,mem=state();mem[:8]=bytes(range(8));st.r[1]=2;st.r[7]=8
        assert funcs['copy'](ctypes.byref(st))==0 and bytes(mem[8:16])==bytes(range(8)) and st.r[6]==8 and st.r[7]==16 and st.r[1]==0
        st,mem=state();mem[:8]=bytes(range(8));st.r[1]=2;st.r[6]=4;st.r[7]=12;st.flags=1024
        assert funcs['copy'](ctypes.byref(st))==0 and bytes(mem[8:16])==bytes(range(8))
        st,mem=state();assert funcs['segment'](ctypes.byref(st))==-1
        st,mem=state();st.fs_enabled=1;st.fs_base=20;mem[20:24]=struct.pack('<I',12345)
        assert funcs['segment'](ctypes.byref(st))==0 and st.r[0]==12345
        st,mem=state();mem[:8]=struct.pack('<Q',0x12345678abcdefff)
        assert funcs['simd'](ctypes.byref(st))==0 and bytes(mem[8:16])==struct.pack('<Q',0xabcdefff)
        for mode,expected in [(0,2),(1,2),(2,3),(3,2)]:
            st,mem=state();mem[:4]=struct.pack('<f',2.5);mem[6:8]=struct.pack('<H',0x37f|(mode<<10))
            assert funcs['convert'](ctypes.byref(st))==0 and struct.unpack('<i',bytes(mem[8:12]))[0]==expected and st.fp_cw==0x37f
        st,mem=state();st.r[1]=0
        assert funcs['calc'](ctypes.byref(st))==-1
    return 10010
# V0.14 differential harness. No game code distributed: input is local PE.
import mmap, hashlib, importlib.util, os, sys, time
PAGE=4096
MEMCMP=ctypes.CDLL(None).memcmp
MEMCMP.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t]
MEMCMP.restype=ctypes.c_int
def align(x): return (x+4095)&~4095
def pe_image(path):
    raw=P(path).read_bytes()
    def h(off): return struct.unpack_from('<H',raw,off)[0]
    def u32(off): return struct.unpack_from('<I',raw,off)[0]
    if raw[:2]!=b'MZ': raise ValueError('not MZ')
    pe=u32(0x3c); opt=pe+24
    if raw[pe:pe+4]!=b'PE\0\0' or h(pe+4)!=0x14c or h(opt)!=0x10b: raise ValueError('not PE32 x86')
    count=h(pe+6); base=u32(opt+28); size=u32(opt+56); headers=u32(opt+60); sect=opt+h(pe+20)
    if base%PAGE or not 0<size<=64*1024*1024 or base+size+4*1024*1024>=2**32: raise ValueError('unsupported image extent')
    image=bytearray(align(size)); image[:min(headers,len(raw),len(image))]=raw[:min(headers,len(raw),len(image))]
    for j in range(count):
        off=sect+40*j; rva=u32(off+12); n=u32(off+16); ptr=u32(off+20)
        if rva+n>len(image) or (n and ptr+n>len(raw)): raise ValueError('invalid PE section')
        image[rva:rva+n]=raw[ptr:ptr+n]
    return base,bytes(image),hashlib.sha256(raw).hexdigest()
def find_exe(arg):
    if arg: return P(arg)
    found=sorted(P('original').rglob('MK_AGP3_FINAL.exe'))
    if len(found)!=1: raise ValueError('provide --exe path (expected one original/**/MK_AGP3_FINAL.exe)')
    return found[0]
def load_engines():
    spec=importlib.util.find_spec('unicorn')
    if spec and spec.origin:
        lib=P(spec.origin).parent/'lib'
        if lib.exists(): os.environ.setdefault('LIBUNICORN_PATH',str(lib))
    try:
        import unicorn as uc
        from unicorn import x86_const as xc
        import capstone as cs
        return uc,xc,cs
    except Exception as e:
        raise RuntimeError('Unicorn/Capstone unavailable: '+str(e)) from e
def verify_bytes(f,base,img,cs):
    address=int(f['address'],16); offset=address-base
    if offset<0 or offset+f['size']>len(img): return False,'out_of_image'
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32)
    actual=list(md.disasm(img[offset:offset+f['size']],address))
    expected=f['instructions']
    if sum(x.size for x in actual)!=f['size'] or len(actual)!=len(expected): return False,'length'
    for i,j in zip(actual,expected):
        if i.address!=int(j['address'],16) or i.mnemonic!=j['op'] or i.op_str.replace(' ','')!=j['args'].replace(' ',''): return False,'decode_mismatch'
    return True,None
FP_EXPORT=r'''
int export_fp(State*s,unsigned i,uint64_t*sig,uint16_t*exp){
 if(i>=s->fp_count||i>=8)return -1;
 long double v=s->fp[i];if(!isfinite(v))return -1;
 unsigned sign=signbit(v)?0x8000:0;
 if(v==0){*sig=0;*exp=sign;return 0;}
 int e;long double m=frexpl(fabsl(v),&e);
 if(e+16382<=0||e+16382>=32767)return -1;
 long double x=ldexpl(m,64);if(x>=ldexpl(1.0L,64)||x!=floorl(x))return -1;
 *sig=(uint64_t)x;*exp=(uint16_t)(sign|(e+16382));return 0;
}
'''
def make_fixture(base,img,index,seed):
    # All tests use fresh deterministic state, with no imported Windows APIs.
    rng=random.Random(seed)
    heap=base+len(img); sentinel=heap+0x1000; stack=heap+0x1e0000
    size=len(img)+0x200000
    b=bytearray(size);b[:len(img)]=img
    b[sentinel-base+16:sentinel-base+18]=b'\xdb\xe3' # FNINIT
    b[sentinel-base+32:sentinel-base+35]=b'\x0f\xae\x00' # FXSAVE [eax]
    ptr=[heap+0x10000+i*0x10000+0x2000 for i in range(8)]
    if index%4==0: values=ptr[:]
    elif index%4==1: values=ptr[:]
    elif index%4==2: values=[rng.randrange(0,32) for _ in range(8)]
    else: values=ptr[:]
    for j in range(8):
        start=ptr[j]-base-0x1000
        if index%4==1:
            block=struct.pack('<I',ptr[(j+1)%8])*8192
        elif index%4==3:
            block=struct.pack('<f',float(j+1)/2)*8192
        else: block=bytes(32768)
        b[start:start+32768]=block
    values[4]=stack
    if index%4==2: values[5]=stack-0x100
    struct.pack_into('<I',b,stack-base,sentinel)
    for k in range(1,33):
        x=ptr[k%8] if index%4==1 else (rng.randrange(0,16) if index%4==2 else 0)
        struct.pack_into('<I',b,stack-base+4*k,x)
    return bytes(b),values,sentinel
def test_case_inner(f,fn,lib,base,img,index,uc,xc,writable,setup):
    seed=int(f['address'],16)^((index+1)*0x1234567)
    baseline,regs,sentinel,fixture_meta=setup; size=len(baseline)
    mm=mmap.mmap(-1,size); om=mmap.mmap(-1,size)
    mm[:]=baseline;om[:]=baseline
    # Keep exported buffers alive until both test engines have stopped.
    nativebuf=(ctypes.c_uint8*size).from_buffer(mm)
    oraclebuf=(ctypes.c_uint8*size).from_buffer(om)
    s=State(); s.mem=ctypes.cast(ctypes.addressof(nativebuf),ctypes.POINTER(ctypes.c_uint8));s.base=base;s.size=size;s.eip=int(f['address'],16);s.flags=0x202;s.defined=2261|1024;s.fp_cw=0x37f
    for i,r in enumerate(regs): s.r[i]=r
    gprs=[getattr(xc,'UC_X86_REG_'+x) for x in ('EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI')]
    xmm=[getattr(xc,'UC_X86_REG_XMM'+str(i)) for i in range(8)]
    uses_fp=any(i['op'].startswith('f') for i in f['instructions'])
    uses_sse=any(i['op'] in SSE_OPS and (i['op']!='movsd' or 'xmm' in i['args']) for i in f['instructions']);uses_sse_math=any(i['op'] in SSE_ARITH|SSE_CMP|SSE_CONVERT for i in f['instructions']);mxcsr_ok=False
    engine=None;branch_edges=set();prev_branch=[None];trace_enabled=False;invalid_access=[]
    branch_sites={int(i["address"],16) for i in f["instructions"] if i["op"] in JCC or i["op"] in LOOPS or i["op"] in ("jecxz","jcxz")}
    def trace(emu,ip,size,user):
        if prev_branch[0] is not None:branch_edges.add((prev_branch[0],ip))
        prev_branch[0]=ip if ip in branch_sites else None
    def invalid_hook(emu,access,address,width,value,user):
        invalid_access.append({'ip':hex(emu.reg_read(xc.UC_X86_REG_EIP)),'address':hex(address),'width':width,'access':int(access)})
        return False
    try:
        try:
            engine=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
            engine.mem_map_ptr(base,size,uc.UC_PROT_ALL,ctypes.addressof(oraclebuf))
            if uses_fp: engine.emu_start(sentinel+16,sentinel+18,count=1)
            for i,r in enumerate(regs): engine.reg_write(gprs[i],r)
            for x in xmm: engine.reg_write(x,0)
            if uses_sse_math:
                try:engine.reg_write(xc.UC_X86_REG_MXCSR,0x1f80);mxcsr_ok=engine.reg_read(xc.UC_X86_REG_MXCSR)==0x1f80
                except Exception:pass
            engine.reg_write(xc.UC_X86_REG_EFLAGS,0x202)
            try:engine.hook_add(uc.UC_HOOK_MEM_INVALID,invalid_hook)
            except Exception:pass
            if branch_sites:
                try:engine.hook_add(uc.UC_HOOK_CODE,trace);trace_enabled=True
                except Exception:pass
            engine.emu_start(int(f['address'],16),sentinel,timeout=200000,count=100000)
            oracle_ip=engine.reg_read(xc.UC_X86_REG_EIP)
            if oracle_ip!=sentinel: return {'status':'inconclusive','reason':'oracle_not_returned'}
        except Exception as e: return {'status':'inconclusive','reason':'oracle: '+str(e)[:160],**({'invalid_access':invalid_access[-1]} if invalid_access else {})}
        rc=fn(ctypes.byref(s))
        if rc or s.fault: return {'status':'native_rejected','reason':{6:'guarded_call_target_changed',7:'x87_status_not_fully_known',8:'sse_nonfinite_denormal_or_exception'}.get(s.fault,'fault_'+str(s.fault))}
        diffs=[]
        for i,r in enumerate(gprs):
            expected=engine.reg_read(r)
            if s.r[i]!=expected: diffs.append({'reg':i,'native':s.r[i],'x86':expected})
        if s.eip!=oracle_ip: diffs.append({'eip':[s.eip,oracle_ip]})
        expected_flags=engine.reg_read(xc.UC_X86_REG_EFLAGS);mask=s.defined&(2261|1024)
        if (s.flags^expected_flags)&mask: diffs.append({'flags':[s.flags,expected_flags,mask]})
        if MEMCMP(ctypes.addressof(nativebuf),ctypes.addressof(oraclebuf),size)!=0:
            # Record first differing bytes, not whole original memory contents.
            mv=memoryview(mm);ov=memoryview(om)
            try:
                for pos in range(0,size,4096):
                    if mv[pos:pos+4096]!=ov[pos:pos+4096]:
                        delta=next(k for k in range(pos,min(pos+4096,size)) if mv[k]!=ov[k])
                        diffs.append({'memory_address':hex(base+delta),'native':mv[delta],'x86':ov[delta]});break
            finally: mv.release();ov.release()
        if uses_sse:
            for i,x in enumerate(xmm):
                expected=engine.reg_read(x);actual=int(s.xmm[i][0])|(int(s.xmm[i][1])<<64)
                if expected!=actual: diffs.append({'xmm':i,'native':hex(actual),'x86':hex(expected)})
        if uses_sse_math and mxcsr_ok:
            mxcsr=engine.reg_read(xc.UC_X86_REG_MXCSR)
            if mxcsr!=(0x1f80|(32 if s.sse_pe else 0)):diffs.append({'mxcsr':[0x1f80|(32 if s.sse_pe else 0),mxcsr]})
        if diffs:return {'status':'mismatch','diffs':diffs[:10]}
        if uses_sse_math and not mxcsr_ok:return {'status':'partial','reason':'mxcsr_oracle_unavailable'}
        if uses_fp:
            try:
                scratch=sentinel+0x100
                engine.reg_write(xc.UC_X86_REG_EAX,scratch)
                engine.emu_start(sentinel+32,sentinel+35,count=1)
                fx=bytes(engine.mem_read(scratch,512))
                control,status=struct.unpack_from('<HH',fx);tags=fx[4]
                if not control&0x3f: return {'status':'partial','reason':'invalid_fxsave'}
                if control!=(s.fp_cw or 0x37f) or tags.bit_count()!=s.fp_count:
                    return {'status':'mismatch','diffs':[{'x87_control':[s.fp_cw,control],'stack_count':[s.fp_count,tags.bit_count()]}]}
                if s.fp_cc_valid:
                    compare_mask=0x4700|(0x3f if not s.fp_exc_unknown else 0)
                    if (status^s.fp_sw)&compare_mask:
                        return {'status':'mismatch','diffs':[{'x87_status':[s.fp_sw,status,compare_mask]}]}
                for i in range(s.fp_count):
                    sig=ctypes.c_uint64();exp=ctypes.c_uint16()
                    if lib.export_fp(ctypes.byref(s),i,ctypes.byref(sig),ctypes.byref(exp)):
                        return {'status':'partial','reason':'unsupported_fp_encoding'}
                    actual=struct.pack('<QH',sig.value,exp.value);expected=fx[32+i*16:42+i*16]
                    if actual!=expected:return {'status':'mismatch','diffs':[{'st':i,'native':actual.hex(),'x86':expected.hex()}]}
            except Exception as e: return {'status':'partial','reason':'x87_snapshot: '+str(e)[:120]}
        return {'status':'match','reference_branch_edges':[[hex(a),hex(b)] for a,b in sorted(branch_edges)] if trace_enabled else None}
    finally:
        # Uc releases its host mapping when destroyed; ctypes references must
        # disappear before mmap.close. Explicitly drop state pointer ownership.
        if engine is not None:
            try: engine.mem_unmap(base,size)
            except Exception: pass
        engine=None
        s.mem=ctypes.POINTER(ctypes.c_uint8)()
        del s,nativebuf,oraclebuf
        mm.close();om.close()
# V0.14: provenance-guided synthetic argument/data setup.
# Nodes refer to guest input locations, never host addresses.
def writable_sections(path,base):
    raw=P(path).read_bytes(); pe=struct.unpack_from('<I',raw,0x3c)[0]
    n=struct.unpack_from('<H',raw,pe+6)[0]; opt=struct.unpack_from('<H',raw,pe+20)[0]
    out=[]
    for j in range(n):
        pos=pe+24+opt+j*40
        virtual,rva,rsz,_=struct.unpack_from('<IIII',raw,pos+8)
        flags=struct.unpack_from('<I',raw,pos+36)[0]
        if flags&0x80000000 and not flags&0x20000000:out.append((base+rva,base+rva+max(virtual,rsz)))
    return out
def infer_roles(f):
    r={k:('reg',k) for k in ('eax','ecx','edx','ebx','esp','ebp','esi','edi')}
    roles=collections.defaultdict(set); stackmem={};sp=0;bp=None
    def mark(node,role):
        if node is None:return
        roles[node].add(role)
        if node[0]=='field':mark(node[1],'pointer')
    def memloc(arg,lea=False):
        nonlocal sp,bp
        m=re.search(r'\[([^]]+)\]',arg)
        if not m:return None
        terms=re.findall(r'[+-]?[^+-]+',m[1].replace(' ',''))
        base=None;index=[];disp=0
        for t in terms:
            sign=-1 if t.startswith('-') else 1;t=t.lstrip('+-')
            a=t.split('*')
            if a[0] in r:
                if len(a)==1 and base is None and sign==1:base=a[0]
                else:index.append(a[0])
            else:
                try:disp+=sign*int(t,0)
                except ValueError:return None
        if not lea:
            for k in index:mark(r[k],'scalar')
        if base is None:
            return ('global',disp&0xffffffff) if not index else None
        if base=='esp' and sp is not None and not index:return ('stack',sp+disp)
        if base=='ebp' and bp is not None and not index:return ('stack',bp+disp)
        orig=r[base]
        if not lea:mark(orig,'pointer')
        if orig is None:return None
        return ('field',orig,disp) if not index else None
    def src(arg):
        if arg in r:return r[arg]
        if arg.startswith('dword ptr '):
            node=memloc(arg)
            if node and node[0]=='stack' and node[1] in stackmem:return stackmem[node[1]]
            return node
        return None
    for i in f['instructions']:
        op=i['op'];args=[v.strip() for v in i['args'].split(',')] if i['args'] else []
        if op=='lea':
            if len(args)==2 and args[0] in r:
                node=memloc(args[1],True)
                # address computation may just be integer arithmetic.
                r[args[0]]=node[1] if node and node[0]=='field' else None
            continue
        for a in args:
            if '[' in a:
                node=memloc(a)
                if op in ('fld','fadd','fsub','fsubr','fmul','fdiv','fdivr','fcom','fcomp') or op in SSE_ARITH|SSE_CMP or op in ('movss','movsd','cvttss2si','cvttsd2si'):
                    mark(node,'float64' if a.startswith('qword') else 'float32')
                elif op=='fild':mark(node,'scalar')
                elif op in ('fidiv','fidivr'):mark(node,'nonzero_int')
        if op=='push' and args:
            v=src(args[0])
            if sp is not None:sp-=4;stackmem[sp]=v
        elif op=='pop' and args:
            if args[0] in r:r[args[0]]=stackmem.get(sp)
            if sp is not None:sp+=4
        elif op=='mov' and len(args)==2:
            a,b=args;v=src(b)
            if a=='ebp' and b=='esp':bp=sp
            if a=='esp' and b=='ebp':sp=bp
            if a in r:r[a]=v
            elif a.startswith('dword ptr '):
                node=memloc(a)
                if node and node[0]=='stack':stackmem[node[1]]=v
        elif op in ('add','sub') and len(args)==2 and args[0]=='esp':
            try:
                if sp is not None:sp+=int(args[1],0)*(1 if op=='add' else -1)
            except ValueError:sp=None
        elif op in ('add','sub') and len(args)==2 and args[0] in r:
            if args[1] in r:
                if r[args[0]] is None and op=='add':r[args[0]]=r[args[1]]
                else:mark(r[args[1]],'scalar')
            elif '[' in args[1] and r[args[0]] is None and op=='add':r[args[0]]=src(args[1])
        elif op in ('cmp','test'):
            for v in args:
                if v in r:mark(r[v],'scalar')
        elif op in ('xor','and','or','shl','shr','sar','imul','mul','div','idiv','movzx','movsx','neg','not','cdq','shld','shrd') and args and args[0] in r:
            if op in ('shl','shr','sar','imul','mul','div','idiv','shld','shrd'):mark(r[args[0]],'scalar')
            r[args[0]]=None
    return roles
def first_call_context(f):
    """Conservative provenance until the first call/tail or control-flow split.
    Only entry inputs are mapped; local constants are deliberately not patched."""
    regs={k:('reg',k) for k in ('eax','ecx','edx','ebx','esp','ebp','esi','edi')}
    sp=0;bp=None;stack={}
    def loc(arg):
        m=re.fullmatch(r'dword ptr \[(.*)\]',arg)
        if not m:return None
        parts=re.findall(r'[+-]?[^+-]+',m[1].replace(' ',''))
        base=None;disp=0
        for term in parts:
            val=term.lstrip('+-');sign=-1 if term.startswith('-') else 1
            if val in regs:
                if base is not None or sign<0:return None
                base=val
            else:
                try:disp+=sign*int(val,0)
                except ValueError:return None
        if base is None:return ('global',disp&0xffffffff)
        if base=='esp':return ('stack',sp+disp) if sp is not None else None
        if base=='ebp' and bp is not None:return ('stack',bp+disp)
        return ('field',regs[base],disp) if regs[base] is not None else None
    def src(arg):
        if arg in regs:return regs[arg]
        x=loc(arg)
        if x and x[0]=='stack':
            return stack.get(x[1],x if x[1]>=4 else None)
        return x
    for i in f['instructions']:
        op=i['op'];args=[a.strip() for a in i['args'].split(',')] if i['args'] else []
        if op=='call' or 'tail_target' in i:
            if 'tail_target' in i:targets=[i['tail_target']];delta=0
            elif 'guarded_targets' in i:targets=i['guarded_targets'];delta=-4
            elif 'guarded_target' in i:targets=[i['guarded_target']];delta=-4
            else:
                try:targets=[target_of(i)];delta=-4
                except Unsupported:return None
            return targets,dict(regs),dict(stack),sp,delta
        if branch_kind(op)!='normal':return None
        if op=='push' and len(args)==1:
            if sp is None:return None
            val=src(args[0]);sp-=4;stack[sp]=val
        elif op=='pop' and len(args)==1 and args[0] in regs:
            if sp is None or args[0]=='esp':return None
            regs[args[0]]=stack.get(sp,('stack',sp) if sp>=4 else None);sp+=4
            if args[0]=='ebp':bp=None
        elif op=='mov' and len(args)==2:
            dest,source=args;val=src(source)
            if dest=='ebp':bp=sp if source=='esp' else None
            if dest=='esp':
                if source!='ebp' or bp is None:return None
                sp=bp
            if dest in regs:regs[dest]=val
            else:
                try:d=operand(dest)
                except Unsupported:return None
                if d[0]=='r':
                    reg=('eax','ecx','edx','ebx','esp','ebp','esi','edi')[d[1]]
                    if reg=='esp':return None
                    if reg=='ebp':bp=None
                    regs[reg]=None
                elif d[0]=='m':
                    destloc=loc(dest)
                    if destloc and destloc[0]=='stack':stack[destloc[1]]=val
                    else:return None
        elif op in ('add','sub') and len(args)==2 and args[0]=='esp':
            try:sp+=int(args[1],0)*(1 if op=='add' else -1)
            except (TypeError,ValueError):return None
        elif op in ('nop','cmp','test','cld','std'):pass
        elif op in ('xor','and','or','add','sub','lea','movzx','movsx','inc','dec','neg','not') and args and args[0] in regs and args[0] not in ('esp','ebp'):
            regs[args[0]]=None
        else:return None
    return None
def infer_transitive_roles(root,graph,max_depth=6):
    memo={}
    def visit(ip,depth,active):
        key=(ip,depth)
        own={k:set(v) for k,v in infer_roles(graph[ip]).items()}
        if depth==0 or ip in active:return own
        if key in memo:return {k:set(v) for k,v in memo[key].items()}
        ctx=first_call_context(graph[ip])
        if ctx:
            targets,regs,stack,sp,delta=ctx
            def remap(node,level=0):
                if level>8:return None
                if node[0]=='global':return node
                if node[0]=='reg':
                    return regs.get(node[1]) if node[1] not in ('esp','ebp') else None
                if node[0]=='stack':
                    if sp is None or not 4<=node[1]<=0x400:return None
                    off=sp+delta+node[1]
                    return stack.get(off,('stack',off) if 4<=off<=0x400 else None)
                if node[0]=='field':
                    origin=remap(node[1],level+1)
                    return ('field',origin,node[2]) if origin is not None else None
                return None
            for t in targets:
                if t not in graph or t in active:continue
                for node,rs in visit(t,depth-1,active|{ip}).items():
                    dst=remap(node)
                    if dst is not None and len(own)<512:own.setdefault(dst,set()).update(rs)
        memo[key]={k:set(v) for k,v in own.items()};return own
    return visit(root,max_depth,set())
def typed_fixture(base,img,index,seed,f,writable,roles_override=None):
    rng=random.Random(seed)
    heap=base+len(img); sentinel=heap+0x1000; stack=heap+0x1e0000
    size=len(img)+0x200000;b=bytearray(size);b[:len(img)]=img
    b[sentinel-base+16:sentinel-base+18]=b'\xdb\xe3'
    b[sentinel-base+32:sentinel-base+35]=b'\x0f\xae\x00'
    struct.pack_into('<I',b,stack-base,sentinel)
    roles=infer_roles(f) if roles_override is None else roles_override;objects={};conflicts=0;patches=[]
    def allocate(node):
        if node not in objects:
            if len(objects)>=100:return None
            objects[node]=heap+0x10000+len(objects)*0x4000+0x1000
            # Untyped fields default to small values (not arbitrary pointers).
            if index%4==1:
                b[objects[node]-base:objects[node]-base+0x2000]=struct.pack('<I',1)*2048
        return objects[node]
    def loc(node):
        typ=node[0]
        if typ=='global':return node[1]
        if typ=='stack':
            return stack+node[1] if 4<=node[1]<=0x400 else None
        if typ=='field':
            a=allocate(node[1])
            return a+node[2] if a is not None and -0x1000<=node[2]<0x3000 else None
        return None
    def patch(addr,val,role):
        if addr is None:return
        off=addr-base
        if not 0<=off<=size-len(val):return
        if addr<heap and not any(lo<=addr and addr+len(val)<=hi for lo,hi in writable):return
        if heap<=addr<heap+0x10000:return # infrastructure
        b[off:off+len(val)]=val
        if addr<heap:patches.append({'address':hex(addr),'role':role})
    names=('eax','ecx','edx','ebx','esp','ebp','esi','edi')
    regs=[]
    for name in names:
        node=('reg',name)
        if name=='esp':regs.append(stack)
        elif name=='ebp':regs.append(stack-0x100)
        elif 'pointer' in roles.get(node,set()) or (node not in roles and index%4!=2):
            regs.append(allocate(node) or 0)
        else:regs.append((rng.randint(-7,7)&0xffffffff) if index%4==3 else rng.randint(1,7) if index%4!=0 else 0)
    # First allocate every identified pointer, then write nested fields.
    for node,rs in roles.items():
        if 'pointer' in rs:allocate(node)
    for node,rs in sorted(roles.items(),key=lambda x:len(repr(x[0]))):
        if node[0]=='reg':continue
        a=loc(node)
        if 'pointer' in rs:
            if len(rs)>1:conflicts+=1
            q=allocate(node)
            if q is not None:patch(a,struct.pack('<I',q),'pointer')
        elif 'float64' in rs:patch(a,struct.pack('<d',rng.choice([0.25,0.5,1.0,2.0,3.0])),'float64')
        elif 'float32' in rs:patch(a,struct.pack('<f',rng.choice([0.25,0.5,1.0,2.0,3.0])),'float32')
        elif 'nonzero_int' in rs:patch(a,struct.pack('<I',rng.randrange(1,5)),'nonzero_int')
        elif 'scalar' in rs:patch(a,struct.pack('<I',rng.randrange(0,4)),'scalar')
    # Float stack reads are inferred directly; provide diverse finite generic arguments
    # only when no stronger type inference exists.
    for k in range(1,33):
        if ('stack',4*k) not in roles and index%4==3:
            patch(stack+4*k,struct.pack('<f',k/4),'fallback_float')
    return bytes(b),regs,sentinel,{'profile':'typed_'+str(index%4),'objects':len(objects),'role_conflicts':conflicts,'synthetic_global_patches':patches}
def test_case(f,fn,lib,base,img,index,uc,xc,writable):
    seed=int(f['address'],16)^((index+5)*0x1234567)
    setup=typed_fixture(base,img,index,seed,f,writable)
    result=test_case_inner(f,fn,lib,base,img,index,uc,xc,writable,setup)
    result['fixture']=setup[3]
    return result
def oracle_probe(uc,xc):
    base=0x100000;mem=mmap.mmap(-1,PAGE);buf=(ctypes.c_uint8*PAGE).from_buffer(mem)
    engine=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
    try:
        # mov eax,12345678h; mov [100100h],eax; ret
        mem[:11]=bytes.fromhex('b878563412a300011000c3')
        mem[0x800:0x804]=struct.pack('<I',base+0x200)
        engine.mem_map_ptr(base,PAGE,uc.UC_PROT_ALL,ctypes.addressof(buf))
        engine.reg_write(xc.UC_X86_REG_ESP,base+0x800)
        engine.emu_start(base,base+0x200,count=4)
        if engine.reg_read(xc.UC_X86_REG_EAX)!=0x12345678 or engine.reg_read(xc.UC_X86_REG_EIP)!=base+0x200 or mem[0x100:0x104]!=bytes.fromhex('78563412'):
            raise RuntimeError('Unicorn shared-memory oracle sanity check failed')
    finally:
        try:engine.mem_unmap(base,PAGE)
        except Exception:pass
        engine=None;del buf;mem.close()
# V0.15 — reachable control-flow discovery and bounded native dispatch.
JCC={'je':0,'jz':0,'jne':1,'jnz':1,'jl':2,'jnge':2,'jge':3,'jnl':3,
     'jle':4,'jng':4,'jg':5,'jnle':5,'jb':6,'jc':6,'jnae':6,
     'jae':7,'jnb':7,'jnc':7,'jbe':8,'jna':8,'ja':9,'jnbe':9,
     'js':10,'jns':11,'jo':12,'jno':13,'jp':14,'jpe':14,'jnp':15,'jpo':15}
LOOPS={'loop','loope','loopz','loopne','loopnz'}
CFG_HEADER=r'''
static uint32_t branchcond(State*s,unsigned op){
 if(op<10)return condition(s,op);
 uint32_t bit=op<12?SF:op<14?OF:PF;
 if(!(s->defined&bit)){s->fault=3;return 0;}
 return (!!(s->flags&bit))^(op&1u);
}
'''
def branch_kind(op):
    if op=='jmp':return 'jump'
    if op in JCC or op in LOOPS or op in ('jecxz','jcxz'):return 'conditional'
    if op.startswith('j') or op.startswith('loop'):raise Unsupported('branch_opcode: '+op)
    if op.startswith('call'):return 'call'
    if op=='ret':return 'return'
    if op.startswith('ret') or op.startswith('iret'):raise Unsupported('return_opcode: '+op)
    return 'normal'
def cfg_emit_normal(i):
    op=i['op'];args=i['args']
    if op=='leave' and not args:
        return 'v=load(s,s->r[5],32);if(s->fault)return -1;s->r[4]=s->r[5]+4u;s->r[5]=v;'
    if op in ('cld','std') and not args:
        return ('s->flags|=1024u;' if op=='std' else 's->flags&=~1024u;')+'s->defined|=1024u;'
    return emit(i)
def target_of(i):
    try:return int(i['args'],0)
    except ValueError:raise Unsupported('indirect_control: '+i['op'])
def successors(i):
    kind=branch_kind(i['op']);a=int(i['address'],16);n=a+i['length']
    if kind=='return':return []
    if kind=='call':
        try:target_of(i)
        except Unsupported:raise Unsupported('call_indirect')
        raise Unsupported('call_direct')
    if kind=='jump':return [target_of(i)]
    if kind=='conditional':return [target_of(i),n]
    return [n]
def executable_sections(path,base):
    raw=P(path).read_bytes();pe=struct.unpack_from('<I',raw,0x3c)[0]
    n=struct.unpack_from('<H',raw,pe+6)[0]; opt=struct.unpack_from('<H',raw,pe+20)[0]
    out=[]
    for j in range(n):
        pos=pe+24+opt+j*40
        virtual,rva,rsz,_=struct.unpack_from('<IIII',raw,pos+8);flags=struct.unpack_from('<I',raw,pos+36)[0]
        if flags&0x20000000:out.append((base+rva,base+rva+max(virtual,rsz)))
    return out
def address_value(x):return int(x,0) if isinstance(x,str) else int(x)
def read_function_map(path):
    raw=json.loads(P(path).read_text())
    if isinstance(raw,dict):raw=raw.get('functions',raw.get('result',[]))
    if not isinstance(raw,list) or not raw:raise ValueError('functions.json list missing')
    rows=[];invalid=0
    for f in raw:
        try:
            a=address_value(f.get('addr',f.get('offset')));size=address_value(f['size'])
            if a<0 or a>=2**32 or size<=0:raise ValueError()
            rows.append({'address':hex(a),'name':str(f.get('name','')),'size':size})
        except (ValueError,TypeError,KeyError,AttributeError):invalid+=1
    return rows,invalid,len(raw)
def explore(f,base,img,exec_ranges,md,max_size=8192):
    a=int(f['address'],16);end=a+f['size']
    if f['size']>max_size:raise Unsupported('size_budget')
    if a<base or end>base+len(img) or not any(lo<=a<end<=hi for lo,hi in exec_ranges):raise Unsupported('not_executable_range')
    todo=[a];seen={};occupied={};rets=0;branches=0;loops=0
    while todo:
        ip=todo.pop()
        if ip in seen:continue
        if not a<=ip<end:raise Unsupported('control_outside_function')
        if ip in occupied:raise Unsupported('overlapping_instruction')
        offset=ip-base
        data=img[offset:min(offset+15,end-base)]
        item=next(md.disasm(data,ip,count=1),None)
        if item is None or item.address!=ip or ip+item.size>end:raise Unsupported('decode_failure')
        i={'address':hex(ip),'length':item.size,'op':item.mnemonic,'args':item.op_str}
        for b in range(ip,ip+item.size):
            if b in occupied:raise Unsupported('overlapping_instruction')
            occupied[b]=ip
        kind=branch_kind(i['op']);succ=successors(i)
        if i['op'] in LOOPS and 0x67 in bytes(item.bytes)[:-2]:raise Unsupported('loop_address_override')
        if kind in ('normal','return'):cfg_emit_normal(i) # reject unknown semantics before codegen
        if kind=='return':rets+=1
        if kind in ('jump','conditional'):
            branches+=1
            if succ[0]<=ip:loops+=1
        seen[ip]=i;todo.extend(succ)
        if len(seen)>4096:raise Unsupported('instruction_budget')
    if not rets:raise Unsupported('no_reachable_return')
    return {**f,'instructions':[seen[k] for k in sorted(seen)],'branch_count':branches,'back_edges':loops,'returns':rets,'reachable_bytes':len(occupied)}
def cfg_lift(f):
    a=int(f['address'],16);ins=f['instructions'];addresses={int(i['address'],16) for i in ins}
    if a not in addresses:raise Unsupported('entry_mismatch')
    if any(n not in addresses for i in ins for n in successors(i)):raise Unsupported('missing_successor')
    lines=[f'int lift_{a:08x}(State*s){{uint32_t v=0,q=0,n=0,steps=0;uint64_t wide=0;long double t=0,z=0; if(s->fault)return -1; if(s->fp_count>8||fegetround()!=FE_TONEAREST){{s->fault=2;return -1;}} goto L_{a:x};']
    for i in ins:
        ip=int(i['address'],16);nxt=ip+i['length'];op=i['op'];kind=branch_kind(op)
        lines.append(f'L_{ip:x}: if(++steps>100000u){{s->fault=4;return -1;}}')
        if kind=='jump':lines.append(f'goto L_{target_of(i):x};')
        elif kind=='conditional':
            target=target_of(i)
            if op in JCC:predicate=f'v=branchcond(s,{JCC[op]});if(s->fault)return -1;'
            elif op in ('jecxz','jcxz'):predicate='v=(s->r[1]'+('&65535u' if op=='jcxz' else '')+')==0;'
            elif op=='loop':predicate='v=(--s->r[1])!=0;'
            else:predicate=f'v=(--s->r[1])!=0;if(v){{v=branchcond(s,{0 if op in ("loope","loopz") else 1});if(s->fault)return -1;}}'
            lines.append(predicate+f'if(v)goto L_{target:x};goto L_{nxt:x};')
        else:
            lines.append(cfg_emit_normal(i))
            lines.append('if(s->fault)return -1;')
            if kind=='normal':lines.append(f'goto L_{nxt:x};')
    lines.append('return -2;}')
    return '\n'.join(lines)
def cfg_selftest(cc):
    # Synthetic functions only: conditional choice and forward/backward loops.
    def f(a,seq):return {'address':hex(a),'instructions':[{'address':hex(ip),'op':op,'args':args,'length':ln} for ip,op,args,ln in seq]}
    branch=f(0x1000,[(0x1000,'cmp','eax, 0',3),(0x1003,'jl','0x100b',2),(0x1005,'add','eax, 5',3),(0x1008,'jmp','0x100e',2),(0x100b,'sub','eax, 5',3),(0x100e,'ret','',1)])
    loop=f(0x2000,[(0x2000,'xor','eax, eax',2),(0x2002,'jecxz','0x200a',2),(0x2004,'add','eax, ecx',2),(0x2006,'dec','ecx',1),(0x2007,'jne','0x2004',2),(0x2009,'nop','',1),(0x200a,'ret','',1)])
    endless=f(0x3000,[(0x3000,'jmp','0x3000',2)])
    with tempfile.TemporaryDirectory() as d:
        src=P(d)/'cfg.c';so=P(d)/'cfg.so';src.write_text(HEADER+CFG_HEADER+'\n'.join(map(cfg_lift,[branch,loop,endless])));compile_c(src,so,cc)
        lib=ctypes.CDLL(str(so));fns=[getattr(lib,'lift_%08x'%a) for a in (0x1000,0x2000,0x3000)]
        for fn in fns:fn.argtypes=[ctypes.POINTER(State)];fn.restype=ctypes.c_int
        def state():
            mem=(ctypes.c_uint8*64)();st=State();st.mem=mem;st.size=64;st.r[4]=32;mem[32:36]=struct.pack('<I',0x4444);return st,mem
        rng=random.Random(15)
        for _ in range(5000):
            x=rng.getrandbits(32);st,mem=state();st.r[0]=x
            assert fns[0](ctypes.byref(st))==0 and st.r[0]==((x-5 if x&0x80000000 else x+5)&0xffffffff) and st.eip==0x4444 and st.r[4]==36
            n=rng.randrange(100);st,mem=state();st.r[1]=n
            assert fns[1](ctypes.byref(st))==0 and st.r[0]==n*(n+1)//2 and st.r[1]==0
        st,mem=state();assert fns[2](ctypes.byref(st))==-1 and st.fault==4
    return 10001
# V0.16 — direct CALL dependencies and bounded shared guest stack dispatcher.
def successors16(i):
    if 'tail_target' in i:return []
    if branch_kind(i['op'])=='call':
        if 'guarded_target' not in i and 'guarded_reg' not in i:
            try:target_of(i)
            except Unsupported:raise Unsupported('call_indirect')
        if i['op']!='call':raise Unsupported('call_form')
        return [int(i['address'],16)+i['length']]
    return successors(i)
def resolve_register_calls(seen,entry,base,img,exec_ranges):
    # Backward reaching definitions. Every incoming path must give a
    # finite, known executable target; unsupported writes and loops fail closed.
    if not any("guarded_reg" in i for i in seen.values()):return set()
    pred=collections.defaultdict(set)
    for ip,i in seen.items():
        for n in successors16(i):pred[n].add(ip)
    def absolute(arg):
        m=re.fullmatch(r'\[(0x[0-9a-f]+|[0-9]+)\]',arg.replace(' ',''))
        return int(m[1],0) if m else None
    memo={};active=set();visits=[0]
    def before(ip,reg,depth=0):
        key=(ip,reg)
        if key in memo:return memo[key]
        if ip==entry or key in active or depth>64 or not pred[ip]:raise Unsupported('register_call_unresolved')
        visits[0]+=1
        if visits[0]>4096:raise Unsupported('register_call_analysis_budget')
        active.add(key)
        try:
            values=set()
            for prev in pred[ip]:
                ins=seen[prev];op=ins['op'];args=[x.strip() for x in ins['args'].split(',')] if ins['args'] else []
                def further(r=reg):return before(prev,r,depth+1)
                if op in ('mov','lea') and len(args)==2:
                    dest=operand(args[0]) if op=='mov' else operand(args[0])
                    if dest[0]!='r' or dest[1]!=reg:values.update(further());continue
                    if width(dest)!=32:raise Unsupported('register_call_partial_write')
                    src=args[1]
                    if op=='lea':
                        val=absolute(re.sub(r'^\w+ ptr ','',src))
                        if val is None:raise Unsupported('register_call_dynamic_address')
                        values.add(val)
                    else:
                        srcop=operand(src)
                        if srcop[0]=='i':values.add(srcop[1]&0xffffffff)
                        elif srcop[0]=='r' and width(srcop)==32:values.update(further(srcop[1]))
                        elif srcop[0]=='m' and width(srcop)==32:
                            m=re.fullmatch(r'dword ptr (\[.*\])',src)
                            slot=absolute(m[1]) if m else None
                            if slot is None or not base<=slot<=base+len(img)-4:raise Unsupported('register_call_dynamic_slot')
                            values.add(struct.unpack_from('<I',img,slot-base)[0])
                        else:raise Unsupported('register_call_unknown_source')
                elif branch_kind(op) in ('jump','conditional') and op not in LOOPS:
                    values.update(further())
                elif op in ('nop','cmp','test','cld','std') or (op=='push' and reg!=4):
                    values.update(further())
                else:raise Unsupported('register_call_unknown_write')
                if len(values)>8:raise Unsupported('register_call_target_budget')
            memo[key]=frozenset(values);return memo[key]
        finally:active.remove(key)
    for ip,i in seen.items():
        if 'guarded_reg' not in i:continue
        targets=before(ip,i['guarded_reg'])
        if not targets or any(not any(lo<=v<hi for lo,hi in exec_ranges) for v in targets):raise Unsupported('register_call_target_not_executable')
        i['guarded_targets']=sorted(targets)
    return {t for i in seen.values() for t in i.get('guarded_targets',())}
def explore16(f,base,img,exec_ranges,md,max_size=8192,known_entries=None):
    a=int(f['address'],16);end=a+f['size']
    if f['size']>max_size:raise Unsupported('size_budget')
    if a<base or end>base+len(img) or not any(lo<=a<end<=hi for lo,hi in exec_ranges):raise Unsupported('not_executable_range')
    todo=[a];seen={};occupied={};rets=branches=loops=call_count=tail_count=0;deps=set();returns=set()
    while todo:
        ip=todo.pop()
        if ip in seen:continue
        if not a<=ip<end:raise Unsupported('control_outside_function')
        if ip in occupied:raise Unsupported('overlapping_instruction')
        offset=ip-base
        item=next(md.disasm(img[offset:min(offset+15,end-base)],ip,count=1),None)
        if item is None or item.address!=ip or ip+item.size>end:raise Unsupported('decode_failure')
        i={'address':hex(ip),'length':item.size,'op':item.mnemonic,'args':item.op_str}
        for b in range(ip,ip+item.size):
            if b in occupied:raise Unsupported('overlapping_instruction')
            occupied[b]=ip
        kind=branch_kind(i['op'])
        if kind=='call' and i['op']=='call':
            raw=bytes(item.bytes)
            if len(raw)==6 and raw[:2]==b'\xff\x15':
                slot=struct.unpack_from('<I',raw,2)[0]
                if not base<=slot<=base+len(img)-4:raise Unsupported('indirect_slot_outside_image')
                target=struct.unpack_from('<I',img,slot-base)[0]
                if not any(lo<=target<hi for lo,hi in exec_ranges):raise Unsupported('indirect_slot_target_not_executable')
                i['guarded_target']=target;i['guarded_slot']=slot
            elif len(raw)==2 and raw[0]==0xff and 0xd0<=raw[1]<=0xd7:
                reg=raw[1]-0xd0
                if operand(i['args'])!=('r',reg,32,0):raise Unsupported('register_call_decode')
                i['guarded_reg']=reg
        if kind=='jump' and known_entries is not None:
            dest=target_of(i);raw=bytes(item.bytes)
            if not a<=dest<end:
                if dest not in known_entries or not any(lo<=dest<hi for lo,hi in exec_ranges):raise Unsupported('tail_target_not_known_entry')
                if not ((len(raw)==5 and raw[0]==0xe9) or (len(raw)==2 and raw[0]==0xeb)):raise Unsupported('tail_jump_form')
                i['tail_target']=dest;deps.add(dest);tail_count+=1
        succ=successors16(i)
        if i['op'] in LOOPS and 0x67 in bytes(item.bytes)[:-2]:raise Unsupported('loop_address_override')
        if kind in ('normal','return'):cfg_emit_normal(i)
        if kind=='call':
            raw=bytes(item.bytes)
            if 'guarded_target' in i:deps.add(i['guarded_target'])
            elif 'guarded_reg' in i:pass # resolved after the full reachable CFG is known
            else:
                if len(raw)<5 or raw[-5]!=0xe8 or 0x66 in raw[:-5]:raise Unsupported('call_operand_override')
                deps.add(target_of(i))
            returns.add(succ[0]);call_count+=1
        if kind=='return':
            raw=bytes(item.bytes);retlen=3 if i['args'] else 1
            if len(raw)<retlen or raw[-retlen]!=(0xc2 if i['args'] else 0xc3) or 0x66 in raw[:-retlen]:raise Unsupported('return_operand_override')
            rets+=1
        if kind in ('jump','conditional'):
            branches+=1
            if succ and succ[0]<=ip:loops+=1
        seen[ip]=i;todo.extend(succ)
        if len(seen)>4096:raise Unsupported('instruction_budget')
    if not rets and not tail_count:raise Unsupported('no_reachable_return')
    deps.update(resolve_register_calls(seen,a,base,img,exec_ranges))
    return {**f,'instructions':[seen[k] for k in sorted(seen)],'branch_count':branches,'back_edges':loops,'returns':rets,'reachable_bytes':len(occupied),'call_count':call_count,'tail_calls':tail_count,'guarded_register_calls':sum('guarded_reg' in i for i in seen.values()),'guarded_calls':sum('guarded_target' in i or 'guarded_reg' in i for i in seen.values()),'dependencies':sorted(deps),'continuations':sorted(returns)}
def resolve_graph(locals_by_addr):
    remaining=set(locals_by_addr);reasons={};reverse=collections.defaultdict(set)
    from collections import deque
    queue=deque()
    for a,f in locals_by_addr.items():
        for dep in f['dependencies']:
            reverse[dep].add(a)
            if dep not in remaining:queue.append((a,dep))
    while queue:
        a,dep=queue.popleft()
        if a not in remaining:continue
        remaining.remove(a);reasons[a]=dep
        for caller in reverse.get(a,()):queue.append((caller,a))
    return remaining,reasons
def closure(root,graph,limit=128):
    todo=[root];seen=set()
    while todo:
        a=todo.pop()
        if a in seen:continue
        seen.add(a)
        if len(seen)>limit:raise Unsupported('dependency_budget')
        todo.extend(graph[a]['dependencies'])
    return seen
def cfg16_block(f):
    a=int(f['address'],16);ins=f['instructions'];addresses={int(i['address'],16) for i in ins}
    if a not in addresses or any(n not in addresses for i in ins for n in successors16(i)):raise Unsupported('missing_successor')
    entries=set(f['continuations'])|{a}
    if not entries<=addresses:raise Unsupported('missing_continuation')
    lines=[f'static int block_{a:08x}(State*s,uint32_t*steps,uint32_t*expected){{uint32_t v=0,q=0,n=0;uint64_t wide=0;long double t=0,z=0;switch(s->eip){{']
    for ip in sorted(entries):lines.append(f'case UINT32_C({ip}):goto L_{ip:x};')
    lines.append('default:s->fault=5;return -1;}')
    for i in ins:
        ip=int(i['address'],16);nxt=ip+i['length'];op=i['op'];kind=branch_kind(op)
        lines.append(f'L_{ip:x}:if(++*steps>100000u){{s->fault=4;return -1;}}')
        if kind=='call':
            if 'guarded_reg' in i:
                targets=i['guarded_targets']
                if not targets:raise Unsupported('empty_register_targets')
                check='&&'.join(f'v!=UINT32_C({t})' for t in targets)
                lines.append(f'v=s->r[{i["guarded_reg"]}];if({check}){{s->fault=6;return -1;}}')
                dest='v'
            elif 'guarded_target' in i:
                target=i['guarded_target'];slot=i['guarded_slot'];dest=f'UINT32_C({target})'
                lines.append(f'v=load(s,UINT32_C({slot}),32);if(s->fault)return -1;if(v!=UINT32_C({target})){{s->fault=6;return -1;}}')
            else:dest=f'UINT32_C({target_of(i)})'
            lines.append(f'store(s,s->r[4]-4u,32,UINT32_C({nxt}));if(s->fault)return -1;s->r[4]-=4u;*expected=UINT32_C({nxt});s->eip={dest};return 1;')
        elif kind=='jump':
            if 'tail_target' in i:lines.append(f's->eip=UINT32_C({i["tail_target"]});return 2;')
            else:lines.append(f'goto L_{target_of(i):x};')
        elif kind=='conditional':
            target=target_of(i)
            if op in JCC:predicate=f'v=branchcond(s,{JCC[op]});if(s->fault)return -1;'
            elif op in ('jecxz','jcxz'):predicate='v=(s->r[1]'+('&65535u' if op=='jcxz' else '')+')==0;'
            elif op=='loop':predicate='v=(--s->r[1])!=0;'
            else:predicate=f'v=(--s->r[1])!=0;if(v){{v=branchcond(s,{0 if op in ("loope","loopz") else 1});if(s->fault)return -1;}}'
            lines.append(predicate+f'if(v)goto L_{target:x};goto L_{nxt:x};')
        else:
            lines.append(cfg_emit_normal(i));lines.append('if(s->fault)return -1;')
            if kind=='normal':lines.append(f'goto L_{nxt:x};')
    lines.append('return -2;}')
    return '\n'.join(lines)
def dispatch_owners(graph,addresses):
    owners={}
    for a in sorted(addresses):
        for ip in set(graph[a]['continuations'])|{a}:
            if ip in owners and owners[ip]!=a:raise Unsupported('ambiguous_dispatch_entry')
            owners[ip]=a
    return owners
def cfg16_program(graph,selected,roots):
    owners=dispatch_owners(graph,selected)
    lines=[HEADER,CFG_HEADER,FP_EXPORT]
    for a in sorted(selected):
        if not set(graph[a]['dependencies'])<=selected:raise Unsupported('incomplete_closure')
        lines.append(cfg16_block(graph[a]))
    lines.append('static int run_direct(State*s,uint32_t entry){uint32_t steps=0,depth=0,expected=0,ret_stack[256],outer;int rc; if(s->fault)return -1;if(s->fp_count>8||fegetround()!=FE_TONEAREST){s->fault=2;return -1;}outer=load(s,s->r[4],32);if(s->fault)return -1;s->eip=entry;while(1){switch(s->eip){')
    for ip,a in sorted(owners.items()):lines.append(f'case UINT32_C({ip}):rc=block_{a:08x}(s,&steps,&expected);break;')
    lines.append('default:s->fault=5;return -1;}if(rc<0||s->fault)return -1;if(rc==1){if(depth>=256){s->fault=4;return -1;}ret_stack[depth++]=expected;continue;}if(rc==2)continue;if(rc!=0){s->fault=5;return -1;}if(depth==0){if(s->eip!=outer){s->fault=5;return -1;}return 0;}if(s->eip!=ret_stack[--depth]){s->fault=5;return -1;}}}')
    for a in roots:lines.append(f'int lift_{a:08x}(State*s){{return run_direct(s,UINT32_C({a}));}}')
    return '\n'.join(lines)
def direct_selftest(cc):
    def f(a,seq,calls=[],continuations=[]):
        return {'address':hex(a),'instructions':[{'address':hex(ip),'op':op,'args':args,'length':ln} for ip,op,args,ln in seq],'dependencies':calls,'continuations':continuations}
    # caller pushes argument, callee returns with RET 4; nested caller and recursion.
    caller=f(0x1000,[(0x1000,'push','eax',1),(0x1001,'call','0x2000',5),(0x1006,'add','eax, 3',3),(0x1009,'ret','',1)],[0x2000],[0x1006])
    callee=f(0x2000,[(0x2000,'mov','eax, dword ptr [esp + 4]',4),(0x2004,'imul','eax, eax, 7',3),(0x2007,'ret','4',3)])
    nested=f(0x3000,[(0x3000,'call','0x1000',5),(0x3005,'xor','eax, 0x1234',5),(0x300a,'ret','',1)],[0x1000],[0x3005])
    recursive=f(0x4000,[(0x4000,'cmp','ecx, 0',3),(0x4003,'je','0x400d',2),(0x4005,'dec','ecx',1),(0x4006,'call','0x4000',5),(0x400b,'inc','eax',1),(0x400c,'ret','',1),(0x400d,'xor','eax, eax',2),(0x400f,'ret','',1)],[0x4000],[0x400b])
    unsafe=f(0x5000,[(0x5000,'mov','dword ptr [esp], 0x123',7),(0x5007,'ret','',1)])
    graph={int(x['address'],16):x for x in [caller,callee,nested,recursive,unsafe]}
    assert closure(0x3000,graph)=={0x1000,0x2000,0x3000}
    assert resolve_graph({**graph,0x6000:{'dependencies':[0x7777]},0x7000:{'dependencies':[0x6000]}})[0]==set(graph)
    with tempfile.TemporaryDirectory() as d:
        src=P(d)/'call.c';so=P(d)/'call.so';src.write_text(cfg16_program(graph,set(graph),[0x1000,0x3000,0x4000,0x5000]));compile_c(src,so,cc)
        lib=ctypes.CDLL(str(so));fns=[getattr(lib,'lift_%08x'%a) for a in [0x1000,0x3000,0x4000,0x5000]]
        for fn in fns:fn.argtypes=[ctypes.POINTER(State)];fn.restype=ctypes.c_int
        def state():
            mem=(ctypes.c_uint8*4096)();st=State();st.mem=mem;st.size=4096;st.r[4]=2048;mem[2048:2052]=struct.pack('<I',0x4444);return st,mem
        rng=random.Random(16)
        for _ in range(5000):
            x=rng.getrandbits(32);st,mem=state();st.r[0]=x
            assert fns[0](ctypes.byref(st))==0 and st.r[0]==(x*7+3)&0xffffffff and st.r[4]==2052 and st.eip==0x4444
            st,mem=state();st.r[0]=x
            assert fns[1](ctypes.byref(st))==0 and st.r[0]==(((x*7+3)&0xffffffff)^0x1234) and st.r[4]==2052
            n=rng.randrange(32);st,mem=state();st.r[1]=n
            assert fns[2](ctypes.byref(st))==0 and st.r[0]==n and st.r[4]==2052
        st,mem=state();st.r[1]=1000;assert fns[2](ctypes.byref(st))==-1 and st.fault==4
        st,mem=state();assert fns[3](ctypes.byref(st))==-1 and st.fault==5
    return 15002
def v17_selftest(cc):
    programs={}
    regs={8:('al','dl'),16:('ax','dx'),32:('eax','edx')}
    for w,(a,b) in regs.items():
        for op in ('adc','sbb','rol','ror','rcl','rcr'):
            programs[f'{op}{w}']=[(op,f'{a}, '+(b if op in ('adc','sbb') else 'cl'))]
    programs.update({'setflags':[('seto','al'),('sets','ah'),('setns','bl'),('setp','bh')],
                     'cmov':[('cmovl','eax, edx')],'cwde':[('cwde','')]})
    # Exact FF 15 slot resolution followed by guarded native dispatch.
    caller={'address':'0x100','instructions':[{'address':'0x100','op':'call','args':'dword ptr [0x80]','length':6,'guarded_target':0x200,'guarded_slot':0x80},
        {'address':'0x106','op':'ret','args':'','length':1}],'dependencies':[0x200],'continuations':[0x106]}
    callee={'address':'0x200','instructions':[{'address':'0x200','op':'inc','args':'eax','length':1},
        {'address':'0x201','op':'ret','args':'','length':1}],'dependencies':[],'continuations':[]}
    graph={0x100:caller,0x200:callee}
    # Decoder unit test (exact byte forms independent of Capstone installation).
    from types import SimpleNamespace
    class Decoder:
        def disasm(self,raw,ip,count=1):
            if raw[:2]==b'\xff\x15':yield SimpleNamespace(address=ip,size=6,mnemonic='call',op_str='dword ptr [0x80]',bytes=raw[:6])
            elif raw[:1]==b'\xc3':yield SimpleNamespace(address=ip,size=1,mnemonic='ret',op_str='',bytes=raw[:1])
    image=bytearray(0x400);image[0x100:0x107]=b'\xff\x15\x80\x00\x00\x00\xc3';struct.pack_into('<I',image,0x80,0x200)
    discovered=explore16({'address':'0x100','size':7},0,image,[(0x100,0x300)],Decoder())
    assert discovered['dependencies']==[0x200] and discovered['guarded_calls']==1 and discovered['continuations']==[0x106]
    struct.pack_into('<I',image,0x80,0x400)
    try:explore16({'address':'0x100','size':7},0,image,[(0x100,0x300)],Decoder())
    except Unsupported as exc:assert str(exc)=='indirect_slot_target_not_executable'
    else:raise AssertionError('outside image target accepted')
    count=2
    with tempfile.TemporaryDirectory() as d:
        src=P(d)/'v17.c';so=P(d)/'v17.so'
        src.write_text(cfg16_program(graph,set(graph),[0x100])+'\n'+'\n'.join(fixture(ops).replace('int demo(',f'int test_{name}(') for name,ops in programs.items()))
        compile_c(src,so,cc);lib=ctypes.CDLL(str(so));fns={}
        for name in programs:
            fn=getattr(lib,'test_'+name);fn.argtypes=[ctypes.POINTER(State)];fn.restype=ctypes.c_int;fns[name]=fn
        fn=lib.lift_00000100;fn.argtypes=[ctypes.POINTER(State)];fn.restype=ctypes.c_int
        def state():
            mem=(ctypes.c_uint8*4096)();st=State();st.mem=mem;st.size=4096;st.defined=2261;return st,mem
        rng=random.Random(17)
        for w in (8,16,32):
            mask=(1<<w)-1;sign=1<<(w-1)
            for _ in range(1200):
                a=rng.getrandbits(w);b=rng.getrandbits(w);cf=rng.randrange(2)
                for op in ('adc','sbb'):
                    st,mem=state();st.r[0]=a|(~mask&0xdeadbeef);st.r[2]=b;st.flags=cf
                    upper=st.r[0]&~mask
                    total=a+b+cf if op=='adc' else a-b-cf;r=total&mask
                    av=a-(1<<w) if a&sign else a;bv=b-(1<<w) if b&sign else b
                    signed=av+bv+cf if op=='adc' else av-bv-cf
                    flags=int(total<0 or total>mask)|((r&255).bit_count()%2==0)*4|int(bool((a^b^r)&16))*16|int(r==0)*64|int(bool(r&sign))*128|int(not -sign<=signed<sign)*2048
                    assert fns[op+str(w)](ctypes.byref(st))==0 and st.r[0]==upper|r and st.flags&2261==flags and st.defined==2261,(op,w,a,b,cf)
                    count+=1
                for op in ('rol','ror','rcl','rcr'):
                    st,mem=state();n=rng.randrange(256);st.r[0]=a;st.r[1]=n;st.flags=cf|64|128|4|16|2048
                    m=n&31;through=op in ('rcl','rcr');bits=w+through;k=m%bits
                    combined=a|((cf<<w) if through else 0);bm=(1<<bits)-1
                    if k:
                        combined=((combined<<k)|(combined>>(bits-k)))&bm if op in ('rol','rcl') else ((combined>>k)|(combined<<(bits-k)))&bm
                    expected=combined&mask
                    assert fns[op+str(w)](ctypes.byref(st))==0 and st.r[0]==expected and st.flags&212==212,(op,w,a,n)
                    if m and (k or not through):
                        outcf=(combined>>w)&1 if through else (expected&1 if op=='rol' else int(bool(expected&sign)))
                        assert st.flags&1==outcf
                        if m==1:
                            of=int(bool(expected&sign))^(outcf if op in ('rol','rcl') else int(bool(expected&(sign>>1))))
                            assert st.defined&2048 and bool(st.flags&2048)==bool(of)
                        else:assert not st.defined&2048
                    else:assert st.flags==(cf|64|128|4|16|2048) and st.defined==2261
                    count+=1
        for op in ('adc32','sbb32','rcl32','rcr32'):
            st,mem=state();st.defined&=~1;st.r[1]=1
            assert fns[op](ctypes.byref(st))==-1 and st.fault==3;count+=1
        for flags in range(0,4096):
            st,mem=state();st.flags=flags
            assert fns['setflags'](ctypes.byref(st))==0 and st.r[0]==(int(bool(flags&2048))|(int(bool(flags&128))<<8)) and st.r[3]==(int(not flags&128)|(int(bool(flags&4))<<8))
            st,mem=state();st.flags=flags;st.r[0]=9;st.r[2]=42
            assert fns['cmov'](ctypes.byref(st))==0 and st.r[0]==(42 if bool(flags&128)!=bool(flags&2048) else 9)
            count+=2
        for a in (0,1,32767,32768,65535):
            st,mem=state();st.r[0]=0xffff0000|a
            assert fns['cwde'](ctypes.byref(st))==0 and st.r[0]==(a if a<32768 else a|0xffff0000);count+=1
        for slot in (0x200,0x201,0,0x100):
            st,mem=state();st.r[0]=41;st.r[4]=2048
            mem[2048:2052]=struct.pack('<I',0x444);mem[0x80:0x84]=struct.pack('<I',slot)
            rc=fn(ctypes.byref(st))
            if slot==0x200:assert rc==0 and st.eip==0x444 and st.r[0]==42 and st.r[4]==2052
            else:assert rc==-1 and st.fault==6 and st.r[4]==2048 and st.r[0]==41
            count+=1
    return count

def v18_selftest(cc):
    programs={
      'cmp':[('fld','qword ptr [ecx]'),('fld','qword ptr [ecx + 8]'),('fcompp',''),('fnstsw','ax'),('sahf','')],
      'cmp_reg':[('fld','qword ptr [ecx]'),('fld','qword ptr [ecx + 8]'),('fucomp','st(1)'),('fnstsw','word ptr [ecx + 16]')],
      'cmp_mem':[('fld','qword ptr [ecx]'),('fcomp','qword ptr [ecx + 8]'),('fnstsw','ax')],
      'cmp_flags':[('fld','qword ptr [ecx]'),('fld','qword ptr [ecx + 8]'),('fucomip','st(0), st(1)')],
      'ambiguous':[('fld1',''),('fld1',''),('faddp','st(1)'),('fcom','st(0)'),('fnstsw','ax')],
      'invalid':[('fcompp','')],
      'missing_status':[('fnstsw','ax')],
      'denorm':[('fld','dword ptr [ecx]'),('fcomp','dword ptr [ecx + 4]'),('fnstsw','ax')],
      'clear':[('fld1',''),('fld1',''),('faddp','st(1)'),('fnclex',''),('fcom','st(0)'),('fnstsw','ax')],
      'copyw':[('rep movsw','word ptr es:[edi], word ptr [esi]')],
      'copyb':[('rep movsb','byte ptr es:[edi], byte ptr [esi]')],
      'fillw':[('rep stosw','word ptr es:[edi], ax')],
      'copyone':[('movsb','byte ptr es:[edi], byte ptr [esi]')],
      'swap':[('xchg','al, ah')],
      'lahf':[('lahf','')]
    }
    count=0
    with tempfile.TemporaryDirectory() as d:
        src=P(d)/'v18.c';so=P(d)/'v18.so'
        src.write_text(HEADER+'\n'.join(fixture(ops).replace('int demo(',f'int test_{name}(') for name,ops in programs.items())+r"""
#if defined(__i386__) || defined(__x86_64__)
unsigned oracle_compare(double a,double b){
 unsigned short sw;
 __asm__ volatile ("fninit; fldl %1; fldl %2; fcompp; fnstsw %0" : "=m"(sw) : "m"(a),"m"(b) : "st","st(1)","memory");
 return sw;
}
#endif
""")
        compile_c(src,so,cc);lib=ctypes.CDLL(str(so));fns={}
        for name in programs:
            fn=getattr(lib,'test_'+name);fn.argtypes=[ctypes.POINTER(State)];fn.restype=ctypes.c_int;fns[name]=fn
        oracle=getattr(lib,'oracle_compare',None)
        if oracle:oracle.argtypes=[ctypes.c_double,ctypes.c_double];oracle.restype=ctypes.c_uint
        def state():
            mem=(ctypes.c_uint8*256)();st=State();st.mem=mem;st.size=256;st.r[1]=32;st.flags=0x8d5;st.defined=2261;return st,mem
        rng=random.Random(18)
        for k in range(5000):
            a=rng.randint(-100000,100000)/16;b=a if k%3==0 else rng.randint(-100000,100000)/16
            st,mem=state();mem[32:48]=struct.pack('<dd',a,b);st.r[0]=0x12340000
            ccword=0x100 if b<a else 0x4000 if b==a else 0
            assert fns['cmp'](ctypes.byref(st))==0 and st.fp_count==0 and st.r[0]==0x12340000|ccword and st.flags&2261==(2048|(1 if b<a else 64 if b==a else 0))
            if oracle:assert oracle(a,b)==ccword,(a,b,oracle(a,b),ccword)
            count+=1
            st,mem=state();mem[32:48]=struct.pack('<dd',a,b)
            assert fns['cmp_reg'](ctypes.byref(st))==0 and st.fp_count==1 and struct.unpack('<H',bytes(mem[48:50]))[0]==(ccword|0x3800)
            count+=1
            st,mem=state();mem[32:48]=struct.pack('<dd',a,b)
            assert fns['cmp_mem'](ctypes.byref(st))==0 and st.fp_count==0 and st.r[0]==(0x100 if a<b else 0x4000 if a==b else 0)
            count+=1
            st,mem=state();mem[32:48]=struct.pack('<dd',a,b)
            assert fns['cmp_flags'](ctypes.byref(st))==0 and st.fp_count==1 and st.flags&2261==(1 if b<a else 64 if b==a else 0) and st.defined&2261==2261
            count+=1
        for name,fault in [('ambiguous',7),('invalid',2),('missing_status',7)]:
            st,mem=state();assert fns[name](ctypes.byref(st))==-1 and st.fault==fault;count+=1
        st,mem=state();mem[32:40]=struct.pack('<II',1,0)
        assert fns['denorm'](ctypes.byref(st))==0 and st.r[0]==2;count+=1
        st,mem=state();assert fns['clear'](ctypes.byref(st))==0 and st.r[0]==0x7800;count+=1
        for name,w in [('copyb',1),('copyw',2)]:
            for backwards in (0,1):
                st,mem=state();st.flags=1024 if backwards else 0;st.r[1]=4;st.r[6]=32+3*w*backwards;st.r[7]=64+3*w*backwards
                mem[32:32+4*w]=bytes(range(4*w))
                assert fns[name](ctypes.byref(st))==0 and bytes(mem[64:64+4*w])==bytes(range(4*w)) and st.r[1]==0;count+=1
        st,mem=state();st.r[0]=0x1234;st.r[1]=3;st.r[7]=64
        assert fns['fillw'](ctypes.byref(st))==0 and bytes(mem[64:70])==b'\x34\x12'*3;count+=1
        st,mem=state();st.r[1]=4;st.r[6]=32;st.r[7]=64;mem[32]=23
        assert fns['copyone'](ctypes.byref(st))==0 and st.r[1]==4 and mem[64]==23;count+=1
        st,mem=state();st.r[0]=0xabcd1234
        assert fns['swap'](ctypes.byref(st))==0 and st.r[0]==0xabcd3412 and st.flags==0x8d5;count+=1
        st,mem=state();assert fns['lahf'](ctypes.byref(st))==0 and st.r[0]==0xd700;count+=1
        st,mem=state();st.defined&=~1;assert fns['lahf'](ctypes.byref(st))==-1 and st.fault==3;count+=1
    return count

def v19_selftest(cc):
    import types
    def ins(a,op,arg,raw):
        return {'address':hex(a),'op':op,'args':arg,'length':len(raw),'raw':raw}
    def fn(a,seq):return {'address':hex(a),'size':sum(x['length'] for x in seq)}
    def movimm(a,reg,target):
        ri=REGS[reg][0];return ins(a,'mov',f'{reg}, {hex(target)}',bytes([0xb8+ri])+struct.pack('<I',target))
    def ret(a):return ins(a,'ret','',b'\xc3')
    def call(a,reg):return ins(a,'call',reg,bytes([0xff,0xd0+REGS[reg][0]]))
    seq=[ins(0x100,'test','ecx, ecx',b'\x85\xc9'),ins(0x102,'je','0x10b',b'\x74\x07'),
         movimm(0x104,'eax',0x200),ins(0x109,'jmp','0x110',b'\xeb\x05'),movimm(0x10b,'eax',0x300),call(0x110,'eax'),ret(0x112)]
    callee1=[ins(0x200,'mov','eax, 0x11',b'\xb8\x11\x00\x00\x00'),ret(0x205)]
    callee2=[movimm(0x300,'eax',0x22),ret(0x305)]
    loadslot=[ins(0x400,'mov','eax, dword ptr [0x80]',b'\xa1\x80\x00\x00\x00'),call(0x405,'eax'),ret(0x407)]
    copyreg=[movimm(0x500,'edx',0x200),ins(0x505,'mov','eax, edx',b'\x89\xd0'),call(0x507,'eax'),ret(0x509)]
    invalid=[call(0x600,'eax'),ret(0x602)]
    partial=[movimm(0x700,'eax',0x200),ins(0x705,'mov','al, 0x40',b'\xb0\x40'),call(0x707,'eax'),ret(0x709)]
    image=bytearray(0x1000);struct.pack_into('<I',image,0x80,0x200);table={}
    for group in (seq,callee1,callee2,loadslot,copyreg,invalid,partial):
        for i in group:
            a=int(i['address'],16);image[a:a+i['length']]=i['raw'];table[a]=i
    class Decoder:
        def disasm(self,raw,ip,count=1):
            i=table.get(ip)
            if i and raw.startswith(i['raw']):yield types.SimpleNamespace(address=ip,size=i['length'],mnemonic=i['op'],op_str=i['args'],bytes=i['raw'])
    def explore_group(a,g):return explore16(fn(a,g),0,image,[(0x100,0x800)],Decoder())
    groups={a:explore_group(a,g) for a,g in ((0x100,seq),(0x200,callee1),(0x300,callee2),(0x400,loadslot),(0x500,copyreg))}
    assert groups[0x100]['dependencies']==[0x200,0x300] and groups[0x100]['guarded_register_calls']==1
    assert groups[0x400]['dependencies']==[0x200] and groups[0x500]['dependencies']==[0x200]
    count=3
    for a,g in ((0x600,invalid),(0x700,partial)):
        try:explore_group(a,g)
        except Unsupported:count+=1
        else:raise AssertionError('unsafe register call accepted')
    with tempfile.TemporaryDirectory() as d:
        src=P(d)/'v19.c';so=P(d)/'v19.so';src.write_text(cfg16_program(groups,set(groups),[0x100,0x400,0x500]));compile_c(src,so,cc);lib=ctypes.CDLL(str(so))
        functions=[getattr(lib,'lift_%08x'%a) for a in (0x100,0x400,0x500)]
        for f in functions:f.argtypes=[ctypes.POINTER(State)];f.restype=ctypes.c_int
        def state():
            mem=(ctypes.c_uint8*4096)();st=State();st.mem=mem;st.size=4096;st.r[4]=2048;st.defined=2261;mem[2048:2052]=struct.pack('<I',0x900);return st,mem
        for n in range(5000):
            st,mem=state();st.r[1]=n%2
            assert functions[0](ctypes.byref(st))==0 and st.r[0]==(0x11 if n%2 else 0x22) and st.r[4]==2052 and st.eip==0x900
            st,mem=state();assert functions[2](ctypes.byref(st))==0 and st.r[0]==0x11
            count+=2
        for target in (0x200,0x300,0x201,0):
            st,mem=state();mem[0x80:0x84]=struct.pack('<I',target);rc=functions[1](ctypes.byref(st))
            if target==0x200:assert rc==0 and st.r[0]==0x11 and st.eip==0x900
            else:assert rc==-1 and st.fault==6 and st.r[4]==2048
            count+=1
    return count

def v20_selftest(cc):
    programs={o+k:[(o+k,'xmm0, xmm1')] for k in ('ss','sd') for o in ('add','sub','mul','div')}
    programs.update({'compare':[('comiss','xmm0, xmm1')],'convert':[('cvtsi2ss','xmm0, eax')],
       'trunc':[('cvttsd2si','eax, xmm0')],'movd':[('movd','xmm0, eax'),('movd','edx, xmm0')],
       'move128':[('movaps','xmm0, xmmword ptr [eax]'),('movups','xmmword ptr [ecx], xmm0')],
       'xor128':[('pxor','xmm0, xmmword ptr [eax]')],
       'movsd':[('movsd','xmm0, xmm1')],'loadsd':[('movsd','xmm0, qword ptr [eax]')]})
    count=0
    with tempfile.TemporaryDirectory() as d:
        src=P(d)/'v20.c';so=P(d)/'v20.so'
        src.write_text(HEADER+'\n'.join(fixture(ops).replace('int demo(',f'int test_{name}(') for name,ops in programs.items())+r"""
#if defined(__i386__) || defined(__x86_64__)
uint32_t oracle_ss(uint32_t a,uint32_t b,int op,uint32_t*status){
 uint32_t old,init=0x1f80,r;
 __asm__ volatile ("stmxcsr %0; ldmxcsr %1" : "=m"(old) : "m"(init) : "memory");
 #define DO(OP) __asm__ volatile ("movd %1, %%xmm0; movd %2, %%xmm1; " OP " %%xmm1, %%xmm0; movd %%xmm0, %0" : "=r"(r) : "r"(a),"r"(b) : "xmm0","xmm1")
 switch(op){case 0:DO("addss");break;case 1:DO("subss");break;case 2:DO("mulss");break;default:DO("divss");break;}
 #undef DO
 __asm__ volatile ("stmxcsr %0; ldmxcsr %1" : "=m"(*status) : "m"(old) : "memory");
 return r;
}
#endif
""")
        compile_c(src,so,cc);lib=ctypes.CDLL(str(so));fns={}
        for name in programs:
            fn=getattr(lib,'test_'+name);fn.argtypes=[ctypes.POINTER(State)];fn.restype=ctypes.c_int;fns[name]=fn
        oracle=getattr(lib,'oracle_ss',None)
        if oracle:oracle.argtypes=[ctypes.c_uint32,ctypes.c_uint32,ctypes.c_int,ctypes.POINTER(ctypes.c_uint32)];oracle.restype=ctypes.c_uint32
        def state():
            mem=(ctypes.c_uint8*256)();st=State();st.mem=mem;st.size=256;st.defined=2261;return st,mem
        def f32(x):return struct.unpack('<I',struct.pack('<f',x))[0]
        def f64(x):return struct.unpack('<Q',struct.pack('<d',x))[0]
        rng=random.Random(20)
        for k in range(2500):
            a=rng.randint(-10000,10000)/16;b=rng.randint(1,10000)/16
            for ix,(op,expected) in enumerate((('add',a+b),('sub',a-b),('mul',a*b),('div',a/b))):
                st,mem=state();st.xmm[0][0]=0x1234567800000000|f32(a);st.xmm[0][1]=0x1122334455667788;st.xmm[1][0]=f32(b)
                assert fns[op+'ss'](ctypes.byref(st))==0 and st.xmm[0][0]==0x1234567800000000|f32(expected) and st.xmm[0][1]==0x1122334455667788,(op,a,b)
                if oracle:
                    flags=ctypes.c_uint32();x=oracle(f32(a),f32(b),ix,ctypes.byref(flags))
                    assert x==f32(expected) and bool(flags.value&32)==bool(st.sse_pe),(op,a,b,flags.value,st.sse_pe)
                count+=1
                st,mem=state();st.xmm[0][0]=f64(a);st.xmm[0][1]=0x1234;st.xmm[1][0]=f64(b)
                assert fns[op+'sd'](ctypes.byref(st))==0 and st.xmm[0][0]==f64(expected) and st.xmm[0][1]==0x1234;count+=1
            st,mem=state();st.flags=2261;st.xmm[0][0]=f32(a);st.xmm[1][0]=f32(b)
            assert fns['compare'](ctypes.byref(st))==0 and st.flags&2261==(1 if a<b else 64 if a==b else 0);count+=1
            n=rng.randint(-2**31,2**31-1);st,mem=state();st.r[0]=n&0xffffffff
            assert fns['convert'](ctypes.byref(st))==0 and st.xmm[0][0]==f32(n) and bool(st.sse_pe)==(struct.unpack('<f',struct.pack('<f',n))[0]!=n);count+=1
            x=n/16;st,mem=state();st.xmm[0][0]=f64(x)
            assert fns['trunc'](ctypes.byref(st))==0 and st.r[0]==int(x)&0xffffffff and bool(st.sse_pe)==(x!=int(x));count+=1
        for bad in (0x7f800000,0x7fc00000,1):
            st,mem=state();st.xmm[0][0]=bad;st.xmm[1][0]=f32(1)
            assert fns['addss'](ctypes.byref(st))==-1 and st.fault==8;count+=1
        st,mem=state();st.xmm[0][0]=f32(1);st.xmm[1][0]=0
        assert fns['divss'](ctypes.byref(st))==-1 and st.fault==8;count+=1
        for x in (2**31,-2**31-1,float('inf'),float('nan')):
            st,mem=state();st.xmm[0][0]=f64(x);assert fns['trunc'](ctypes.byref(st))==-1 and st.fault==8;count+=1
        st,mem=state();st.r[0]=0xdeadbeef;st.xmm[0][1]=123
        assert fns['movd'](ctypes.byref(st))==0 and st.r[2]==0xdeadbeef and st.xmm[0][0]==0xdeadbeef and st.xmm[0][1]==0;count+=1
        st,mem=state();st.r[0]=16;st.r[1]=65;mem[16:32]=bytes(range(16))
        assert fns['move128'](ctypes.byref(st))==0 and bytes(mem[65:81])==bytes(range(16));count+=1
        st,mem=state();st.r[0]=17;st.r[1]=64
        assert fns['move128'](ctypes.byref(st))==-1 and st.fault==1;count+=1
        st,mem=state();st.r[0]=16;mem[16:32]=b'\xff'*16
        assert fns['xor128'](ctypes.byref(st))==0 and st.xmm[0][0]==2**64-1 and st.xmm[0][1]==2**64-1;count+=1
        st,mem=state();st.xmm[0][1]=0x1234;st.xmm[1][0]=0x5678
        assert fns['movsd'](ctypes.byref(st))==0 and st.xmm[0][0]==0x5678 and st.xmm[0][1]==0x1234;count+=1
        st,mem=state();st.xmm[0][1]=0x1234;st.r[0]=16;mem[16:24]=struct.pack('<Q',0x5678)
        assert fns['loadsd'](ctypes.byref(st))==0 and st.xmm[0][0]==0x5678 and st.xmm[0][1]==0;count+=1
    return count

def v21_selftest(cc):
    import types
    def ins(a,op,arg,raw):return {'address':hex(a),'op':op,'args':arg,'length':len(raw),'raw':raw}
    def jmp(a,t):return ins(a,'jmp',hex(t),b'\xe9'+struct.pack('<i',t-a-5))
    def call(a,t):return ins(a,'call',hex(t),b'\xe8'+struct.pack('<i',t-a-5))
    def ret(a):return ins(a,'ret','',b'\xc3')
    funcs={
        0x100:[jmp(0x100,0x200)],
        0x200:[jmp(0x200,0x300)],
        0x300:[ins(0x300,'inc','eax',b'\x40'),ret(0x301)],
        0x400:[ins(0x400,'push','eax',b'\x50'),call(0x401,0x500),ins(0x406,'add','esp, 4',b'\x83\xc4\x04'),ret(0x409)],
        0x500:[ins(0x500,'mov','ecx, dword ptr [esp + 4]',b'\x8b\x4c\x24\x04'),
               ins(0x504,'mov','eax, dword ptr [ecx + 8]',b'\x8b\x41\x08'),
               ins(0x507,'mov','eax, dword ptr [eax + 4]',b'\x8b\x40\x04'),ret(0x50a)],
        0x600:[call(0x600,0x100),ret(0x605)],
        0x700:[jmp(0x700,0x900)],
        0x800:[jmp(0x800,0x810)],0x810:[jmp(0x810,0x800)]
    }
    image=bytearray(0x1000);table={}
    for group in funcs.values():
        for i in group:
            a=int(i['address'],16);image[a:a+i['length']]=i['raw'];table[a]=i
    class Decoder:
        def disasm(self,raw,ip,count=1):
            i=table.get(ip)
            if i and raw.startswith(i['raw']):yield types.SimpleNamespace(address=ip,size=i['length'],mnemonic=i['op'],op_str=i['args'],bytes=i['raw'])
    def explore_group(a):
        return explore16({'address':hex(a),'size':sum(i['length'] for i in funcs[a])},0,image,[(0x100,0x900)],Decoder(),known_entries=set(funcs))
    graph={a:explore_group(a) for a in funcs if a!=0x700}
    assert graph[0x100]['tail_calls']==1 and graph[0x100]['returns']==0 and graph[0x100]['dependencies']==[0x200]
    assert closure(0x600,graph)=={0x600,0x100,0x200,0x300}
    try:explore_group(0x700)
    except Unsupported as e:assert str(e)=='tail_target_not_known_entry'
    else:raise AssertionError('unknown tail target accepted')
    count=3
    roles=infer_transitive_roles(0x400,graph)
    assert 'pointer' in roles[('reg','eax')]
    assert 'pointer' in roles[('field',('reg','eax'),8)]
    assert ('reg','eax') not in infer_roles(graph[0x400])
    count+=3
    with tempfile.TemporaryDirectory() as d:
        src=P(d)/'v21.c';so=P(d)/'v21.so';src.write_text(cfg16_program(graph,set(graph),[0x100,0x400,0x600,0x800]));compile_c(src,so,cc);lib=ctypes.CDLL(str(so))
        functions=[getattr(lib,'lift_%08x'%a) for a in (0x100,0x400,0x600,0x800)]
        for f in functions:f.argtypes=[ctypes.POINTER(State)];f.restype=ctypes.c_int
        def state():
            mem=(ctypes.c_uint8*4096)();st=State();st.mem=mem;st.size=4096;st.r[4]=2048;st.defined=2261;mem[2048:2052]=struct.pack('<I',0x900);return st,mem
        rng=random.Random(21)
        for _ in range(5000):
            x=rng.getrandbits(32)
            for fn in (functions[0],functions[2]):
                st,mem=state();st.r[0]=x
                assert fn(ctypes.byref(st))==0 and st.r[0]==(x+1)&0xffffffff and st.r[4]==2052 and st.eip==0x900
                count+=1
        st,mem=state();assert functions[3](ctypes.byref(st))==-1 and st.fault==4 and st.r[4]==2048;count+=1
        for ix in range(64):
            data,reg,sentinel,meta=typed_fixture(0,image,3,ix,graph[0x400],[],roles)
            mem=(ctypes.c_uint8*len(data)).from_buffer_copy(data);st=State();st.mem=mem;st.size=len(data);st.defined=2261
            for i,r in enumerate(reg):st.r[i]=r
            addr=struct.unpack_from('<I',data,reg[0]+8)[0];expected=struct.unpack_from('<I',data,addr+4)[0]
            assert functions[1](ctypes.byref(st))==0 and st.r[0]==expected and st.r[4]==reg[4]+4 and st.eip==sentinel
            count+=1
    return count

def main21():
    p=argparse.ArgumentParser(description='EmuLift V0.21 tail transfers and call-aware fixtures')
    p.add_argument('--functions',default='reverse/functions.json');p.add_argument('--exe');p.add_argument('--out',default='emulift/v21')
    p.add_argument('--max-size',type=int,default=8192);p.add_argument('--batch',type=int,default=100);p.add_argument('--trials',type=int,default=4)
    p.add_argument('--cc',default=shutil.which('clang') or shutil.which('cc'));p.add_argument('--selftest',action='store_true');p.add_argument('--scan-only',action='store_true')
    a=p.parse_args()
    if not a.cc and not a.scan_only:p.error('C compiler required')
    if a.selftest:print('REGRESSION:',selftest(a.cc)+extra_tests(a.cc),'CFG:',cfg_selftest(a.cc),'CALLS:',direct_selftest(a.cc),'V17:',v17_selftest(a.cc),'V18:',v18_selftest(a.cc),'V19:',v19_selftest(a.cc),'V20:',v20_selftest(a.cc),'V21:',v21_selftest(a.cc));return
    if not 1<=a.max_size<=65536 or not 1<=a.batch<=1000 or not 1<=a.trials<=32:p.error('invalid bounds')
    uc,xc,cs=load_engines();path=find_exe(a.exe);base,img,digest=pe_image(path);writable=writable_sections(path,base);executables=executable_sections(path,base)
    rows,invalid,total=read_function_map(a.functions);md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32)
    out=P(a.out);out.mkdir(parents=True,exist_ok=True)
    records=[];graph={};seen=set();known_entries={int(f['address'],16) for f in rows}
    for k,f in enumerate(rows,1):
        try:
            ip=int(f['address'],16)
            if ip in seen:raise Unsupported('duplicate_entry')
            seen.add(ip);g=explore16(f,base,img,executables,md,a.max_size,known_entries)
            cfg16_block(g);graph[ip]=g
            records.append({'address':f['address'],'size':f['size'],'status':'local_supported','branches':g['branch_count'],'direct_calls':g['call_count']-g['guarded_calls'],'guarded_calls':g['guarded_calls'],**({'tail_calls':g['tail_calls']} if g['tail_calls'] else {}),**({'guarded_register_calls':g['guarded_register_calls']} if g['guarded_register_calls'] else {}),'dependencies':[hex(x) for x in g['dependencies']]})
        except Unsupported as e:records.append({'address':f['address'],'size':f['size'],'status':'blocked','reason':str(e)})
        if k%1000==0:print('SCAN',k,'/',len(rows),flush=True)
    closed,dependency_reasons=resolve_graph(graph)
    guarded={ip for ip in closed if graph[ip]['guarded_calls']}
    callers=collections.defaultdict(set)
    for ip in closed:
        for dep in graph[ip]['dependencies']:callers[dep].add(ip)
    todo=list(guarded)
    while todo:
        for caller in callers[todo.pop()]:
            if caller not in guarded:guarded.add(caller);todo.append(caller)
    for r in records:
        if r['status']!='local_supported':continue
        ip=int(r['address'],16);g=graph[ip]
        if ip not in closed:r['status']='dependency_blocked';r['dependency']=hex(dependency_reasons[ip])
        elif ip in guarded:r['status']='guarded_call_candidate'
        else:r['status']='call_candidate' if g['call_count'] or g['tail_calls'] else 'branch_candidate' if g['branch_count'] else 'straight_candidate'
    root_causes=collections.Counter()
    for ip in dependency_reasons:
        cur=ip;visited=set()
        while cur in dependency_reasons and cur not in visited:
            visited.add(cur);cur=dependency_reasons[cur]
        root_causes[hex(cur)]+=1
    report={'version':'0.21','dependency_root_blockers':dict(root_causes.most_common(100)),'machine':platform.machine(),'exe_sha256':digest,'functions_total':total,'invalid_records':invalid,
        'scan_counts':dict(collections.Counter(r['status'] for r in records)),
        'blockers':dict(collections.Counter(r['reason'] for r in records if r['status']=='blocked')),
        'closed_functions':len(closed-guarded),'guarded_functions':len(guarded),'closed_including_guarded':len(closed),'local_supported_functions':len(graph),'tail_transfer_functions':sum(bool(graph[ip]['tail_calls']) for ip in closed),'functions':records,'differential_results':[],
        'scope':'Direct calls, exact FF 15 absolute slots and FF D0-D7 register calls with bounded static target sets and runtime membership guards. Guard-dependent closures are reported separately. Finite x87 comparisons and guarded status reads. Unknown sticky x87 flags reject status reads rather than fabricate them. Scalar SSE/SSE2 default rounding, finite normal/zero values and MXCSR precision checks. Direct tail transfers to known entries and bounded call-aware synthetic memory fixtures. Other indirect control, Windows API and missing dependencies not executed.'}
    target=out/'EmuES3-V21.json'
    def save():
        results=report['differential_results'];report['differential_counts']=dict(collections.Counter(x['status'] for x in results));report['trial_counts']=dict(collections.Counter(t['status'] for x in results for t in x.get('trials',[])));temp=target.with_suffix('.tmp');temp.write_text(json.dumps(report,indent=2));temp.replace(target)
    save();print('SCAN RESULTS:',report['scan_counts'],flush=True)
    if a.scan_only:return
    oracle_probe(uc,xc);report['backend_tests']=selftest(a.cc)+extra_tests(a.cc);report['cfg_tests']=cfg_selftest(a.cc);report['call_tests']=direct_selftest(a.cc);report['v17_tests']=v17_selftest(a.cc);report['v18_tests']=v18_selftest(a.cc);report['v19_tests']=v19_selftest(a.cc);report['v20_tests']=v20_selftest(a.cc);report['v21_tests']=v21_selftest(a.cc)
    roots=[];selected=set();closures={};rejections=collections.Counter()
    def new_integer(f):
        return any(i['op'] in ('adc','sbb','rol','ror','rcl','rcr','cwde','sets','setns','seto','setno','setp','setpe','setnp','setpo') or i['op'].startswith('cmov') for i in f['instructions'])
    def new_fp(f):return any(i['op'] in FP_COMPARE or i['op'] in ('fnstsw','fstsw','sahf','lahf') for i in f['instructions'])
    def new_sse(f):return any(i['op'] in (SSE_OPS-{'movss','movq','xorps'}) and (i['op']!='movsd' or 'xmm' in i['args']) for i in f['instructions'])
    ordering=lambda ip:(len(graph[ip]['instructions']),ip)
    buckets=[sorted(guarded,key=ordering),
             sorted((ip for ip in closed-guarded if graph[ip]['tail_calls']),key=ordering),
             sorted((ip for ip in closed-guarded if not graph[ip]['tail_calls'] and new_sse(graph[ip])),key=ordering),
             sorted((ip for ip in closed-guarded if not graph[ip]['tail_calls'] and not new_sse(graph[ip]) and new_fp(graph[ip])),key=ordering),
             sorted((ip for ip in closed-guarded if not graph[ip]['tail_calls'] and not new_sse(graph[ip]) and not new_fp(graph[ip]) and new_integer(graph[ip])),key=ordering),
             sorted((ip for ip in closed-guarded if graph[ip]['call_count'] and not graph[ip]['tail_calls'] and not new_sse(graph[ip]) and not new_integer(graph[ip]) and not new_fp(graph[ip])),key=ordering)]
    critical=sorted((ip for ip in closed if len(callers.get(ip,()))>=2),key=lambda ip:(-len(callers[ip]),len(graph[ip]['instructions']),ip))[:100]
    buckets.append(critical)
    report['critical_dependencies']=[{'address':hex(ip),'direct_callers':len(callers[ip])} for ip in critical[:50]]
    candidates=list(dict.fromkeys(b[i] for i in range(max(map(len,buckets),default=0)) for b in buckets if i<len(b)))
    # Round-robin guarded, new integer and ordinary call roots. Restrict compile size on phone.
    report['available_test_roots']={'guarded':len(buckets[0]),'tail_transfer':len(buckets[1]),'new_sse':len(buckets[2]),'new_x87':len(buckets[3]),'new_integer':len(buckets[4]),'direct_call':len(buckets[5]),'critical_dependency':len(buckets[6])}
    for ip in candidates:
        try:
            c=closure(ip,graph)
            if any('fs:' in i['args'] for q in c for i in graph[q]['instructions']):raise Unsupported('fs_dependency')
            union=selected|c
            if sum(len(graph[q]['instructions']) for q in union)>12000:raise Unsupported('compile_budget')
            dispatch_owners(graph,union)
            roots.append(ip);selected=union;closures[ip]=c
            if len(roots)>=a.batch:break
        except Unsupported as e:rejections[str(e)]+=1
    report['selected_roots']=len(roots);report['selected_with_dependencies']=len(selected);report['batch_rejections']=dict(rejections);save()
    if not roots:report['complete']=True;save();print('NO TESTABLE ROOTS');return
    src=out/'lifted_calls.c';so=out/'lifted_calls.so';src.write_text(cfg16_program(graph,selected,roots));compile_c(src,so,a.cc)
    report['compiled_roots']=len(roots);report['compiled_with_dependencies']=len(selected);save()
    lib=ctypes.CDLL(str(so.resolve()));lib.export_fp.argtypes=[ctypes.POINTER(State),ctypes.c_uint,ctypes.POINTER(ctypes.c_uint64),ctypes.POINTER(ctypes.c_uint16)];lib.export_fp.restype=ctypes.c_int
    for j,ip in enumerate(roots,1):
        f=graph[ip];fn=getattr(lib,'lift_%08x'%ip);fn.argtypes=[ctypes.POINTER(State)];fn.restype=ctypes.c_int
        # FPU/SSE visibility includes all transitive callees; inputs inferred only from root.
        combined={**f,'instructions':[i for q in sorted(closures[ip]) for i in graph[q]['instructions']]}
        trials=[];base_roles=infer_roles(f);extended_roles=infer_transitive_roles(ip,graph);added_roles=sum(len(v-base_roles.get(k,set())) for k,v in extended_roles.items())
        for i in range(a.trials):
            seed=ip^((i+1)*0x1234567)
            if i%2==0:
                b,r,s=make_fixture(base,img,[0,2,1,3][(i//2)%4],seed);setup=(b,r,s,{})
                t=test_case_inner(combined,fn,lib,base,img,i,uc,xc,writable,setup);t['fixture']='baseline'
            else:
                setup=typed_fixture(base,img,i,seed,f,writable,extended_roles if i%4==3 else None)
                if i%4==3:setup[3]['profile']='call_aware_'+str(i%4);setup[3]['added_roles']=added_roles
                t=test_case_inner(combined,fn,lib,base,img,i,uc,xc,writable,setup);t['fixture']=setup[3]
            t['index']=i;trials.append(t)
        states=[t['status'] for t in trials]
        status='mismatch' if 'mismatch' in states else 'all_matched' if all(x=='match' for x in states) else 'some_matched' if 'match' in states else 'no_complete_match'
        report['differential_results'].append({'address':hex(ip),'direct_calls':f['call_count']-f['guarded_calls'],'guarded_calls':f['guarded_calls'],'tail_calls':f['tail_calls'],'transitive_input_roles':added_roles,'guarded_register_calls':f['guarded_register_calls'],'guarded_closure':ip in guarded,'new_integer':new_integer(f),'new_x87':new_fp(f),'new_sse':new_sse(f),'dependency_count':len(closures[ip])-1,'status':status,'trials':trials})
        if j%10==0 or j==len(roots):save();print('TEST',j,'/',len(roots),report['differential_counts'],flush=True)
    report['complete']=True;save();print('REPORT:',target);print('DIFFERENTIAL:',report['differential_counts']);print('TRIALS:',report['trial_counts'])
if __name__=='__main__':main21()
