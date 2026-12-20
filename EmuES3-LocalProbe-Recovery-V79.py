#!/usr/bin/env python3
"""EmuLift local translated startup backend. Guest x86 is decoded with objdump and
translated into bounded C state operations; guest PE bytes are never executed natively.
Requires GNU objdump and a C compiler, no Unicorn. Stops on unknown semantics.
"""
import argparse, ctypes, functools, importlib.util, json, pathlib, platform, sys, re, shutil, struct, subprocess, tempfile, time, types, hashlib, os, stat
P=pathlib.Path
def load_module(name,file):
    spec=importlib.util.spec_from_file_location(name,file);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
ROOT=P(__file__).resolve().parent
L=load_module('emulift',ROOT/'EmuES3-V21.py');W=load_module('winruntime',ROOT/'EmuES3-Recovery-V79.py')
TRANSLATED_REPORT_PATH='emulift/v79/EmuES3-V79.json'
PAGE=4096
REGN=('EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI')
XC=types.SimpleNamespace(**{'UC_X86_REG_'+k:k for k in REGN+('EIP','EFLAGS','FPCW','GDTR','CS','DS','ES','SS','FS','GS')})
class ProbeStop(RuntimeError):pass
@functools.lru_cache(maxsize=8)
def compiler_identity(compiler):
    """Bound the probe, cache successes and make setup failures explicit."""
    try:
        identity=subprocess.check_output([compiler,'--version'],timeout=30,stderr=subprocess.STDOUT).decode('utf-8','replace')
    except subprocess.TimeoutExpired as e:
        raise ProbeStop('native compiler version probe exceeded 30 seconds') from e
    except (OSError,subprocess.CalledProcessError) as e:
        raise ProbeStop('native compiler version probe failed') from e
    if not identity.strip():raise ProbeStop('native compiler returned an empty version')
    return identity
HOST=platform.machine().lower()
ELF_MACHINES={'aarch64':183,'arm64':183,'x86_64':62,'amd64':62}
DECODER_PREFERENCE='auto'
CACHE_DIR=None
COMPILE_FLAGS=('-std=c11','-O1','-ffp-contract=off','-fPIC','-shared')
ABI_FIELDS=[name for name,_ in L.State._fields_]
def elf_machine(path):
    with open(path,'rb') as f:h=f.read(64)
    if len(h)<64 or h[:4]!=b'\x7fELF' or h[4:6]!=b'\x02\x01':
        raise ProbeStop('expected little-endian ELF64 native library')
    return struct.unpack_from('<H',h,18)[0]
def verify_native_library(path,lib):
    expected=ELF_MACHINES.get(HOST)
    if not expected or elf_machine(path)!=expected:raise ProbeStop('compiled ELF target does not match host')
    fn=lib.emues3_abi;fn.argtypes=[ctypes.c_uint];fn.restype=ctypes.c_size_t
    values=[ctypes.sizeof(L.State),ctypes.alignment(L.State),ctypes.sizeof(ctypes.c_longdouble)]
    values.extend(getattr(L.State,k).offset for k in ABI_FIELDS)
    if [fn(i) for i in range(len(values))]!=values:raise ProbeStop('C/Python guest state ABI mismatch')
    mantissa=fn(len(values));exponent=fn(len(values)+1)
    if mantissa<64 or exponent<16384:raise ProbeStop('host long double cannot represent x87 extended domain')
    return {'elf_machine':expected,'state_bytes':values[0],'long_double_bytes':values[2],'long_double_mantissa':mantissa,'long_double_max_exp':exponent}
def capstone_items(md,image,base,ip,window):
    off=ip-base
    if not 0<=off<len(image):return []
    result=[]
    for ins in md.disasm(bytes(image[off:off+window]),ip):
        if ins.address>=ip+window-15:break
        try:op,args=normalize(ins.mnemonic,ins.op_str)
        except L.Unsupported:continue
        result.append({'address':hex(ins.address),'length':ins.size,'raw':bytes(ins.bytes),'op':op,'args':args})
    return result
def normalize(op,args):
    op=op.lower();args=args.lower().strip()
    if op=='repz' and args=='ret':return 'ret',''
    if op in ('rep','repz','repnz'):
        sub,_,args=args.partition(' ');args=args.strip()
        if sub in ('movs','stos'):
            width='b' if args.startswith('byte ') else 'w' if args.startswith('word ') else 'd'
            op='rep '+sub+width
        else:raise L.Unsupported('prefix: '+op+' '+sub)
    items=[x.strip() for x in args.split(',')] if args else []
    if op.startswith('f'):items=['st(0)' if x=='st' else x for x in items]
    # GNU objdump renders absolute memory without brackets and sometimes omits width.
    for i,x in enumerate(items):
        m=re.fullmatch(r'(?:(byte|word|dword|qword|xmmword) ptr )?(ds|ss|es|fs):(0x[0-9a-f]+)',x)
        if m:
            w=m[1];segment=m[2];val=m[3]
            if not w:
                other=items[1-i] if len(items)==2 else ''
                width=L.REGS.get(other,(0,32,0))[1]
                w={8:'byte',16:'word',32:'dword'}[width]
            items[i]=w+' ptr '+('fs:' if segment=='fs' else '')+'['+val+']'
        else:
            # flat data segments; preserve explicit ES destination for string ops.
            x=x.replace('ds:[','[').replace('ss:[','[')
            items[i]=x
    if op in ('movs','stos'):
        width='b' if items and items[0].startswith('byte ') else 'w' if items and items[0].startswith('word ') else 'd'
        op+=width
    return op,', '.join(items)
def header():
    h=L.HEADER
    marker='static uint32_t load(State*s'
    pos=h.index(marker)
    h=h[:pos]+'''static uint8_t* guest_pages;
void set_guest_pages(uint8_t*p){guest_pages=p;}
static int permitted(State*s,uint32_t a,unsigned w,unsigned p){
 if(!ok(s,a,w)||!guest_pages||!w)return 0;
 uint32_t first=(a-s->base)/4096u,last=(a-s->base+w/8u-1u)/4096u;
 for(uint32_t i=first;i<=last;i++)if(!(guest_pages[i]&p))return 0;
 return 1;
}
'''+h[pos:]
    lines=[]
    for line in h.splitlines():
        # all scalar/packed memory helpers use a read or write permission check.
        if line.startswith('static uint32_t load(') or line.startswith('static uint64_t load64('):line=line.replace('!ok(s,a,w)','!permitted(s,a,w,1)')
        if line.startswith('static void store(') or line.startswith('static void store64('):line=line.replace('!ok(s,a,w)','!permitted(s,a,w,2)')
        lines.append(line)
    h='\n'.join(lines)
    h=h.replace('!ok(s,a,128)||(aligned&&(a&15))','!permitted(s,a,128,1)||(aligned&&(a&15))',1)
    h=h.replace('!ok(s,a,128)||(aligned&&(a&15))','!permitted(s,a,128,2)||(aligned&&(a&15))',1)
    # For 53-bit round-to-nearest mode, binary64 arithmetic agrees with x87
    # only in the common normal-or-exact-zero domain. Refuse other cases.
    old='if((cw(s)&0xf00u)!=0x300u){s->fault=2;return 0;}'
    new="""if((cw(s)&0xf00u)==0x200u){
#if FLT_EVAL_METHOD == 0 && DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024
       if(fegetround()!=FE_TONEAREST || !isfinite(a) || !isfinite(b)){s->fault=2;return 0;}
       volatile double x=(double)a,y=(double)b;
       if((long double)x!=a || (long double)y!=b ||
          (x!=0 && !isnormal(x)) || (y!=0 && !isnormal(y)) ||
          (op==4 && y==0) || (op==5 && x==0)){s->fault=2;return 0;}
       volatile double r=op==0?x+y:op==1?x*y:op==2?x-y:op==3?y-x:op==4?x/y:y/x;
       int exact_zero=op==0?x==-y:op==1?x==0||y==0:op==2||op==3?x==y:op==4?x==0:y==0;
       if(isnormal(r)||(r==0 && exact_zero))return (long double)r;
#endif
       s->fault=2;return 0;
    }
    """+old
    if h.count(old)!=1:raise ProbeStop('floating point patch anchor mismatch')
    h=h.replace(old,new,1)
    # Model signed infinities from masked x87 division by zero. No NaN support.
    # Intel SDM vol. 1 sec. 8.5.3 (2024); no host floating exception is raised.
    mark='s->fp_exc_unknown=1; // extended rounding and sticky exceptions not fully modeled'
    patch=mark+'''
    if((op==4 && b==0 && isfinite(a) && a!=0) ||
       (op==5 && a==0 && isfinite(b) && b!=0)){
       s->fp_sw|=4;
       if(!(cw(s)&4)){s->fault=2;return 0;}
       return (signbit(a)!=signbit(b))?-INFINITY:INFINITY;
    }
    if(op==1 && ((isinf(a)&&isfinite(b)&&b!=0)||(isinf(b)&&isfinite(a)&&a!=0)))
       return (signbit(a)!=signbit(b))?-INFINITY:INFINITY;
    '''
    if h.count(mark)!=1:raise ProbeStop('x87 exception patch anchor mismatch')
    h=h.replace(mark,patch,1)
    h=h.replace('i>=8||!isfinite(v)','i>=8||isnan(v)')
    h=h.replace('s->fp_count>=8||!isfinite(v)','s->fp_count>=8||isnan(v)')
    mark='if(!isfinite(v)){s->fault=2;return;}if(w==32){float f=(float)v;'
    patch='''if(isinf(v)){uint64_t bits=w==32?UINT64_C(0x7f800000):UINT64_C(0x7ff0000000000000);
       if(signbit(v))bits|=w==32?UINT64_C(0x80000000):UINT64_C(0x8000000000000000);
       store64(s,a,w,bits);return;}
       '''+mark
    if h.count(mark)!=1:raise ProbeStop('x87 store patch anchor mismatch')
    h=h.replace(mark,patch,1)
    fields=['sizeof(State)','_Alignof(State)','sizeof(long double)']+['offsetof(State,'+name+')' for name in ABI_FIELDS]+['LDBL_MANT_DIG','LDBL_MAX_EXP']
    abi='size_t emues3_abi(unsigned i){static const size_t a[]={'+','.join(fields)+'};return i<sizeof(a)/sizeof(a[0])?a[i]:0;}'
    return h+'\n'+L.CFG_HEADER+'\n'+abi
def emit_step(i):
    ip=int(i['address'],16);nxt=ip+i['length'];op=i['op'];kind=L.branch_kind(op)
    prefix=f'int step_{ip:08x}(State*s){{uint32_t v=0,q=0,n=0;uint64_t wide=0;long double t=0,z=0;if(s->fault)return -1;'
    if kind in ('call','jump'):
        try:value=L.u(L.target_of(i))
        except L.Unsupported:
            a=L.operand(i['args'])
            if L.width(a)!=32:raise L.Unsupported('indirect width')
            value=L.read(a)
        code=f'v={value};if(s->fault)return -1;'
        if kind=='call':code+=f'store(s,s->r[4]-4u,32,{L.u(nxt)});if(s->fault)return -1;s->r[4]-=4u;'
        code+='s->eip=v;return 0;'
    elif kind=='conditional':
        target=L.target_of(i)
        if op in L.JCC:code=f'v=branchcond(s,{L.JCC[op]});if(s->fault)return -1;'
        elif op in ('jecxz','jcxz'):code='v=(s->r[1]'+('&65535u' if op=='jcxz' else '')+')==0;'
        elif op=='loop':code='v=(--s->r[1])!=0;'
        else:code=f'v=(--s->r[1])!=0;if(v){{v=branchcond(s,{0 if op in ("loope","loopz") else 1});if(s->fault)return -1;}}'
        code+=f's->eip=v?{L.u(target)}:{L.u(nxt)};return 0;'
    elif kind=='return':code=L.cfg_emit_normal(i)
    else:code=L.cfg_emit_normal(i)+f'if(s->fault)return -1;s->eip={L.u(nxt)};return 0;'
    return prefix+code+'}'
class LocalCPU:
    def __init__(self,pe,path,max_batches=150,window=384):
        self.pe=pe;self.path=path;self.max_batches=max_batches;self.window=window;self.batches=0;self.steps=0;self.disk_cache_hits=0;self.native_compilations=0
        self.compiler=shutil.which('clang') or shutil.which('cc')
        if not self.compiler:raise ProbeStop('native C compiler required')
        self.compiler_id=compiler_identity(self.compiler)
        self.base=pe.base;self.size=W.up(len(pe.image)+80*1024*1024,0x10000)
        self.mem=(ctypes.c_uint8*self.size)();self.pages=(ctypes.c_uint8*(self.size//PAGE))()
        self.mapped=bytearray(self.size//PAGE);self.s=L.State();self.s.mem=self.mem;self.s.base=self.base;self.s.size=self.size;self.s.flags=0x202;self.s.defined=2261|1024;self.s.fp_cw=0x37f
        self.hooks=[];self.invalid_hooks=[];self.cache={};self.libs=[]
        self.reg_other={};self.api_active=False;self.stopped=False;self.reason=None;self.objdump=shutil.which('objdump');self.md=None;self.native_abi=None
        self.disk_cache=None
        if CACHE_DIR is not None:
            CACHE_DIR.mkdir(mode=0o700,parents=True,exist_ok=True)
            st=CACHE_DIR.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:
                raise ProbeStop('translation cache must be a private owned directory')
            self.disk_cache=CACHE_DIR
        if DECODER_PREFERENCE!='objdump':
            try:
                import capstone as cs
                self.md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32)
                if not list(self.md.disasm(b'\x90',0x1000)):raise ProbeStop('Capstone x86 decoder unavailable')
            except Exception:
                self.md=None
                if HOST in ('aarch64','arm64') or DECODER_PREFERENCE=='capstone':raise ProbeStop('ARM64 requires working Python Capstone x86 decoder')
        if self.md is None and not self.objdump:raise ProbeStop('x86 decoder unavailable')
        self.decoder='capstone' if self.md is not None else 'gnu_objdump'
        self.temp=tempfile.TemporaryDirectory()
    def close(self):self.temp.cleanup()
    def range(self,a,n):
        if not self.base<=a<=a+n<=self.base+self.size:raise ProbeStop('guest address outside fixed arena')
        return a-self.base
    def mem_map(self,a,n,perms):
        off=self.range(a,n)
        if off%PAGE or n%PAGE:raise ProbeStop('map alignment')
        lo,hi=off//PAGE,(off+n)//PAGE
        if any(self.mapped[lo:hi]):raise ProbeStop('overlapping map')
        ctypes.memset(ctypes.addressof(self.mem)+off,0,n)
        for i in range(lo,hi):self.mapped[i]=1;self.pages[i]=perms
    def mem_protect(self,a,n,perms):
        off=self.range(a,n);lo,hi=off//PAGE,(off+n+PAGE-1)//PAGE
        if not all(self.mapped[lo:hi]):raise ProbeStop('unmapped protection')
        for i in range(lo,hi):self.pages[i]=perms
    def mem_unmap(self,a,n):
        off=self.range(a,n);lo,hi=off//PAGE,(off+n)//PAGE
        for i in range(lo,hi):self.pages[i]=0;self.mapped[i]=0
    def mem_read(self,a,n):
        off=self.range(a,n)
        if n and not all(self.mapped[off//PAGE:(off+n-1)//PAGE+1]):raise ProbeStop('unmapped guest read')
        if self.api_active and n and any(not self.pages[i]&1 for i in range(off//PAGE,(off+n-1)//PAGE+1)):raise ProbeStop('API read from protected guest memory')
        return ctypes.string_at(ctypes.addressof(self.mem)+off,n)
    def mem_write(self,a,data):
        n=len(data);off=self.range(a,n)
        if n and not all(self.mapped[off//PAGE:(off+n-1)//PAGE+1]):raise ProbeStop('unmapped guest write')
        if self.api_active and n and any(not self.pages[i]&2 for i in range(off//PAGE,(off+n-1)//PAGE+1)):raise ProbeStop('API write to protected guest memory')
        ctypes.memmove(ctypes.addressof(self.mem)+off,bytes(data),n)
    def reg_read(self,k):
        if k in REGN:return self.s.r[REGN.index(k)]
        if k=='EIP':return self.s.eip
        if k=='EFLAGS':return self.s.flags
        if k=='FPCW':return self.s.fp_cw
        return self.reg_other.get(k,0)
    def reg_write(self,k,v):
        if k in REGN:self.s.r[REGN.index(k)]=v
        elif k=='EIP':self.s.eip=v
        elif k=='EFLAGS':self.s.flags=v
        elif k=='FPCW':self.s.fp_cw=v
        elif k=='FS':
            gdtr=self.reg_other['GDTR'];d=self.mem_read(gdtr[1]+(v&~7),8)
            self.s.fs_base=struct.unpack_from('<H',d,2)[0]|d[4]<<16|d[7]<<24;self.s.fs_enabled=1;self.reg_other[k]=v
        else:self.reg_other[k]=v
    def hook_add(self,kind,fn,begin=0,end=0):
        if kind==1:self.hooks.append((begin,end,fn))
        else:self.invalid_hooks.append(fn)
    def emu_stop(self):self.stopped=True
    def decode(self,ip):
        if self.md is not None:return capstone_items(self.md,self.pe.image,self.base,ip,self.window)
        cp=subprocess.run([self.objdump,'-d','-Mintel','--insn-width=16',f'--start-address={ip:#x}',f'--stop-address={ip+self.window:#x}',str(self.path)],capture_output=True,text=True,timeout=10)
        if cp.returncode:raise ProbeStop('objdump failed')
        found=[]
        for line in cp.stdout.splitlines():
            cols=line.split('\t')
            if len(cols)<3:continue
            try:a=int(cols[0].strip().rstrip(':'),16);raw=bytes.fromhex(cols[1].strip())
            except ValueError:continue
            if not raw or a>=ip+self.window-15:continue
            asm=cols[2].split('#',1)[0].strip();op,_,args=asm.partition(' ')
            if not op or op in ('.byte','(bad)'):continue
            try:op,args=normalize(op,args.strip())
            except L.Unsupported:continue
            found.append({'address':hex(a),'length':len(raw),'raw':raw,'op':op,'args':args})
        return found
    def build_native(self,source):
        src=P(self.temp.name)/f'b{self.batches}.c';so=src.with_suffix('.so')
        key=hashlib.sha256((HOST+'\0'+self.compiler_id+'\0'+repr(COMPILE_FLAGS)+'\0'+source).encode()).hexdigest()
        if self.disk_cache:
            cached=self.disk_cache/(key+'.so');stamp=self.disk_cache/(key+'.sha256')
            if cached.is_file() and stamp.is_file() and not cached.is_symlink() and not stamp.is_symlink():
                if cached.stat().st_uid==os.getuid() and stamp.stat().st_uid==os.getuid() and not ((cached.stat().st_mode|stamp.stat().st_mode)&0o022):
                    if hashlib.sha256(cached.read_bytes()).hexdigest()==stamp.read_text().strip() and elf_machine(cached)==ELF_MACHINES.get(HOST):
                        self.disk_cache_hits+=1;return cached
        src.write_text(source)
        subprocess.run([self.compiler,*COMPILE_FLAGS,str(src),'-o',str(so),'-lm'],check=True,timeout=30)
        self.native_compilations+=1
        if self.disk_cache:
            fd,t=tempfile.mkstemp(dir=self.disk_cache,prefix=key+'.')
            try:
                with os.fdopen(fd,'wb') as f:f.write(so.read_bytes())
                os.replace(t,cached)
            finally:
                if os.path.exists(t):os.unlink(t)
            fd,t=tempfile.mkstemp(dir=self.disk_cache,prefix=key+'.')
            try:
                with os.fdopen(fd,'w') as f:f.write(hashlib.sha256(cached.read_bytes()).hexdigest())
                os.replace(t,stamp)
            finally:
                if os.path.exists(t):os.unlink(t)
        return so
    def compile_batch(self,ip):
        if self.batches>=self.max_batches:raise ProbeStop('local translation batch budget')
        ins=self.decode(ip);items=[]
        for i in ins:
            addr=int(i['address'],16)
            if addr in self.cache:continue
            try:code=emit_step(i)
            except L.Unsupported as exc:
                self.cache[addr]=(i,None,str(exc));continue
            items.append((addr,i,code))
        if not items:return
        self.batches+=1;so=self.build_native(header()+'\n'+'\n'.join(x[2] for x in items))
        if elf_machine(so)!=ELF_MACHINES.get(HOST):raise ProbeStop('compiler produced non-native machine code')
        lib=ctypes.CDLL(str(so));self.native_abi=verify_native_library(so,lib)
        lib.set_guest_pages.argtypes=[ctypes.POINTER(ctypes.c_uint8)];lib.set_guest_pages.restype=None;lib.set_guest_pages(self.pages);self.libs.append(lib)
        for addr,i,_ in items:
            fn=getattr(lib,'step_%08x'%addr);fn.argtypes=[ctypes.POINTER(L.State)];fn.restype=ctypes.c_int;self.cache[addr]=(i,fn,None)
    def save_thread_context(self):
        obj=L.State();ctypes.memmove(ctypes.byref(obj),ctypes.byref(self.s),ctypes.sizeof(obj));return obj
    def make_thread_context(self,ip,esp,teb):
        obj=self.save_thread_context()
        for i in range(8):obj.r[i]=0;obj.fp[i]=0;obj.xmm[i][0]=obj.xmm[i][1]=0
        obj.r[4]=esp;obj.eip=ip;obj.flags=0x202;obj.defined=2261|1024;obj.fault=0
        obj.fp_count=0;obj.fp_cw=0x37f;obj.fp_sw=0;obj.fp_cc_valid=0;obj.fp_exc_unknown=0;obj.sse_pe=0
        obj.fs_base=teb;obj.fs_enabled=1;return obj
    def context_set_eax(self,ctx,value):ctx.r[0]=value&0xffffffff
    def restore_thread_context(self,ctx):ctypes.memmove(ctypes.byref(self.s),ctypes.byref(ctx),ctypes.sizeof(ctx))
    def emu_start(self,entry,until,timeout=0,count=1000000):
        self.s.eip=entry;self.stopped=False;deadline=time.monotonic()+max(1,timeout/1000000)
        for i_sched in range(count):
            if getattr(self,'scheduler',None) and not self.stopped:
                if self.scheduler.want_schedule or (i_sched%1024==0 and len(self.scheduler.threads)>1):self.scheduler.schedule()
            if self.stopped or self.s.eip==until:return
            if time.monotonic()>deadline:raise ProbeStop('local translation timeout')
            ip=self.s.eip
            for lo,hi,fn in self.hooks:
                if lo<=ip<=hi:
                    self.api_active=True
                    try:fn(self,ip,1,None)
                    finally:self.api_active=False
                    break
            else:
                off=self.range(ip,1)
                if not self.pages[off//PAGE]&4:raise ProbeStop('nonexecutable guest address '+hex(ip))
                if ip not in self.cache:self.compile_batch(ip)
                if ip not in self.cache:raise ProbeStop('decode unavailable at '+hex(ip))
                i,fn,reason=self.cache[ip]
                if not fn:raise ProbeStop('unsupported instruction '+hex(ip)+': '+i['op']+' '+str(reason))
                if self.mem_read(ip,i['length'])!=i['raw']:raise ProbeStop('modified executable bytes at '+hex(ip))
                if any(not self.pages[p]&4 for p in range(off//PAGE,(off+i['length']-1)//PAGE+1)):raise ProbeStop('instruction crosses nonexecutable page')
                self.steps+=1;rc=fn(ctypes.byref(self.s))
                if rc or self.s.fault:
                    if i['op'].startswith('f'):
                        import math
                        self.fp_diagnostic={'control_word':hex(self.s.fp_cw),'status_word':hex(self.s.fp_sw),'stack_classes':['zero' if x==0 else 'nan' if math.isnan(x) else 'infinity' if math.isinf(x) else 'finite_nonzero' for x in self.s.fp[:self.s.fp_count]]}
                    raise ProbeStop('translated instruction rejected at '+hex(ip)+': '+i['op']+' fault '+str(self.s.fault))
                continue
            if self.stopped:return
            if self.s.eip==ip and not getattr(getattr(self,'scheduler',None),'want_schedule',False):raise ProbeStop('thunk did not advance')
    def namespace(self):
        return types.SimpleNamespace(Uc=lambda *args:self,UC_ARCH_X86=1,UC_MODE_32=1,UC_PROT_READ=1,UC_PROT_WRITE=2,UC_PROT_EXEC=4,UC_PROT_ALL=7,UC_HOOK_CODE=1,UC_HOOK_MEM_INVALID=2)
def run(path,max_batches,budget,timeout_ms=90000,window=384):
    pe=W.PE32(P(path).read_bytes());cpu=LocalCPU(pe,P(path),max_batches,window)
    try:
        rt=W.Runtime(pe,cpu.namespace(),XC,budget=budget,timeout_ms=timeout_ms,game_root=P(path).resolve().parent,exe_name=P(path).name)
        try:report=rt.run()
        finally:rt.close_files()
        report['translated_steps']=cpu.steps;report['compiled_batches']=cpu.batches;report['native_compilations']=cpu.native_compilations;report['disk_cache_hits']=cpu.disk_cache_hits;report['decode_window_bytes']=window;report['timeout_ms']=timeout_ms;report['cached_instructions']=len(cpu.cache);report['exe_sha256']=pe.digest;report['decoder']=cpu.decoder;report['native_abi']=cpu.native_abi
        report['debug_messages']=rt.debug_message_count
        if hasattr(cpu,'fp_diagnostic'):report['fp_diagnostic']=cpu.fp_diagnostic
        return report
    finally:cpu.close()
def main():
    global DECODER_PREFERENCE,CACHE_DIR
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--exe');p.add_argument('--cache-dir',type=P);p.add_argument('--require-arm64',action='store_true');p.add_argument('--decoder',choices=('auto','capstone','objdump'),default='auto');p.add_argument('--max-batches',type=int,default=120);p.add_argument('--budget',type=int,default=100000);p.add_argument('--timeout-ms',type=int,default=90000);p.add_argument('--window',type=int,default=384);p.add_argument('--selftest',action='store_true');p.add_argument('--out',default=TRANSLATED_REPORT_PATH);a=p.parse_args()
    DECODER_PREFERENCE=a.decoder;CACHE_DIR=a.cache_dir
    if a.require_arm64 and (HOST not in ('aarch64','arm64') or ctypes.sizeof(ctypes.c_void_p)!=8 or sys.byteorder!='little'):
        p.error('this target run requires a native 64-bit ARM host')
    if a.require_arm64 and a.decoder=='objdump':p.error('ARM64 target requires Capstone')
    if a.selftest:
        with tempfile.TemporaryDirectory() as d:
            f=P(d)/'fixture.exe';f.write_bytes(W.build_fixture());r=run(f,20,1000);assert r['exit_code']==7,r
            print('Local translated PE fixture passed',r['translated_steps'],'guest instructions')
            f=P(d)/'crt-fixture.exe';f.write_bytes(W.build_crt_fixture())
            pe=W.PE32(f.read_bytes());cpu=LocalCPU(pe,f,30)
            try:
                rt=W.Runtime(pe,cpu.namespace(),XC,budget=1000,game_root=P(d),exe_name=f.name)
                try:
                    r=rt.run();assert r['exit_code']==9 and r['exit_callbacks_executed']==2,r
                    assert rt.r32(0x4020c0)==21,'exit callbacks did not execute in LIFO order'
                finally:rt.close_files()
            finally:cpu.close()
            print('CRT termination fixture passed: two translated callbacks in LIFO order')
            f=P(d)/'fp-fixture.exe';raw=bytearray(W.build_fixture())
            code=bytes.fromhex('d9eedd05c0204000d8e9d91dc8204000ddd8c3')
            raw[0x200:0x200+len(code)]=code;struct.pack_into('<d',raw,0x4c0,1.375);f.write_bytes(raw)
            pe=W.PE32(f.read_bytes());cpu=LocalCPU(pe,f,30)
            try:
                rt=W.Runtime(pe,cpu.namespace(),XC,budget=1000,game_root=P(d),exe_name=f.name)
                try:
                    cpu.reg_write('FPCW',0x27f);r=rt.run();assert r['phases'][-1]['reason']=='entry_returned',r
                    assert struct.unpack('<f',cpu.mem_read(0x4020c8,4))[0]==-1.375
                    assert cpu.s.fp_count==0
                finally:rt.close_files()
            finally:cpu.close()
            print('x87 fixture passed: exact 53-bit reversed subtraction and stack balance')
            src=P(d)/'fp-domain.c';so=src.with_suffix('.so')
            src.write_text(header()+"""
int test53(void){
 State s={0};s.fp_cw=0x27f;
 long double a[]={1,3,7,7,8,2,1},b[]={2,4,2,2,2,8,0x1p-53};
 long double expected[]={3,12,5,-5,4,4,1};
 for(int i=0;i<7;i++){s.fault=0;if(fpalu(&s,a[i],b[i],i%6)!=expected[i]||s.fault)return i+1;}
 s.fault=0;fpalu(&s,0x1p-1022L,2,4);if(s.fault!=2)return 8;
 s.fault=0;s.fp_sw=0;
 long double z=fpalu(&s,1,-0.0L,4);if(s.fault||!isinf(z)||!signbit(z)||!(s.fp_sw&4))return 9;
 s.fault=0;s.fp_cw=0x27b;fpalu(&s,1,0,4);if(s.fault!=2)return 11;
 s.fault=0;s.fp_cw=0x27f;z=fpalu(&s,0,-1,5);if(s.fault||!isinf(z)||!signbit(z))return 12;
 s.fault=0;z=fpalu(&s,z,-2,1);if(s.fault||!isinf(z)||signbit(z))return 13;
 s.fault=0;fpalu(&s,z,0,1);if(s.fault!=2)return 14;
 s.fault=0;fpalu(&s,0x1p1023L,2,1);if(s.fault!=2)return 10;
 return 0;
}
""")
            L.compile_c(src,so,shutil.which('clang') or shutil.which('cc'))
            lib=ctypes.CDLL(str(so));lib.test53.restype=ctypes.c_int
            assert lib.test53()==0,'53-bit arithmetic checks failed'
            print('x87: 7 normal/rounding checks, 3 signed infinity checks, 4 rejection checks passed')
            f=P(d)/'fp-infinity.exe';raw=bytearray(W.build_fixture())
            code=bytes.fromhex('d9eedc3dc0204000dc0dd0204000d91dc8204000c3')
            raw[0x200:0x200+len(code)]=code
            struct.pack_into('<d',raw,0x4c0,2.0);struct.pack_into('<d',raw,0x4d0,-3.0);f.write_bytes(raw)
            pe=W.PE32(f.read_bytes());cpu=LocalCPU(pe,f,30)
            try:
                rt=W.Runtime(pe,cpu.namespace(),XC,budget=1000,game_root=P(d),exe_name=f.name)
                try:
                    cpu.reg_write('FPCW',0x27f);r=rt.run();assert r['phases'][-1]['reason']=='entry_returned',r
                    assert struct.unpack('<I',cpu.mem_read(0x4020c8,4))[0]==0xff800000
                    assert cpu.s.fp_sw&4 and cpu.s.fp_count==0
                    cpu.api_active=True
                    try:cpu.mem_write(0x401000,b'X')
                    except ProbeStop:pass
                    else:raise AssertionError('API bypassed write protection')
                    finally:cpu.api_active=False
                finally:rt.close_files()
            finally:cpu.close()
            print('Masked x87 exception fixture and API write protection passed')
        with tempfile.TemporaryDirectory() as td:
            fixture=P(td)/'thread.exe';fixture.write_bytes(W.build_thread_fixture())
            report=run(fixture,30,5000,30000,384)
            assert report['exit_code']==2 and report['threads_created']==1 and report['thread_switches']>=2,report
            assert len(report['thread_diagnostics'])==2 and report['thread_diagnostics'][1]['status']=='done',report
            print('Thread fixture passed: separate TEB, worker execution, join and diagnostics')
        with tempfile.TemporaryDirectory() as td:
            fixture=P(td)/'pump.exe';raw=bytearray(W.build_fixture())
            # Original synthetic x86 loader and processor. The guest calls the
            # pump vtable, then each callback runs through the actual translator.
            codes={
                0x00:'ff3500214000a1002140008b00ff5014c3',
                0x40:'ff05b021400031c0c20400',
                0x60:'8b442408c700902140008b44240cc7000400000031c0c20c00',
                0x90:'8b4424088b00a3b421400031c0c20c00',
                0xb0:'8b442408c7009421400031c0c20800',
                0xd0:'ff05b821400031c0c20400'}
            raw[0x200:0x400]=bytes(0x200)
            for off,code in codes.items():b=bytes.fromhex(code);raw[0x200+off:0x200+off+len(b)]=b
            fixture.write_bytes(raw);pe=W.PE32(fixture.read_bytes());cpu=LocalCPU(pe,fixture,30)
            try:
                rt=W.Runtime(pe,cpu.namespace(),XC,budget=5000,timeout_ms=30000,game_root=P(td),exe_name=fixture.name)
                try:
                    for addr,val in ((0x402120,0x402140),(0x402124,0x402150),(0x402140,0x401040),(0x402144,0x401060),(0x402148,0x4010d0),(0x402150,0x401090),(0x402154,0x4010b0),(0x402158,0x4010d0),(0x402190,0x12345678),(0x4021a0,0xdeadbeef)):
                        rt.w32(addr,val)
                    assert rt.dispatch('D3DX10CreateThreadPump',[1,1,0x402100])==0
                    ptr=rt.r32(0x402100)
                    rt.e.mem_write(0x4021c0,W.PUMP_IID)
                    assert rt.dispatch('PumpQueryInterface',[ptr,0x4021c0,0x4021d0])==0 and rt.r32(0x4021d0)==ptr
                    assert rt.dispatch('PumpRelease',[ptr])==1
                    assert rt.dispatch('PumpAddWorkItem',[ptr,0x402120,0x402124,0x4021a0,0x4021a4])==0
                    assert rt.dispatch('PumpGetWorkItemCount',[ptr])==1
                    report=rt.run();assert report['phases'][-1]['reason']=='entry_returned',report
                    assert rt.r32(0x4021b0)==1 and rt.r32(0x4021b4)==0x12345678 and rt.r32(0x4021b8)==2
                    assert rt.r32(0x4021a0)==0 and rt.r32(0x4021a4)==0x402194 and report['d3dx_jobs_completed']==1
                    assert rt.dispatch('PumpGetWorkItemCount',[ptr])==0 and rt.dispatch('PumpRelease',[ptr])==0
                finally:rt.close_files()
            finally:cpu.close()
            print('D3DX pump fixture passed: COM lifetime, queued loader, processor, object creation and cleanup')
        return
    if not a.exe:p.error('--exe required')
    if not 1000<=a.timeout_ms<=300000 or not 64<=a.window<=1024 or not 1<=a.max_batches<=2000 or not 1<=a.budget<=10000000:p.error('invalid bounded execution options')
    setup_failed=False
    try:r=run(P(a.exe),a.max_batches,a.budget,a.timeout_ms,a.window)
    except (ProbeStop,W.PEError,OSError,subprocess.SubprocessError) as e:
        setup_failed=True;r={'phases':[{'phase':'setup','reason':'setup_failed','detail':str(e)[:300]}]}
    W.write_report(a.out,{'version':W.VERSION,'kind':'translated_startup','machine':platform.machine(),'complete':True,'runtime':r})
    print(json.dumps(r,indent=2))
    if setup_failed:raise SystemExit(1)
if __name__=='__main__':main()
