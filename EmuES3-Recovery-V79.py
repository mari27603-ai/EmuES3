#!/usr/bin/env python3
"""EmuES3 startup probe: bounded PE32 guest execution with an explicit Win32 subset.
No original game bytes included. Guest code runs only inside Unicorn; no host DLL,
network, subprocess or unrestricted host filesystem API passthrough. Unsupported calls stop.
"""
import argparse, collections, io, types, uuid, hashlib, json, pathlib, re, struct, tempfile, time
P=pathlib.Path
VERSION='0.79-recovery'
REFERENCE_REPORT_PATH='emulift/v79/reference/EmuES3-V79-reference.json'
PAGE=4096
MAX_IMAGE=128<<20
MAX_IO=1<<20
def write_report(dest,report):
    """Publish a complete JSON document atomically, even with concurrent writers."""
    dest=P(dest);dest.parent.mkdir(parents=True,exist_ok=True)
    payload=json.dumps(report,indent=2)
    tmp=None
    try:
        with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=dest.parent,prefix='.'+dest.name+'.',suffix='.tmp',delete=False) as f:
            tmp=P(f.name);f.write(payload)
        tmp.replace(dest)
    finally:
        if tmp is not None:tmp.unlink(missing_ok=True)
    return dest
def up(x,a=PAGE):return (x+a-1)&~(a-1)
def u32(x):return x&0xffffffff
def ctype_mask(c):
    # MS CRT character masks in the narrow C locale.
    if not 0<=c<128:return 0
    upper=65<=c<=90;lower=97<=c<=122;digit=48<=c<=57
    space=c in (9,10,11,12,13,32);control=c<32 or c==127
    punct=33<=c<=126 and not (upper or lower or digit)
    return ((1 if upper else 0)|(2 if lower else 0)|(4 if digit else 0)|
            (8 if space else 0)|(16 if punct else 0)|(32 if control else 0)|
            (64 if c==32 else 0)|(128 if digit or 65<=c<=70 or 97<=c<=102 else 0)|
            (256 if upper or lower else 0))
class PEError(ValueError):pass
class GuestStop(RuntimeError):pass
class PE32:
    def __init__(self,raw):
        self.raw=raw
        def read(off,fmt):
            try:return struct.unpack_from('<'+fmt,raw,off)
            except struct.error as e:raise PEError('truncated PE') from e
        if raw[:2]!=b'MZ':raise PEError('not MZ')
        pe=read(0x3c,'I')[0]
        if pe+24>len(raw) or raw[pe:pe+4]!=b'PE\0\0':raise PEError('bad PE signature')
        machine,nsect,_,_,_,optsz,flags=read(pe+4,'HHIIIHH')
        opt=pe+24
        if machine!=0x14c or read(opt,'H')[0]!=0x10b or optsz<96:raise PEError('PE32 x86 required')
        if not 1<=nsect<=96 or opt+optsz+40*nsect>len(raw):raise PEError('bad section table')
        if flags&0x2000:raise PEError('DLL is not the main executable')
        self.entry,self.base=read(opt+16,'I')[0],read(opt+28,'I')[0]
        self.image_size,self.headers=read(opt+56,'II')
        if self.base%PAGE or not 0<self.image_size<=MAX_IMAGE or self.base+up(self.image_size)>=0xe0000000:raise PEError('invalid image extent')
        if not 0<self.headers<=min(len(raw),self.image_size):raise PEError('invalid headers')
        self.image=bytearray(up(self.image_size));self.image[:self.headers]=raw[:self.headers]
        self.sections=[];occupied=[]
        for i in range(nsect):
            off=opt+optsz+40*i
            name=raw[off:off+8].split(b'\0')[0].decode('ascii','replace')
            vsize,rva,rsz,rptr=read(off+8,'IIII');ch=read(off+36,'I')[0]
            span=max(vsize,rsz)
            if not span:continue
            if rva<self.headers or rva+span>self.image_size or (rsz and rptr+rsz>len(raw)):raise PEError('invalid section extent')
            if any(rva<hi and rva+span>lo for lo,hi in occupied):raise PEError('overlapping sections')
            occupied.append((rva,rva+span));self.image[rva:rva+rsz]=raw[rptr:rptr+rsz]
            self.sections.append({'name':name,'rva':rva,'size':span,'flags':ch})
        if not any(s['rva']<=self.entry<s['rva']+s['size'] and s['flags']&0x20000000 for s in self.sections):raise PEError('entry not executable')
        nd=read(opt+92,'I')[0];self.directories=[]
        for i in range(16):
            rva,size=read(opt+96+i*8,'II') if i<nd and 96+(i+1)*8<=optsz else (0,0)
            if i!=4 and rva and (rva>=self.image_size or size>self.image_size-rva):raise PEError('invalid data directory '+str(i))
            self.directories.append((rva,size))
        self.imports=self.read_imports()
        self.tls=self.read_tls()
        self.digest=hashlib.sha256(raw).hexdigest()
    def read(self,rva,fmt):
        n=struct.calcsize('<'+fmt)
        if rva<0 or rva+n>self.image_size:raise PEError('RVA out of bounds')
        return struct.unpack_from('<'+fmt,self.image,rva)
    def string(self,rva,limit=512):
        if not 0<=rva<self.image_size:raise PEError('string outside image')
        end=self.image.find(b'\0',rva,min(self.image_size,rva+limit))
        if end<0:raise PEError('unterminated image string')
        try:return bytes(self.image[rva:end]).decode('ascii')
        except UnicodeDecodeError as e:raise PEError('non-ASCII PE symbol') from e
    def read_imports(self):
        rva,size=self.directories[1]
        if not rva:return []
        out=[];max_desc=min(512,size//20)
        for i in range(max_desc):
            oft,ts,chain,name,ft=self.read(rva+20*i,'IIIII')
            if not any((oft,ts,chain,name,ft)):return out
            if not name or not ft:raise PEError('invalid import descriptor')
            dll=self.string(name).lower()
            for j in range(4096):
                slot=ft+4*j;value=self.read((oft or ft)+4*j,'I')[0]
                self.read(slot,'I')
                if not value:break
                symbol='#'+str(value&0xffff) if value&0x80000000 else self.string(value+2)
                out.append({'dll':dll,'symbol':symbol,'iat_rva':slot})
                if len(out)>8192:raise PEError('import budget')
            else:raise PEError('unterminated import thunk')
        raise PEError('unterminated import descriptors')
    def read_tls(self):
        rva,size=self.directories[9]
        if not rva:return None
        if size<24:raise PEError('invalid TLS directory')
        start,end,index,callback,zero,flags=self.read(rva,'IIIIII')
        if end<start or end-start+zero>1<<20:raise PEError('TLS size budget')
        if start and not self.base<=start<=end<=self.base+self.image_size:raise PEError('TLS template out of image')
        if index and not self.base<=index<=self.base+self.image_size-4:raise PEError('TLS index out of image')
        callbacks=[]
        if callback:
            for i in range(64):
                t=self.read(callback-self.base+4*i,'I')[0]
                if not t:break
                if not self.base<=t<self.base+self.image_size:raise PEError('TLS callback outside image')
                if not any(s['rva']<=t-self.base<s['rva']+s['size'] and s['flags']&0x20000000 for s in self.sections):raise PEError('nonexecutable TLS callback')
                callbacks.append(t)
            else:raise PEError('TLS callback budget')
        return {'start':start,'end':end,'index':index,'zero_fill':zero,'callbacks':callbacks}
    def inventory(self):
        return {'sha256':self.digest,'image_base':hex(self.base),'image_size':self.image_size,
          'entry_point':hex(self.base+self.entry),'sections':self.sections,
          'import_count':len(self.imports),'imports':self.imports,'tls':self.tls,
          'delay_imports_present':bool(self.directories[13][0]),
          'relocations_present':bool(self.directories[5][0])}

# Each entry declares ABI and argument count. No arbitrary native library calls.
WIN={'LocalFree':1,'SetThreadPriority':2,'GetThreadPriority':1,'CreateDirectoryA':2,'CreateDirectoryW':2,
'OutputDebugStringA':1,'OutputDebugStringW':1,'GetLocaleInfoA':4,'GetLocaleInfoW':4,'MultiByteToWideChar':6,'CreateThread':6,'ExitThread':1,'ResumeThread':1,'GetExitCodeThread':2,'GetCurrentThread':0,'ExitProcess':1,'GetLastError':0,'SetLastError':1,'GetCurrentProcess':0,'GetCurrentProcessId':0,'GetCurrentThreadId':0,'IsProcessorFeaturePresent':1,
'GetModuleHandleA':1,'GetModuleHandleW':1,'LoadLibraryA':1,'LoadLibraryW':1,'GetProcAddress':2,'FreeLibrary':1,
'GetProcessHeap':0,'HeapAlloc':3,'HeapFree':3,'HeapSize':3,'VirtualAlloc':4,'VirtualFree':3,
'GetTickCount':0,'QueryPerformanceCounter':1,'QueryPerformanceFrequency':1,'GetCommandLineA':0,'GetCommandLineW':0,
'GetStartupInfoA':1,'GetStartupInfoW':1,'GetSystemInfo':1,'GetStdHandle':1,'GetACP':0,'GetOEMCP':0,
'TlsAlloc':0,'TlsFree':1,'TlsGetValue':1,'TlsSetValue':2,'Sleep':1,'SleepEx':2,
'GetModuleFileNameA':3,'GetModuleFileNameW':3,'GetCurrentDirectoryA':2,'GetCurrentDirectoryW':2,
'SetCurrentDirectoryA':1,'SetCurrentDirectoryW':1,'GetEnvironmentVariableA':3,'GetEnvironmentVariableW':3,
'GetEnvironmentStringsA':0,'GetEnvironmentStringsW':0,'FreeEnvironmentStringsA':1,'FreeEnvironmentStringsW':1,
'GetSystemTimeAsFileTime':1,'GetVersion':0,'CreateFileA':7,'CreateFileW':7,'ReadFile':5,'CloseHandle':1,
'CreateEventW':4,'CreateEventA':4,'SetEvent':1,'ResetEvent':1,'CreateSemaphoreA':4,'CreateSemaphoreW':4,'ReleaseSemaphore':3,'WaitForSingleObjectEx':3,'SignalObjectAndWait':4,'CreateMutexA':3,'CreateMutexW':3,'ReleaseMutex':1,'WaitForSingleObject':2,
'FindFirstFileA':2,'FindFirstFileW':2,'FindNextFileA':2,'FindNextFileW':2,'FindClose':1,'GetFileSize':2,'GetFileSizeEx':2,'SetFilePointer':4,'GetFileAttributesA':1,'GetFileAttributesW':1,
'InitializeCriticalSection':1,'InitializeCriticalSectionAndSpinCount':2,'EnterCriticalSection':1,'LeaveCriticalSection':1,'DeleteCriticalSection':1,
'InterlockedIncrement':1,'InterlockedDecrement':1,'InterlockedExchange':2,'InterlockedCompareExchange':3,'HeapSetInformation':4,'EncodePointer':1,'DecodePointer':1,'SetUnhandledExceptionFilter':1,

}
CRT={'_wcsicmp':2,'swprintf_s':3,'fopen_s':3,'_wfopen_s':3,'_mkdir':1,'_wmkdir':1,'mbstowcs':3,'wcstombs':3,'fwrite':4,'fflush':1,'__uncaught_exception':0,'sprintf':2,'sprintf_s':3,'vsprintf':3,'_time64':1,'_localtime64':1,'_localtime64_s':2,'_ftime64_s':1,'_beginthreadex':6,'_endthreadex':1,'_fsopen':3,'fopen':2,'_wfopen':2,'fread':4,'fclose':1,'fseek':3,'ftell':1,'feof':1,'ferror':1,'clearerr':1,'rewind':1,'vsprintf_s':4,'signal':2,'wcstombs_s':5,'strncpy':3,'wcsncpy':3,'_create_locale':2,'_free_locale':1,'_ui64toa_s':5,'_i64toa_s':5,'_ultoa_s':4,'_ltoa_s':4,'_itoa_s':4,'_Gettnames':0,'_Getdays':0,'_Getmonths':0,'memcpy_s':4,'memmove_s':4,'localeconv':0,'_vsnprintf':4,'memcpy':3,'memmove':3,'memset':3,'strlen':1,'strcmp':2,'malloc':1,'calloc':2,'free':1,
     '_initterm':2,'_initterm_e':2,'__wgetmainargs':5,'__set_app_type':1,'_configthreadlocale':1,
     '_malloc_crt':1,'_calloc_crt':2,'_realloc_crt':2,'realloc':2,'wcslen':1,'memcmp':3,'memchr':3,'_errno':0,'_controlfp_s':3,'__setusermatherr':1,'_onexit':1,'atexit':1,'exit':1,'_exit':1,'_cexit':0,'_c_exit':0,'__iob_func':0,'_fileno':1,'setlocale':2,'___lc_handle_func':0,'___lc_codepage_func':0,'___lc_collate_cp_func':0,'__pctype_func':0,'___mb_cur_max_func':0,'___mb_cur_max_l_func':1,'wcscpy_s':3,'strcpy_s':3,'mbstowcs_s':5}
CRT_DATA={'_wcmdln','_fmode','_commode'}
D3DX_PUMP={'D3DX10CreateThreadPump':3,'PumpQueryInterface':3,'PumpAddRef':1,'PumpRelease':1,
           'PumpAddWorkItem':5,'PumpGetWorkItemCount':1,'PumpWaitForAllItems':1,
           'PumpProcessDeviceWorkItems':2,'PumpPurgeAllItems':1,'PumpGetQueueStatus':4}
USER={'ClipCursor':1,'GetClipCursor':1,'GetCursorPos':1,'SetCursorPos':2,'GetSystemMetrics':1,'ShowCursor':1,'SystemParametersInfoA':4,'SystemParametersInfoW':4}
SHLWAPI={'PathIsDirectoryA':1,'PathIsDirectoryW':1}
OLE={'CoCreateInstance':5,'CoInitialize':1,'CoInitializeEx':2,'CoUninitialize':0,'CoTaskMemAlloc':1,'CoTaskMemFree':1,'CoTaskMemRealloc':2}
PUMP_IID=bytes.fromhex('faec3fc967698a47abbc402d90621fcb')
IUNKNOWN_IID=bytes.fromhex('0000000000000000c000000000000046')

# Private, non-persistent copy-on-write filesystem. No host files are opened for writing.
OVERLAY_LIMIT=16<<20
class OverlayHandle:
    def __init__(self,node,writable=False,append=False):
        self.node=node;self.writable=writable;self.append=append;self.pos=len(node.data) if append else 0
    def read(self,n):
        if self.writable:raise OSError('write-only stream')
        data=bytes(self.node.data[self.pos:self.pos+n]);self.pos+=len(data);return data
    def write(self,data):
        if not self.writable:raise OSError('read-only stream')
        if self.append:self.pos=len(self.node.data)
        if not data:return 0
        end=self.pos+len(data);growth=max(0,end-len(self.node.data))
        if end>OVERLAY_LIMIT or growth+sum(len(n.data) for n in self.node.runtime.overlay.values() if n.data is not None)>OVERLAY_LIMIT:raise OSError('overlay quota')
        if growth:self.node.data.extend(bytes(growth))
        self.node.data[self.pos:end]=data;self.pos=end;return len(data)
    def tell(self):return self.pos
    def seek(self,offset,whence=0):
        pos=offset+(0 if whence==0 else self.pos if whence==1 else len(self.node.data))
        if not 0<=pos<=OVERLAY_LIMIT:raise ValueError('overlay seek range')
        self.pos=pos;return pos
    def flush(self):pass
    def close(self):pass

class OverlayNode:
    def __init__(self,runtime,parts,data):
        self.runtime=runtime;self.parts=parts;self.name=parts[-1];self.data=data
    def is_dir(self):return self.data is None
    def is_file(self):return self.data is not None
    def is_symlink(self):return False
    def iterdir(self):return iter(n for k,n in self.runtime.overlay.items() if k[:-1]==tuple(p.casefold() for p in self.parts))
    def stat(self):return types.SimpleNamespace(st_size=0 if self.data is None else len(self.data),st_ctime=1577836800,st_atime=1577836800,st_mtime=1577836800)
    def open(self,mode):
        if mode!='rb' or self.data is None:raise OSError('invalid overlay read')
        return OverlayHandle(self)

class Runtime:
    def __init__(self,pe,uc,xc,budget=2_000_000,timeout_ms=5000,game_root=None,exe_name='EmuES3-guest.exe'):
        self.pe=pe;self.uc=uc;self.xc=xc;self.budget=budget;self.timeout_ms=timeout_ms
        self.e=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
        self.trace=[];self.calls=collections.Counter();self.thread_calls=collections.defaultdict(collections.Counter);self.thread_last_api={};self.stop=None;self.exit_code=None;self.phase='setup'
        self.allocs={};self.free_ranges=[];self.live_bytes=0;self.peak_live_bytes=0;self.heap_handle=0x2002;self.last_error=0;self.tls_used=set();self.tls_values={}
        self.modules={};self.names={};self.symbols={};self.stubs={};self.tick=0;self.callbacks=[];self.exit_callbacks=[];self.exit_callback_count=0;self.crt_mode=0;self.data_symbols={};self.pointer_cookie=int(pe.digest[:8],16)^0xa5c39e71;self.exception_filter=0
        self.init_files(game_root,exe_name)
        self.base=pe.base
        anchor=up(self.base+len(pe.image)+0x10000,0x10000)
        self.meta=anchor;self.teb=anchor+PAGE;self.peb=anchor+2*PAGE;self.gdt=anchor+3*PAGE
        self.tls_array=anchor+4*PAGE;self.command_a=anchor+5*PAGE;self.command_w=anchor+6*PAGE
        self.thunk=anchor+0x10000;self.thunk_size=0x40000;self.sentinel=self.thunk+self.thunk_size-16;self.continuation=self.sentinel-16
        self.stack=anchor+0x60000;self.stack_size=2<<20;self.stack_top=self.stack+self.stack_size-0x100
        self.arena=up(self.stack+self.stack_size,0x10000);self.arena_end=self.arena+(64<<20);self.cursor=self.arena
        if self.arena_end>=0xf0000000:raise PEError('guest layout unavailable')
        self.e.mem_map(pe.base,len(pe.image),uc.UC_PROT_ALL)
        self.e.mem_write(pe.base,bytes(pe.image))
        self.e.mem_map(self.meta,0x10000,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
        self.e.mem_map(self.thunk,self.thunk_size,uc.UC_PROT_ALL)
        self.e.mem_map(self.stack,self.stack_size,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
        self.e.mem_write(self.thunk,b'\xcc'*self.thunk_size);self.e.mem_write(self.sentinel,b'\xf4')
        self.argv_w=self.meta+0x100;self.envp_w=self.meta+0x200;self.errno=self.meta+0x300
        # MSVCR100 x86 FILE slots: ptr, count, base, flag, fd, charbuf, bufsiz, tmpname.
        # Virtual streams have no host OS file descriptors; actual stream operations still stop.
        self.iob=self.meta+0x400;self.locale_c=self.meta+0x480;self.e.mem_write(self.locale_c,b'C\0')
        # Locale handles/codepages are neutral in the intentionally C-only runtime.
        self.locale_handles=self.meta+0x490;self.locale_names=self.meta+0x800;self.lconv=self.meta+0xa00;self.locale_categories=['C']*6;self.locale_objects={}
        self.e.mem_write(self.locale_handles,bytes(6*4))
        self.ctype=self.meta+0x502
        self.e.mem_write(self.ctype-2,struct.pack('<257H',0,*[ctype_mask(c) for c in range(256)]))
        for fd,flags in enumerate((1,2,2)):
            self.e.mem_write(self.iob+32*fd,struct.pack('<8I',0,0,0,flags,fd,0,0,0))
        for x in pe.imports:self.w32(pe.base+x['iat_rva'],self.import_address(x['dll'],x['symbol']))
        self.w32(self.teb,0xffffffff);self.w32(self.teb+4,self.stack+self.stack_size);self.w32(self.teb+8,self.stack)
        self.w32(self.teb+0x18,self.teb);self.w32(self.teb+0x20,1);self.w32(self.teb+0x24,1)
        self.w32(self.teb+0x2c,self.tls_array);self.w32(self.teb+0x30,self.peb);self.w32(self.peb+8,self.base);self.w32(self.peb+0x18,self.heap_handle)
        self.e.mem_write(self.command_a,(self.virtual_exe+'\0').encode('latin1','replace'));self.e.mem_write(self.command_w,(self.virtual_exe+'\0').encode('utf-16le'))
        self.env_a=anchor+7*PAGE;self.env_w=anchor+8*PAGE
        env='\0'.join(f'{k}={v}' for k,v in sorted(self.environment.items()))+'\0\0'
        self.e.mem_write(self.env_a,env.encode('latin1'));self.e.mem_write(self.env_w,env.encode('utf-16le'))
        self.w32(self.argv_w,self.command_w);self.w32(self.argv_w+4,0)
        offset=0
        for idx,item in enumerate(env.rstrip('\0').split('\0')):
            self.w32(self.envp_w+idx*4,self.env_w+offset);offset+=len((item+'\0').encode('utf-16le'))
        self.w32(self.envp_w+4*len(self.environment),0)
        self.setup_segments()
        if pe.tls:
            t=pe.tls;n=t['end']-t['start']+t['zero_fill']
            ptr=self.alloc(max(1,n),4,'tls')
            if t['end']>t['start']:self.e.mem_write(ptr,bytes(self.e.mem_read(t['start'],t['end']-t['start'])))
            self.w32(self.tls_array,ptr)
            if t['index']:self.w32(t['index'],0)
        # Apply final PE section permissions, union on shared pages.
        page_perms=collections.defaultdict(int)
        for p in range(pe.base,pe.base+up(pe.headers),PAGE):page_perms[p]|=uc.UC_PROT_READ
        for sect in pe.sections:
            c=sect['flags'];pr=(uc.UC_PROT_READ if c&0x40000000 else 0)|(uc.UC_PROT_WRITE if c&0x80000000 else 0)|(uc.UC_PROT_EXEC if c&0x20000000 else 0)
            lo=pe.base+(sect['rva']&~(PAGE-1));hi=pe.base+up(sect['rva']+sect['size'])
            for p in range(lo,hi,PAGE):page_perms[p]|=pr
        for p in range(pe.base,pe.base+len(pe.image),PAGE):self.e.mem_protect(p,PAGE,page_perms[p])
        self.e.mem_protect(self.thunk,self.thunk_size,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
        self.e.hook_add(uc.UC_HOOK_CODE,self.hook,begin=self.thunk,end=self.thunk+self.thunk_size-1)
        self.e.hook_add(uc.UC_HOOK_MEM_INVALID,self.invalid)
        self.phase='ready'
        self.thread_id=1;self.thread_handles={};self.next_thread_id=2;self.thread_switches=0;self.want_schedule=False
        self.threads={1:{'priority':0,'status':'ready','teb':self.teb,'errno':self.errno,'callbacks':self.callbacks,'ctx':None}}
        self.thread_return=self.continuation-16;self.pump_return=self.thread_return-16
        if hasattr(self.e,'make_thread_context'):self.e.scheduler=self
    def init_files(self,root,exe_name):
        self.game_root=P(root).resolve() if root is not None else None
        self.exe_name=P(exe_name).name
        self.virtual_root='C:\\EmuES3'
        self.virtual_exe=self.virtual_root+'\\'+self.exe_name
        self.cwd=();self.overlay={};self.timer_periods=collections.Counter()
        self.tm_buffers={};self.cursor_counts={};self.com_apartments={};self.com_activation_requests=collections.Counter();self.pumps={};self.pump_active={};self.pump_completed=0;self.guest_signals={};self.streams={};self.next_stream_fd=3;self.missing_files=[];self.files={};self.next_file=0x50000000;self.critical={};self.critical_owners={};self.thread_id=1;self.thread_handles={};self.threads={}
        self.debug_messages=collections.deque(maxlen=128);self.debug_message_count=0;self.find_handles={};self.next_find=0x54000000;self.sync_handles={};self.named_sync={};self.next_sync=0x53000000;self.mutex_handles={};self.named_mutexes={};self.next_mutex=0x51000000
        self.environment={'SYSTEMROOT':'C:\\Windows','WINDIR':'C:\\Windows','TEMP':'C:\\Temp','TMP':'C:\\Temp','PATH':'C:\\Windows\\System32'}
    def virtual_parts(self,name):
        if not isinstance(name,str) or len(name)>1024 or any(ord(x)<32 for x in name):raise GuestStop('invalid virtual file path')
        name=name.replace('/','\\')
        if name.startswith('\\\\'):raise GuestStop('network or device paths unavailable')
        if ':' in name:
            if not name.lower().startswith(self.virtual_root.lower()+'\\') and name.lower()!=self.virtual_root.lower():raise GuestStop('path outside game root')
            rest=name[len(self.virtual_root):].lstrip('\\');parts=[]
        elif name.startswith('\\'):raise GuestStop('drive-root paths unavailable')
        else:rest=name;parts=list(self.cwd)
        for seg in rest.split('\\'):
            if seg in ('','.'):continue
            if seg=='..' or ':' in seg or seg.rstrip(' .')!=seg:raise GuestStop('unsafe game path')
            parts.append(seg)
        return tuple(parts)
    def resolve_parts(self,parts):
        if self.game_root is None:raise GuestStop('no game folder mapped')
        path=self.game_root;canonical=[]
        for seg in parts:
            if not path.is_dir():raise FileNotFoundError(str(parts))
            key=tuple(x.casefold() for x in (*canonical,seg))
            if key in self.overlay:
                path=self.overlay[key];canonical.append(path.name);continue
            if isinstance(path,OverlayNode):raise FileNotFoundError(str(parts))
            direct=path/seg
            if direct.is_symlink():raise GuestStop('symlink not permitted')
            if direct.exists():path=direct
            else:
                if not path.is_dir():raise FileNotFoundError(str(parts))
                found=[x for x in path.iterdir() if x.name.casefold()==seg.casefold()]
                if len(found)!=1:raise FileNotFoundError(str(parts))
                path=found[0]
                if path.is_symlink():raise GuestStop('symlink not permitted')
            canonical.append(path.name)
        if not isinstance(path,OverlayNode) and not path.resolve().is_relative_to(self.game_root):raise GuestStop('path outside game root')
        return path,tuple(canonical)
    def virtual_path(self,name):
        return self.resolve_parts(self.virtual_parts(name))
    def overlay_children(self,path,parts):
        key=tuple(p.casefold() for p in parts)
        entries={}
        for i,p in enumerate(path.iterdir()):
            if i>=16384:raise GuestStop('directory enumeration budget')
            if not p.is_symlink():entries[p.name.casefold()]=p
        for k,node in self.overlay.items():
            if k[:-1]==key:entries[k[-1]]=node
        return entries.values()
    def create_directory(self,name,security):
        if security:raise GuestStop('custom directory security descriptor')
        if re.match(r'^[A-Za-z]:',name) and name[0].lower()!='c':
            self.w32(self.teb+0x34,3);return 0
        parts=self.virtual_parts(name)
        try:self.resolve_parts(parts)
        except FileNotFoundError:pass
        else:self.w32(self.teb+0x34,183);return 0
        try:parent,canonical=self.resolve_parts(parts[:-1])
        except FileNotFoundError:self.w32(self.teb+0x34,3);return 0
        if not parent.is_dir():self.w32(self.teb+0x34,3);return 0
        if len(self.overlay)>=256:self.w32(self.teb+0x34,112);return 0
        full=(*canonical,parts[-1]);self.overlay[tuple(x.casefold() for x in full)]=OverlayNode(self,full,None)
        return 1
    def writable_stream(self,name,mode):
        parts=self.virtual_parts(name)
        if not parts:raise IsADirectoryError(name)
        parent,canonical=self.resolve_parts(parts[:-1])
        if not parent.is_dir():raise FileNotFoundError(name)
        full=(*canonical,parts[-1]);key=tuple(x.casefold() for x in full)
        try:path,_=self.resolve_parts(parts)
        except FileNotFoundError:path=None
        if path is not None and not path.is_file():raise IsADirectoryError(name)
        node=self.overlay.get(key)
        if node is None:
            if len(self.overlay)>=256:raise OSError('overlay entry budget')
            data=bytearray()
            if mode.startswith('a') and path is not None:
                if path.stat().st_size>OVERLAY_LIMIT:raise OSError('overlay quota')
                with path.open('rb') as fp:data=bytearray(fp.read(OVERLAY_LIMIT+1))
            if len(data)+sum(len(n.data) for n in self.overlay.values() if n.data is not None)>OVERLAY_LIMIT:raise OSError('overlay quota')
            node=OverlayNode(self,full,data);self.overlay[key]=node
        elif mode.startswith('w'):node.data.clear()
        return OverlayHandle(node,True,mode.startswith('a'))
    def write_string(self,address,capacity,text,wide=False,required=False):
        if capacity<0 or capacity>MAX_IO:raise GuestStop('string buffer budget')
        raw=(text+'\0').encode('utf-16le' if wide else 'latin1','replace');unit=2 if wide else 1;n=len(raw)//unit
        if n>capacity:
            if required:return n
            if capacity:self.e.mem_write(address,raw[:max(0,(capacity-1)*unit)]+b'\0'*unit)
            self.w32(self.teb+0x34,122);return capacity
        if capacity:self.e.mem_write(address,raw)
        return n-1
    def open_game_file(self,name,access,share,security,creation,flags,template):
        if access&~0x80000000 or creation!=3 or template:raise GuestStop('only read-only OPEN_EXISTING is supported')
        if len(self.files)>=128:raise GuestStop('file handle budget')
        try:path,_=self.virtual_path(name)
        except FileNotFoundError:self.w32(self.teb+0x34,2);return 0xffffffff
        if not path.is_file():self.w32(self.teb+0x34,2);return 0xffffffff
        fp=path.open('rb');h=self.next_file;self.next_file+=1;self.files[h]=fp
        return h
    def find_data(self,path,dest,wide):
        st=path.stat();isdir=path.is_dir();n=0 if isdir else st.st_size
        def filetime(t):return max(0,int(t*10000000)+116444736000000000)
        data=struct.pack('<I3Q4I',0x10 if isdir else 0x80,filetime(st.st_ctime),filetime(st.st_atime),filetime(st.st_mtime),n>>32,n&0xffffffff,0,0)
        unit=2 if wide else 1;name=path.name.encode('utf-16le' if wide else 'cp1252')+bytes(unit)
        if len(name)>260*unit:raise GuestStop('find filename too long')
        data+=name.ljust(260*unit,b'\0')+bytes(14*unit)
        self.e.mem_write(dest,data.ljust(up(len(data),4),b'\0'))
    def find_first(self,name,dest,wide):
        normalized=name.replace('/','\\')
        directory,sep,pattern=normalized.rpartition('\\')
        if not pattern or len(pattern)>260 or any(c in pattern for c in ':<>|"') or pattern in ('.','..'):
            self.w32(self.teb+0x34,87);return 0xffffffff
        # A drive other than the explicitly mounted guest C: root is absent.
        # Report it as unavailable; never resolve host paths or fabricate files.
        if re.match(r'^[A-Za-z]:',directory) and directory[0].lower()!='c':
            if len(self.missing_files)<128 and name not in self.missing_files:self.missing_files.append(name)
            self.w32(self.teb+0x34,3);return 0xffffffff
        if directory.lower()==self.virtual_root.lower():directory=self.virtual_root
        elif not directory:directory='.'
        try:
            root,parts=self.virtual_path(directory)
            if not root.is_dir():raise FileNotFoundError(name)
        except FileNotFoundError:
            if len(self.missing_files)<128 and name not in self.missing_files:self.missing_files.append(name)
            self.w32(self.teb+0x34,3);return 0xffffffff
        if pattern=='*.*':pattern='*'
        rx=re.compile('^'+''.join('.*' if c=='*' else '.' if c=='?' else re.escape(c) for c in pattern)+'$',re.I)
        entries=[]
        for i,path in enumerate(self.overlay_children(root,parts)):
            if i>=16384:raise GuestStop('directory enumeration budget')
            if not path.is_symlink() and rx.fullmatch(path.name):entries.append(path)
        if not entries:
            if len(self.missing_files)<128 and name not in self.missing_files:self.missing_files.append(name)
            self.w32(self.teb+0x34,2);return 0xffffffff
        if len(self.find_handles)>=128:raise GuestStop('find handle budget')
        entries.sort(key=lambda p:p.name.casefold());self.find_data(entries[0],dest,wide)
        h=self.next_find;self.next_find+=1;self.find_handles[h]={'entries':entries,'index':1,'wide':wide};return h
    def open_stream(self,name,mode,share=0x40):
        if share!=0x40:raise GuestStop('unsupported CRT sharing mode')
        if mode in ('rb','r','rt','wb','w','wt','ab','a','at') and re.match(r'^[A-Za-z]:',name) and name[0].lower()!='c':
            if len(self.missing_files)<128 and name not in self.missing_files:self.missing_files.append(name)
            self.w32(self.errno,2);return 0
        if mode not in ('rb','r','rt','wb','w','wt','ab','a','at'):raise GuestStop('unsupported CRT stream mode '+mode)
        if len(self.streams)>=128:raise GuestStop('CRT stream budget')
        try:
            if mode[0] in ('w','a'):fp=self.writable_stream(name,mode)
            else:
                path,_=self.virtual_path(name)
                if not path.is_file():raise FileNotFoundError(name)
                fp=path.open('rb')
        except FileNotFoundError:
            if len(self.missing_files)<128 and name not in self.missing_files:self.missing_files.append(name)
            self.w32(self.errno,2);return 0
        except IsADirectoryError:self.w32(self.errno,13);return 0
        except OSError:self.w32(self.errno,28);return 0
        ptr=self.alloc(32,4,'stream');fd=self.next_stream_fd;self.next_stream_fd+=1
        self.streams[ptr]={'fp':fp,'fd':fd,'eof':False,'error':False,'text':'b' not in mode,'text_end':False,'writable':mode[0] in ('w','a')}
        self.e.mem_write(ptr,struct.pack('<8I',0,0,0,6 if mode[0] in ('w','a') else 5,fd,0,0,0))
        return ptr
    def close_files(self):
        for st in self.streams.values():st['fp'].close()
        self.streams.clear()
        for fp in self.files.values():fp.close()
        self.files.clear()
    def reg(self,name):return getattr(self.xc,'UC_X86_REG_'+name)
    def r32(self,a):return struct.unpack('<I',self.e.mem_read(u32(a),4))[0]
    def w32(self,a,v):self.e.mem_write(u32(a),struct.pack('<I',u32(v)))
    def w64(self,a,v):self.e.mem_write(u32(a),struct.pack('<Q',v&0xffffffffffffffff))
    def setup_segments(self):
        def desc(base,limit,access,flags):
            return struct.pack('<HHBBBB',limit&0xffff,base&0xffff,(base>>16)&255,access,((limit>>16)&15)|(flags<<4),(base>>24)&255)
        data=b'\0'*8+desc(0,0xfffff,0x9a,0xc)+desc(0,0xfffff,0x92,0xc)+desc(self.teb,0xfff,0x92,0x4)
        self.e.mem_write(self.gdt,data)
        self.e.reg_write(self.reg('GDTR'),(0,self.gdt,len(data)-1,0))
        for name,selector in (('CS',8),('DS',16),('ES',16),('SS',16),('FS',24),('GS',16)):
            self.e.reg_write(self.reg(name),selector)
    def api(self,dll,symbol):
        d=dll.lower().removesuffix('.dll')
        if d=='winmm' and symbol in ('timeGetTime','timeBeginPeriod','timeEndPeriod','timeGetDevCaps'):return {'timeGetTime':0,'timeBeginPeriod':1,'timeEndPeriod':1,'timeGetDevCaps':2}[symbol],True
        if d=='ws2_32' and symbol in ('#115','WSAStartup'):return 2,True
        if d=='shlwapi' and symbol in SHLWAPI:return SHLWAPI[symbol],True
        if d=='shell32' and symbol=='CommandLineToArgvW':return 2,True
        if d=='comctl32' and symbol=='InitCommonControls':return 0,True
        if d=='user32' and symbol in USER:return USER[symbol],True
        if d=='ole32' and symbol in OLE:return OLE[symbol],True
        if d=='d3dx10_43' and symbol in D3DX_PUMP:return D3DX_PUMP[symbol],True
        if d in ('kernel32','kernelbase') or d.startswith('api-ms-win-core-'):
            if symbol in WIN:return WIN[symbol],True
        if d in ('msvcrt','ucrtbase','msvcr100','msvcr110','msvcr120') or d.startswith('api-ms-win-crt-'):
            if symbol in CRT:return CRT[symbol],False
        return None
    def import_address(self,dll,symbol):
        d=dll.lower().removesuffix('.dll')
        if d in ('msvcr100','msvcrt','ucrtbase','msvcr110','msvcr120') and symbol in CRT_DATA:
            if symbol not in self.data_symbols:
                at=self.meta+0x40+4*len(self.data_symbols);self.data_symbols[symbol]=at
                self.w32(at,self.command_w if symbol=='_wcmdln' else 0)
            return self.data_symbols[symbol]
        return self.stub(dll,symbol)
    def stub(self,dll,symbol):
        key=(dll.lower(),symbol)
        if key in self.symbols:return self.symbols[key]
        addr=self.thunk+16*len(self.symbols)
        if addr>=self.continuation-32:raise GuestStop('import thunk budget')
        self.symbols[key]=addr;self.stubs[addr]=key
        return addr
    def module(self,name):
        name=name.replace('\\','/').rsplit('/',1)[-1].lower()
        if not name.endswith('.dll'):name+='.dll'
        known=name in ('kernel32.dll','kernelbase.dll','msvcrt.dll','ucrtbase.dll','msvcr100.dll','msvcr110.dll','msvcr120.dll') or name.startswith(('api-ms-win-core-','api-ms-win-crt-'))
        if not known:return 0
        if name not in self.modules:
            if len(self.modules)>=128:raise GuestStop('virtual module budget')
            handle=0x31000000+len(self.modules)*0x10000
            self.modules[name]=handle;self.names[handle]=name
        return self.modules[name]
    def cstring(self,a,wide=False,limit=4096):
        if not a:raise GuestStop('null string pointer')
        step=2 if wide else 1;buf=bytearray()
        for i in range(limit):
            b=bytes(self.e.mem_read(a+i*step,step))
            if b==b'\0'*step:return buf.decode('utf-16le' if wide else 'latin1')
            buf.extend(b)
        raise GuestStop('guest string budget')
    def alloc(self,n,prot=4,kind='heap'):
        if not 0<n<=16<<20:raise GuestStop('guest allocation exceeds per-allocation budget')
        perms={1:0,2:self.uc.UC_PROT_READ,4:self.uc.UC_PROT_READ|self.uc.UC_PROT_WRITE,0x10:self.uc.UC_PROT_EXEC,0x20:self.uc.UC_PROT_EXEC|self.uc.UC_PROT_READ,0x40:self.uc.UC_PROT_ALL}
        if prot not in perms:return 0
        size=up(n);align=0x10000 if kind=='virtual' else PAGE
        at=None
        for i,(lo,hi) in enumerate(self.free_ranges):
            candidate=up(lo,align)
            if candidate+size<=hi:
                at=candidate;self.free_ranges.pop(i)
                if lo<at:self.free_ranges.append((lo,at))
                if at+size<hi:self.free_ranges.append((at+size,hi))
                self.free_ranges.sort();break
        if at is None:
            at=up(self.cursor,align)
            if at+size>self.arena_end:raise GuestStop('guest allocation arena exhausted')
            if self.cursor<at:self.free_ranges.append((self.cursor,at))
            self.cursor=at+size;self.free_ranges.sort()
        self.e.mem_map(at,size,perms[prot]);self.allocs[at]=(size,n,kind)
        self.live_bytes+=size;self.peak_live_bytes=max(self.peak_live_bytes,self.live_bytes)
        return at
    def free(self,a,kind):
        if a==0:return True
        item=self.allocs.get(a)
        if not item or item[2]!=kind:return False
        self.e.mem_unmap(a,item[0]);del self.allocs[a];self.live_bytes-=item[0]
        self.free_ranges.append((a,a+item[0]));self.free_ranges.sort();merged=[]
        for lo,hi in self.free_ranges:
            if merged and merged[-1][1]==lo:merged[-1]=(merged[-1][0],hi)
            else:merged.append((lo,hi))
        self.free_ranges=merged
        return True
    def bounded(self,n):
        if n>MAX_IO:raise GuestStop('memory API size budget')
        return n
    def invalid(self,e,access,address,size,value,user):
        self.stop={'reason':'invalid_memory','ip':hex(e.reg_read(self.reg('EIP'))),'address':hex(address),'access':int(access),'size':size}
        return False
    def hook(self,e,address,size,user):
        if address==self.pump_return:
            try:self.pump_callback_return()
            except Exception as exc:self.stop={'reason':'pump_callback_rejected','detail':str(exc)[:160]};e.emu_stop()
            return
        if address==self.thread_return:
            self.finish_thread(e.reg_read(self.reg('EAX')));return
        if address==self.sentinel:
            self.stop={'reason':'entry_returned'};e.emu_stop();return
        if address==self.continuation:
            try:self.callback_return()
            except Exception as exc:self.stop={'reason':'crt_callback_rejected','detail':str(exc)[:160]};e.emu_stop()
            return
        item=self.stubs.get(address)
        if not item:self.stop={'reason':'unknown_thunk','address':hex(address)};e.emu_stop();return
        dll,sym=item;self.calls[dll+'!'+sym]+=1;self.thread_calls[self.thread_id][dll+'!'+sym]+=1;self.thread_last_api[self.thread_id]=dll+'!'+sym;esp=e.reg_read(self.reg('ESP'));ret=None
        try:
            ret=self.r32(esp);sig=self.api(dll,sym)
            if not sig:
                self.stop={'reason':'unsupported_import','dll':dll,'symbol':sym,'return_ip':hex(ret)};e.emu_stop();return
            argc,stdcall=sig;args=[self.r32(esp+4+4*i) for i in range(argc)]
            if sym in ('_initterm','_initterm_e'):
                self.begin_callbacks(sym,args,esp,ret);return
            if sym in ('exit','_cexit'):
                self.begin_exit(sym,args,esp,ret);return
            if sym in ('PumpWaitForAllItems','PumpProcessDeviceWorkItems','PumpPurgeAllItems'):
                self.begin_pump_work(sym,args,esp,ret);return
            if sym in ('sprintf','sprintf_s','swprintf_s'):args.append(esp+4*(argc+1))
            val=self.dispatch(sym,args)
            if self.stop:e.emu_stop();return
            if sym=='_time64':e.reg_write(self.reg('EDX'),u32(val>>32))
            e.reg_write(self.reg('EAX'),u32(val));e.reg_write(self.reg('ESP'),u32(esp+4+(argc*4 if stdcall else 0)));e.reg_write(self.reg('EIP'),ret)
        except Exception as exc:
            self.stop={'reason':'api_rejected','dll':dll,'symbol':sym,'detail':str(exc)[:160],'return_ip':hex(ret) if ret is not None else None};e.emu_stop()
    def pump_object(self,ptr):
        if ptr not in self.pumps:raise GuestStop('invalid D3DX thread pump object')
        return self.pumps[ptr]
    def create_pump(self,io,proc,out):
        if not out:return 0x80070057
        self.w32(out,0)
        if io>64 or proc>64 or len(self.pumps)>=16:return 0x80070057
        methods=list(D3DX_PUMP)[1:]
        ptr=self.alloc(4+4*len(methods),4,'pump')
        self.w32(ptr,ptr+4)
        for i,name in enumerate(methods):self.w32(ptr+4+4*i,self.stub('d3dx10_43.dll',name))
        self.pumps[ptr]={'refs':1,'io':io,'proc':proc,'queue':collections.deque(),'busy':False}
        self.w32(out,ptr);return 0
    def pump_dispatch(self,s,a):
        if s=='D3DX10CreateThreadPump':return self.create_pump(*a)
        ptr=a[0];obj=self.pump_object(ptr)
        if s=='PumpQueryInterface':
            if not a[2] or not a[1]:return 0x80004003
            iid=bytes(self.e.mem_read(a[1],16));self.w32(a[2],0)
            if iid not in (PUMP_IID,IUNKNOWN_IID):return 0x80004002
            self.w32(a[2],ptr);obj['refs']+=1;return 0
        if s=='PumpAddRef':obj['refs']+=1;return obj['refs']
        if s=='PumpRelease':
            if obj['refs']==1 and (obj['queue'] or obj['busy']):raise GuestStop('pump release with pending work requires drain')
            obj['refs']-=1;n=obj['refs']
            if not n:del self.pumps[ptr];self.free(ptr,'pump')
            return n
        if s=='PumpAddWorkItem':
            _,loader,processor,result,output=a
            if not loader or not processor or not output:return 0x80070057
            if len(obj['queue'])>=256:raise GuestStop('pump queue budget')
            # Validate the guest vtables before accepting ownership.
            for o in (loader,processor):
                vt=self.r32(o)
                for i in range(3):
                    if not self.executable_target(self.r32(vt+4*i)):raise GuestStop('unsupported pump callback target')
            self.w32(output,0)
            obj['queue'].append({'loader':loader,'processor':processor,'result':result,'output':output})
            return 0
        if s=='PumpGetWorkItemCount':return len(obj['queue'])+int(obj['busy'])
        if s=='PumpGetQueueStatus':
            if not all(a[1:]):return 0x80070057
            self.w32(a[1],len(obj['queue']));self.w32(a[2],int(obj['busy']));self.w32(a[3],0);return 0
        raise GuestStop('pump method requires guest continuation')
    def begin_pump_work(self,s,a,esp,ret):
        obj=self.pump_object(a[0])
        if obj['busy'] or self.thread_id in self.pump_active:raise GuestStop('nested pump drain unavailable')
        limit=min(len(obj['queue']),a[1]) if s=='PumpProcessDeviceWorkItems' else len(obj['queue'])
        ctx={'obj':obj,'remaining':limit,'purge':s=='PumpPurgeAllItems','esp':esp,'ret':ret,'argc':len(a),'job':None,'scratch':0}
        self.pump_active[self.thread_id]=ctx
        self.pump_next_job(ctx)
    def pump_next_job(self,ctx):
        obj=ctx['obj']
        if not ctx['remaining'] or not obj['queue']:
            obj['busy']=False;del self.pump_active[self.thread_id]
            self.e.reg_write(self.reg('EAX'),0);self.e.reg_write(self.reg('ESP'),ctx['esp']+4*(ctx['argc']+1));self.e.reg_write(self.reg('EIP'),ctx['ret']);return
        ctx['remaining']-=1;job=obj['queue'].popleft();ctx['job']=job;obj['busy']=True
        ctx['scratch']=self.alloc(8,4,'pumpwork');ctx['hr']=0x80004004 if ctx['purge'] else 0
        self.pump_call(ctx,'loader_destroy' if ctx['purge'] else 'load',job['loader'],2 if ctx['purge'] else 0,[])
    def pump_call(self,ctx,stage,obj,idx,args):
        target=self.r32(self.r32(obj)+4*idx)
        if not self.executable_target(target):raise GuestStop('invalid pump guest callback')
        values=[obj]+args;sp=ctx['esp']-4*(len(values)+1)
        self.w32(sp,self.pump_return)
        for i,v in enumerate(values):self.w32(sp+4*(i+1),v)
        ctx['stage']=stage;self.e.reg_write(self.reg('ESP'),sp);self.e.reg_write(self.reg('EIP'),target)
    def pump_callback_return(self):
        ctx=self.pump_active.get(self.thread_id)
        if ctx is None or self.e.reg_read(self.reg('ESP'))!=ctx['esp']:raise GuestStop('pump callback stack mismatch')
        stage=ctx['stage'];job=ctx['job'];scratch=ctx['scratch'];hr=u32(self.e.reg_read(self.reg('EAX')))
        if stage in ('load','decompress','process','create') and hr&0x80000000:
            ctx['hr']=hr;self.pump_call(ctx,'loader_destroy',job['loader'],2,[]);return
        if stage=='load':
            self.pump_call(ctx,'decompress',job['loader'],1,[scratch,scratch+4]);return
        if stage=='decompress':
            data,n=self.r32(scratch),self.r32(scratch+4);self.bounded(n)
            if n:self.e.mem_read(data,n)
            self.pump_call(ctx,'process',job['processor'],0,[data,n]);return
        if stage=='process':
            self.pump_call(ctx,'create',job['processor'],1,[job['output']]);return
        if stage=='create':
            ctx['hr']=hr;self.pump_call(ctx,'loader_destroy',job['loader'],2,[]);return
        if stage=='loader_destroy':
            self.pump_call(ctx,'processor_destroy',job['processor'],2,[]);return
        if stage=='processor_destroy':
            if job['result']:self.w32(job['result'],ctx['hr'])
            self.free(scratch,'pumpwork');self.pump_completed+=1;ctx['obj']['busy']=False
            self.pump_next_job(ctx);return
        raise GuestStop('invalid pump stage')
    def create_thread(self,a):
        security,size,start,param,flags,tidptr=a
        if not hasattr(self.e,'make_thread_context'):raise GuestStop('thread scheduler unavailable on backend')
        if self.pe.tls:raise GuestStop('thread static TLS startup unavailable')
        inherit=False
        if security:
            if self.r32(security)!=12 or self.r32(security+4)!=0:raise GuestStop('custom thread security descriptor unavailable')
            inherit=bool(self.r32(security+8))
        if flags&~4 or not self.executable_target(start):raise GuestStop('unsupported thread creation parameters')
        if len(self.threads)>=32:raise GuestStop('guest thread budget')
        size=up(max(size or (1<<20),65536))
        if size>8<<20:raise GuestStop('guest thread stack budget')
        stack=self.alloc(size,4,'thread');teb=self.alloc(PAGE,4,'thread');tls=self.alloc(PAGE,4,'thread')
        tid=self.next_thread_id;self.next_thread_id+=1;esp=stack+size-8
        self.w32(esp,self.thread_return);self.w32(esp+4,param)
        for offset,value in ((0,0xffffffff),(4,stack+size),(8,stack),(0x18,teb),(0x20,1),(0x24,tid),(0x2c,tls),(0x30,self.peb)):
            self.w32(teb+offset,value)
        self.w32(teb+0x34,0)
        self.threads[tid]={'priority':0,'status':'suspended' if flags&4 else 'ready','teb':teb,'errno':teb+0x800,'callbacks':[],
                           'ctx':self.e.make_thread_context(start,esp,teb),'stack':stack,'tls':tls,'inheritable':inherit}
        h=0x52000000+tid;self.thread_handles[h]=tid
        if tidptr:self.w32(tidptr,tid)
        return h
    def finish_thread(self,code):
        if self.thread_id==1:
            self.exit_code=u32(code);self.stop={'reason':'main_thread_exit'};self.e.emu_stop();return
        if self.callbacks:raise GuestStop('thread exit during CRT callback')
        t=self.threads[self.thread_id];t['status']='done';t['exit_code']=u32(code)
        for obj in self.mutex_handles.values():
            if obj.get('owner')==self.thread_id:obj['owner']=0;obj['depth']=0;obj['abandoned']=True
        self.want_schedule=True
    def park(self,kind,obj=None,timeout=0xffffffff):
        if not hasattr(self.e,'make_thread_context'):raise GuestStop('blocking thread wait unavailable')
        t=self.threads[self.thread_id];t['status']='waiting'
        t['wait']=(kind,obj,None if timeout==0xffffffff else self.tick+timeout)
        self.want_schedule=True
    def update_critical(self,addr):
        n=self.critical[addr];owner=self.critical_owners.get(addr,0)
        self.w32(addr+4,n-1);self.w32(addr+8,n);self.w32(addr+12,owner if n else 0)
    def wake_threads(self):
        for tid,t in self.threads.items():
            if t['status']!='waiting':continue
            kind,obj,deadline=t['wait'];result=None
            if kind=='thread' and self.threads[obj]['status']=='done':result=0
            elif kind=='mutex' and not obj['depth']:
                obj['depth']=1;obj['owner']=tid;result=0x80 if obj.pop('abandoned',False) else 0
            elif kind=='event' and obj['signaled']:
                if not obj['manual']:obj['signaled']=False
                result=0
            elif kind=='semaphore' and obj['count']>0:
                obj['count']-=1;result=0
            elif kind=='critical' and not self.critical.get(obj,0):
                self.critical[obj]=1;self.critical_owners[obj]=tid;self.update_critical(obj);result=0
            elif deadline is not None and self.tick>=deadline:result=0 if kind=='sleep' else 258
            if result is not None:
                t['status']='ready';t.pop('wait');self.e.context_set_eax(t['ctx'],result)
    def choose_ready(self,ready):
        # Fair weighted scheduling, not Windows real-time/preemptive priority classes.
        weights={-15:1,-2:2,-1:3,0:4,1:6,2:8,15:16}
        if all(self.threads[t].get('priority',0)==0 for t in ready):
            return next((x for x in ready if x>self.thread_id),ready[0])
        total=0
        for tid in ready:
            t=self.threads[tid];weight=weights[t.get('priority',0)];total+=weight
            t['credit']=t.get('credit',0)+weight
        tid=max(ready,key=lambda x:(self.threads[x]['credit'],x!=self.thread_id,-x))
        self.threads[tid]['credit']-=total
        return tid
    def schedule(self):
        self.want_schedule=False
        if len(self.threads)==1:return
        current=self.threads[self.thread_id];current['ctx']=self.e.save_thread_context()
        self.tick+=1;self.wake_threads()
        ready=[tid for tid,t in self.threads.items() if t['status']=='ready']
        if not ready:
            deadlines=[t['wait'][2] for t in self.threads.values() if t['status']=='waiting' and t['wait'][2] is not None]
            if deadlines:self.tick=max(self.tick,min(deadlines));self.wake_threads();ready=[tid for tid,t in self.threads.items() if t['status']=='ready']
        if not ready:raise GuestStop('guest scheduler deadlock or no runnable threads')
        tid=self.choose_ready(ready)
        if tid==self.thread_id:return
        t=self.threads[tid];self.thread_id=tid;self.teb=t['teb'];self.errno=t['errno'];self.callbacks=t['callbacks']
        self.e.restore_thread_context(t['ctx']);self.thread_switches+=1
    def executable_target(self,target):
        return any(self.base+x['rva']<=target<self.base+x['rva']+x['size'] and x['flags']&0x20000000 for x in self.pe.sections)
    def begin_exit(self,s,a,esp,ret):
        if any(c.get('exit_kind') for c in self.callbacks):raise GuestStop('recursive CRT termination')
        self.callbacks.append({'targets':collections.deque(),'esp':esp,'ret':ret,'checked':False,'exit_kind':s,'code':a[0] if a else None})
        self.next_callback(0)
    def begin_callbacks(self,s,a,esp,ret):
        start,end=a
        if end<start or (end-start)%4 or end-start>4096:raise GuestStop('CRT initializer array bounds')
        targets=[self.r32(p) for p in range(start,end,4)];targets=[p for p in targets if p]
        for target in targets:
            if not self.executable_target(target):raise GuestStop('CRT initializer outside executable section')
        if len(self.callbacks)>=16:raise GuestStop('initializer nesting budget')
        self.callbacks.append({'targets':collections.deque(targets),'esp':esp,'ret':ret,'checked':s=='_initterm_e'})
        self.next_callback(0)
    def next_callback(self,result):
        ctx=self.callbacks[-1]
        if ctx.get('exit_kind'):
            if not self.exit_callbacks:
                self.callbacks.pop()
                if ctx['exit_kind']=='exit':
                    self.exit_code=ctx['code'];self.stop={'reason':'crt_exit'};self.e.emu_stop();return
                self.e.reg_write(self.reg('EAX'),0);self.e.reg_write(self.reg('ESP'),ctx['esp']+4);self.e.reg_write(self.reg('EIP'),ctx['ret']);return
            if self.exit_callback_count>=4096:raise GuestStop('CRT exit callback execution budget')
            self.exit_callback_count+=1
            ctx['targets'].append(self.exit_callbacks.pop())
        if (ctx['checked'] and result) or not ctx['targets']:
            self.callbacks.pop();self.e.reg_write(self.reg('EAX'),u32(result if ctx['checked'] else 0))
            self.e.reg_write(self.reg('ESP'),ctx['esp']+4);self.e.reg_write(self.reg('EIP'),ctx['ret']);return
        target=ctx['targets'].popleft();self.w32(ctx['esp']-4,self.continuation)
        self.e.reg_write(self.reg('ESP'),ctx['esp']-4);self.e.reg_write(self.reg('EIP'),target)
    def callback_return(self):
        if not self.callbacks:raise GuestStop('unexpected CRT continuation')
        if self.e.reg_read(self.reg('ESP'))!=self.callbacks[-1]['esp']:raise GuestStop('initializer stack mismatch')
        self.next_callback(self.e.reg_read(self.reg('EAX')))

    def narrow_format(self,fmt,va,wide_output=False):
        # x86 cdecl va_list contains packed 4-byte slots; 64-bit values use two.
        pieces=[];total=0;pos=0;slots=0
        pattern=re.compile(r'%([-+ #0]*)(\d*|\*)(?:\.(\d*|\*))?(I64|I32|ll|hh|l|h|L)?([diuoxXcCsSpfeEgG%])')
        def arg(n=4):
            nonlocal va,slots
            slots+=n//4
            if slots>256:raise GuestStop('printf argument budget')
            v=int.from_bytes(self.e.mem_read(va,n),'little');va+=n;return v
        def add(t):
            nonlocal total
            total+=len(t)
            if total>MAX_IO:raise GuestStop('printf output budget')
            pieces.append(t)
        def signed(v,bits):return v-(1<<bits) if v&(1<<(bits-1)) else v
        while pos<len(fmt):
            j=fmt.find('%',pos)
            if j<0:add(fmt[pos:]);break
            add(fmt[pos:j]);m=pattern.match(fmt,j)
            if not m:raise GuestStop('unsupported printf conversion')
            flags,width,precision,length,conv=m.groups();pos=m.end()
            if conv=='%':
                if m.group()!='%%':raise GuestStop('unsupported percent modifier')
                add('%');continue
            w=signed(arg(),32) if width=='*' else int(width or 0)
            if w<0:flags+='-';w=-w
            pr=(signed(arg(),32) if precision=='*' else int(precision or 0)) if precision is not None else None
            if pr is not None and pr<0:pr=None
            if w>4096 or (pr is not None and pr>4096):raise GuestStop('printf field budget')
            if conv in 'scSC':
                if length not in (None,'h','l'):raise GuestStop('printf string modifier')
                wide=length=='l' or (length!='h' and ((conv in 'sc') if wide_output else (conv in 'SC')))
                conv=conv.lower();v=arg()
                if wide_output:
                    if conv=='c':t=chr(v&0xffff) if wide else bytes([v&255]).decode('cp932' if self.locale_categories[2]!='C' else 'ascii')
                    elif not v:t='(null)'[:pr]
                    else:
                        unit=2 if wide else 1; b=bytearray()
                        for i in range(pr if wide and pr is not None else 4096):
                            x=bytes(self.e.mem_read(v+i*unit,unit))
                            if x==bytes(unit):break
                            b.extend(x)
                        else:
                            if not wide or pr is None:raise GuestStop('wide printf scan budget')
                        t=b.decode('utf-16le' if wide else ('cp932' if self.locale_categories[2]!='C' else 'ascii'))[:pr]
                elif wide:
                    codec='cp932' if self.locale_categories[2]!='C' else 'ascii'
                    b=bytearray()
                    try:
                        if conv=='c':b.extend(chr(v&0xffff).encode(codec))
                        elif not v:b.extend(b'(null)'[:pr])
                        else:
                            for i in range(4096):
                                if pr is not None and len(b)>=pr:break
                                u=bytes(self.e.mem_read(v+2*i,2))
                                if u==b'\0\0':break
                                char=u.decode('utf-16le').encode(codec)
                                if pr is not None and len(b)+len(char)>pr:break
                                b.extend(char)
                            else:raise GuestStop('wide printf string scan budget')
                    except UnicodeError:raise GuestStop('wide printf character unrepresentable')
                    t=b.decode('latin1')
                elif conv=='c':t=chr(v&255)
                elif not v:t='(null)'[:pr]
                else:
                    # Precision-limited strings need not contain a terminator.
                    b=bytearray()
                    for i in range(pr if pr is not None else 4096):
                        x=self.e.mem_read(v+i,1)[0]
                        if x==0:break
                        b.append(x)
                    else:
                        if pr is None:raise GuestStop('printf string scan budget')
                    t=b.decode('latin1')
                add(t.ljust(w) if '-' in flags else t.rjust(w));continue
            if conv in 'feEgG':raise GuestStop('floating printf conversion unavailable')
            if conv=='p':
                if length or pr is not None:raise GuestStop('printf pointer modifier')
                t=format(arg(),'08X');add(t.ljust(w) if '-' in flags else t.rjust(w));continue
            if length not in (None,'hh','h','l','I32','I64','ll'):raise GuestStop('printf integer modifier')
            bits=64 if length in ('I64','ll') else 8 if length=='hh' else 16 if length=='h' else 32
            v=arg(8 if bits==64 else 4)&((1<<bits)-1)
            prefix=''
            if conv in 'di':
                v=signed(v,bits)
                if v<0:prefix='-';v=-v
                elif '+' in flags:prefix='+'
                elif ' ' in flags:prefix=' '
            t=format(v,{'i':'d','u':'d'}.get(conv,conv))
            if pr==0 and v==0:t=''
            if pr is not None:t=t.rjust(pr,'0')
            if '#' in flags:
                if conv=='o' and not t.startswith('0'):t='0'+t
                if conv in 'xX' and v:prefix='0'+conv
            if '0' in flags and '-' not in flags and pr is None:t=t.rjust(max(0,w-len(prefix)),'0')
            t=prefix+t;add(t.ljust(w) if '-' in flags else t.rjust(w))
        return ''.join(pieces).encode('utf-16le' if wide_output else 'latin1')

    def update_lconv(self):
        # MSVCR100 PE32: ten narrow pointers, eight scalar bytes, eight wide pointers.
        # Deterministic C/Japanese locale subset, no host locale changes.
        numeric=self.locale_categories[4]!='C';mon=self.locale_categories[3]!='C'
        strings=['.',',' if numeric else '',chr(3) if numeric else '',
                 'JPY ' if mon else '',chr(0xffe5) if mon else '',
                 '.' if mon else '',',' if mon else '',chr(3) if mon else '',
                 '','-' if mon else '']
        scalars=bytes((0,0,1,0,1,0,1,4) if mon else (127,)*8)
        pointers=[];wide=[];pos=self.lconv+80
        for t in strings:
            data=t.encode('cp932')+b'\0';pointers.append(pos);self.e.mem_write(pos,data);pos+=len(data)
        pos=up(pos,2)
        for i in (0,1,3,4,5,6,8,9):
            data=strings[i].encode('utf-16le')+b'\0\0';wide.append(pos);self.e.mem_write(pos,data);pos+=len(data)
        self.e.mem_write(self.lconv,struct.pack('<10I',*pointers)+scalars+struct.pack('<8I',*wide))
        return self.lconv
    @staticmethod
    def parse_command_line(text):
        # Windows backslash/quote rules, including leading empty argument.
        args=[];i=0;n=len(text)
        if n and text[0] in ' \t':args.append('')
        while i<n:
            while i<n and text[i] in ' \t':i+=1
            if i==n:break
            out=[];quoted=False
            while i<n and (quoted or text[i] not in ' \t'):
                k=0
                while i<n and text[i]==chr(92):k+=1;i+=1
                if i<n and text[i]=='"':
                    out.append(chr(92)*(k//2));i+=1
                    if k%2:out.append('"')
                    elif quoted and i<n and text[i]=='"':out.append('"');i+=1
                    else:quoted=not quoted
                else:
                    out.append(chr(92)*k)
                    if i<n and (quoted or text[i] not in ' \t'):out.append(text[i]);i+=1
            args.append(''.join(out))
        return args
    def dispatch(self,s,a):
        self.tick+=1
        if s=='CommandLineToArgvW':
            if not a[0] or not a[1]:self.w32(self.teb+0x34,87);return 0
            text=self.cstring(a[0],True)
            args=self.parse_command_line(text) if text else [self.virtual_exe]
            encoded=[x.encode('utf-16le')+bytes(2) for x in args]
            offset=4*(len(args)+1);ptr=self.alloc(offset+sum(map(len,encoded)),kind='local')
            for i,data in enumerate(encoded):
                self.w32(ptr+4*i,ptr+offset);self.e.mem_write(ptr+offset,data);offset+=len(data)
            self.w32(ptr+4*len(args),0);self.w32(a[1],len(args));return ptr
        if s=='LocalFree':
            if self.free(a[0],'local'):return 0
            self.w32(self.teb+0x34,6);return a[0]
        if s in ('SystemParametersInfoA','SystemParametersInfoW'):
            action,size,ptr,flags=a
            # Private accessibility settings, never applied to the host.
            sizes={0x32:24,0x33:24,0x34:8,0x35:8,0x3a:8,0x3b:8}
            if action not in sizes or not ptr or size!=sizes[action] or self.r32(ptr)!=size:
                self.w32(self.teb+0x34,87);return 0
            settings=getattr(self,'accessibility_settings',None)
            if settings is None:self.accessibility_settings=settings={}
            if action&1:
                settings[action-1]=bytes(self.e.mem_read(ptr,size))
            else:
                self.e.mem_write(ptr,settings.get(action,struct.pack('<I',size)+bytes(size-4)))
            return 1
        if s=='InitCommonControls':
            # Legacy compatibility export; modern comctl32 defines it as a no-op.
            return 0
        if s in ('#115','WSAStartup'):
            # No networking subsystem is exposed to the guest. Report
            # WSASYSNOTREADY directly, never a successful session.
            return 10091 if a[1] else 10014
        if s=='__uncaught_exception':
            # Guest C++ throw/unwind is not supported; it stops at the originating
            # import instead of reaching this query. Normal execution has no unwind.
            return 0
        if s=='_time64':
            value=1577836800+self.tick//1000
            if a[0]:self.w64(a[0],value)
            return value
        if s=='_ftime64_s':
            if not a[0]:raise GuestStop('null timeb output')
            self.e.mem_write(a[0],struct.pack('<qHhh2x',1577836800+self.tick//1000,self.tick%1000,0,0));return 0
        if s in ('_localtime64','_localtime64_s'):
            src=a[-1]
            if not src:raise GuestStop('null time input')
            value=struct.unpack('<q',self.e.mem_read(src,8))[0]
            if not 0<=value<=32535215999:
                if s=='_localtime64_s':self.e.mem_write(a[0],struct.pack('<9i',*([-1]*9)));return 22
                return 0
            t=time.gmtime(value)
            if s=='_localtime64':
                if self.thread_id not in self.tm_buffers:self.tm_buffers[self.thread_id]=self.alloc(36,4,'timebuf')
                dest=self.tm_buffers[self.thread_id]
            else:dest=a[0]
            if not dest:raise GuestStop('null tm output')
            self.e.mem_write(dest,struct.pack('<9i',t.tm_sec,t.tm_min,t.tm_hour,t.tm_mday,t.tm_mon-1,t.tm_year-1900,(t.tm_wday+1)%7,t.tm_yday-1,0))
            return dest if s=='_localtime64' else 0
        if s=='_wcsicmp':
            def lower_units(ptr):
                raw=self.cstring(ptr,True).encode('utf-16le')
                units=struct.unpack('<'+'H'*(len(raw)//2),raw)
                return tuple(v+32 if 65<=v<=90 else v for v in units)
            x,y=map(lower_units,a);return (x>y)-(x<y)
        if s in ('ClipCursor','GetClipCursor','GetCursorPos','SetCursorPos','GetSystemMetrics'):
            screen=(0,0,1280,720)
            rect=getattr(self,'virtual_clip',screen)
            pos=getattr(self,'virtual_cursor',(0,0))
            if s=='GetSystemMetrics':
                metrics={0:1280,1:720,76:0,77:0,78:1280,79:720,80:1}
                if a[0] not in metrics:raise GuestStop('unsupported virtual system metric '+str(a[0]))
                return metrics[a[0]]
            if s=='ClipCursor':
                new=struct.unpack('<4i',self.e.mem_read(a[0],16)) if a[0] else screen
                rect=(max(0,new[0]),max(0,new[1]),min(1280,new[2]),min(720,new[3]))
                if rect[0]>=rect[2] or rect[1]>=rect[3]:return 0
                self.virtual_clip=rect
            elif s=='SetCursorPos':
                pos=tuple(struct.unpack('<i',struct.pack('<I',u32(v)))[0] for v in a)
            elif s=='GetClipCursor':
                if not a[0]:return 0
                self.e.mem_write(a[0],struct.pack('<4i',*rect));return 1
            elif s=='GetCursorPos':
                if not a[0]:return 0
                self.e.mem_write(a[0],struct.pack('<2i',*pos));return 1
            self.virtual_cursor=(max(rect[0],min(rect[2]-1,pos[0])),max(rect[1],min(rect[3]-1,pos[1])))
            return 1
        if s=='ShowCursor':
            count=self.cursor_counts.get(self.thread_id,0)+(1 if a[0] else -1)
            self.cursor_counts[self.thread_id]=count;return count
        if s in ('CoInitialize','CoInitializeEx'):
            if a[0]:return 0x80070057
            mode=2 if s=='CoInitialize' else a[1]
            if mode&~0xe:return 0x80070057
            model=mode&2;old=self.com_apartments.get(self.thread_id)
            if old:
                if old[0]!=model:return 0x80010106
                self.com_apartments[self.thread_id]=(model,old[1]+1);return 1
            self.com_apartments[self.thread_id]=(model,1);return 0
        if s=='CoCreateInstance':
            clsid,outer,context,iid,out=a
            if not out:return 0x80004003
            self.w32(out,0)
            if not clsid or not iid or not context:return 0x80070057
            if self.thread_id not in self.com_apartments:return 0x800401f0
            c=str(uuid.UUID(bytes_le=bytes(self.e.mem_read(clsid,16))))
            i=str(uuid.UUID(bytes_le=bytes(self.e.mem_read(iid,16))))
            key=(c,i,context)
            if key in self.com_activation_requests or len(self.com_activation_requests)<64:self.com_activation_requests[key]+=1
            if outer:return 0x80040110
            # Explicitly no registered COM classes in this runtime. No host
            # activation, fabricated object, external device, or success.
            return 0x80040154
        if s=='CoUninitialize':
            old=self.com_apartments.get(self.thread_id)
            if old:
                if old[1]==1:del self.com_apartments[self.thread_id]
                else:self.com_apartments[self.thread_id]=(old[0],old[1]-1)
            return 0
        if s=='CoTaskMemAlloc':return self.alloc(max(1,a[0]),4,'comheap')
        if s=='CoTaskMemFree':
            if not self.free(a[0],'comheap'):raise GuestStop('invalid COM allocation')
            return 0
        if s=='CoTaskMemRealloc':
            old,n=a
            if not old:return self.alloc(max(1,n),4,'comheap')
            item=self.allocs.get(old)
            if not item or item[2]!='comheap':raise GuestStop('invalid COM allocation')
            if not n:self.free(old,'comheap');return 0
            new=self.alloc(n,4,'comheap')
            self.e.mem_write(new,bytes(self.e.mem_read(old,min(item[1],n))));self.free(old,'comheap');return new
        if s in D3DX_PUMP:return self.pump_dispatch(s,a)
        if s=='MultiByteToWideChar':
            cp,flags,src,count,dest,cap=a
            cp={0:1252,1:437,3:1252}.get(cp,cp)
            codec={932:'cp932',1252:'cp1252',437:'cp437',65001:'utf-8',20127:'ascii'}.get(cp)
            if codec is None:raise GuestStop('unsupported multibyte codepage '+str(cp))
            if flags&~(8 if cp==65001 else 9):raise GuestStop('unsupported multibyte conversion flags')
            if not src or count==0 or (count&0x80000000 and count!=0xffffffff) or cap&0x80000000:
                self.w32(self.teb+0x34,87);return 0
            if count==0xffffffff:
                raw=self.cstring(src).encode('latin1')+b'\0'
            else:raw=bytes(self.e.mem_read(src,self.bounded(count)))
            try:
                if cp==1252:
                    decoded=''.join(bytes([b]).decode('cp1252') if b not in (0x81,0x8d,0x8f,0x90,0x9d) else chr(b) for b in raw)
                else:decoded=raw.decode(codec,'strict' if flags&8 else 'replace')
            except UnicodeDecodeError:self.w32(self.teb+0x34,1113);return 0
            data=decoded.encode('utf-16le');n=len(data)//2
            if not cap:return n
            if not dest or cap>MAX_IO//2 or (dest<src+len(raw) and src<dest+len(data)):
                self.w32(self.teb+0x34,87);return 0
            if n>cap:self.w32(self.teb+0x34,122);return 0
            self.e.mem_write(dest,data);return n
        if s in ('GetLocaleInfoA','GetLocaleInfoW'):
            lcid,kind,dest,cap=a
            if lcid in (0x400,0x800):lcid=0x409
            if lcid not in (0x411,0x409,0x7f):raise GuestStop('unsupported locale identifier')
            jp=lcid==0x411
            flags=kind&0xffff0000;kind&=0xffff
            if flags&~0xa0000000:raise GuestStop('unsupported locale query flag')
            values={0x11:'.',0x12:',',0x13:'3;0',0x14:'2',0x15:'1',0x16:'0123456789',
                    0x17:'￥' if jp else '$',0x18:'JPY' if jp else 'USD',0x19:'.',0x1a:',',0x1b:'3;0',
                    0x1c:'2' if jp else '0',0x1d:'/',0x1e:':',0x1f:'yyyy/MM/dd' if jp else 'M/d/yyyy',
                    0x20:"yyyy'年'M'月'd'日'" if jp else 'dddd, MMMM d, yyyy',
                    0x21:'2' if jp else '0',0x22:'2' if jp else '0',0x23:'1' if jp else '0',
                    0x24:'1',0x25:'1' if jp else '0',0x26:'1' if jp else '0',0x27:'1' if jp else '0',
                    0x28:'午前' if jp else 'AM',0x29:'午後' if jp else 'PM',
                    0x1003:'H:mm:ss' if jp else 'h:mm:ss tt',0x1004:'932' if jp else '1252',0x1009:'1'}
            value=values.get(kind)
            if value is None:raise GuestStop('unsupported locale query '+hex(kind))
            wide=s.endswith('W');unit=2 if wide else 1
            if flags&0x20000000:
                if not value.isascii() or not value.isdigit():raise GuestStop('non-numeric locale query')
                data=struct.pack('<I',int(value))
            else:data=value.encode('utf-16le' if wide else ('cp932' if jp else 'cp1252'))+bytes(unit)
            required=len(data)//unit
            if not cap:return required
            if cap>MAX_IO//unit or not dest:self.w32(self.teb+0x34,87);return 0
            if cap<required:self.w32(self.teb+0x34,122);return 0
            self.e.mem_write(dest,data);return required
        if s in ('OutputDebugStringA','OutputDebugStringW'):
            # No external debugger. Capture only lengths and digests, not guest text.
            wide=s.endswith('W');raw=self.cstring(a[0],wide).encode('utf-16le' if wide else 'latin1')
            self.debug_message_count+=1
            self.debug_messages.append({'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()})
            return 0
        if s=='swprintf_s':
            dest,capacity,fmt,va=a
            if not dest or not fmt or not capacity:raise GuestStop('wide printf invalid parameter')
            self.bounded(capacity*2)
            output=self.narrow_format(self.cstring(fmt,True),va,True)
            if len(output)+2>capacity*2:
                self.e.mem_write(dest,b'\0\0');self.w32(self.errno,34);return 0xffffffff
            self.e.mem_write(dest,output+b'\0\0');return len(output)//2
        if s in ('sprintf','vsprintf','sprintf_s'):
            if s=='sprintf_s':dest,capacity,fmt,va=a
            else:dest,fmt,va=a;capacity=MAX_IO
            if not dest or not fmt:raise GuestStop('printf invalid parameter')
            self.bounded(capacity)
            output=self.narrow_format(self.cstring(fmt),va)
            if len(output)+1>capacity:raise GuestStop('printf destination too small')
            self.e.mem_write(dest,output+b'\0');return len(output)
        if s in ('_vsnprintf','vsprintf_s'):
            dest,capacity,fmt,va=a
            if not dest or not fmt:raise GuestStop('printf invalid parameter')
            self.bounded(capacity)
            output=self.narrow_format(self.cstring(fmt),va)
            if len(output)<capacity:self.e.mem_write(dest,output+b'\0');return len(output)
            if s=='vsprintf_s':raise GuestStop('secure printf destination too small')
            if capacity:self.e.mem_write(dest,output[:capacity])
            return len(output) if len(output)==capacity else 0xffffffff
        if s in ('fopen_s','_wfopen_s'):
            out,name,mode=a
            if not out:return 22
            self.w32(out,0)
            if not name or not mode:return 22
            # Secure open does not expose host paths and shares the private overlay.
            wide=s=='_wfopen_s'
            ptr=self.open_stream(self.cstring(name,wide),self.cstring(mode,wide))
            if not ptr:return self.r32(self.errno)
            self.w32(out,ptr);return 0
        if s in ('_fsopen','fopen','_wfopen'):
            wide=s=='_wfopen'
            return self.open_stream(self.cstring(a[0],wide),self.cstring(a[1],wide),a[2] if s=='_fsopen' else 0x40)
        if s=='fflush' and not a[0]:
            return 0
        if s in ('fread','fwrite','fflush','fclose','fseek','ftell','feof','ferror','clearerr','rewind'):
            ptr=a[3] if s in ('fread','fwrite') else a[0];st=self.streams.get(ptr)
            if st is None:raise GuestStop('invalid CRT stream')
            fp=st['fp']
            if s=='fclose':
                fp.close();del self.streams[ptr];self.free(ptr,'stream');return 0
            if s=='fflush':return 0
            if s=='fwrite':
                size,count=a[1:3]
                if not size or not count:return 0
                n=self.bounded(size*count)
                if not st['writable']:st['error']=True;self.w32(self.errno,9);return 0
                data=bytes(self.e.mem_read(a[0],n))
                try:fp.write(data.replace(b'\n',b'\r\n') if st['text'] else data)
                except OSError:st['error']=True;self.w32(self.errno,28);return 0
                return count
            if s=='fread':
                if st['writable']:st['error']=True;self.w32(self.errno,9);return 0
                size,count=a[1:3]
                if not size or not count:return 0
                n=self.bounded(size*count)
                if st['text']:
                    data=bytearray()
                    while len(data)<n and not st['text_end']:
                        b=fp.read(1)
                        if not b or b==b'\x1a':st['text_end']=True;break
                        if b==b'\r':
                            next_b=fp.read(1)
                            if next_b==b'\n':b=b'\n'
                            elif next_b:fp.seek(-1,1)
                        data.extend(b)
                else:data=fp.read(n)
                self.e.mem_write(a[0],bytes(data))
                if len(data)<n:st['eof']=True;self.w32(ptr+12,self.r32(ptr+12)|0x10)
                return len(data)//size
            if s=='feof':return int(st['eof'])
            if s=='ferror':return int(st['error'])
            if s=='clearerr':
                st['eof']=st['error']=False;self.w32(ptr+12,self.r32(ptr+12)&~0x30);return 0
            if s=='ftell':
                pos=fp.tell()
                if pos>0x7fffffff:raise GuestStop('CRT ftell overflow')
                return pos
            off,whence=(0,0) if s=='rewind' else a[1:]
            if off&0x80000000:off-=1<<32
            if whence not in (0,1,2):raise GuestStop('invalid CRT seek origin')
            try:fp.seek(off,whence)
            except (OSError,ValueError):self.w32(self.errno,22);return 0xffffffff
            st['text_end']=False;st['eof']=False;self.w32(ptr+12,self.r32(ptr+12)&~0x10)
            if s=='rewind':st['error']=False;self.w32(ptr+12,self.r32(ptr+12)&~0x20)
            return 0
        if s=='signal':
            sig,handler=a
            if sig not in (2,4,8,11,15,21,22):raise GuestStop('unsupported guest signal')
            if handler not in (0,1) and not self.executable_target(handler):raise GuestStop('invalid guest signal handler')
            old=self.guest_signals.get(sig,0);self.guest_signals[sig]=handler;return old
        if s=='ExitProcess':self.exit_code=a[0];self.stop={'reason':'exit_process'};return 0
        if s=='GetLastError':return self.r32(self.teb+0x34)
        if s=='SetLastError':self.w32(self.teb+0x34,a[0]);return 0
        if s=='GetCurrentProcess':return 0xffffffff
        if s=='GetCurrentProcessId':return 1
        if s=='GetCurrentThreadId':return self.thread_id
        if s=='GetCurrentThread':return 0xfffffffe
        if s in ('_beginthreadex','CreateThread'):return self.create_thread(a)
        if s in ('_endthreadex','ExitThread'):self.finish_thread(a[0]);return 0
        if s in ('SetThreadPriority','GetThreadPriority'):
            tid=self.thread_id if a[0]==0xfffffffe else self.thread_handles.get(a[0])
            if tid not in self.threads:
                self.w32(self.teb+0x34,6);return 0x7fffffff if s=='GetThreadPriority' else 0
            t=self.threads[tid]
            if s=='GetThreadPriority':return u32(t.get('priority',0))
            value=a[1] if a[1]<0x80000000 else a[1]-(1<<32)
            if value not in (-15,-2,-1,0,1,2,15):self.w32(self.teb+0x34,87);return 0
            t['priority']=value
            for other in self.threads.values():other['credit']=0
            return 1
        if s in ('ResumeThread','GetExitCodeThread'):
            tid=self.thread_handles.get(a[0])
            if not tid:self.w32(self.teb+0x34,6);return 0xffffffff if s=='ResumeThread' else 0
            t=self.threads[tid]
            if s=='ResumeThread':
                if t['status']=='suspended':t['status']='ready';return 1
                return 0
            self.w32(a[1],t.get('exit_code',259));return 1
        if s=='IsProcessorFeaturePresent':
            # Conservative virtual CPU: do not advertise full SSE2 support.
            if a[0]==10:return 0
            raise GuestStop('unmodelled processor feature '+str(a[0]))
        if s.startswith(('GetModuleHandle','LoadLibrary')):
            if not a[0] and s.startswith('GetModuleHandle'):return self.base
            name=self.cstring(a[0],s.endswith('W'));h=self.base if name.replace('\\','/').rsplit('/',1)[-1].lower()==self.exe_name.lower() else self.module(name)
            if not h:self.w32(self.teb+0x34,126)
            return h
        if s=='GetProcAddress':
            dll=self.names.get(a[0]);sym='#'+str(a[1]) if a[1]<65536 else self.cstring(a[1])
            if not dll or (not self.api(dll,sym) and sym not in CRT_DATA):raise GuestStop('dynamic import not supported: '+str(dll)+'!'+sym)
            return self.import_address(dll,sym)
        if s=='FreeLibrary':raise GuestStop('module unload semantics not implemented')
        if s.startswith('GetModuleFileName'):
            if a[0] in (0,self.base):name=self.virtual_exe
            elif a[0] in self.names:name='C:\\Windows\\System32\\'+self.names[a[0]]
            else:self.w32(self.teb+0x34,6);return 0
            return self.write_string(a[1],a[2],name,s.endswith('W'))
        if s.startswith('GetCurrentDirectory'):
            name=self.virtual_root+('\\'+'\\'.join(self.cwd) if self.cwd else '')
            return self.write_string(a[1],a[0],name,s.endswith('W'),True)
        if s in ('_mkdir','_wmkdir'):
            if self.create_directory(self.cstring(a[0],s=='_wmkdir'),0):return 0
            error=self.r32(self.teb+0x34)
            self.w32(self.errno,{3:2,183:17,112:28}.get(error,13));return 0xffffffff
        if s in ('CreateDirectoryA','CreateDirectoryW'):return self.create_directory(self.cstring(a[0],s.endswith('W')),a[1])
        if s.startswith('SetCurrentDirectory'):
            try:path,parts=self.virtual_path(self.cstring(a[0],s.endswith('W')))
            except FileNotFoundError:self.w32(self.teb+0x34,3);return 0
            if not path.is_dir():self.w32(self.teb+0x34,3);return 0
            self.cwd=parts;return 1
        if s.startswith('GetEnvironmentVariable'):
            value=self.environment.get(self.cstring(a[0],s.endswith('W')).upper())
            if value is None:self.w32(self.teb+0x34,203);return 0
            return self.write_string(a[1],a[2],value,s.endswith('W'),True)
        if s.startswith('GetEnvironmentStrings'):return self.env_w if s.endswith('W') else self.env_a
        if s.startswith('FreeEnvironmentStrings'):return int(a[0] in (self.env_a,self.env_w))
        if s=='GetSystemTimeAsFileTime':self.w64(a[0],132223104000000000+self.tick*10000);return 0
        if s=='GetVersion':return 0x1db10106 # synthetic Windows 7 SP-era version
        if s in ('FindFirstFileA','FindFirstFileW'):return self.find_first(self.cstring(a[0],s.endswith('W')),a[1],s.endswith('W'))
        if s in ('FindNextFileA','FindNextFileW'):
            item=self.find_handles.get(a[0])
            if not item or item['wide']!=s.endswith('W'):self.w32(self.teb+0x34,6);return 0
            i=item['index']
            if i>=len(item['entries']):self.w32(self.teb+0x34,18);return 0
            self.find_data(item['entries'][i],a[1],item['wide']);item['index']+=1;return 1
        if s=='FindClose':
            if self.find_handles.pop(a[0],None) is None:self.w32(self.teb+0x34,6);return 0
            return 1
        if s.startswith('CreateFile'):
            return self.open_game_file(self.cstring(a[0],s.endswith('W')),*a[1:])
        if s in ('PathIsDirectoryA','PathIsDirectoryW'):
            name=self.cstring(a[0],s.endswith('W'))
            if re.match(r'^[A-Za-z]:',name) and name[0].lower()!='c':return 0
            try:path,_=self.virtual_path(name)
            except FileNotFoundError:return 0
            return 0x10 if path.is_dir() else 0
        if s.startswith('GetFileAttributes'):
            try:path,_=self.virtual_path(self.cstring(a[0],s.endswith('W')))
            except FileNotFoundError:self.w32(self.teb+0x34,2);return 0xffffffff
            return 0x10 if path.is_dir() else 0x80
        if s in ('CreateEventA','CreateEventW','CreateSemaphoreA','CreateSemaphoreW'):
            security,x,y,nameptr=a
            if security and (self.r32(security)!=12 or self.r32(security+4)):raise GuestStop('custom synchronization security descriptor')
            kind='event' if s.startswith('CreateEvent') else 'semaphore'
            name=self.cstring(nameptr,s.endswith('W'),261) if nameptr else None
            if name is not None and (not name or len(name)>260):
                self.w32(self.teb+0x34,123);return 0
            if name in self.named_mutexes:self.w32(self.teb+0x34,6);return 0
            obj=self.named_sync.get(name) if name is not None else None
            if obj and obj['kind']!=kind:self.w32(self.teb+0x34,6);return 0
            if len(self.sync_handles)>=2048:raise GuestStop('synchronization handle budget')
            existed=obj is not None
            if not existed:
                obj={'kind':kind,'name':name,'refs':0}
                if kind=='event':obj.update(manual=bool(x),signaled=bool(y))
                else:
                    if not 0<=x<=y<=0x7fffffff or y==0:self.w32(self.teb+0x34,87);return 0
                    obj.update(count=x,maximum=y)
                if name is not None:self.named_sync[name]=obj
            h=self.next_sync;self.next_sync+=1;self.sync_handles[h]=obj;obj['refs']+=1
            self.w32(self.teb+0x34,183 if existed else 0);return h
        if s in ('SetEvent','ResetEvent','ReleaseSemaphore'):
            obj=self.sync_handles.get(a[0])
            if not obj or obj['kind']!=('semaphore' if s=='ReleaseSemaphore' else 'event'):
                self.w32(self.teb+0x34,6);return 0
            if s=='ReleaseSemaphore':
                n=a[1]
                if not n or n>0x7fffffff or obj['count']+n>obj['maximum']:self.w32(self.teb+0x34,298);return 0
                if a[2]:self.w32(a[2],obj['count'])
                obj['count']+=n
            else:obj['signaled']=s=='SetEvent'
            return 1
        if s=='WaitForSingleObjectEx':
            if a[2]:raise GuestStop('alertable wait unavailable')
            return self.dispatch('WaitForSingleObject',a[:2])
        if s=='SignalObjectAndWait':
            if a[3]:raise GuestStop('alertable wait unavailable')
            obj=self.sync_handles.get(a[0])
            if obj:op='SetEvent' if obj['kind']=='event' else 'ReleaseSemaphore';argv=[a[0]] if op=='SetEvent' else [a[0],1,0]
            elif a[0] in self.mutex_handles:op='ReleaseMutex';argv=[a[0]]
            else:self.w32(self.teb+0x34,6);return 0xffffffff
            if not self.dispatch(op,argv):return 0xffffffff
            return self.dispatch('WaitForSingleObject',[a[1],a[2]])
        if s in ('CreateMutexA','CreateMutexW'):
            security,initial,nameptr=a
            if security:raise GuestStop('mutex security attributes not modelled')
            if len(self.mutex_handles)>=1024:raise GuestStop('mutex handle budget')
            name=self.cstring(nameptr,s.endswith('W'),261) if nameptr else None
            if name is not None and (not name or len(name)>260):
                self.w32(self.teb+0x34,123);return 0
            # Private process-local object namespace; never access host mutexes.
            if name in self.named_sync:self.w32(self.teb+0x34,6);return 0
            obj=self.named_mutexes.get(name) if name is not None else None
            existed=obj is not None
            if not existed:
                obj={'name':name,'refs':0,'depth':int(bool(initial)),'owner':self.thread_id if initial else 0}
                if name is not None:self.named_mutexes[name]=obj
            h=self.next_mutex;self.next_mutex+=1;self.mutex_handles[h]=obj;obj['refs']+=1
            self.w32(self.teb+0x34,183 if existed else 0);return h
        if s=='WaitForSingleObject' and a[0] in self.sync_handles:
            obj=self.sync_handles[a[0]]
            if obj['kind']=='event' and obj['signaled']:
                if not obj['manual']:obj['signaled']=False
                return 0
            if obj['kind']=='semaphore' and obj['count']:
                obj['count']-=1;return 0
            if not a[1]:return 258
            self.park(obj['kind'],obj,a[1]);return 0
        if s in ('ReleaseMutex','WaitForSingleObject'):
            obj=self.mutex_handles.get(a[0])
            if s=='WaitForSingleObject' and a[0] in self.thread_handles:
                tid=self.thread_handles[a[0]]
                if self.threads[tid]['status']=='done':return 0
                if not a[1]:return 258
                self.park('thread',tid,a[1]);return 0
            if obj is None:raise GuestStop('unsupported synchronization handle')
            if s=='WaitForSingleObject':
                if obj['depth'] and obj['owner']!=self.thread_id:
                    if not a[1]:return 258
                    self.park('mutex',obj,a[1]);return 0
                obj['depth']+=1;obj['owner']=self.thread_id
                return 0x80 if obj.pop('abandoned',False) else 0
            if not obj['depth'] or obj['owner']!=self.thread_id:self.w32(self.teb+0x34,288);return 0
            obj['depth']-=1
            if not obj['depth']:obj['owner']=0
            return 1
        if s=='CloseHandle':
            obj=self.sync_handles.pop(a[0],None)
            if obj is not None:
                obj['refs']-=1
                if not obj['refs'] and obj['name'] is not None:self.named_sync.pop(obj['name'],None)
                return 1
            if a[0] in self.thread_handles:del self.thread_handles[a[0]];return 1
            obj=self.mutex_handles.pop(a[0],None)
            if obj is not None:
                obj['refs']-=1
                if not obj['refs'] and obj['name'] is not None:del self.named_mutexes[obj['name']]
                return 1
            fp=self.files.pop(a[0],None)
            if fp is None:self.w32(self.teb+0x34,6);return 0
            fp.close();return 1
        if s in ('ReadFile','GetFileSize','GetFileSizeEx','SetFilePointer'):
            fp=self.files.get(a[0])
            if fp is None:self.w32(self.teb+0x34,6);return 0xffffffff if s in ('GetFileSize','SetFilePointer') else 0
            if s=='ReadFile':
                if a[4] or not a[3]:raise GuestStop('overlapped I/O unavailable')
                data=fp.read(self.bounded(a[2]));self.e.mem_write(a[1],data);self.w32(a[3],len(data));return 1
            if s in ('GetFileSize','GetFileSizeEx'):
                old=fp.tell();n=fp.seek(0,2);fp.seek(old)
                if s=='GetFileSizeEx':self.w64(a[1],n);return 1
                if a[1]:self.w32(a[1],n>>32)
                return u32(n)
            raw=(self.r32(a[2])<<32)|a[1] if a[2] else a[1]
            bits=64 if a[2] else 32;distance=raw-(1<<bits) if raw&(1<<(bits-1)) else raw
            if a[3] not in (0,1,2):return 0xffffffff
            try:n=fp.seek(distance,a[3])
            except (OSError,ValueError):self.w32(self.teb+0x34,131);return 0xffffffff
            if a[2]:self.w32(a[2],n>>32)
            return u32(n)
        if s.startswith('InitializeCriticalSection'):
            self.critical[a[0]]=0;self.critical_owners[a[0]]=0;self.e.mem_write(a[0],bytes(24))
            self.w32(a[0]+4,0xffffffff)
            return 1 if s.endswith('SpinCount') else 0
        if s in ('EnterCriticalSection','LeaveCriticalSection','DeleteCriticalSection'):
            if a[0] not in self.critical:raise GuestStop('invalid critical section')
            n=self.critical[a[0]]
            if s=='DeleteCriticalSection':
                if n:raise GuestStop('delete locked critical section')
                del self.critical[a[0]];del self.critical_owners[a[0]];return 0
            owner=self.critical_owners[a[0]]
            if s=='EnterCriticalSection' and n and owner!=self.thread_id:self.park('critical',a[0]);return 0
            if s=='LeaveCriticalSection' and (not n or owner!=self.thread_id):raise GuestStop('unbalanced critical section')
            n+=1 if s=='EnterCriticalSection' else -1;self.critical[a[0]]=n
            self.critical_owners[a[0]]=self.thread_id if n else 0;self.update_critical(a[0]);return 0
        if s.startswith('Interlocked'):
            old=self.r32(a[0])
            if s=='InterlockedIncrement':new=u32(old+1);self.w32(a[0],new);return new
            if s=='InterlockedDecrement':new=u32(old-1);self.w32(a[0],new);return new
            if s=='InterlockedExchange':self.w32(a[0],a[1]);return old
            if s=='InterlockedCompareExchange':
                if old==a[2]:self.w32(a[0],a[1])
                return old
        if s=='EncodePointer':
            v=u32(a[0]^self.pointer_cookie);return u32((v>>13)|(v<<19))
        if s=='DecodePointer':
            v=u32((a[0]<<13)|(a[0]>>19));return u32(v^self.pointer_cookie)
        if s=='SetUnhandledExceptionFilter':
            old=self.exception_filter;self.exception_filter=a[0];return old
        if s=='HeapSetInformation':
            if a[0] in (0,self.heap_handle) and a[1:]==[1,0,0]:return 1
            raise GuestStop('unsupported heap information class')
        if s=='__wgetmainargs':
            if a[3] not in (0,1):raise GuestStop('CRT wildcard mode')
            self.w32(a[0],1);self.w32(a[1],self.argv_w);self.w32(a[2],self.envp_w);return 0
        if s=='__set_app_type':self.crt_app_type=a[0];return 0
        if s=='_configthreadlocale':
            old=self.crt_mode
            if a[0] not in (0,1,2):raise GuestStop('unsupported CRT locale mode')
            if a[0]:self.crt_mode=a[0]
            return old
        if s=='_controlfp_s':
            output,new,mask=a
            if mask&~0x30000:raise GuestStop('floating point control mask not implemented')
            cw=self.e.reg_read(self.reg('FPCW')) or 0x37f
            pc={0x300:0,0x200:0x10000,0:0x20000}.get(cw&0x300)
            if pc is None:raise GuestStop('reserved x87 precision mode')
            v=(pc&~mask)|(new&mask)
            if v not in (0,0x10000,0x20000):raise GuestStop('invalid x87 precision mode')
            cw=(cw&~0x300)|{0:0x300,0x10000:0x200,0x20000:0}[v]
            self.e.reg_write(self.reg('FPCW'),cw)
            if output:self.w32(output,v|0x8001f)
            return 0
        if s in ('_onexit','atexit'):
            target=a[0]
            if not target or not self.executable_target(target) or len(self.exit_callbacks)>=4096:return 0 if s=='_onexit' else 0xffffffff
            self.exit_callbacks.append(target);return target if s=='_onexit' else 0
        if s=='_exit':self.exit_code=a[0];self.stop={'reason':'crt_immediate_exit'};return 0
        if s=='_c_exit':return 0
        if s=='__setusermatherr':self.math_error_callback=a[0];return 0
        if s=='___lc_handle_func':return self.locale_handles
        if s=='___lc_codepage_func':return 932 if self.locale_categories[2]!='C' else 0
        if s=='___lc_collate_cp_func':return 932 if self.locale_categories[1]!='C' else 0
        if s=='__pctype_func':return self.ctype
        if s=='___mb_cur_max_func':return 2 if self.locale_categories[2]!='C' else 1
        if s=='_create_locale':
            cat,nameptr=a
            if cat>5 or not nameptr:return 0
            name=self.cstring(nameptr).lower()
            if name in ('c','posix'):cp=0
            elif name in ('.932','japanese','japanese_japan.932','ja-jp'):cp=932
            else:return 0
            # MSVCR100 exposes the locale pair and its multibyte table to
            # inline CRT routines. Keep the unmodelled locinfo separately guarded.
            cp=cp if cat in (0,2) else 0
            ptr=self.alloc(8,4,'locale');locinfo=self.alloc(4,1,'locale')
            mbc=self.alloc(28+257+256,4,'locale')
            masks=bytearray(257);casemap=bytearray(256)
            for c in range(256):
                flags=0
                if cp==932:
                    if 0x81<=c<=0x9f or 0xe0<=c<=0xfc:flags|=4
                    if 0x40<=c<=0xfc and c!=0x7f:flags|=8
                    if 0xa6<=c<=0xdd:flags|=1
                    if 0xa1<=c<=0xa5:flags|=2
                if 65<=c<=90:flags|=0x10;casemap[c]=c+32
                if 97<=c<=122:flags|=0x20;casemap[c]=c-32
                masks[c+1]=flags
            self.e.mem_write(mbc,struct.pack('<4I6H',1,cp or 20127,int(cp==932),0x411 if cp==932 else 0,*([0]*6))+masks+casemap)
            self.e.mem_write(ptr,struct.pack('<2I',locinfo,mbc))
            self.locale_objects[ptr]={'ctype_cp':cp,'category':cat,'locinfo':locinfo,'mbcinfo':mbc}
            return ptr
        if s=='_free_locale':
            if a[0] not in self.locale_objects:raise GuestStop('invalid explicit locale object')
            obj=self.locale_objects.pop(a[0]);self.free(obj['locinfo'],'locale');self.free(obj['mbcinfo'],'locale');self.free(a[0],'locale');return 0
        if s=='___mb_cur_max_l_func':
            if a[0]:
                obj=self.locale_objects.get(a[0])
                if obj is None:raise GuestStop('invalid explicit locale object')
                return 2 if obj['ctype_cp']==932 else 1
            return 2 if self.locale_categories[2]!='C' else 1
        if s in ('mbstowcs','wcstombs'):
            dest,source,count=a
            if not source:raise GuestStop('null conversion source')
            if dest and not count:return 0
            limit=count if dest else MAX_IO
            if limit>MAX_IO:raise GuestStop('conversion output quota')
            codec='cp932' if self.locale_categories[2]!='C' else 'ascii'
            out=bytearray();n=0;offset=0
            decoder=__import__('codecs').getincrementaldecoder(codec)('strict') if s=='mbstowcs' else None
            try:
                while n<limit:
                    if offset>=MAX_IO:raise GuestStop('conversion input quota')
                    unit=bytes(self.e.mem_read(source+offset,1 if decoder else 2));offset+=len(unit)
                    if decoder:
                        if unit==b'\0':
                            decoder.decode(b'',final=True)
                            if dest:self.e.mem_write(dest,bytes(out)+b'\0\0')
                            return n
                        val=decoder.decode(unit,final=False)
                        if not val:continue
                        data=val.encode('utf-16le');size=len(data)//2
                    else:
                        if unit==b'\0\0':
                            if dest:self.e.mem_write(dest,bytes(out)+b'\0')
                            return n
                        data=unit.decode('utf-16le').encode(codec);size=len(data)
                    if n+size>limit:break
                    out.extend(data);n+=size
            except UnicodeError:self.w32(self.errno,42);return 0xffffffff
            if not dest:raise GuestStop('conversion query quota')
            if out:self.e.mem_write(dest,bytes(out))
            return n
        if s=='wcstombs_s':
            result,dest,capacity,source,count=a
            if not source or (not dest and capacity) or (dest and not capacity) or capacity>MAX_IO:raise GuestStop('wcstombs_s invalid parameters')
            if result:self.w32(result,0)
            value=self.cstring(source,True);codec='cp932' if self.locale_categories[2]!='C' else 'ascii'
            try:parts=[c.encode(codec) for c in value]
            except UnicodeEncodeError:raise GuestStop('unrepresentable character in wcstombs_s')
            if not dest:
                if result:self.w32(result,sum(map(len,parts))+1)
                return 0
            limit=capacity-1 if count==0xffffffff else count
            buf=bytearray();used=0
            for b in parts:
                if len(buf)+len(b)>limit:break
                buf.extend(b);used+=1
            if len(buf)+1>capacity:raise GuestStop('wcstombs_s short destination')
            self.e.mem_write(dest,bytes(buf)+b'\0')
            if result:self.w32(result,len(buf)+1)
            return 80 if count==0xffffffff and used<len(parts) else 0
        if s=='mbstowcs_s':
            result,dest,capacity,source,count=a
            if not source or (not dest and capacity) or (dest and not capacity) or capacity>MAX_IO//2:
                raise GuestStop('mbstowcs_s invalid parameters')
            if result:self.w32(result,0)
            raw=bytearray()
            for i in range(4096):
                b=self.e.mem_read(source+i,1)[0]
                if not b:break
                raw.append(b)
            else:raise GuestStop('mbstowcs_s scan budget')
            codec='cp932' if self.locale_categories[2]!='C' else 'ascii'
            try:decoded=bytes(raw).decode(codec)
            except UnicodeDecodeError:raise GuestStop('invalid multibyte sequence')
            if not dest:
                if result:self.w32(result,len(decoded)+1)
                return 0
            limit=capacity-1 if count==0xffffffff else count
            n=min(len(decoded),limit)
            if n+1>capacity:raise GuestStop('mbstowcs_s short destination')
            data=decoded[:n].encode('utf-16le')+b'\0\0'
            self.e.mem_write(dest,data)
            if result:self.w32(result,n+1)
            return 80 if count==0xffffffff and n<len(decoded) else 0
        if s in ('wcscpy_s','strcpy_s'):
            dest,capacity,source=a;unit=2 if s=='wcscpy_s' else 1
            if not dest or not source or not 0<capacity<=MAX_IO//unit:
                raise GuestStop('secure string invalid-parameter handler not modelled')
            buf=bytearray()
            for i in range(min(capacity,4096)):
                part=bytes(self.e.mem_read(source+i*unit,unit));buf+=part
                if part==bytes(unit):break
            else:raise GuestStop('secure string capacity or scan budget exceeded')
            if dest<source+len(buf) and source<dest+len(buf):
                raise GuestStop('overlapping secure string buffers')
            self.e.mem_write(dest,bytes(buf));return 0
        if s in ('_ui64toa_s','_i64toa_s','_ultoa_s','_ltoa_s','_itoa_s'):
            bits=64 if '64' in s else 32
            if bits==64:v=a[0]|(a[1]<<32);dest,cap,radix=a[2:]
            else:v,dest,cap,radix=a
            if not dest or not cap or cap>MAX_IO or not 2<=radix<=36:raise GuestStop('integer format invalid parameter')
            neg=s in ('_i64toa_s','_ltoa_s','_itoa_s') and radix==10 and bool(v&(1<<(bits-1)))
            if neg:v=(1<<bits)-v
            digits='0123456789abcdefghijklmnopqrstuvwxyz';chars=[]
            while v:
                v,rem=divmod(v,radix);chars.append(digits[rem])
            out=(('-' if neg else '')+(''.join(reversed(chars)) or '0')).encode('ascii')+b'\0'
            if len(out)>cap:raise GuestStop('integer format destination too small')
            self.e.mem_write(dest,out);return 0
        if s=='_Gettnames':
            # PE32 CRT 2010 time data: 43 narrow pointers, LCID/calendar/refcount,
            # 43 wide pointers, owned string storage. Not a host CRT pointer.
            jp=self.locale_categories[5]!='C'
            days=[c+'曜日' for c in '日月火水木金土'] if jp else 'Sunday Monday Tuesday Wednesday Thursday Friday Saturday'.split()
            months=[str(i)+'月' for i in range(1,13)] if jp else 'January February March April May June July August September October November December'.split()
            vals=(list('日月火水木金土') if jp else [v[:3] for v in days])+days+(months if jp else [v[:3] for v in months])+months
            vals+=['午前','午後','yyyy/MM/dd',"yyyy'年'M'月'd'日'",'H:mm:ss'] if jp else ['AM','PM','MM/dd/yy','dddd, MMMM dd, yyyy','HH:mm:ss']
            assert len(vals)==43
            narrow=[v.encode('cp932' if jp else 'ascii')+b'\0' for v in vals]
            wide=[v.encode('utf-16le')+b'\0\0' for v in vals]
            head=(43+3+43)*4;size=up(head+sum(map(len,narrow)),2)+sum(map(len,wide))
            ptr=self.alloc(size,4,'heap')
            if not ptr:return 0
            pos=ptr+head;np=[];wp=[]
            for b in narrow:
                np.append(pos);self.e.mem_write(pos,b);pos+=len(b)
            pos=up(pos,2)
            for b in wide:
                wp.append(pos);self.e.mem_write(pos,b);pos+=len(b)
            self.e.mem_write(ptr,struct.pack('<89I',*np,0x411 if jp else 0,1,1,*wp))
            return ptr
        if s in ('_Getdays','_Getmonths'):
            jp=self.locale_categories[5]!='C'
            if s=='_Getdays':
                full=[c+'曜日' for c in '日月火水木金土'] if jp else 'Sunday Monday Tuesday Wednesday Thursday Friday Saturday'.split()
                short=list('日月火水木金土') if jp else [v[:3] for v in full]
            else:
                full=[str(i)+'月' for i in range(1,13)] if jp else 'January February March April May June July August September October November December'.split()
                short=full if jp else [v[:3] for v in full]
            data=(''.join(':'+a+':'+b for a,b in zip(short,full))).encode('cp932' if jp else 'ascii')+b'\0'
            ptr=self.alloc(len(data),4,'heap')
            if ptr:self.e.mem_write(ptr,data)
            return ptr
        if s=='localeconv':return self.update_lconv()
        if s=='setlocale':
            # Guest-owned locale categories; never modify the host process locale.
            cat,ptr=a
            if cat>5:return 0
            cats=self.locale_categories
            if ptr:
                name=self.cstring(ptr).lower()
                if name in ('c',''):value='C'
                elif name in ('japanese','japanese_japan','japanese_japan.932','ja-jp','ja_jp.932','.932'):value='Japanese_Japan.932'
                else:return 0
                for i in (range(1,6) if cat==0 else (cat,)):cats[i]=value
                self.e.mem_write(self.locale_handles,struct.pack('<6I',0,*[0x411 if v!='C' else 0 for v in cats[1:]]))
                # Ctype table: ASCII flags, DBCS lead-byte bit, single-byte kana alphabetic.
                masks=[ctype_mask(c) for c in range(256)]
                if cats[2]!='C':
                    for c in range(256):
                        if 0x81<=c<=0x9f or 0xe0<=c<=0xfc:masks[c]=0x8000
                        elif 0xa6<=c<=0xdd:masks[c]=0x100
                        elif 0xa1<=c<=0xa5:masks[c]=0x10
                self.e.mem_write(self.ctype-2,struct.pack('<257H',0,*masks))
            if cat:result=cats[cat]
            elif len(set(cats[1:]))==1:result=cats[1]
            else:result=';'.join(k+'='+v for k,v in zip(('LC_COLLATE','LC_CTYPE','LC_MONETARY','LC_NUMERIC','LC_TIME'),cats[1:]))
            if result=='C':return self.locale_c
            self.e.mem_write(self.locale_names,result.encode('ascii')+b'\0');return self.locale_names
        if s=='__iob_func':return self.iob
        if s=='_fileno':
            if a[0] in self.streams:return self.streams[a[0]]['fd']
            if a[0] in (self.iob,self.iob+32,self.iob+64):return (a[0]-self.iob)//32
            raise GuestStop('unmodelled CRT FILE handle')
        if s=='_errno':return self.errno
        if s=='wcslen':return len(self.cstring(a[0],True).encode('utf-16le'))//2
        if s=='memcmp':
            n=self.bounded(a[2]);x=bytes(self.e.mem_read(a[0],n));y=bytes(self.e.mem_read(a[1],n));return (x>y)-(x<y)
        if s=='memchr':
            n=self.bounded(a[2]);ix=bytes(self.e.mem_read(a[0],n)).find(bytes([a[1]&255]));return a[0]+ix if ix>=0 else 0
        if s in ('realloc','_realloc_crt'):
            if not a[0]:return self.alloc(max(1,a[1]),4,'heap')
            old=self.allocs.get(a[0])
            if not old or old[2]!='heap':raise GuestStop('invalid realloc')
            if not a[1]:self.free(a[0],'heap');return 0
            new=self.alloc(a[1],4,'heap');self.e.mem_write(new,bytes(self.e.mem_read(a[0],min(old[1],a[1]))));self.free(a[0],'heap');return new
        if s=='GetProcessHeap':return self.heap_handle
        if s=='HeapAlloc':
            if a[0]!=self.heap_handle or a[1]&~8:raise GuestStop('unsupported heap flags/handle')
            return self.alloc(max(1,a[2]),4,'heap')
        if s=='HeapFree':return int(a[0]==self.heap_handle and a[1]==0 and a[2]!=0 and self.free(a[2],'heap'))
        if s=='HeapSize':
            item=self.allocs.get(a[2]);return item[1] if a[0]==self.heap_handle and a[1]==0 and item and item[2]=='heap' else 0xffffffff
        if s=='VirtualAlloc':
            if a[0]!=0 or a[2] not in (0x1000,0x3000):raise GuestStop('unsupported VirtualAlloc address/flags')
            return self.alloc(a[1],a[3],'virtual')
        if s=='VirtualFree':return int(a[1]==0 and a[2]==0x8000 and self.free(a[0],'virtual'))
        if s=='timeGetTime':return u32(self.tick)
        if s=='timeGetDevCaps':
            if not a[0] or a[1]<8:return 97
            self.e.mem_write(a[0],struct.pack('<2I',1,1000));return 0
        if s in ('timeBeginPeriod','timeEndPeriod'):
            n=a[0]
            if not 1<=n<=1000:return 97
            if s=='timeBeginPeriod':self.timer_periods[n]+=1;return 0
            if not self.timer_periods[n]:return 97
            self.timer_periods[n]-=1;return 0
        if s in ('GetTickCount','Sleep','SleepEx'):
            if s in ('Sleep','SleepEx'):
                # No guest APC queue exists; APC APIs remain unsupported.
                # With no APCs, both modes complete only after the requested sleep.
                if a[0]==0xffffffff and len(self.threads)<=1:raise GuestStop('infinite single-thread sleep')
                if len(self.threads)>1:self.park('sleep',timeout=a[0]);return 0
                self.tick+=min(a[0],10000);return 0
            return self.tick
        if s=='QueryPerformanceCounter':self.w64(a[0],self.tick*1000);return 1
        if s=='QueryPerformanceFrequency':self.w64(a[0],1000000);return 1
        if s=='GetCommandLineA':return self.command_a
        if s=='GetCommandLineW':return self.command_w
        if s.startswith('GetStartupInfo'):self.e.mem_write(a[0],struct.pack('<I',68)+bytes(64));return 0
        if s=='GetSystemInfo':
            self.e.mem_write(a[0],struct.pack('<HHIIIIIIIHH',0,0,PAGE,0x10000,0x7ffeffff,1,1,586,65536,6,0));return 0
        if s=='GetStdHandle':return 0
        if s in ('GetACP','GetOEMCP'):return 1252 if s=='GetACP' else 437
        if s=='TlsAlloc':
            for i in range(64):
                if i not in self.tls_used:self.tls_used.add(i);return i
            return 0xffffffff
        if s=='TlsFree':
            if a[0] not in self.tls_used:return 0
            self.tls_used.remove(a[0]);self.tls_values.pop(a[0],None);self.w32(self.teb+0xe10+4*a[0],0)
            for tid,t in self.threads.items():
                if tid!=self.thread_id:self.w32(t['teb']+0xe10+4*a[0],0)
            return 1
        if s=='TlsGetValue':
            if a[0] not in self.tls_used:self.w32(self.teb+0x34,87);return 0
            self.w32(self.teb+0x34,0);return self.r32(self.teb+0xe10+4*a[0])
        if s=='TlsSetValue':
            if a[0] not in self.tls_used:return 0
            self.w32(self.teb+0xe10+4*a[0],a[1]);return 1
        if s in ('strncpy','wcsncpy'):
            dest,src,n=a;unit=2 if s=='wcsncpy' else 1
            self.bounded(n*unit)
            if not n:return dest
            if not dest or not src:raise GuestStop('null bounded string pointer')
            if dest<src+n*unit and src<dest+n*unit:raise GuestStop('overlapping bounded string copy')
            data=bytearray()
            for i in range(n):
                b=bytes(self.e.mem_read(src+i*unit,unit));data.extend(b)
                if b==bytes(unit):break
            data.extend(bytes(n*unit-len(data)));self.e.mem_write(dest,data);return dest
        if s in ('memcpy_s','memmove_s'):
            dest,cap,src,n=a
            if n==0:return 0
            self.bounded(cap);self.bounded(n)
            if not dest or not src or n>cap:raise GuestStop('secure copy invalid parameter handler unavailable')
            if s=='memcpy_s' and dest<src+n and src<dest+n:raise GuestStop('secure memcpy overlap')
            data=bytes(self.e.mem_read(src,n));self.e.mem_write(dest,data);return 0
        if s in ('memcpy','memmove'):
            n=self.bounded(a[2])
            if not n:return a[0]
            try:self.e.mem_write(a[0],bytes(self.e.mem_read(a[1],n)))
            except Exception as exc:raise GuestStop(f'{s} dest={a[0]:#x} src={a[1]:#x} len={n}: {exc}') from exc
            return a[0]
        if s=='memset':
            n=self.bounded(a[2])
            if n:self.e.mem_write(a[0],bytes([a[1]&255])*n)
            return a[0]
        if s=='strlen':return len(self.cstring(a[0]))
        if s=='strcmp':
            x=self.cstring(a[0]);y=self.cstring(a[1]);return (x>y)-(x<y)
        if s in ('malloc','_malloc_crt'):return self.alloc(max(1,a[0]),4,'heap')
        if s in ('calloc','_calloc_crt'):return self.alloc(max(1,a[0]*a[1]),4,'heap')
        if s=='free':
            if not self.free(a[0],'heap'):raise GuestStop('invalid free')
            return 0
        raise GuestStop('unimplemented API')
    def invoke(self,addr,args=()):
        self.stop=None;esp=self.stack_top-4*(len(args)+1)
        self.w32(esp,self.sentinel)
        for i,a in enumerate(args):self.w32(esp+4+4*i,a)
        self.e.reg_write(self.reg('ESP'),esp);self.e.reg_write(self.reg('EIP'),addr)
        try:self.e.emu_start(addr,self.sentinel,timeout=self.timeout_ms*1000,count=self.budget)
        except Exception as e:
            if not self.stop:self.stop={'reason':'cpu_exception','detail':str(e)[:160]}
        if not self.stop:
            ip=self.e.reg_read(self.reg('EIP'))
            self.stop={'reason':'entry_returned' if ip==self.sentinel else 'execution_budget','ip':hex(ip)}
        return self.stop
    def run(self):
        phases=[]
        if self.pe.tls:
            for t in self.pe.tls['callbacks']:
                self.phase='tls';result=self.invoke(t,(self.base,1,0));phases.append({'phase':'tls','callback':hex(t),**result})
                if result['reason']!='entry_returned':return self.result(phases)
        self.phase='entry';phases.append({'phase':'entry',**self.invoke(self.base+self.pe.entry)})
        return self.result(phases)
    def thread_diagnostics(self):
        rows=[]
        for tid,t in self.threads.items():
            current=tid==self.thread_id
            ctx=t.get('ctx')
            ip=self.e.reg_read(self.reg('EIP')) if current else getattr(ctx,'eip',None)
            row={'tid':tid,'status':t['status'],'priority':t.get('priority',0),'ip':hex(ip) if ip is not None else None,
                 'api_calls':sum(self.thread_calls[tid].values()),'top_apis':dict(self.thread_calls[tid].most_common(5)),
                 'last_api':self.thread_last_api.get(tid)}
            if 'wait' in t:
                kind,obj,deadline=t['wait'];row['wait_kind']=kind
                row['wait_remaining_ticks']=None if deadline is None else max(0,deadline-self.tick)
                if kind=='thread':row['waiting_for_tid']=obj
                if kind=='mutex':row['mutex_owner']=obj['owner']
            if 'exit_code' in t:row['exit_code']=t['exit_code']
            rows.append(row)
        return rows
    def result(self,phases):
        return {'phases':phases,'exit_code':self.exit_code,'called_imports':dict(self.calls.most_common(100)),
            'com_initialized_threads':len(self.com_apartments),'com_activation_requests':[{'clsid':c,'iid':i,'context':ctx,'count':n} for (c,i,ctx),n in self.com_activation_requests.items()],'d3dx_pumps':len(self.pumps),'d3dx_jobs_completed':self.pump_completed,'threads_created':len(self.threads)-1,'thread_switches':self.thread_switches,'current_thread':self.thread_id,'missing_files':self.missing_files,'peak_mapped_heap_bytes':self.peak_live_bytes,'live_mapped_heap_bytes':self.live_bytes,'exit_callbacks_executed':self.exit_callback_count,'guest_ip':hex(self.e.reg_read(self.reg('EIP'))),'guest_esp':hex(self.e.reg_read(self.reg('ESP'))),
            'thread_diagnostics':self.thread_diagnostics(),'virtual_ticks':self.tick,'overlay_entries':len(self.overlay),'overlay_bytes':sum(len(n.data) for n in self.overlay.values() if n.data is not None),'scope':'restricted Win32 startup probe, synthetic environment, no graphics/audio; host reads restricted to game root, guest writes only private overlay'}

def build_fixture():
    # Entirely original minimal PE32; entry pushes 7 and calls ExitProcess.
    raw=bytearray(0x800);raw[:2]=b'MZ';struct.pack_into('<I',raw,0x3c,0x80)
    raw[0x80:0x84]=b'PE\0\0';struct.pack_into('<HHIIIHH',raw,0x84,0x14c,2,0,0,0,224,0x102)
    o=0x98;struct.pack_into('<H',raw,o,0x10b)
    for off,val in ((16,0x1000),(20,0x1000),(24,0x2000),(28,0x400000),(32,0x1000),(36,0x200),(56,0x3000),(60,0x200),(92,16)):
        struct.pack_into('<I',raw,o+off,val)
    struct.pack_into('<II',raw,o+104,0x2000,40)
    for i,(name,va,ptr,fl) in enumerate(((b'.text',0x1000,0x200,0x60000020),(b'.idata',0x2000,0x400,0xc0000040))):
        off=o+224+40*i;raw[off:off+len(name)]=name;struct.pack_into('<IIII',raw,off+8,0x200,va,0x200,ptr);struct.pack_into('<I',raw,off+36,fl)
    raw[0x200:0x209]=bytes.fromhex('6a07ff1548204000c3')
    struct.pack_into('<IIIII',raw,0x400,0x2040,0,0,0x2060,0x2048)
    struct.pack_into('<II',raw,0x440,0x2070,0);struct.pack_into('<II',raw,0x448,0x2070,0)
    raw[0x460:0x46d]=b'kernel32.dll\0';raw[0x470:0x47e]=b'\0\0ExitProcess\0'
    return bytes(raw)
def build_thread_fixture():
    # Entirely original PE: worker writes its TEB thread id; parent joins it.
    raw=bytearray(build_fixture())
    raw[0x200:0x400]=bytes(0x200);raw[0x400:0x600]=bytes(0x200)
    # CreateThread(NULL,0,worker,NULL,0,NULL), wait(handle,INFINITE), exit(marker).
    code=bytes.fromhex('6a006a006a0068801040006a006a00ff15602040006aff50ff1564204000ff35c0214000ff1568204000cc')
    raw[0x200:0x200+len(code)]=code
    # Worker: mov eax,fs:[24h]; mov [marker],eax; xor eax,eax; ret 4.
    worker=bytes.fromhex('64a124000000a3c021400031c0c20400')
    raw[0x280:0x280+len(worker)]=worker
    struct.pack_into('<IIIII',raw,0x400,0x2040,0,0,0x2080,0x2060)
    names=(b'CreateThread',b'WaitForSingleObject',b'ExitProcess')
    for i,offset in enumerate((0xa0,0xc0,0xe0)):
        for table in (0x440,0x460):struct.pack_into('<I',raw,table+4*i,0x2000+offset)
        name=names[i]+b'\0';raw[0x400+offset+2:0x400+offset+2+len(name)]=name
    raw[0x480:0x48d]=b'kernel32.dll\0'
    return bytes(raw)
def build_crt_fixture():
    # Original synthetic PE: register two callbacks, then exit(9).
    raw=bytearray(build_fixture())
    raw[0x200:0x240]=bytes(64)
    code=bytes.fromhex('6840104000ff155020400083c4046860104000ff155020400083c4046a09ff1554204000cc')
    raw[0x200:0x200+len(code)]=code
    # callback 1: marker = marker * 10 + 1; callback 2 adds 2 instead.
    for off,digit in ((0x240,1),(0x250,2)):
        code=bytes.fromhex('a1c02040006bc00a83c0')+bytes([digit])+bytes.fromhex('a3c0204000c3')
        # 17 bytes; place second callback at 0x1060, not overlapping.
        if digit==2:off=0x260
        raw[off:off+len(code)]=code
    raw[0x440:0x458]=bytes(24)
    struct.pack_into('<III',raw,0x440,0x2070,0x2080,0)
    # IAT starts at 0x2050 to avoid overlap with ILT; patch call operands.
    struct.pack_into('<I',raw,0x410,0x2050)
    struct.pack_into('<III',raw,0x450,0x2070,0x2080,0)
    raw[0x460:0x490]=bytes(48)
    raw[0x460:0x46d]=b'msvcr100.dll\0'
    raw[0x470:0x47a]=b'\0\0_onexit\0'
    raw[0x480:0x487]=b'\0\0exit\0'
    return bytes(raw)
def api_selftest():
    # Test API semantics against a private in-memory backend, not a CPU emulator.
    class Memory:
        def __init__(self):self.maps={}
        def mem_map(self,a,n,p):
            if a in self.maps:raise RuntimeError('map collision')
            self.maps[a]=bytearray(n)
        def mem_unmap(self,a,n):assert len(self.maps.pop(a))==n
        def region(self,a,n):
            for base,b in self.maps.items():
                if base<=a<=a+n<=base+len(b):return b,a-base
            raise RuntimeError('unmapped')
        def mem_write(self,a,b):
            m,i=self.region(a,len(b));m[i:i+len(b)]=b
        def mem_read(self,a,n):
            m,i=self.region(a,n);return m[i:i+n]
    from types import SimpleNamespace
    r=Runtime.__new__(Runtime);r.e=Memory();r.uc=SimpleNamespace(UC_PROT_READ=1,UC_PROT_WRITE=2,UC_PROT_EXEC=4,UC_PROT_ALL=7)
    r.e.mem_map(0x10000,0x10000,3);r.teb=0x10000;r.tls_array=0x12000;r.base=0x400000;r.heap_handle=0x2002
    r.cursor=0x20000;r.arena_end=0x400000;r.allocs={};r.free_ranges=[];r.live_bytes=0;r.peak_live_bytes=0;r.tick=0;r.stop=None;r.exit_code=None;r.tls_used=set();r.tls_values={}
    r.modules={};r.names={};r.symbols={};r.stubs={};r.pointer_cookie=0x5a123456;r.exception_filter=0;r.init_files(None,'fixture.exe');r.thunk=0x11000;r.sentinel=0x11ff0;r.continuation=r.sentinel-16;r.data_symbols={};r.command_a=0x13000;r.command_w=0x14000
    r.e.mem_write(0x13000,b'kernel32.dll\0');r.e.mem_write(0x13100,b'ExitProcess\0')
    assert r.dispatch('GetProcessHeap',[])==r.heap_handle
    assert r.dispatch('IsProcessorFeaturePresent',[10])==0
    a=r.dispatch('HeapAlloc',[r.heap_handle,8,64]);assert a and r.dispatch('HeapSize',[r.heap_handle,0,a])==64
    r.dispatch('memset',[a,0x5a,64]);assert r.e.mem_read(a,64)==b'Z'*64
    b=r.dispatch('malloc',[64]);r.dispatch('memcpy',[b,a,64]);assert r.e.mem_read(b,64)==b'Z'*64
    assert r.dispatch('HeapFree',[r.heap_handle,0,a])==1;r.dispatch('free',[b])
    v=r.dispatch('VirtualAlloc',[0,0x1000,0x3000,4]);assert r.dispatch('VirtualFree',[v,0,0x8000])==1
    r.dispatch('SetLastError',[123]);assert r.dispatch('GetLastError',[])==123
    i=r.dispatch('TlsAlloc',[]);assert i==0 and r.dispatch('TlsSetValue',[i,0x1234])==1 and r.dispatch('TlsGetValue',[i])==0x1234
    assert r.dispatch('TlsFree',[i])==1 and r.dispatch('TlsGetValue',[i])==0
    h=r.dispatch('GetModuleHandleA',[0x13000]);assert h and r.dispatch('GetProcAddress',[h,0x13100])==r.thunk
    assert r.dispatch('GetModuleHandleA',[0])==0x400000
    r.dispatch('QueryPerformanceFrequency',[0x15000]);assert struct.unpack('<Q',r.e.mem_read(0x15000,8))[0]==1000000
    r.dispatch('GetSystemInfo',[0x15010]);assert struct.unpack('<I',r.e.mem_read(0x15014,4))[0]==PAGE
    try:r.dispatch('VirtualAlloc',[0x1234,4096,0x3000,4])
    except GuestStop:pass
    else:raise AssertionError('unsupported allocation accepted')
    try:r.dispatch('GetProcAddress',[h,42])
    except GuestStop:pass
    else:raise AssertionError('unknown dynamic import accepted')
    assert r.dispatch('ExitProcess',[7])==0 and r.exit_code==7
    with tempfile.TemporaryDirectory() as d:
        P(d,'Track.dat').write_bytes(b'0123456789');r.init_files(d,'fixture.exe')
        r.e.mem_write(0x16000,b'track.dat\0')
        h=r.dispatch('CreateFileA',[0x16000,0x80000000,1,0,3,0,0]);assert h!=0xffffffff
        assert r.dispatch('GetFileSize',[h,0])==10
        assert r.dispatch('SetFilePointer',[h,3,0,0])==3
        assert r.dispatch('ReadFile',[h,0x16100,4,0x16200,0])==1 and r.e.mem_read(0x16100,4)==b'3456' and r.r32(0x16200)==4
        assert r.dispatch('CloseHandle',[h])==1
        try:r.virtual_path('..\\outside')
        except GuestStop:pass
        else:raise AssertionError('path escape accepted')
        r.dispatch('InitializeCriticalSection',[0x17000]);r.dispatch('EnterCriticalSection',[0x17000]);r.dispatch('LeaveCriticalSection',[0x17000]);r.dispatch('DeleteCriticalSection',[0x17000])
        assert r.dispatch('InterlockedIncrement',[0x17020])==1 and r.dispatch('InterlockedCompareExchange',[0x17020,7,1])==1 and r.r32(0x17020)==7
        r.close_files()
    for ptr in (0,1,0x400000,0xffffffff):assert r.dispatch('DecodePointer',[r.dispatch('EncodePointer',[ptr])])==ptr
    r.iob=0x18000;assert r.dispatch('__iob_func',[])==r.iob
    assert [r.dispatch('_fileno',[r.iob+32*i]) for i in range(3)]==[0,1,2]
    r.locale_c=0x18100;r.locale_names=0x18a00;r.lconv=0x18c00;r.locale_categories=['C']*6;r.locale_objects={};r.locale_handles=0x18110;r.ctype=0x18202;r.e.mem_write(r.locale_c,b'C\0')
    assert r.dispatch('setlocale',[0,0])==r.locale_c and r.dispatch('setlocale',[0,r.locale_c])==r.locale_c
    assert r.dispatch('setlocale',[6,0])==0
    r.locale_handles=0x18110;r.ctype=0x18202
    assert r.dispatch('___lc_handle_func',[])==r.locale_handles
    assert r.dispatch('___lc_codepage_func',[])==0 and r.dispatch('___lc_collate_cp_func',[])==0
    assert r.dispatch('__pctype_func',[])==r.ctype and r.dispatch('___mb_cur_max_func',[])==1
    assert ctype_mask(ord('A'))==0x181 and ctype_mask(ord('g'))==0x102
    assert ctype_mask(ord('9'))==0x84 and ctype_mask(32)==0x48
    assert ctype_mask(0)==0x20 and ctype_mask(255)==0
    r.e.mem_write(0x18300,b'A\0B\0\0\0')
    assert r.dispatch('wcscpy_s',[0x18340,3,0x18300])==0 and r.e.mem_read(0x18340,6)==b'A\0B\0\0\0'
    try:r.dispatch('wcscpy_s',[0x18340,2,0x18300])
    except GuestStop:pass
    else:raise AssertionError('short wide destination accepted')
    r.e.mem_write(0x18380,b'ok\0');assert r.dispatch('strcpy_s',[0x18390,3,0x18380])==0 and r.e.mem_read(0x18390,3)==b'ok\0'
    r.e.mem_write(0x18400,b'abc\0')
    assert r.dispatch('mbstowcs_s',[0x18500,0x18420,4,0x18400,3])==0
    assert r.r32(0x18500)==4 and r.e.mem_read(0x18420,8)==b'a\0b\0c\0\0\0'
    assert r.dispatch('mbstowcs_s',[0x18500,0,0,0x18400,0])==0 and r.r32(0x18500)==4
    assert r.dispatch('mbstowcs_s',[0x18500,0x18420,2,0x18400,0xffffffff])==80 and r.r32(0x18500)==2
    r.e.mem_write(0x18600,'fixture-mutex\0'.encode('utf-16le'))
    m=r.dispatch('CreateMutexW',[0,1,0x18600]);assert m and r.dispatch('GetLastError',[])==0
    n=r.dispatch('CreateMutexW',[0,1,0x18600]);assert n!=m and r.dispatch('GetLastError',[])==183
    assert r.dispatch('WaitForSingleObject',[n,0])==0
    assert r.dispatch('ReleaseMutex',[m])==1 and r.dispatch('ReleaseMutex',[n])==1
    assert r.dispatch('ReleaseMutex',[m])==0 and r.dispatch('GetLastError',[])==288
    assert r.dispatch('CloseHandle',[m])==1 and r.dispatch('CloseHandle',[n])==1
    q=r.dispatch('CreateMutexW',[0,0,0x18600]);assert r.dispatch('GetLastError',[])==0
    assert r.dispatch('ReleaseMutex',[q])==0 and r.dispatch('CloseHandle',[q])==1
    r.e.mem_write(0x18700,b'%s %04x %d %%\0');r.e.mem_write(0x18780,b'hello\0')
    r.e.mem_write(0x18800,struct.pack('<III',0x18780,42,0xfffffffe))
    assert r.dispatch('_vsnprintf',[0x18900,64,0x18700,0x18800])==15
    assert r.e.mem_read(0x18900,16)==b'hello 002a -2 %\0'
    assert r.dispatch('_vsnprintf',[0x18900,5,0x18700,0x18800])==0xffffffff and r.e.mem_read(0x18900,5)==b'hello'
    assert r.dispatch('_vsnprintf',[0x18900,15,0x18700,0x18800])==15
    r.e.mem_write(0x18700,b'%n\0')
    try:r.dispatch('_vsnprintf',[0x18900,64,0x18700,0x18800])
    except GuestStop:pass
    else:raise AssertionError('unsafe printf conversion accepted')
    r.dispatch('OutputDebugStringA',[0x18780]);assert r.debug_message_count==1 and r.debug_messages[-1]['sha256']==hashlib.sha256(b'hello').hexdigest()
    r.e.mem_write(0x18b00,b'japanese\0')
    assert r.dispatch('setlocale',[0,0x18b00])==r.locale_names
    assert r.cstring(r.locale_names)=='Japanese_Japan.932'
    assert r.dispatch('___lc_codepage_func',[])==932 and r.dispatch('___mb_cur_max_func',[])==2
    r.e.mem_write(0x18b20,'日本'.encode('cp932')+b'\0')
    assert r.dispatch('mbstowcs_s',[0x18500,0x18420,4,0x18b20,3])==0
    assert r.r32(0x18500)==3 and r.e.mem_read(0x18420,6)=='日本\0'.encode('utf-16le')
    assert r.dispatch('setlocale',[2,r.locale_c])==r.locale_c and r.dispatch('___lc_codepage_func',[])==0
    assert r.dispatch('setlocale',[0,r.locale_c])==r.locale_c
    ptr=r.dispatch('localeconv',[]);assert ptr==r.lconv
    assert r.cstring(r.r32(ptr))=='.' and r.cstring(r.r32(ptr+4))==''
    assert r.e.mem_read(ptr+40,8)==bytes([127])*8
    r.dispatch('setlocale',[0,0x18b00]);assert r.dispatch('localeconv',[])==ptr
    assert r.cstring(r.r32(ptr+4))==',' and r.e.mem_read(r.r32(ptr+8),2)==b'\x03\0'
    assert r.cstring(r.r32(ptr+12))=='JPY ' and r.cstring(r.r32(ptr+60),True)==chr(0xffe5)
    assert r.e.mem_read(ptr+40,2)==b'\0\0'
    r.e.mem_write(0x18e00,b'abcdefgh')
    assert r.dispatch('memcpy_s',[0x18e20,8,0x18e00,8])==0 and r.e.mem_read(0x18e20,8)==b'abcdefgh'
    assert r.dispatch('memmove_s',[0x18e02,6,0x18e00,6])==0 and r.e.mem_read(0x18e00,8)==b'ababcdef'
    assert r.dispatch('memcpy_s',[0,0,0,0])==0
    for args in ([0x18e20,3,0x18e00,8],[0x18e01,7,0x18e00,7]):
        try:r.dispatch('memcpy_s',args)
        except GuestStop:pass
        else:raise AssertionError('invalid secure copy accepted')
    for fn,count in (('_Getdays',14),('_Getmonths',24)):
        ptr=r.dispatch(fn,[]);raw=r.cstring(ptr).encode('latin1').decode('cp932')
        assert raw.count(':')==count and raw.startswith(':')
        r.dispatch('free',[ptr])
    r.dispatch('setlocale',[0,r.locale_c]);ptr=r.dispatch('_Getdays',[])
    assert r.cstring(ptr).startswith(':Sun:Sunday:Mon:Monday:');r.dispatch('free',[ptr])
    assert r.dispatch('GetLocaleInfoW',[0x411,0x22,0x18e20,2])==2 and r.cstring(0x18e20,True)=='2'
    assert r.dispatch('GetLocaleInfoW',[0x411,0x22,0,0])==2
    assert r.dispatch('GetLocaleInfoW',[0x411,0x22,0x18e20,1])==0 and r.dispatch('GetLastError',[])==122
    assert r.dispatch('GetLocaleInfoW',[0x411,0x20000022,0x18e20,2])==2 and r.r32(0x18e20)==2
    assert r.dispatch('GetLocaleInfoA',[0x411,0x28,0x18e20,5])==5 and r.e.mem_read(0x18e20,5)=='午前'.encode('cp932')+b'\0'
    p=r.dispatch('_Gettnames',[]);assert r.cstring(r.r32(p))=='Sun' and r.cstring(r.r32(p+7*4))=='Sunday'
    assert r.cstring(r.r32(p+46*4),True)=='Sun';r.dispatch('free',[p])
    r.dispatch('setlocale',[0,0x18b00]);p=r.dispatch('_Gettnames',[])
    assert r.r32(p+43*4)==0x411 and r.cstring(r.r32(p+46*4),True)=='日'
    assert r.cstring(r.r32(p+7*4)).encode('latin1').decode('cp932')=='日曜日';r.dispatch('free',[p])
    assert r.dispatch('_ui64toa_s',[0xffffffff,0xffffffff,0x18e20,32,10])==0 and r.cstring(0x18e20)=='18446744073709551615'
    assert r.dispatch('_i64toa_s',[0,0x80000000,0x18e20,32,10])==0 and r.cstring(0x18e20)=='-9223372036854775808'
    assert r.dispatch('_itoa_s',[0xffffffff,0x18e20,32,16])==0 and r.cstring(0x18e20)=='ffffffff'
    assert r.dispatch('_ultoa_s',[35,0x18e20,32,36])==0 and r.cstring(0x18e20)=='z'
    r.e.mem_write(0x18b00,b'.932\0')
    loc=r.dispatch('_create_locale',[0,0x18b00]);assert loc and r.dispatch('___mb_cur_max_l_func',[loc])==2
    r.dispatch('setlocale',[0,r.locale_c]);assert r.dispatch('___mb_cur_max_l_func',[loc])==2 and r.dispatch('___mb_cur_max_func',[])==1
    r.dispatch('_free_locale',[loc]);assert loc not in r.locale_objects
    try:r.dispatch('___mb_cur_max_l_func',[loc])
    except GuestStop:pass
    else:raise AssertionError('stale locale object accepted')
    loc=r.dispatch('_create_locale',[0,0x18b00]);mbc=r.r32(loc+4)
    assert r.r32(mbc+4)==932 and r.e.mem_read(mbc+29+0x81,1)[0]&4
    assert not r.e.mem_read(mbc+29+0x41,1)[0]&4
    r.dispatch('_free_locale',[loc]);assert mbc not in r.allocs
    r.e.mem_write(0x18b20,'日本'.encode('cp932')+b'\0')
    assert r.dispatch('MultiByteToWideChar',[932,9,0x18b20,0xffffffff,0,0])==3
    assert r.dispatch('MultiByteToWideChar',[932,9,0x18b20,4,0x18e20,2])==2 and r.e.mem_read(0x18e20,4)=='日本'.encode('utf-16le')
    assert r.dispatch('MultiByteToWideChar',[932,9,0x18b20,0xffffffff,0x18e20,2])==0 and r.dispatch('GetLastError',[])==122
    r.e.mem_write(0x18b20,b'\x81')
    assert r.dispatch('MultiByteToWideChar',[932,8,0x18b20,1,0x18e20,1])==0 and r.dispatch('GetLastError',[])==1113
    r.e.mem_write(0x18b20,'😀'.encode('utf-8'));assert r.dispatch('MultiByteToWideChar',[65001,8,0x18b20,4,0x18e20,2])==2
    r.e.mem_write(0x18b20,b'abc\0')
    assert r.dispatch('strncpy',[0x18e20,0x18b20,6])==0x18e20 and r.e.mem_read(0x18e20,6)==b'abc\0\0\0'
    assert r.dispatch('strncpy',[0x18e20,0x18b20,2])==0x18e20 and r.e.mem_read(0x18e20,2)==b'ab'
    r.e.mem_write(0x18b20,'日本\0'.encode('utf-16le'))
    assert r.dispatch('wcsncpy',[0x18e20,0x18b20,4])==0x18e20 and r.e.mem_read(0x18e20,8)=='日本\0\0'.encode('utf-16le')
    assert r.dispatch('strncpy',[0,0,0])==0
    r.dispatch('setlocale',[0,0x18b00]);r.e.mem_write(0x18b20,'日本\0'.encode('utf-16le'))
    assert r.dispatch('wcstombs_s',[0x18500,0,0,0x18b20,0])==0 and r.r32(0x18500)==5
    assert r.dispatch('wcstombs_s',[0x18500,0x18e20,5,0x18b20,4])==0 and r.e.mem_read(0x18e20,5)=='日本'.encode('cp932')+b'\0'
    assert r.dispatch('wcstombs_s',[0x18500,0x18e20,4,0x18b20,0xffffffff])==80 and r.r32(0x18500)==3 and r.e.mem_read(0x18e20,3)=='日'.encode('cp932')+b'\0'
    assert r.dispatch('signal',[2,1])==0 and r.dispatch('signal',[2,0])==1
    assert r.dispatch('signal',[15,1])==0 and r.guest_signals[15]==1
    try:r.dispatch('signal',[99,1])
    except GuestStop:pass
    else:raise AssertionError('unsupported signal accepted')
    r.e.mem_write(0x18700,b'%s %04x %d %%\0')
    assert r.dispatch('vsprintf_s',[0x18900,64,0x18700,0x18800])==15
    try:r.dispatch('vsprintf_s',[0x18900,15,0x18700,0x18800])
    except GuestStop:pass
    else:raise AssertionError('short secure printf accepted')
    with tempfile.TemporaryDirectory() as d:
        P(d,'Fixture.bin').write_bytes(b'abcdefghij');r.init_files(d,'fixture.exe');r.errno=0x18500
        r.e.mem_write(0x18b00,b'fixture.bin\0');r.e.mem_write(0x18b40,b'rb\0')
        st=r.dispatch('_fsopen',[0x18b00,0x18b40,0x40]);assert st and r.dispatch('_fileno',[st])==3
        assert r.dispatch('fread',[0x18e20,2,3,st])==3 and r.e.mem_read(0x18e20,6)==b'abcdef'
        assert r.dispatch('ftell',[st])==6 and r.dispatch('feof',[st])==0
        assert r.dispatch('fread',[0x18e20,3,2,st])==1 and r.dispatch('feof',[st])==1
        assert r.dispatch('fseek',[st,0,0])==0 and r.dispatch('feof',[st])==0
        assert r.dispatch('fclose',[st])==0
        r.e.mem_write(0x18b00,b'missing.bin\0')
        assert r.dispatch('_fsopen',[0x18b00,0x18b40,0x40])==0 and r.r32(r.errno)==2
        assert r.missing_files==['missing.bin']
        r.close_files()
    with tempfile.TemporaryDirectory() as d:
        P(d,'line.txt').write_bytes(b'a\r\nb\x1ac');r.init_files(d,'fixture.exe')
        r.e.mem_write(0x18b00,b'line.txt\0');r.e.mem_write(0x18b40,b'r\0')
        st=r.dispatch('_fsopen',[0x18b00,0x18b40,0x40]);assert st
        assert r.dispatch('fread',[0x18e20,1,16,st])==3 and r.e.mem_read(0x18e20,3)==b'a\nb'
        assert r.dispatch('feof',[st])==1
        assert r.dispatch('fclose',[st])==0
        r.close_files()
    a=r.alloc(64);b=r.alloc(64);assert b==a+PAGE
    r.free(a,'heap');c=r.alloc(64);assert c==a
    r.free(b,'heap');r.free(c,'heap')
    d=r.alloc(PAGE*2);assert d==a;r.free(d,'heap')
    v=r.alloc(4096,4,'virtual');assert v%65536==0;r.free(v,'virtual')
    assert r.dispatch('CoInitialize',[0])==0 and r.dispatch('CoInitializeEx',[0,2])==1
    assert r.dispatch('CoInitializeEx',[0,0])==0x80010106
    r.dispatch('CoUninitialize',[]);r.dispatch('CoUninitialize',[]);assert r.dispatch('CoInitializeEx',[0,0])==0
    p=r.dispatch('CoTaskMemAlloc',[4]);r.w32(p,0x76543210);q=r.dispatch('CoTaskMemRealloc',[p,8])
    assert r.r32(q)==0x76543210 and r.dispatch('CoTaskMemFree',[q])==0
    assert r.dispatch('ShowCursor',[0])==-1 and r.dispatch('ShowCursor',[0])==-2 and r.dispatch('ShowCursor',[1])==-1
    e=r.dispatch('CreateEventW',[0,0,0,0]);assert e and r.dispatch('WaitForSingleObject',[e,0])==258
    assert r.dispatch('SetEvent',[e])==1 and r.dispatch('WaitForSingleObject',[e,0])==0 and r.dispatch('WaitForSingleObject',[e,0])==258
    assert r.dispatch('CloseHandle',[e])==1
    e=r.dispatch('CreateEventA',[0,1,1,0]);assert r.dispatch('WaitForSingleObject',[e,0])==0 and r.dispatch('WaitForSingleObject',[e,0])==0
    assert r.dispatch('ResetEvent',[e])==1 and r.dispatch('WaitForSingleObject',[e,0])==258
    m=r.dispatch('CreateSemaphoreA',[0,1,2,0]);assert r.dispatch('WaitForSingleObject',[m,0])==0 and r.dispatch('WaitForSingleObject',[m,0])==258
    assert r.dispatch('ReleaseSemaphore',[m,2,0])==1 and r.dispatch('ReleaseSemaphore',[m,1,0])==0
    assert r.dispatch('SignalObjectAndWait',[e,m,0,0])==0 and r.dispatch('WaitForSingleObjectEx',[e,0,0])==0
    with tempfile.TemporaryDirectory() as d:
        P(d,'a.bin').write_bytes(b'1234');P(d,'B.BIN').write_bytes(b'12345');P(d,'ignore.txt').write_text('x')
        r.init_files(d,'fixture.exe');r.e.mem_write(0x18b00,b'*.bin\0')
        h=r.dispatch('FindFirstFileA',[0x18b00,0x19000]);assert h!=0xffffffff and r.cstring(0x19000+44)=='a.bin' and r.r32(0x19000+32)==4
        assert r.dispatch('FindNextFileA',[h,0x19000])==1 and r.cstring(0x19000+44)=='B.BIN'
        assert r.dispatch('FindNextFileA',[h,0x19000])==0 and r.dispatch('GetLastError',[])==18
        assert r.dispatch('FindClose',[h])==1
    r.e.mem_write(0x18b00,b'F:/missing/*.bin\0')
    assert r.dispatch('FindFirstFileA',[0x18b00,0x19000])==0xffffffff and r.dispatch('GetLastError',[])==3
    assert 'F:/missing/*.bin' in r.missing_files
    v=r.dispatch('_time64',[0x19000]);assert struct.unpack('<q',r.e.mem_read(0x19000,8))[0]==v
    r.w64(0x19000,1577836800);assert r.dispatch('_localtime64_s',[0x19100,0x19000])==0
    assert struct.unpack('<9i',r.e.mem_read(0x19100,36))==(0,0,0,1,0,120,3,0,0)
    assert r.dispatch('_ftime64_s',[0x19200])==0
    r.e.mem_write(0x18b00,b'%04d\0');r.w32(0x19000,42)
    assert r.dispatch('sprintf',[0x19200,0x18b00,0x19000])==4 and r.cstring(0x19200)=='0042'
    assert r.dispatch('sprintf_s',[0x19200,5,0x18b00,0x19000])==4
    r.e.mem_write(0x18b00,'%s %04d\0'.encode('utf-16le'));r.e.mem_write(0x18c00,'日本\0'.encode('utf-16le'));r.w32(0x19000,0x18c00);r.w32(0x19004,7)
    assert r.dispatch('swprintf_s',[0x19200,32,0x18b00,0x19000])==7
    assert r.cstring(0x19200,True)=='日本 0007'
    assert r.dispatch('swprintf_s',[0x19200,3,0x18b00,0x19000])==0xffffffff and r.cstring(0x19200,True)==''
    assert r.dispatch("__uncaught_exception",[])==0
    assert r.open_stream('F:/missing.bin','wb')==0 and r.r32(r.errno)==2
    assert r.open_stream('G:/missing.bin','rb')==0 and r.r32(r.errno)==2
    with tempfile.TemporaryDirectory() as d:
        P(d,'folder').mkdir();P(d,'file').write_bytes(b'x');r.init_files(d,'fixture.exe')
        for name,expected in [('folder',0x10),('file',0),('absent',0),('F:/missing',0)]:
            r.e.mem_write(0x18b00,name.encode()+b'\0')
            assert r.dispatch('PathIsDirectoryA',[0x18b00])==expected
    with tempfile.TemporaryDirectory() as d:
        P(d,'old.bin').write_bytes(b'original');r.init_files(d,'fixture.exe')
        r.e.mem_write(0x18b00,b'Logs\0')
        assert r.dispatch('CreateDirectoryA',[0x18b00,0])==1
        assert r.dispatch('CreateDirectoryA',[0x18b00,0])==0 and r.dispatch('GetLastError',[])==183
        assert r.dispatch('PathIsDirectoryA',[0x18b00])==0x10
        assert r.create_directory('absent/child',0)==0 and r.dispatch('GetLastError',[])==3
        assert r.create_directory('F:/absent',0)==0 and r.dispatch('GetLastError',[])==3
        fp=r.open_stream('logs/new.bin','wb');assert fp
        r.e.mem_write(0x18e20,b'hello')
        assert r.dispatch('fwrite',[0x18e20,1,5,fp])==5
        assert r.dispatch('fclose',[fp])==0
        fp=r.open_stream('LOGS/NEW.BIN','rb');assert r.dispatch('fread',[0x18e20,1,5,fp])==5 and r.e.mem_read(0x18e20,5)==b'hello'
        r.dispatch('fclose',[fp])
        fp=r.open_stream('old.bin','ab');assert r.dispatch('fwrite',[0x18e20,1,5,fp])==5;r.dispatch('fclose',[fp])
        fp=r.open_stream('OLD.BIN','rb');assert r.dispatch('fread',[0x18e20,1,13,fp])==13 and r.e.mem_read(0x18e20,13)==b'originalhello';r.dispatch('fclose',[fp])
        assert P(d,'old.bin').read_bytes()==b'original' and not P(d,'Logs').exists()
        r.e.mem_write(0x18b00,b'logs/*.bin\0');h=r.dispatch('FindFirstFileA',[0x18b00,0x19000]);assert h!=0xffffffff and r.cstring(0x19000+44)=='new.bin'
        r.dispatch('FindClose',[h])
        fp=r.open_stream('quota.bin','wb');assert r.dispatch('fseek',[fp,OVERLAY_LIMIT-1,0])==0
        assert r.dispatch('fwrite',[0x18e20,1,5,fp])==0 and r.r32(r.errno)==28;r.dispatch('fclose',[fp])
        try:r.create_directory('../escape',0)
        except GuestStop:pass
        else:raise AssertionError('unsafe mkdir accepted')
    before=r.tick;assert r.dispatch('SleepEx',[5,0])==0 and r.tick>=before+5
    before=r.tick;assert r.dispatch('SleepEx',[7,1])==0 and r.tick>=before+7
    try:r.dispatch('SleepEx',[0xffffffff,1])
    except GuestStop:pass
    else:raise AssertionError('infinite wait returned')
    r.threads={1:{'status':'ready','priority':0},2:{'status':'ready','priority':0}}
    r.thread_handles={0x52000002:2}
    assert r.dispatch('GetThreadPriority',[0xfffffffe])==0
    assert r.dispatch('SetThreadPriority',[0x52000002,2])==1
    assert r.dispatch('GetThreadPriority',[0x52000002])==2
    assert r.dispatch('SetThreadPriority',[0x52000002,3])==0
    counts=collections.Counter(r.choose_ready([1,2]) for _ in range(120))
    assert counts=={1:40,2:80},counts
    assert r.dispatch('SetThreadPriority',[0x52000002,0xfffffffe])==1
    assert r.dispatch('GetThreadPriority',[0x52000002])==0xfffffffe
    r.e.mem_write(0x19000,bytes(range(16)));r.e.mem_write(0x19010,bytes(range(16,32)))
    assert r.dispatch('CoInitialize',[0]) in (0,1)
    r.w32(0x19020,0xffffffff)
    assert r.dispatch('CoCreateInstance',[0x19000,0,1,0x19010,0x19020])==0x80040154 and r.r32(0x19020)==0
    assert len(r.com_activation_requests)==1
    assert r.dispatch('CoCreateInstance',[0x19000,0,1,0x19010,0])==0x80004003
    assert r.dispatch('CoCreateInstance',[0x19000,1,1,0x19010,0x19020])==0x80040110
    r.w32(0x19020,0xffffffff)
    assert r.api('ws2_32.dll','#115')==(2,True)
    assert r.dispatch('#115',[0x202,0x19020])==10091 and r.r32(0x19020)==0xffffffff
    assert r.dispatch('WSAStartup',[0x202,0])==10014
    r.locale_categories=['C']*6
    r.e.mem_write(0x19000,b'abc\0')
    assert r.dispatch('mbstowcs',[0,0x19000,0])==3
    r.e.mem_write(0x19020,b'X'*12)
    assert r.dispatch('mbstowcs',[0x19020,0x19000,2])==2 and r.e.mem_read(0x19020,6)==b'a\0b\0XX'
    assert r.dispatch('mbstowcs',[0x19020,0x19000,4])==3 and r.e.mem_read(0x19020,8)==b'a\0b\0c\0\0\0'
    assert r.dispatch('wcstombs',[0x19000,0x19020,4])==3 and r.e.mem_read(0x19000,4)==b'abc\0'
    r.e.mem_write(0x19000,b'\xff\0');assert r.dispatch('mbstowcs',[0x19020,0x19000,2])==0xffffffff and r.r32(r.errno)==42
    r.locale_categories[2]='Japanese'
    r.e.mem_write(0x19000,'日本'.encode('cp932')+b'\0')
    assert r.dispatch('mbstowcs',[0x19020,0x19000,3])==2 and r.e.mem_read(0x19020,6)=='日本\0'.encode('utf-16le')
    assert r.dispatch('wcstombs',[0x19000,0x19020,3])==2 and r.e.mem_read(0x19000,2)=='日'.encode('cp932')
    r.e.mem_write(0x19020,'日本\0'.encode('utf-16le'));r.w32(0x19000,0x19020)
    assert r.narrow_format('%ls',0x19000)=='日本'.encode('cp932')
    assert r.narrow_format('%.3ls',0x19000)=='日'.encode('cp932')
    assert r.narrow_format('%6S',0x19000)==b'  '+'日本'.encode('cp932')
    r.w32(0x19000,ord('日'));assert r.narrow_format('%lc',0x19000)=='日'.encode('cp932')
    r.locale_categories[2]='C';r.w32(0x19000,0x19020)
    try:r.narrow_format('%ls',0x19000)
    except GuestStop:pass
    else:raise AssertionError('unrepresentable printf string accepted')
    with tempfile.TemporaryDirectory() as d:
        r.init_files(d,'fixture.exe')
        r.e.mem_write(0x19020,'test\0'.encode('utf-16le'))
        assert r.dispatch('_wmkdir',[0x19020])==0
        assert r.dispatch('_wmkdir',[0x19020])==0xffffffff and r.r32(r.errno)==17
        assert r.virtual_path('test')[0].is_dir() and not P(d,'test').exists()
    assert r.dispatch('memmove',[0,0,0])==0
    assert r.dispatch('memcpy',[0xffffffff,0,0])==0xffffffff
    assert r.dispatch('memset',[0,0,0])==0
    with tempfile.TemporaryDirectory() as d:
        r.init_files(d,'fixture.exe');P(d,'file').write_bytes(b'abc')
        r.e.mem_write(0x19020,b'file\0');r.e.mem_write(0x19040,b'rb\0')
        assert r.dispatch('fopen_s',[0x19000,0x19020,0x19040])==0 and r.r32(0x19000)
        assert r.dispatch('fclose',[r.r32(0x19000)])==0
        r.e.mem_write(0x19020,b'absent\0');r.w32(0x19000,0xffffffff)
        assert r.dispatch('fopen_s',[0x19000,0x19020,0x19040])==2 and r.r32(0x19000)==0
        assert r.dispatch('fopen_s',[0,0x19020,0x19040])==22
    before=r.tick;assert r.dispatch('timeGetTime',[])==before+1
    assert r.dispatch('timeGetDevCaps',[0x19020,8])==0 and r.r32(0x19020)==1 and r.r32(0x19024)==1000
    assert r.dispatch('timeBeginPeriod',[1])==0 and r.dispatch('timeEndPeriod',[1])==0
    assert r.dispatch('timeEndPeriod',[1])==97 and r.dispatch('timeBeginPeriod',[0])==97
    assert r.api('comctl32.dll','InitCommonControls')==(0,True)
    assert r.dispatch('InitCommonControls',[])==0
    for action,size in ((0x32,24),(0x34,8),(0x3a,8)):
        r.e.mem_write(0x19020,struct.pack('<I',size)+bytes(size-4))
        assert r.dispatch('SystemParametersInfoW',[action,size,0x19020,0])==1
        r.w32(0x19024,4)
        assert r.dispatch('SystemParametersInfoA',[action+1,size,0x19020,0])==1
        r.w32(0x19024,0)
        assert r.dispatch('SystemParametersInfoW',[action,size,0x19020,0])==1 and r.r32(0x19024)==4
    assert r.dispatch('SystemParametersInfoW',[0x32,8,0x19020,0])==0
    assert r.dispatch('SystemParametersInfoW',[0x32,24,0,0])==0
    assert r.api('user32.dll','SystemParametersInfoW')==(4,True)
    assert r.api('shell32.dll','CommandLineToArgvW')==(2,True)
    assert r.api('kernel32.dll','LocalFree')==(1,True)
    for cmd,expected in [('game.exe "a b" c',['game.exe','a b','c']),('  a',['','a']),('game.exe ""',['game.exe','']),('a'+chr(92)+'"b',['a"b']),('',[r.virtual_exe])]:
        r.e.mem_write(0x19020,cmd.encode('utf-16le')+bytes(2))
        ptr=r.dispatch('CommandLineToArgvW',[0x19020,0x19000]);assert r.r32(0x19000)==len(expected)
        assert [r.cstring(r.r32(ptr+4*i),True) for i in range(len(expected))]==expected
        assert r.r32(ptr+4*len(expected))==0
        assert r.dispatch('LocalFree',[ptr])==0
    assert r.dispatch('LocalFree',[0])==0
    assert r.dispatch('LocalFree',[0x19000])==0x19000
    r.e.mem_write(0x19020,'ABC'.encode('utf-16le')+bytes(2))
    r.e.mem_write(0x19040,'abc'.encode('utf-16le')+bytes(2))
    assert r.dispatch('_wcsicmp',[0x19020,0x19040])==0
    assert r.api('msvcr100.dll','_wcsicmp')==(2,False)
    assert r.dispatch('GetSystemMetrics',[0])==1280
    assert r.dispatch('GetSystemMetrics',[1])==720
    r.e.mem_write(0x19020,struct.pack('<4i',10,20,100,200))
    assert r.dispatch('ClipCursor',[0x19020])==1
    assert r.dispatch('SetCursorPos',[500,0])==1
    assert r.dispatch('GetCursorPos',[0x19040])==1
    assert struct.unpack('<2i',r.e.mem_read(0x19040,8))==(99,20)
    assert r.dispatch('GetClipCursor',[0x19040])==1
    assert struct.unpack('<4i',r.e.mem_read(0x19040,16))==(10,20,100,200)
    assert r.dispatch('ClipCursor',[0])==1
    return 277
def selftest():
    api_count=api_selftest()
    pe=PE32(build_fixture());assert pe.entry==0x1000 and pe.base==0x400000 and pe.imports==[{'dll':'kernel32.dll','symbol':'ExitProcess','iat_rva':0x2048}]
    assert pe.inventory()['image_size']==0x3000
    for mutation in (b'',build_fixture()[:0x110],b'ZZ'+build_fixture()[2:]):
        try:PE32(mutation)
        except PEError:pass
        else:raise AssertionError('malformed PE accepted')
    try:
        import unicorn as uc
        from unicorn import x86_const as xc
    except ImportError:
        print('SELFTEST: 5 static PE checks +',api_count,'API checks passed; Unicorn unavailable, CPU runtime test not run');return
    r=Runtime(pe,uc,xc,budget=10000,timeout_ms=1000).run()
    assert r['exit_code']==7 and r['phases'][-1]['reason']=='exit_process',r
    print('SELFTEST: static PE checks,',api_count,'API checks and synthetic x86 startup/ExitProcess passed')
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--exe');p.add_argument('--out',default=REFERENCE_REPORT_PATH);p.add_argument('--inventory',action='store_true');p.add_argument('--selftest',action='store_true');p.add_argument('--budget',type=int,default=2000000);p.add_argument('--timeout-ms',type=int,default=5000)
    a=p.parse_args()
    if a.selftest:selftest();return
    if not 1<=a.budget<=100000000 or not 100<=a.timeout_ms<=60000:p.error('invalid execution bounds')
    candidates=sorted(P('original').rglob('MK_AGP3_FINAL.exe')) if not a.exe else [P(a.exe)]
    if len(candidates)!=1:p.error('supply --exe for your local original PE32')
    pe=PE32(candidates[0].read_bytes());report={'version':VERSION,'kind':'pe32_startup','machine':__import__('platform').machine(),'inventory':pe.inventory(),'complete':True}
    by_dll=collections.defaultdict(lambda: {'known':0,'unimplemented':0})
    for item in pe.imports:
        known=Runtime.api(None,item['dll'],item['symbol']) is not None or (item['dll']=='msvcr100.dll' and item['symbol'] in CRT_DATA)
        by_dll[item['dll']]['known' if known else 'unimplemented']+=1
    report['import_coverage']=dict(by_dll)
    report['startup_scope']={'cpu':'Unicorn x86 interpreter; EmuLift optimization not yet linked','win32':'restricted synthetic single-thread environment','filesystem':'read-only game folder, no host write','graphics_audio':'unimplemented','network':'disabled'}

    if not a.inventory:
        try:
            import unicorn as uc
            from unicorn import x86_const as xc
            # Prove this Unicorn build can load and execute our own PE before running user software.
            fixture=Runtime(PE32(build_fixture()),uc,xc,budget=10000,timeout_ms=1000)
            try:fixture_result=fixture.run()
            finally:fixture.close_files()
            report['synthetic_cpu_probe']=fixture_result
            if fixture_result.get('exit_code')!=7 or fixture_result['phases'][-1]['reason']!='exit_process':raise GuestStop('synthetic PE startup failed')
            rt=Runtime(pe,uc,xc,budget=a.budget,timeout_ms=a.timeout_ms,game_root=candidates[0].resolve().parent,exe_name=candidates[0].name)
            try:report['runtime']=rt.run()
            finally:rt.close_files()
        except Exception as e:report['runtime']={'phases':[{'phase':'setup','reason':'setup_failed','detail':str(e)[:300]}]}
    dest=write_report(a.out,report)
    print('STARTUP REPORT:',dest);print(json.dumps(report.get('runtime',{'imports':len(pe.imports)}),indent=2))
if __name__=='__main__':main()
