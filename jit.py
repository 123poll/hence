#!/usr/bin/env python3
"""∴³ JIT 后端：不经 ELF 文件、不经 execve，直接把机器码 mmap 成 RX 并执行。
静态特化产物只用 RIP-relative 取数据池，代码与池连续布局即可直接运行，
无需任何重定位。用 fork 隔离子进程（特化码自带 exit syscall）。"""
import os, ctypes, struct, time, subprocess
import backend

libc=ctypes.CDLL(None,use_errno=True)
libc.mmap.restype=ctypes.c_void_p
libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long]
libc.mprotect.restype=ctypes.c_int
libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t]
PROT_READ,PROT_WRITE,PROT_EXEC=1,2,4
MAP_PRIVATE,MAP_ANONYMOUS=0x02,0x20
FN=ctypes.CFUNCTYPE(ctypes.c_int)

def assemble(elf_bytes):
    """从 ELF 中取出 code+pool 连续段（与 ELF 布局相同，位移无需修改）。"""
    cl=backend.code_len_of(elf_bytes)
    if cl is None: raise RuntimeError('缺少代码长度标记, 无法 JIT')
    return elf_bytes[backend.ENTRY:backend.ENTRY+cl+len(elf_bytes)-backend.ENTRY-cl], cl

def extract(elf_bytes):
    cl=backend.code_len_of(elf_bytes)
    return elf_bytes[backend.ENTRY:backend.ENTRY+cl],cl

def emit_mem(image):
    size=max(4096,((len(image)+4095)//4096)*4096)
    p=libc.mmap(None,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0)
    if p in (None,0,ctypes.c_void_p(-1).value): raise RuntimeError('mmap 失败')
    ctypes.memmove(p,image,len(image))
    if libc.mprotect(p,size,PROT_READ|PROT_EXEC)!=0: raise RuntimeError('mprotect 失败')
    return p,size

def execute(elf_bytes):
    """返回 (stdout_bytes, 耗时秒)。"""
    image,cl=extract(elf_bytes)
    # image 需要含 pool：code 后紧跟的 pool 已在 ELF 中连续
    pool=elf_bytes[backend.ENTRY+cl:]
    full=image+pool
    r,w=os.pipe(); t=time.perf_counter()
    pid=os.fork()
    if pid==0:
        try:
            os.close(r); os.dup2(w,1); os.close(w)
            p,size=emit_mem(full)
            FN(p)()
        except BaseException:
            os._exit(127)
    os.close(w)
    chunks=[]
    while True:
        d=os.read(r,65536)
        if not d: break
        chunks.append(d)
    os.close(r); os.waitpid(pid,0)
    return b''.join(chunks),time.perf_counter()-t

def verify_layout(elf_bytes):
    code,cl=extract(elf_bytes)
    pool=elf_bytes[backend.ENTRY+cl:]
    # 检查所有 RIP 位移目标都落在 code+pool 内
    ok=True; targets=[]
    for i in range(len(code)-5):
        if code[i]==0x48 and code[i+1]==0x8d and code[i+2]==0x35:
            disp=struct.unpack_from('<i',code,i+3)[0]
            tgt=i+7+disp
            targets.append((i,tgt))
            if not (0<=tgt<len(code)+len(pool)): ok=False
        if code[i]==0xf3 and code[i+1]==0x0f and code[i+2]==0x6f:
            disp=struct.unpack_from('<i',code,i+4)[0]; tgt=i+8+disp
            targets.append((i,tgt))
            if not (0<=tgt<len(code)+len(pool)): ok=False
    return ok,targets,len(code),len(pool)
