#!/usr/bin/env python3
"""∴⁴ 零系统调用执行层：编译期静态输出 → mmap(RX) 代码 + mmap(RW) 环形缓冲。
调用路径不经过任何 syscall（无 write / 无 read / 无 dup2 / 无 memfd / 无 fork / 无 execve）。"""
import ctypes,time,sys
HERE=__file__.rsplit('/',1)[0]; sys.path.insert(0,HERE)
import jit, special

libc=ctypes.CDLL(None,use_errno=True)
libc.mmap.restype=ctypes.c_void_p
libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long]
libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t]
PROT_READ,PROT_WRITE,PROT_EXEC=1,2,4
MAP_PRIVATE,MAP_ANONYMOUS=0x02,0x20
FUNC=ctypes.CFUNCTYPE(None,ctypes.c_void_p)

class ZeroExecutor:
    """一次装配，多次零 syscall 调用。"""
    def __init__(self,static_out):
        self.n=len(static_out)
        self.code=special.emit_x64_memcpy(static_out)
        self.image=self.code+static_out
        pgs=((len(self.image)+4095)//4096)*4096
        self.p=libc.mmap(None,pgs,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0)
        ctypes.memmove(self.p,self.image,len(self.image))
        if libc.mprotect(self.p,pgs,PROT_READ|PROT_EXEC)!=0: raise RuntimeError('mprotect RX 失败')
        self.pgs=pgs
        # 独立的 RW 目标缓冲（与代码段分离，保证 W^X）
        self.bpgs=max(4096,((self.n+4095)//4096)*4096)
        self.b=libc.mmap(None,self.bpgs,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0)
        self.fn=FUNC(self.p)
        self.out=bytes(static_out)
    def __call__(self):
        self.fn(ctypes.c_void_p(self.b))
    def read(self):
        return bytes(ctypes.string_at(self.b,self.n))
    def call(self,n=1):
        t=time.perf_counter()
        for _ in range(n): self()
        dt=(time.perf_counter()-t)*1000
        return self.read(),dt
    def close(self):
        libc.munmap(ctypes.c_void_p(self.p),self.pgs)
        libc.munmap(ctypes.c_void_p(self.b),self.bpgs)
    def dump(self):
        return self.image,self.code

def execute(static_out,n=1):
    z=ZeroExecutor(static_out)
    try: return z.call(n)
    finally: z.close()
