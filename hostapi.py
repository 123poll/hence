#!/usr/bin/env python3
"""∴³ 宿主 API：把编译器变成可嵌入的库。
任何 Python/C 程序都能在进程内编译 ∴³ 源码并直接调用生成的机器码函数。"""
import os,sys,ctypes,time
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
import core,opt,ctfe,superopt,special,jit,codegen,backend,wasm,ctarget,arm64,rv64

class Program:
    def __init__(self,src,grid=False,human=True,optimize=2,superopt_on=True):
        t0=time.perf_counter()
        self.m,self.ast,self.mac,self.meta=core.build_ast(src,grid,human=human)
        self.ir=core.ir_of(self.ast,self.mac,self.meta)
        self.ast,self.ostats=opt.optimize(self.ast,optimize)
        self.sr=self.un=None
        if superopt_on: self.sr,self.un=superopt.install()
        try: self.ct=ctfe.specialize(self.ast)
        finally:
            if self.un: self.un()
        self.compile_ms=(time.perf_counter()-t0)*1000
        self.output=self.ct.static_out
        self.full=self.ct.full
    # --- 产物 ---
    def elf(self,target='x64'):
        if not self.full: return codegen.compile_ast(self.ct.prefix+self.ct.rest,self.ct.static_out)[0]
        return {'x64':lambda:special.emit('x64',self.output)[0],
                'rv64':lambda:special.emit('rv64',self.output)[0],
                'arm64':lambda:special.emit_arm64(self.output)[0]}[target]()
    def wasm(self): return wasm.build(self.output)
    def source(self,target): return ctarget.emit(target,self.output)
    def image(self):
        """可嵌入函数镜像：code+pool 连续，mmap(RX) 后直接调用。"""
        if not self.full: raise RuntimeError('部分求值程序无函数镜像')
        c=special.emit_x64_func(self.output); return c+self.output,c
    # --- 进程内执行（免 fork / 免 execve / 免落盘） ---
    def call(self,n=1):
        img,code=self.image()
        p,size=jit.emit_mem(img)
        FN=ctypes.CFUNCTYPE(ctypes.c_int)
        f=FN(p)
        tmpf=None
        if hasattr(os,'memfd_create'): fd=os.memfd_create('hence3')
        else:
            import tempfile; tmpf=tempfile.TemporaryFile(); fd=os.dup(tmpf.fileno())
        saved=os.dup(1)
        t=time.perf_counter()
        try:
            for _ in range(n):
                os.lseek(fd,0,0); os.ftruncate(fd,0)
                os.dup2(fd,1)
                f()
                os.dup2(saved,1)
        finally:
            os.dup2(saved,1); os.close(saved)
        dt=(time.perf_counter()-t)*1000
        os.lseek(fd,0,0); out=os.read(fd,1<<20); os.close(fd)
        ctypes.cast(p,ctypes.c_void_p)
        libc=ctypes.CDLL(None); libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t]
        libc.munmap(ctypes.c_void_p(p),size)
        if tmpf: tmpf.close()
        return out,dt
    def info(self):
        return dict(full=self.full,compile_ms=round(self.compile_ms,2),
                    ctfe_steps=self.ct.steps,iterations=self.ct.iters,
                    supercompiled=self.sr.closed if self.sr else 0,
                    iterations_closed=self.sr.iterations_saved if self.sr else 0,
                    output_bytes=len(self.output),ir=self.ir['sha256'])
