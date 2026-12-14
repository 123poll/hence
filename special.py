#!/usr/bin/env python3
"""∴³ 静态特化后端：把编译期求值的结果固化成「一次 write + 一次 exit」的极简程序。
CTFE 把任意复杂程序压成一段静态字节，于是 x64 与 rv64 后端都只需 7~9 条指令。"""
import backend, x64, rv64

def emit_x64(static_out):
    e=x64.Enc(); n=len(static_out)
    if n:
        e.mov_imm(x64.RDI,1); e.lea_rip(x64.RSI,0)
        e.mov_imm(x64.RDX,n); e.mov_imm(x64.RAX,1); e.syscall()
    e.mov_imm(x64.RDI,0); e.mov_imm(x64.RAX,60); e.syscall()
    code=e.patch(len(e.buf),n)
    return backend.elf64(backend.EM_X86_64,code,static_out,code_len=len(code)),code,(8 if n else 3)

def emit_rv64(static_out):
    e=rv64.Enc(); n=len(static_out)
    if n:
        e.li(rv64.A0,1)
        # a1 = 数据池地址；auipc 位于当前 off, pool 在 code 末尾
        pc=e.off; hi=(n+0x800)>>12  # 先占位，稍后用真实 code 长度回填
        e.auipc(rv64.A1,0); e.addi(rv64.A1,rv64.A1,0)
        auipc_off=pc
        e.li(rv64.A2,n); e.li(rv64.A7,64); e.ecall()
    e.li(rv64.A0,0); e.li(rv64.A7,93); e.ecall()
    if n:
        # 回填 auipc/addi：delta = code_len - auipc_off
        code_len=len(e.w)*4; delta=code_len-auipc_off
        hi=(delta+0x800)>>12; lo=delta-(hi<<12)
        if lo>=0x800: lo-=0x1000; hi+=1
        idx=auipc_off//4
        e.w[idx]=rv64.U(hi&0xfffff,rv64.A1,0x17)
        e.w[idx+1]=rv64.I(lo,rv64.A1,0,rv64.A1,0x13)
    code=e.bytes()
    return backend.elf64(backend.EM_RISCV,code,static_out,code_len=len(code)),code,len(e.w)

def emit(target,static_out):
    return emit_x64(static_out) if target=='x64' else emit_rv64(static_out)

def emit_arm64(static_out):
    import backend, arm64
    e=arm64.Enc(); n=len(static_out)
    if n:
        e.li(0,1)
        pc=e.off; e.adr(1,0); adr_off=pc
        e.li(2,n); e.li(8,64); e.svc()
    e.li(0,0); e.li(8,93); e.svc()
    if n:
        delta=len(e.w)*4-adr_off
        e.w[adr_off//4]=arm64.adr(1,delta)
    code=e.bytes()
    return backend.elf64(backend.EM_AARCH64,code,static_out,code_len=len(code)),code,len(e.w)

def emit_x64_func(static_out):
    """可嵌入函数体：write + ret（无 exit），供 mmap(RX) 直接调用。"""
    import x64
    e=x64.Enc(); n=len(static_out)
    if n:
        e.mov_imm(x64.RDI,1); e.lea_rip(x64.RSI,0)
        e.mov_imm(x64.RDX,n); e.mov_imm(x64.RAX,1); e.syscall()
    e.raw(0xC3)   # ret
    return e.patch(len(e.buf),n)

def emit_x64_memcpy(static_out):
    """∴⁴ 零 syscall 函数：void f(char* dst)，rep movsb 把静态输出拷进宿主缓冲区。
    无 write、无 exit、无裸调用；宿主直接读 mmap 内存，整条路径零系统调用。"""
    import x64
    e=x64.Enc(); n=len(static_out)
    if n:
        e.lea_rip(x64.RSI,0)      # rsi = pool (rip-relative)
        e.raw(0xB9); e.u32(n)     # mov ecx,n
        e.raw(0x48,0x89,0xF8)    # mov rax,rdi
        e.raw(0xF3,0xA4)         # rep movsb
    e.raw(0xC3)                 # ret
    return e.patch(len(e.buf),n)
