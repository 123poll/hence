#!/usr/bin/env python3
"""∴⁰ 机器层：x86-64 指令编码器 + ELF64 可执行文件封装。
不依赖 as/ld/gcc/libc：编译器自己写字节、自己填 ELF 头。"""
import struct

# 物理寄存器编号（x86-64 编码序）
RAX,RCX,RDX,RBX,RSP,RBP,RSI,RDI,R8,R9,R10,R11,R12,R13,R14,R15 = range(16)
POOL = [RBX,RDX,RSI,RDI,R8,R9,R12,R13,R14]   # 分配器可用；RCX/R11 被 syscall 隐式破坏，故不入池
SCRATCH_BASE = R15
W = {1:8, 2:16, 4:32, 8:64}                      # 字节数 -> 位数

def rex(w_bytes, reg=0, rm=0):
    return 0x40 | (1<<3 if w_bytes==8 else 0) | (((reg>>3)&1)<<2) | ((rm>>3)&1)

def modrm(reg, rm, mod=3):
    return (mod<<6) | ((reg&7)<<3) | (rm&7)

def pfx(w, reg=0, rm=0):
    p = bytearray()
    if w==2: p.append(0x66)
    p.append(rex(w,reg,rm))
    return bytes(p)

class Enc:
    def __init__(self):
        self.buf = bytearray()
        self.fix_jmp = []      # (pos, target_code_off)
        self.fix_rip = []      # (pos, pool_off)
        self.labels = {}
    @property
    def off(self): return len(self.buf)
    def raw(self,*bs):
        for b in bs: self.buf.append(b&0xff)
    def u32(self,v): self.buf += struct.pack('<i',v)
    def u64(self,v): self.buf += struct.pack('<Q',v & ((1<<64)-1))
    def label(self,name): self.labels[name]=self.off
    def jmp(self,name,cc=None):
        if cc is None:
            self.raw(0xE9); pos=self.off; self.u32(0)
        else:
            self.raw(0x0F,0x80|cc); pos=self.off; self.u32(0)
        self.fix_jmp.append((pos,name))
    def ripdisp(self,pool_off):
        pos=self.off; self.u32(0); self.fix_rip.append((pos,pool_off))

    # ---- 数据移动 ----
    def mov_imm(self,dst,val,w=8):
        mask=(1<<(w*8))-1; val &= mask
        b=(dst>>3)&1
        if w==1:
            self.raw(0x40|b,0xB0|(dst&7),val)
        elif w==2:
            self.raw(0x66,0x40|b,0xB8|(dst&7)); self.buf += struct.pack('<H',val)
        elif w==4:
            self.raw(0x40|b,0xB8|(dst&7)); self.u32(val)
        else:
            if val < (1<<32):
                self.raw(0x40|b,0xB8|(dst&7)); self.u32(val)   # 32 位写, 零扩展
            else:
                self.raw(0x48|b,0xB8|(dst&7)); self.u64(val)
    def mov_rr(self,dst,src,w=8):
        self.raw(*pfx(w,reg=src,rm=dst)); self.raw(0x89, modrm(src,dst))
    def load(self,dst,off,w=8):
        # mov dst, [r15+disp32]
        self.raw(*pfx(w,reg=dst,rm=R15)); self.raw(0x8B, modrm(dst,R15,2)); self.u32(off)
    def store(self,src,off,w=8):
        # mov [r15+disp32], src
        self.raw(*pfx(w,reg=src,rm=R15)); self.raw(0x89, modrm(src,R15,2)); self.u32(off)
    def load_rip(self,dst,pool_off,w=8):
        # mov dst, [rip+disp32]
        self.raw(*pfx(w,rm=dst)); self.raw(0x8B, modrm(dst,5,0)); self.ripdisp(pool_off)

    # ---- 整数运算 ----
    OPS = {'add':0x01,'or':0x09,'adc':0x11,'and':0x21,'sub':0x29,'xor':0x31,'cmp':0x39}
    def alu_rr(self,op,dst,src,w=8):
        if op=='imul':
            self.raw(*pfx(w,reg=dst,rm=src)); self.raw(0x0F,0xAF,modrm(dst,src)); return
        self.raw(*pfx(w,reg=src,rm=dst)); self.raw(self.OPS[op], modrm(src,dst))
    def alu_imm(self,op,dst,imm,w=8):
        digit={'add':0,'or':1,'adc':2,'and':4,'sub':5,'xor':6,'cmp':7}[op]
        if -(1<<7) <= imm < (1<<7):
            self.raw(*pfx(w,rm=dst)); self.raw(0x83, modrm(digit,dst)); self.raw(imm&0xff)
        else:
            self.raw(*pfx(w,rm=dst)); self.raw(0x81, modrm(digit,dst)); self.u32(imm)
    def shift_imm(self,op,dst,n,w=8):
        digit={'shl':4,'shr':5,'sar':7}[op]
        self.raw(*pfx(w,rm=dst)); self.raw(0xC1, modrm(digit,dst)); self.raw(n&0xff)
    def setcc(self,cc,dst):
        # setcc dst(8bit) ; movzx dst, dst(8bit)
        self.raw(0x40|((dst>>3)&1)); self.raw(0x0F,0x90|cc,0xC0|(dst&7))
        self.raw(*pfx(8,reg=dst,rm=dst)); self.raw(0x0F,0xB6,modrm(dst,dst))
    def test_rr(self,a,b,w=8):
        self.raw(*pfx(w,reg=b,rm=a)); self.raw(0x85,modrm(b,a))
    def neg(self,r,w=8):
        self.raw(*pfx(w,rm=r)); self.raw(0xF7,modrm(3,r))
    def idiv(self,src,w=8):
        self.raw(0x52); self.raw(0x31,0xD2)
        self.raw(*pfx(w,reg=7,rm=src)); self.raw(0xF7,modrm(7,src))
    def pop(self,r):
        if r<8: self.raw(0x58|r)
        else: self.raw(0x41,0x58|(r&7))
    def push(self,r):
        if r<8: self.raw(0x50|r)
        else: self.raw(0x41,0x50|(r&7))
    def lea(self,dst,off,w=8):
        self.raw(*pfx(w,reg=dst,rm=R15)); self.raw(0x8D,modrm(dst,R15,2)); self.u32(off)
    def lea_rip(self,dst,pool_off,w=8):
        self.raw(*pfx(w)); self.raw(0x8D,modrm(dst,5,0)); self.ripdisp(pool_off)
    def dec(self,r,w=8):
        self.raw(*pfx(w,rm=r)); self.raw(0xFF,modrm(1,r))
    def store_imm8(self,off,imm):
        self.raw(0x41,0xC6,0x87); self.u32(off); self.raw(imm)
    def store_reg8(self,mem,src):
        self.raw(0x40|((mem>>3)&1)|(((src>>3)&1)<<2),0x88,modrm(src,mem,0))
    def mov_abs8_imm(self,rm,imm):
        self.raw(0x40|((rm>>3)&1),0xC6,modrm(0,rm,0)); self.raw(imm)
    def add_rm8_imm(self,rm,imm):
        self.raw(0x40|((rm>>3)&1),0x80,modrm(0,rm)); self.raw(imm)
    def sub_rr(self,dst,src,w=8):
        self.raw(*pfx(w,reg=dst,rm=src)); self.raw(0x2B,modrm(dst,src))
    def div_unsigned(self,src,w=8):
        self.raw(*pfx(w,reg=6,rm=src)); self.raw(0xF7,modrm(6,src))
    def xor_rr(self,dst,src,w=4):
        self.raw(*pfx(w,reg=src,rm=dst)); self.raw(0x31,modrm(src,dst))
    def syscall(self): self.raw(0x0F,0x05)

    # ---- SSE ----
    def movdqu_rip(self,xmm,pool_off,w=16):
        # w=32: VEX2 pp=10(F3) → vmovdqu ymm,[rip+disp32]（非对齐，避免 #GP）
        if w==32: self.raw(0xC5,0xFE,0x6F,modrm(xmm,5,0))
        else: self.raw(0xF3,0x0F,0x6F,modrm(xmm,5,0))
        self.ripdisp(pool_off)
    def movdqu_load(self,xmm,off,w=16):
        # VEX3 RXB=110 (B̄=0 扩展 base=r15), mmmmm=00001, pp=10
        if w==32: self.raw(0xC4,0xC1,0x7E,0x6F,modrm(xmm,R15,2)); self.u32(off)
        else: self.raw(0xF3,0x41,0x0F,0x6F,modrm(xmm,R15,2)); self.u32(off)
    def movdqu_store(self,xmm,off,w=16):
        if w==32: self.raw(0xC4,0xC1,0x7E,0x7F,modrm(xmm,R15,2)); self.u32(off)
        else: self.raw(0xF3,0x41,0x0F,0x7F,modrm(xmm,R15,2)); self.u32(off)
    def vex_rr(self,op,xd,xs1,xs2):
        # VEX.256.66.0F(.38).WIG
        if op=='vpaddd': self.raw(0xC5,0xFD,0xFE,modrm(xd,xs2))
        elif op=='vpmulld': self.raw(0xC4,0xE2,0x7D,0x40,modrm(xd,xs2))
    def sse_rr(self,op,xd,xs):
        if op=='paddd': self.raw(0x66,0x0F,0xFE,modrm(xd,xs))
        elif op=='pmulld': self.raw(0x66,0x0F,0x38,0x40,modrm(xd,xs))
        elif op=='psubd': self.raw(0x66,0x0F,0xFA,modrm(xd,xs))
    def movd(self,dst,xmm,w=4):
        self.raw(0x66,*pfx(w,reg=xmm,rm=dst)); self.raw(0x0F,0x7E,modrm(xmm,dst))

    def patch(self,code_len,pool_base):
        for pos,name in self.fix_jmp:
            rel=self.labels[name]-(pos+4)
            struct.pack_into('<i',self.buf,pos,rel)
        for pos,pool_off in self.fix_rip:
            # disp = (120+code_len+pool_off) - (120+pos+4)
            struct.pack_into('<i',self.buf,pos,code_len+pool_off-(pos+4))
        return bytes(self.buf)

# ---- ELF64 ----
EHDR=64; PHDR=56; BASE=0x400000; ENTRY_OFF=EHDR+PHDR
def elf(code, pool, scratch=1<<20):
    filesz=ENTRY_OFF+len(code)+len(pool)
    e=bytearray(64)
    e[0:16]=b'\x7fELF\x02\x01\x01\x00'+b'\x00'*8
    struct.pack_into('<HHIQQQIHHHHHH',e,16,
        2,62,1,BASE+ENTRY_OFF,EHDR,0,0,64,56,1,0,0,0)
    p=bytearray(56)
    struct.pack_into('<IIQQQQQQ',p,0,1,7,0,BASE,BASE,filesz,filesz+scratch,0x1000)
    return bytes(e)+bytes(p)+code+pool

def stats():
    return dict(entry=BASE+ENTRY_OFF,ehdr=EHDR,phdr=PHDR)
