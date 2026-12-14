#!/usr/bin/env python3
"""∴³ 第二后端：RISC-V RV64I 编码器 + 自写反汇编器（不依赖 riscv binutils）。"""
import struct
# ABI 名
ZERO,RA,SP,GP,TP,T0,T1,T2,S0,S1,A0,A1,A2,A3,A4,A5,A6,A7=range(18)
NAMES=['zero','ra','sp','gp','tp','t0','t1','t2','s0','s1','a0','a1','a2','a3','a4','a5','a6','a7']
for i in range(18,32): NAMES.append('t%d'%(i-5) if i<13 else 's%d'%(i-16) if i>=18 else 'x%d'%i)
NAMES=['zero','ra','sp','gp','tp','t0','t1','t2','s0','s1','a0','a1','a2','a3','a4','a5','a6','a7']+['x%d'%i for i in range(18,32)]

def R(f7,rs2,rs1,f3,rd,op): return ((f7&0x7f)<<25)|((rs2&31)<<20)|((rs1&31)<<15)|((f3&7)<<12)|((rd&31)<<7)|(op&0x7f)
def I(imm,rs1,f3,rd,op): return ((imm&0xfff)<<20)|((rs1&31)<<15)|((f3&7)<<12)|((rd&31)<<7)|(op&0x7f)
def S(imm,rs2,rs1,f3,op):
    v=imm&0xfff; return ((v>>5)<<25)|((rs2&31)<<20)|((rs1&31)<<15)|((f3&7)<<12)|((v&31)<<7)|(op&0x7f)
def B(imm,rs2,rs1,f3,op):
    v=imm&0x1fff
    return ((v>>12)<<31)|(((v>>5)&0x3f)<<25)|((rs2&31)<<20)|((rs1&31)<<15)|((f3&7)<<12)|(((v>>1)&0xf)<<8)|(((v>>11)&1)<<7)|(op&0x7f)
def U(imm,rd,op): return (imm<<12)|((rd&31)<<7)|(op&0x7f)
def J(imm,rd,op):
    v=imm&0x1fffff
    return ((v>>20)<<31)|(((v>>1)&0x3ff)<<21)|(((v>>11)&1)<<20)|(((v>>12)&0xff)<<12)|((rd&31)<<7)|(op&0x7f)

class Enc:
    def __init__(self): self.w=[]
    @property
    def off(self): return len(self.w)*4
    def raw(self,x): self.w.append(x&0xffffffff)
    def addi(self,rd,rs1,imm): self.raw(I(imm,rs1,0,rd,0x13))
    def add(self,rd,rs1,rs2): self.raw(R(0,rs2,rs1,0,rd,0x33))
    def sub(self,rd,rs1,rs2): self.raw(R(0x20,rs2,rs1,0,rd,0x33))
    def lui(self,rd,imm20): self.raw(U(imm20&0xfffff,rd,0x37))
    def auipc(self,rd,imm20): self.raw(U(imm20&0xfffff,rd,0x17))
    def ld(self,rd,rs1,imm): self.raw(I(imm,rs1,3,rd,0x03))
    def sd(self,rs2,rs1,imm): self.raw(S(imm,rs2,rs1,3,0x23))
    def beq(self,rs1,rs2,imm): self.raw(B(imm,rs2,rs1,0,0x63))
    def bne(self,rs1,rs2,imm): self.raw(B(imm,rs2,rs1,1,0x63))
    def blt(self,rs1,rs2,imm): self.raw(B(imm,rs2,rs1,4,0x63))
    def jal(self,rd,imm): self.raw(J(imm,rd,0x6f))
    def ecall(self): self.raw(0x73)
    def li(self,rd,val):
        v=val&((1<<64)-1)
        if -(1<<11)<=v<(1<<11): self.addi(rd,ZERO,v); return
        hi=(v+0x800)>>12; lo=v-(hi<<12)
        if lo>=0x800: lo-=0x1000; hi+=1
        if hi: self.lui(rd,hi&0xfffff)
        else: self.lui(rd,0)
        if lo or not hi: self.addi(rd,rd,lo)
    def lea_pc(self,rd,delta,pc_off):
        # delta 相对当前 pc；auipc 会把 (imm<<12) 加到 pc
        d=delta
        hi=(d+0x800)>>12; lo=d-(hi<<12)
        if lo>=0x800: lo-=0x1000; hi+=1
        self.auipc(rd,hi&0xfffff)
        if lo: self.addi(rd,rd,lo)
    def bytes(self): return b''.join(struct.pack('<I',x) for x in self.w)

# --- 自写反汇编器（用于生成码静态自验证） ---
def sxt(v,bits): return v-(1<<bits) if v&(1<<(bits-1)) else v
def dis(code):
    out=[]
    for i in range(0,len(code)-3,4):
        w=struct.unpack_from('<I',code,i)[0]; op=w&0x7f; rd=(w>>7)&31; f3=(w>>12)&7
        rs1=(w>>15)&31; rs2=(w>>20)&31; f7=(w>>25)&0x7f
        immI=sxt(w>>20,12)
        t='?'
        if op==0x33:
            t={'0':'add','0x20':'sub'}.get('0x%x'%f7 if f7 else '0','?')
            if f7==0 and f3==0: t='add'
            elif f7==0x20 and f3==0: t='sub'
            elif f7==0 and f3==7: t='and'
            elif f7==0 and f3==6: t='or'
            elif f7==0 and f3==4: t='xor'
            elif f7==0 and f3==1: t='sll'
            if t!='?': t='%-6s %s,%s,%s'%(t,NAMES[rd],NAMES[rs1],NAMES[rs2])
        elif op==0x13:
            m={0:'addi',4:'andi',6:'ori',7:'xori'}.get(f3,'?')
            if f3==1: m='slli'
            t='%-6s %s,%s,%d'%(m,NAMES[rd],NAMES[rs1],immI)
        elif op==0x37: t='%-6s %s,0x%x'%( 'lui',NAMES[rd],(w>>12)&0xfffff)
        elif op==0x17: t='%-6s %s,0x%x'%('auipc',NAMES[rd],(w>>12)&0xfffff)
        elif op==0x03 and f3==3: t='%-6s %s,%d(%s)'%('ld',NAMES[rd],immI,NAMES[rs1])
        elif op==0x23 and f3==3:
            imm=sxt((((w>>25)&0x7f)<<5)|((w>>7)&31),12)
            t='%-6s %s,%d(%s)'%('sd',NAMES[rs2],imm,NAMES[rs1])
        elif op==0x63:
            imm=(((w>>31)&1)<<12)|((((w>>25)&0x7f)>>1)<<5)|((((w>>7)&31)>>1)<<1)
            imm=sxt(imm,13)
            t='%-6s %s,%s,%d'%(['beq','bne','?','?','blt'][f3] if f3<5 else '?',NAMES[rs1],NAMES[rs2],imm)
        elif op==0x6f: t='%-6s %s,%d'%('jal',NAMES[rd],0)
        elif op==0x73 and w==0x73: t='ecall'
        out.append('%04x: %08x  %s'%(i,w,t))
    return out
