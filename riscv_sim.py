#!/usr/bin/env python3
"""∴⁶ RV64IM 指令集解释器：执行 ∴⁶ 生成的 RISC-V ELF64 机器码。
不依赖 qemu；模拟 32 个整数寄存器、内存、ecall(read/write/exit)。
这把历代"无 qemu 只能静态验证"的缺口补成**可实跑**。"""
import struct, sys
BASE=0x400000; ENTRY=120

def sxt(v,bits): return v-(1<<bits) if v&(1<<(bits-1)) else v
M=(1<<64)-1

class CPU:
    def __init__(self,code,stdin=b'',mem=2<<20):
        self.m=bytearray(mem)
        self.m[ENTRY:ENTRY+len(code)]=code
        self.r=[0]*32; self.pc=BASE+ENTRY
        self.stdin=bytearray(stdin); self.pos=0; self.out=bytearray()
        self.steps=0; self.maxsteps=20_000_000
    def ld(self,a,n=8): return int.from_bytes(self.m[a-BASE:a-BASE+n],'little')
    def st(self,a,v,n=8): self.m[a-BASE:a-BASE+n]=(v&M).to_bytes(n,'little')
    def A(self,off): return BASE+off
    def run(self):
        while self.steps<self.maxsteps:
            self.steps+=1
            ins=self.ld(self.pc,4); pc=self.pc
            op=ins&0x7f; rd=(ins>>7)&31; f3=(ins>>12)&7
            rs1=(ins>>15)&31; rs2=(ins>>20)&31; f7=(ins>>25)&0x7f
            immI=sxt((ins>>20)&0xfff,12)
            immS=sxt(((ins>>25)<<5)|((ins>>7)&31),12)
            immB=sxt((((ins>>31)&1)<<12)|(((ins>>7)&1)<<11)|
                     (((ins>>25)&0x3f)<<5)|(((ins>>8)&0xf)<<1),13)
            immU=sxt((ins>>12)&0xfffff,20)<<12
            immJ=sxt((((ins>>31)&1)<<20)|(((ins>>12)&0xff)<<12)|
                     (((ins>>20)&1)<<11)|(((ins>>21)&0x3ff)<<1),21)
            a=self.r[rs1]; b=self.r[rs2]; npc=pc+4
            if op==0x33:                    # R 型 (RV64I + M)
                if f7==1:
                    if f3==0: v=(a*b)&M                      # mul
                    elif f3==4: v=(a//b) if b else M        # divu
                    elif f3==5: v=(a//b if b else M)        # div (signed fallback)
                    elif f3==6: v=(a%b if b else a)         # remu
                    elif f3==7: v=(a%b if b else a)         # rem
                    else: v=0
                elif f7==0x20: v=(a-b)&M if f3==0 else ((sxt(a,64)>>(b&63))&M) if f3==5 else 0
                else:
                    v={0:(a+b)&M if f7==0 else (a-b)&M,
                       1:(a<<(b&63))&M, 2:(sxt(a,64)<sxt(b,64))&1,
                       3:(a<b)&1, 4:(a^b)&M, 5:(a>>(b&63))&M,
                       6:(a|b)&M, 7:(a&b)&M}.get(f3,0)
                self.r[rd]=v&M
            elif op==0x13:                  # I 型算术 / slti[u]
                v={0:(a+immI)&M,1:(a<<(immI&63))&M,
                   2:int(sxt(a,64)<immI),3:int(a<(immI&M)),
                   4:(a^(immI&M))&M,5:(a>>(immI&63))&M if f3==5 else ((sxt(a,64)>>(immI&63))&M),
                   6:(a|(immI&M))&M,7:(a&(immI&M))&M}.get(f3,0)
                if f3==5 and f7==0x20: v=(sxt(a,64)>>(immI&63))&M
                self.r[rd]=v&M
            elif op==0x03:                  # load
                ad=(a+immI)&M; sz={0:1,1:2,2:4,3:8,4:1,5:2,6:4}[f3]
                v=self.ld(ad,sz)
                if f3 in (0,4): v=sxt(v,sz*8) if f3==0 else v
                self.r[rd]=v&M
            elif op==0x23:                  # store
                self.st((a+immS)&M,self.r[rs2],{0:1,1:2,2:4,3:8}[f3])
            elif op==0x63:                  # branch
                t={'beq':a==b,'bne':a!=b,'blt':sxt(a,64)<sxt(b,64),
                   'bge':sxt(a,64)>=sxt(b,64),'bltu':a<b,'bgeu':a>=b}
                if [f3==0,f3==1,f3==4,f3==5,f3==6,f3==7][0] and a==b: npc=pc+immB
                elif f3==1 and a!=b: npc=pc+immB
                elif f3==4 and sxt(a,64)<sxt(b,64): npc=pc+immB
                elif f3==5 and sxt(a,64)>=sxt(b,64): npc=pc+immB
                elif f3==6 and a<b: npc=pc+immB
                elif f3==7 and a>=b: npc=pc+immB
            elif op==0x6f:                  # jal
                if rd: self.r[rd]=(pc+4)&M
                npc=pc+immJ
            elif op==0x37: self.r[rd]=immU&M                      # lui
            elif op==0x17: self.r[rd]=(pc+immU-BASE+BASE)&M if False else (pc+immU)&M  # auipc
            elif op==0x67:                  # jalr
                if rd: self.r[rd]=(pc+4)&M
                npc=(a+immI)&~1
            elif op==0x73:                  # ecall
                a7=self.r[17]; a0=self.r[10]; a1=self.r[11]; a2=self.r[12]
                if a7==63:                  # read
                    n=min(a2,max(0,len(self.stdin)-self.pos))
                    if n: self.m[a1-BASE:a1-BASE+n]=self.stdin[self.pos:self.pos+n]; self.pos+=n
                    self.r[10]=n
                elif a7==64:                # write
                    self.out+=bytes(self.m[a1-BASE:a1-BASE+a2])
                    self.r[10]=a2
                elif a7==93:                # exit
                    return dict(rc=a0&0xff,out=bytes(self.out),steps=self.steps,reason='exit')
                else: pass
            else:
                return dict(rc=1,out=bytes(self.out),steps=self.steps,
                            reason='未知 opcode 0x%02x @0x%x'%(op,pc))
            self.pc=npc
        return dict(rc=1,out=bytes(self.out),steps=self.steps,reason='步数上限')

def run(code,stdin=b''):
    return CPU(code,stdin).run()

def run_elf(path,stdin=b''):
    d=open(path,'rb').read(); cl=backend_code_len(d)
    return run(d[ENTRY:ENTRY+cl] if cl else d[ENTRY:],stdin)

def backend_code_len(d):
    import struct
    if d[13:16]==b'H1\x00': return struct.unpack_from('<I',d,9)[0]
    return None
