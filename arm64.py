#!/usr/bin/env python3
"""∴³ 第三/第四后端：AArch64 (ARM64) 编码器 + 自写解码器（不依赖 aarch64 binutils）。"""
import struct

EM_AARCH64=183
def movz(rd,imm16,hw=0): return 0xD2800000 | ((hw&3)<<21) | ((imm16&0xffff)<<5) | rd
def movk(rd,imm16,hw=0): return 0xF2800000 | ((hw&3)<<21) | ((imm16&0xffff)<<5) | rd
def adr(rd,imm21):
    v=imm21&0x1fffff
    return 0x10000000 | ((v&3)<<29) | (((v>>2)&0x7ffff)<<5) | rd
SVC=0xD4000001; RET=0xD65F03C0; NOP=0xD503201F
def orr_imm(rd,rn,imm): return 0xB2400000 | (imm<<10) | (rn<<5) | rd   # 简化占位

class Enc:
    def __init__(self): self.w=[]
    @property
    def off(self): return len(self.w)*4
    def raw(self,x): self.w.append(x&0xffffffff)
    def li(self,rd,val):
        v=val&((1<<64)-1); first=True
        for hw in range(4):
            part=(v>>(16*hw))&0xffff
            if part or first:
                self.raw(movk(rd,part,hw) if not first else movz(rd,part,hw)); first=False
    def adr(self,rd,delta): self.raw(adr(rd,delta))
    def svc(self): self.raw(SVC)
    def bytes(self): return b''.join(struct.pack('<I',x) for x in self.w)

def dis(code,base=0):
    out=[]
    for i in range(0,len(code)-3,4):
        w=struct.unpack_from('<I',code,i)[0]; rd=w&31; rn=(w>>5)&31
        t='?'
        if (w&0x7F800000)==0x52800000: t='movz x%d,#0x%x,lsl#%d'%(rd,(w>>5)&0xffff,(w>>21)&3)
        elif (w&0x7F800000)==0x72800000: t='movk x%d,#0x%x,lsl#%d'%(rd,(w>>5)&0xffff,(w>>21)&3)
        elif (w&0x1F000000)==0x10000000:
            imm=(((w>>29)&3)|((w>>5)&0x7ffff)<<2)
            if imm&(1<<20): imm-=1<<21
            t='adr x%d,%+d'%(rd,imm)
        elif w==SVC: t='svc #0'
        elif w==RET: t='ret'
        elif w==NOP: t='nop'
        elif (w&0x7F800000)==0x32000000: t='orr x%d,x%d,#0x%x'%(rd,rn,(w>>10)&0xfff)
        out.append('%04x: %08x  %s'%(i,w,t))
    return out
