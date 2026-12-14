#!/usr/bin/env python3
"""6b：生成 h6c_stage2.h6 —— 一份用 ∴ 机器源码书写的「全规则编译器」。

它覆盖 h6c 的全部原语规则 + 结构化 kind 处理，能编译 h6c 接受的任意源码，
包括它自己（自托管闭环由 h6c_stage2 < h6c_stage2.h6 == h6c_stage2 验证）。
"""
import struct, h6c_bootstrap as B
d,delta,kinds,need=B.rules()
RESERVED=set(d)|set(kinds)|{'prologue','exit'}
PTR=0x28; ISLOT=0x30; CNT=0x40; CNT2=0x44; TMP=0x48; TMP2=0x4c; FLAG=0x50; VAL=0x38; OFF=0x3c

def lit(v):
    if chr(v) not in RESERVED: return chr(v)
    for a in range(256):
        b=(v-a)&255
        if chr(a) not in RESERVED and chr(b) not in RESERVED: return chr(a)+chr(b)+'+'
    raise ValueError(v)
def C(v):
    return {0x100:'1HH',0x12000:lit(18)+'HHH',0x13000:lit(19)+'HHH',
            0x20000:lit(2)+'HHHH',0x200000:lit(2)+'HHHHH'}[v]
def RD32(slot): return lit(slot)+'W'
def WR32(slot,expr):
    o=expr
    for k in range(4):
        if k: o+='B'
        o+='D'+lit(0xff)+'&'+lit(slot+k)+':'
    return o+'X'
def WRAT(base,k,expr):
    o=expr
    for j in range(4):
        if j: o+='B'
        o+='D'+lit(0xff)+'&'+C(base)+(lit(k+j)+'+' if k+j else '')+':'
    return o+'X'
def EMIT(b): return EMITV(lit(b))
def EMITV(vf):
    return vf+C(0x20000)+RD32(PTR)+'+'+':'+WR32(PTR,RD32(PTR)+'1+')
def STVAR32(base,val,off):
    return WR32(VAL,val)+WR32(OFF,off)+''.join(
        RD32(VAL)+('B'*k if k else '')+lit(0xff)+'&'+C(base)+RD32(OFF)+'+'+(lit(k)+'+' if k else '')+':'
        for k in range(4))
def LDVAR32(base,off): return off+C(base)+'+'+'W'
def cfrag(): return C(0x100)+RD32(ISLOT)+'+'+'@'

# 规则串（与 h6c 逐字节一致）
R={}
order=[k for k in d if k not in ('prologue','exit')]
for ch in order:
    e=B.E(); d[ch](e); R[ch]=list(bytes(e.patch(0,0)))
for k in ('prologue','exit'):
    e=B.E(); d[k](e); R[k]=list(bytes(e.patch(0,0)))

TMPL_BACK=[0x58,0x48,0x85,0xC0,0x0F,0x85,0,0,0,0]  # pop/test/jnz
TMPL_IF=[0x58,0x48,0x85,0xC0,0x0F,0x84,0,0,0,0]    # pop/test/jz
def BODY_OPEN():    # '[' : 记录回跳点
    return (STVAR32(0x12000,RD32(PTR),RD32(CNT)+lit(4)+'*')+
            WR32(CNT,RD32(CNT)+'1+'))
def BODY_CLOSE():   # ']' : 发射条件回跳并回填 rel32
    return (WR32(CNT,RD32(CNT)+'1-')+
            WR32(TMP,RD32(PTR))+
            WR32(TMP2,LDVAR32(0x12000,RD32(CNT)+lit(4)+'*')+RD32(TMP)+'-'+lit(10)+'-')+
            ''.join(EMIT(x) for x in TMPL_BACK)+
            STVAR32(0x20000,RD32(TMP2),RD32(TMP)+lit(6)+'+'))
def BODY_IFOPEN():  # '{'
    return (WR32(TMP,RD32(PTR))+
            STVAR32(0x13000,RD32(TMP),RD32(CNT2)+lit(4)+'*')+
            WR32(CNT2,RD32(CNT2)+'1+')+
            ''.join(EMIT(x) for x in TMPL_IF))
def BODY_IFCLOSE(): # '}'
    return (WR32(CNT2,RD32(CNT2)+'1-')+
            WR32(TMP,LDVAR32(0x13000,RD32(CNT2)+lit(4)+'*'))+
            WR32(TMP2,RD32(PTR)+RD32(TMP)+'-'+lit(10)+'-')+
            STVAR32(0x20000,RD32(TMP2),RD32(TMP)+lit(6)+'+'))
BODIES={'[':BODY_OPEN(),']':BODY_CLOSE(),'{':BODY_IFOPEN(),'}':BODY_IFCLOSE()}
for ch in order: BODIES[ch]=''.join(EMIT(x) for x in R[ch])

import struct as _s
hdr=bytearray(120)
hdr[0:16]=b'\x7fELF\x02\x01\x01\x00'+b'\x00'*8
_s.pack_into('<HHIQQQIHHHHHH',hdr,16,2,62,1,0x400078,64,0,0,64,56,1,0,0,0)
_s.pack_into('<IIQQQQQQ',hdr,64,1,7,0,0x400000,0x400000,0,0,0x1000)

S=[',',WR32(PTR,lit(120)),WR32(ISLOT,'0'),WR32(CNT,'0'),WR32(CNT2,'0')]
for i,b in enumerate(hdr): S.append(lit(b)+C(0x20000)+lit(i)+'+'+':')
S.append(''.join(EMIT(x) for x in R['prologue']))
S.append('[')
S.append(WR32(FLAG,'1'))
for ch in order+list(kinds):
    S.append(cfrag()+lit(ord(ch))+'='+'{'+WR32(FLAG,'0')+BODIES[ch]+'}')
S.append(RD32(FLAG)+'{'+EMIT(0x6A)+EMITV(cfrag())+'}')
S.append(WR32(ISLOT,RD32(ISLOT)+'1+'))
S.append('1-D')
S.append(']')
S.append(''.join(EMIT(x) for x in R['exit']))
S.append(WRAT(0x20000,96,RD32(PTR)))
S.append(WRAT(0x20000,104,C(0x200000)))
S.append(RD32(PTR)+'A')

if __name__=='__main__':
    out=''.join(S); open('h6c_stage2.h6','wb').write(out.encode('latin-1'))
    print('h6c_stage2.h6 | ∴ 源码 %d B | 规则 %d | kind %d | 分支 %d'%(
        len(out),len(order),len(kinds),len(order)+len(kinds)))
