#!/usr/bin/env python3
"""一次性生成器：产出 h6c_stage1.h6 —— 用 ∴ 机器源码书写的编译器。

之后编译它只需原生 ELF `h6c`，运行时链里没有 Python：
    ./h6c < h6c_stage1.h6 > h6c_stage1
stage1 读 `0 1 + !` 子集的 ∴ 源码，输出可执行 ELF64。
"""
import h6c_bootstrap as B
RESERVED=set('01DSX+-*?!<>=&|^~[],.:@WHBA{}')
OUTBUF=0x20000; PTR=0x28; ISLOT=0x30

def lit(v):
    if chr(v) not in RESERVED: return chr(v)
    for a in range(256):
        b=(v-a)&255
        if chr(a) not in RESERVED and chr(b) not in RESERVED:
            return chr(a)+chr(b)+'+'
    raise ValueError(v)
def C(v):
    """小常量：用 H(<<4) 链构造 0x100 / 0x20000 / 0x200000。"""
    if v==0x100: return '1HH'
    if v==0x20000: return lit(2)+'HHHH'
    if v==0x200000: return lit(2)+'HHHHH'
    raise ValueError(v)
def RD32(slot): return lit(slot)+'W'
def WR32(slot,expr):
    """把 expr 产生的 32 位值写到 [r15+slot] 的 4 个字节。"""
    o=expr
    for k in range(4):
        if k: o+='B'
        o+='D'+lit(0xff)+'&'+lit(slot+k)+':'
    return o+'X'
def WRAT(base,k,expr):
    """把 expr 值写到 [r15+base+k..+k+3]。"""
    o=expr
    for j in range(4):
        if j: o+='B'
        o+='D'+lit(0xff)+'&'+C(base)+lit(k+j)+'+'+':'
    return o+'X'
def EMIT(b):
    return (lit(b)+C(0x20000)+RD32(PTR)+'+'+':'+
            WR32(PTR,RD32(PTR)+'1+'))
# 规则发射串（与 h6c 自身规则逐字节一致）
d,_,_,_=B.rules(); RULES={}
for ch in '01+!':
    e=B.E(); d[ch](e); RULES[ch]=list(bytes(e.patch(0,0)))
_e=B.E(); d['exit'](_e); EXIT=list(bytes(_e.patch(0,0)))
_p=B.E(); d['prologue'](_p); PROLOGUE=list(bytes(_p.patch(0,0)))

# ELF64 头模板 120 B（filesz/memsz 运行时回填）
import struct
hdr=bytearray(120)
hdr[0:16]=b'\x7fELF\x02\x01\x01\x00'+b'\x00'*8
struct.pack_into('<HHIQQQIHHHHHH',hdr,16,2,62,1,0x400078,64,0,0,64,56,1,0,0,0)
struct.pack_into('<IIQQQQQQ',hdr,64,1,7,0,0x400000,0x400000,0,0,0x1000)

S=[]
S.append(',');                                  # 读源码 → n
S.append(WR32(PTR,lit(120)))                   # outptr = 120
S.append(WR32(ISLOT,'0'))                      # i = 0
for i,b in enumerate(hdr):                     # 写头模板
    S.append(lit(b)+C(0x20000)+lit(i)+'+'+':')
S.append(''.join(EMIT(x) for x in PROLOGUE))   # 产物运行时基址
S.append('[')
# 取源码字节 c
cfrag=C(0x100)+RD32(ISLOT)+'+'+'@'
S.append(cfrag)
for ch,bs in RULES.items():
    body=''.join(EMIT(x) for x in bs)
    S.append('D'+lit(ord(ch))+'='+'{'+body+'}')
S.append('X')
S.append(WR32(ISLOT,RD32(ISLOT)+'1+'))
S.append('1-D')   # 递减并复制：] 吃掉副本，真 counter 留栈
S.append(']')
S.append(''.join(EMIT(x) for x in EXIT))       # 追加 exit
S.append(WRAT(0x20000,96,RD32(PTR)))           # p_filesz = outptr
S.append(WRAT(0x20000,104,C(0x200000)))        # p_memsz = 2 MiB
S.append(RD32(PTR)+'A')                        # 一次 write 输出

out=''.join(S)
if __name__=='__main__':
    p='h6c_stage1.h6'
    open(p,'wb').write(out.encode('latin-1'))
    print('已生成 %s | ∴ 源码 %d B | 规则 %s | exit %d B'%(p,len(out),{k:len(v) for k,v in RULES.items()},len(EXIT)))
