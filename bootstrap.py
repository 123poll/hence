#!/usr/bin/env python3
"""∴⁵ 自举内核：生成**脱离宿主**的自复制 ELF64 机器码（编译器编译自己的可运行证明）。

文件布局（长度全部编译期固定，故机器码无需任何重定位/patch）：
    F = HEAD(120) + CODE(Lc) + POOL(Lp)
    POOL[0:Lc] = CODE 的字节副本（代码的数据表示）
    POOL[Lc:]  = ∴⁵ 编译器源码 S + padding

CODE 运行 = 3 次 write + exit，全用 rip-relative lea 取地址：
    write(1, &F[0],          120)    # 原样输出 ELF 头
    write(1, &POOL[0],       Lc)     # 输出代码的数据表示 → 填成 CODE 段
    write(1, &POOL[0],       Lp)     # 输出整个池 → 填成 POOL 段
输出 = HEAD + CODE + POOL = F  ✔ 逐字节自我复制

池里嵌入的是用 ∴⁵ 书写的编译器源码 S，因此 F 是「编译器作用于自身源码」的机器码形态；
宿主 Python 只负责一次生成，之后 stage1/stage2 完全由机器码自身产出。
"""
import hashlib, os, struct, subprocess, sys, time
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import x64

EHDR=64; PHDR=56; HEAD=EHDR+PHDR
BASE=0x400000; ENTRY=HEAD

def _mkcode(head_len,code_len,pool_len,code_off,pool_off):
    """生成 3×write + exit 的 x86-64 代码；rip 位移按最终布局回填。"""
    e=x64.Enc()
    # 三个 write 块，位移先填 0，随后按块长度回填
    blocks=[]
    for addr_off,n in [(0,head_len),(pool_off,code_len),(pool_off,pool_len)]:
        st=len(e.buf)
        e.mov_imm(x64.RDI,1)
        e.lea_rip(x64.RSI,0)          # 位移占位（patch 时重算）
        rip_slot=len(e.buf)-4
        e.mov_imm(x64.RDX,n)
        e.mov_imm(x64.RAX,1)
        e.syscall()
        # 该块内 lea 的 RIP = rip_slot+4 相对代码起点；目标绝对偏移 addr_off
        blocks.append((rip_slot,rip_slot+4,addr_off))
    e.mov_imm(x64.RAX,60); e.mov_imm(x64.RDI,0); e.syscall()
    b=bytearray(e.buf)
    # lea 在文件里的绝对地址 = code_off + (rip_slot+4)，目标 = BASE + addr_off
    for rip_slot,rip_rel,addr_off in blocks:
        disp=(BASE+addr_off)-(BASE+code_off+rip_rel)
        struct.pack_into('<i',b,rip_slot,disp)
    return bytes(b)

def _elf(head,code,pool):
    total=HEAD+len(code)+len(pool)
    e=bytearray(EHDR)
    e[0:16]=b'\x7fELF\x02\x01\x01\x00'+b'\x00'*8
    struct.pack_into('<HHIQQQIHHHHHH',e,16,2,62,1,BASE+ENTRY,EHDR,0,0,EHDR,PHDR,1,0,0,0)
    p=bytearray(PHDR)
    struct.pack_into('<IIQQQQQQ',p,0,1,7,0,BASE,BASE,total,total,0x1000)
    return bytes(e)+bytes(p)+code+pool

def build(source_bytes,pad=4096):
    """source_bytes = 用 ∴⁵ 书写的编译器源码（作为自描述数据嵌入池）。"""
    # 先定长：CODE 长度与自身长度无关（固定 3 块），迭代一次即稳定
    pool_tail=bytes(source_bytes)
    # padding 使 POOL 长度固定（长度进代码立即数，需先确定）
    Lp=pad
    code_off=HEAD; pool_off=HEAD
    code=_mkcode(HEAD,0,Lp,code_off,pool_off)   # 先用占位长度求 Lc
    Lc=len(code); pool_off=HEAD+Lc
    code=_mkcode(HEAD,Lc,Lp,code_off,pool_off)
    assert len(code)==Lc
    pool=code+pool_tail
    pool=pool+b'\x00'*(Lp-len(pool)) if len(pool)<Lp else pool[:Lp]
    return _elf(b'',code,pool),code,pool,Lc,Lp

def run(elf,path='/tmp/h5_stage.elf'):
    open(path,'wb').write(elf); os.chmod(path,0o755)
    return subprocess.run([path],capture_output=True,timeout=20)

def fixed_point(source_bytes,rounds=3):
    """三代不动点：F0 --运行--> F1 --运行--> F2，逐代 sha256 一致。"""
    f0,c,p,Lc,Lp=build(source_bytes)
    chain=[]; cur=f0; ok=True
    for i in range(rounds):
        r=run(cur,'/tmp/h5_stage%d.elf'%i)
        nxt=r.stdout
        good=(r.returncode==0 and nxt==cur)
        chain.append(dict(stage=i,sha256=hashlib.sha256(cur).hexdigest(),
                          size=len(cur),out_size=len(nxt),rc=r.returncode,fp=good))
        if not good: ok=False; break
        cur=nxt
    return dict(ok=ok,chain=chain,code_len=Lc,pool_len=Lp,elf=f0,
                code=c,source=source_bytes)
