#!/usr/bin/env python3
"""∴³ 源码映射：机器码偏移 ↔ 源码符号 ↔ 蛇形网格坐标，带注解反汇编。
补上「调试变成数学证明」的缺口：每条生成指令都能对回一个源码符号。"""
import subprocess, os, re, json
import core, backend

DIS_NAME={'⊤':'压1','⊥':'压0','↦':'加','↤':'减','⊗':'乘','⊘':'除','⊜':'取模',
 '∧':'与','∨':'或','⊕':'异或','≪':'左移','≫':'右移','≍':'判等','‹':'判小于',
 '∘':'dup','∖':'drop','↷':'swap','↶':'over','!':'打印','⌣':'拼接','◁':'首字符',
 '▷':'去首','↺':'长度','◆':'读内存','◇':'写内存','⧉':'打包向量','⊞':'向量加',
 '⊠':'向量乘','⊬':'解包','☷':'裸syscall','?':'条件','⟲':'循环','⟰':'编译期展开',
 '∶':'定义组合子','⊛':'调用组合子','lit':'字面量','width':'宽度','if':'条件',
 'loop':'循环','unroll':'展开','seq':'块','meta':'元执行','¹':'8位','²':'16位',
 '⁴':'32位','⁸':'64位'}

def coords(machine,grid_text=None,W=9):
    """机器串第 k 个字符 → (row,col)；非网格模式给出路径序号。"""
    if not grid_text: return {i:('1D',0,i) for i in range(len(machine))}
    lines=grid_text.splitlines(); H=len(lines); w=max(len(l) for l in lines)
    p=core.path(w,H)
    # path 顺序是机器读的**反序**，第 k 个机器字符位于 path[-(k+1)]
    out={}
    for k in range(len(machine)):
        idx=len(p)-1-k
        out[k]=('2D',*p[idx]) if 0<=idx<len(p) else ('2D',-1,-1)
    return out

def annotate(elf_bytes,code,cg,machine,grid_text=None):
    """返回带注解的反汇编行列表与映射 JSON。"""
    tmp='/tmp/h1_map_%d.bin'%os.getpid(); open(tmp,'wb').write(code)
    r=subprocess.run(['objdump','-D','-b','binary','-m','i386:x86-64','-M','intel',tmp],capture_output=True,text=True)
    lines=[]
    for l in r.stdout.splitlines():
        m=re.match(r'\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)',l)
        if m: lines.append((int(m.group(1),16),m.group(2).strip(),m.group(3)))
    cm=coords(machine,grid_text)
    ins=[]
    for off,hx,txt in lines:
        hit=[k for k in cg.marks if k[0]<=off<k[1]]
        if hit:
            a,b,c,repr_,idx=min(hit,key=lambda k:k[1]-k[0]); sym=DIS_NAME.get(c,c)
            ci=min(idx,len(machine)-1) if machine else 0
            src=cm.get(ci,('-',0,0))
            ins.append(dict(off=off,hex=hx,asm=txt,symbol=c,meaning=sym,
                            ast=repr_,node_index=idx,source=list(src)))
        else:
            ins.append(dict(off=off,hex=hx,asm=txt,symbol='∅',meaning='编译器尾声/合成',
                            ast='',node_index=-1,source=['-',0,0]))
    return ins

def format(ins,limit=60):
    out=['--- ∴³ 源码映射反汇编 ---','偏移   机器码                指令                         源码符号  含义']
    for d in ins[:limit]:
        out.append('%04x   %-24s %-28s %-8s %s%s'%(
            d['off'],d['hex'][:24],d['asm'][:28],d['symbol'],d['meaning'],
            ' @%s%s'%(d['source'][0],tuple(d['source'][1:])) if d['source'][0]!='-' else ''))
    if len(ins)>limit: out.append('... 共 %d 条指令'%len(ins))
    return '\n'.join(out)
