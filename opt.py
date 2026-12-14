#!/usr/bin/env python3
"""∴³ 优化器：AST 级窥孔 + 常量段折叠 + 死栈操作消除 + 编译期展开。"""
import core, ctfe

PURE=set('↦ ↤ ⊗ ⊘ ⊜ ∧ ∨ ⊕ ≪ ≫ ≍ ‹ ⊤ ⊥ ∘ ∖ ↷ ↶ ⌣ ◁ ▷ ↺ ◆ ◇ ⧉ ⊞ ⊠ ⊬ lit width'.split())
DROP_PAIRS=[(('∘',),('∖',)),(('↷',),('↷',)),(('⊥',),('↦',)),(('⊤',),('⊗',)),(('⊤',),('∧',)),(('⊥',),('∨',))]

def peep(a):
    out=[];i=0;removed=0
    while i<len(a):
        x=a[i]
        if i+1<len(a) and (x,a[i+1]) in DROP_PAIRS:
            removed+=2;i+=2;continue
        n=tuple(x)
        if n[0]=='seq':
            sub=peep(n[1])[0];out+=sub;removed+=0;i+=1;continue
        new=[n[0]]
        if n[0]=='if': new+=[peep(n[1])[0],peep(n[2])[0]]
        elif n[0]=='loop': new+=[peep(n[1])[0]]
        elif n[0]=='unroll': new+=[n[1],peep(n[2])[0]]
        elif n[0]=='meta': new+=[n[1],peep(n[2])[0]]
        elif len(n)==2: new.append(n[1])
        out.append(tuple(new));i+=1
    return out,removed

def fold_segments(a):
    """折叠不含控制流的连续常量段；跨过控制流节点后停止（栈状态未知）。"""
    e=ctfe.Engine(); out=[]; i=0; folded=0; poison=False
    while i<len(a):
        if a[i][0] not in PURE:
            poison=True; e=ctfe.Engine()
        if poison:
            out.append(a[i]); i+=1; continue
        j=i
        try:
            while j<len(a) and a[j][0] in PURE:
                e.run([a[j]]); j+=1
        except ctfe.Unspecializable:
            j=i; poison=True
        if j>i:
            for v in e.st:
                out.append(('lit', str(v) if isinstance(v,int) else v.decode('utf-8','replace')))
            folded+=j-i; i=j; continue
        out.append(a[i]); i+=1
    return out,folded

def optimize(ast,level=2):
    s=dict(before=core.count_ast(ast),peephole=0,folded=0,after=0)
    if level<1: s['after']=s['before']; return ast,s
    a,rm=peep(ast); s['peephole']=rm
    if level>=2: a,fo=fold_segments(a); s['folded']=fo
    s['after']=core.count_ast(a)
    return a,s
