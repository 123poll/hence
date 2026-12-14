#!/usr/bin/env python3
"""∴³ 核心层：二维环面源码、词法、组合子展开、AST、规范化 IR。"""
import re, hashlib, json
from codegen import tokens, flat, flip, collect, expand, parse, WIDTH, COUNT

FILL='·'

def path(W,H):
    """机器/人类共用的蛇形列优先路径：从右下角起，最右列向上，逐列蛇形到最左列。"""
    p=[]
    for c in range(W-1,-1,-1):
        up = ((W-1-c)%2==0)
        rows = range(H-1,-1,-1) if up else range(H)
        for r in rows: p.append((r,c))
    return p

def tile(human,W):
    """把人类书写串铺成 W 列环面网格（按 path 顺序填入，填充 FILL）。"""
    s=re.sub(r'[\n\r\t\v\f]','',human)
    H=max(1,(len(s)+W-1)//W)
    g=[[FILL]*W for _ in range(H)]
    p=path(W,H)
    for i,ch in enumerate(s):
        r,c=p[i]; g[r][c]=ch
    return '\n'.join(''.join(row) for row in g)+'\n'

def grid_to_machine(text):
    """从网格沿 path 逆序读取 → 机器读视角的 1D 串。"""
    lines=[l for l in text.splitlines()]
    H=len(lines); W=max((len(l) for l in lines),default=0)
    g=[list(l.ljust(W,FILL)) for l in lines]
    p=path(W,H)
    return ''.join(g[r][c] for r,c in reversed(p) if g[r][c]!=FILL)

def grid_check(text):
    lines=text.splitlines()
    W=len(lines[0]) if lines else 0
    bad=[i for i,l in enumerate(lines) if len(l)!=W]
    return dict(width=W,height=len(lines),ragged=bad,path_len=W*len(lines))

def read_source(src,grid=False,human=True):
    """返回 (机器读视角串, token 流, 元信息)"""
    if grid:
        m=grid_to_machine(src)
        return m, tokens(m,human=False), dict(mode='grid',**grid_check(src))
    if not human:
        m=re.sub(r'[\n\r\t\v\f]','',src)
        return m, tokens(m,human=False), dict(mode='forward-linear')
    m=''.join(flat(tokens(src,human=True)))
    return m, tokens(src,human=True), dict(mode='reversed-linear')

def build_ast(src,grid=False,lib_machine='',human=True):
    m,ts,meta=read_source(src,grid,human)
    if lib_machine:
        m=lib_machine+m; ts=tokens(m,human=False)
        meta=dict(meta,lib=True)
    mac={}; ast=parse(expand(collect(ts,mac),mac))
    return m,ast,mac,meta

def ir_of(ast,mac,meta):
    """规范化 IR：与源码布局无关，可序列化、可哈希、可重建（确定性构建）。"""
    def norm(a):
        out=[]
        for n in a:
            if n[0]=='if': out.append(['if',norm(n[1]),norm(n[2])])
            elif n[0]=='loop': out.append(['loop',norm(n[1])])
            elif n[0]=='unroll': out.append(['unroll',n[1],norm(n[2])])
            elif n[0]=='seq': out.append(['seq',norm(n[1])])
            elif n[0]=='meta': out.append(['meta',n[1],norm(n[2])])
            elif n[0]=='lit': out.append(['lit',n[1]])
            elif n[0]=='width': out.append(['width',n[1]])
            else: out.append([n[0]])
        return out
    d=dict(version=1,target='∴³',mode=meta['mode'],macros={str(k):norm(v) for k,v in mac.items()},program=norm(ast))
    blob=json.dumps(d,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
    return dict(doc=d,blob=blob,sha256=hashlib.sha256(blob).hexdigest())

def ast_from_ir(doc):
    def den(a):
        out=[]
        for n in a:
            if n[0]=='if': out.append(('if',den(n[1]),den(n[2])))
            elif n[0]=='loop': out.append(('loop',den(n[1])))
            elif n[0]=='unroll': out.append(('unroll',n[1],den(n[2])))
            elif n[0]=='seq': out.append(('seq',den(n[1])))
            elif n[0]=='meta': out.append(('meta',n[1],den(n[2])))
            elif len(n)==2: out.append((n[0],n[1]))
            else: out.append((n[0],))
        return out
    return den(doc['program']), {int(k):den(v) for k,v in doc['macros'].items()}

def count_ast(a):
    t=0
    for n in a:
        if n[0]=='if': t+=count_ast(n[1])+count_ast(n[2])
        elif n[0] in ('loop','seq'): t+=count_ast(n[1])
        elif n[0]=='unroll': t+=count_ast(n[2])*n[1]
        elif n[0]=='meta': t+=count_ast(n[2])
        else: t+=1
    return t
