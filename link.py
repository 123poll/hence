#!/usr/bin/env python3
"""∴³ 编译期链接器：多模块合并 + 组合子编号重定位 + 跨模块内联。
链接完全在编译期完成，生成物仍是单 LOAD、无符号表、无重定位节的 ELF。"""
import sys
from codegen import tokens, flat, collect, expand, parse
import core

def module_tokens(path,grid=False):
    src=open(path,encoding='utf-8').read()
    m,_,meta=core.read_source(src,grid)
    return tokens(m,human=False),m

def relink(paths,grid=False,verbose=False):
    """返回 (合并后机器串, 重定位报告)。"""
    mods=[]
    for p in paths:
        ts,m=module_tokens(p,grid)
        defs=set(t[1] for t in ts if t[0]=='∶')
        refs=set(t[1] for t in ts if t[0]=='⊛')
        mods.append(dict(path=p,ts=ts,m=m,defs=defs,refs=refs))
    # 全局定义表：原 id → 归属模块
    owner={}
    for i,md in enumerate(mods):
        for d in md['defs']:
            if d not in owner: owner[d]=i
    # 新编号：按 (原id, 模块序) 稳定分配
    keys=sorted({(d,i) for i,md in enumerate(mods) for d in md['defs']})
    newid={(d,i):k+1 for k,(d,i) in enumerate(keys)}
    # 每模块局部解析表
    maps=[]
    for i,md in enumerate(mods):
        mp={}
        for r in md['refs']:
            j=i if r in md['defs'] else owner.get(r)
            if j is None:
                # 按序号导入：第 r 个引用 → 第 r 个全局定义
                if 0<r<=len(keys): mp[r]=newid[keys[r-1]]
                continue
            mp[r]=newid[(r,j)]
        maps.append(mp)
    # 重定位并发射：所有定义 + 所有非定义代码（保持声明顺序）
    out=[]
    for i,md in enumerate(mods):
        for t in md['ts']:
            if t[0]=='∶': out.append(('∶',newid[(t[1],i)]))
            elif t[0]=='⊛': out.append(('⊛',maps[i].get(t[1],t[1])))
            elif t[0]=='B': out.append(('B',_rw_block(t[1],maps[i],i,newid)))
            else: out.append(t)
    machine=''.join(flat(out))
    rep=dict(modules=len(mods),definitions=len(keys),relocations=sum(len(m) for m in maps),
        combo_ids=[newid[k] for k in keys],module_files=[m['path'] for m in mods],
        machine_len=len(machine),machine=machine)
    if verbose:
        print('  链接: %d 模块 | %d 个组合子定义 | %d 处引用重定位 | 合并机器串 %d 字符'%(
            rep['modules'],rep['definitions'],rep['relocations'],rep['machine_len']))
    return machine,rep

def _rw_block(ts,mp,modidx,newid):
    out=[]
    for t in ts:
        if t[0]=='⊛': out.append(('⊛',mp.get(t[1],t[1])))
        elif t[0]=='∶': out.append(('∶',newid[(t[1],modidx)]))
        elif t[0]=='B': out.append(('B',_rw_block(t[1],mp,modidx,newid)))
        else: out.append(t)
    return out

def build_ast(machine):
    ts=tokens(machine,human=False); mac={}
    return parse(expand(collect(ts,mac),mac)),mac

def report_text(rep):
    return '\n'.join(['--- ∴³ 链接报告 ---']+[
        '  模块 %d: %s'%(i+1,p) for i,p in enumerate(rep['module_files'])]+[
        '  组合子编号重映射: %s'%rep['combo_ids'],
        '  引用重定位 %d 处 | 合并后机器串 %d 字符 | 链接期完成, 运行时零符号解析'%(
            rep['relocations'],rep['machine_len'])])
