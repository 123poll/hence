#!/usr/bin/env python3
"""∴⁶ 升级：SSA 形式中间表示（补 README §5 第 5 条「线性块级 CFG，非 SSA」）。

流水线插入点：HIR → [SSA 构造] → SSA 上稀疏优化 → [φ 消除] → HIR → ISEL/RA/EMIT
    cfg/dom     : 基本块 CFG、迭代支配数据流、idom 树、支配边界
    phi         : Cytron 式 φ 插入（按变量的 def 块集合 + 支配边界 worklist）
    rename      : 支配树 DFS 变量版本栈，使用/定义改名为 SSA 名
    sccp        : SSA 上的稀疏常量传播 + 死代码消除（常量格）
    destructure : φ 消除回前驱块末尾的 copy，SSA 名降级为普通 vreg
"""
import time

SSA_BASE=1000   # SSA 版本号空间（HIR vreg 为 100+）

def blocks(h):
    bs=[]; cur=('ENTRY',[])
    for k,i in enumerate(h.ins):
        if i[0]=='label':
            if cur[1]: bs.append(cur)
            cur=(i[1],[])
        else: cur[1].append(k)
    if cur[1]: bs.append(cur)
    return bs

def cfg_of(h):
    bs=blocks(h); idx={b[0]:j for j,b in enumerate(bs)}
    succ=[]; pred=[set() for _ in bs]
    for j,(nm,body) in enumerate(bs):
        s=[]; last=h.ins[body[-1]] if body else None
        for k in body:
            if h.ins[k][0]=='br': s.append(h.ins[k][2]); s.append(h.ins[k][3])
            if h.ins[k][0]=='jmp': s.append(h.ins[k][1])
        if last and last[0] in ('br','jmp','ret'): pass
        elif j+1<len(bs): s.append(bs[j+1][0])
        seen=set(); s=[x for x in s if not (x in seen or seen.add(x))]
        succ.append([x for x in s if x in idx])
        for x in succ[j]: pred[idx[x]].add(j)
    return bs,idx,succ,pred

def dominance(bs,succ,pred):
    n=len(bs); ALL=set(range(n))
    dom=[set(ALL) if j else {0} for j in range(n)]
    rounds=0; ch=True
    while ch and rounds<64:
        ch=False; rounds+=1
        for j in range(1,n):
            inter=set(ALL)
            for p in pred[j]: inter&=dom[p]
            nd={j}|inter
            if nd!=dom[j]: dom[j]=nd; ch=True
    idom=[None]*n; children=[[] for _ in range(n)]
    for j in range(1,n):
        cand=dom[j]-{j}
        idom[j]=max(cand,key=lambda x:len(dom[x])) if cand else 0
    for j in range(1,n): children[idom[j]].append(j)
    DF=[set() for _ in range(n)]
    for y in range(n):
        for p in pred[y]:
            r=p
            while r!=idom[y]:
                DF[r].add(y)
                if r==0: break
                r=idom[r]
    return dom,idom,children,DF,rounds

def defuse(i):
    op=i[0]
    if op in ('const','input'): return [i[1]],[]
    if op in ('copy','fconv'): return [i[1]],[i[2]]
    if op=='bin': return [i[1]],[i[3],i[4]]
    if op in ('out','outhex','br'): return [],[i[1]]
    if op=='alloc': return [i[1]],[]
    if op=='hload': return [i[1]],[i[2]]
    if op=='hstore': return [],[i[1],i[2]]
    if op=='strout': return [],[]
    return [],[]

def insert_phi(h,bs,idx,succ,pred,idom,children,DF):
    var_defs={}
    for j,(nm,body) in enumerate(bs):
        for k in body:
            d,u=defuse(h.ins[k])
            for v in d: var_defs.setdefault(v,set()).add(j)
    phis={j:{} for j in range(len(bs))}   # j -> {base: phi_dest_name}
    cnt=0
    for base,defs in var_defs.items():
        wl=list(defs); done=set()
        while wl:
            b=wl.pop()
            for y in sorted(DF[b]):
                if base in phis[y]: continue
                cnt+=1; phis[y][base]=SSA_BASE+cnt
                done.add(y)
                if y not in defs: wl.append(y)
    return phis,cnt

def to_ssa(h):
    """HIR → SSA HIR（含 ('phi',d,[(pred_blockname,val),...]) 指令）。"""
    t0=time.perf_counter()
    bs,idx,succ,pred=cfg_of(h)
    dom,idom,children,DF,rounds=dominance(bs,succ,pred)
    phis,nphi=insert_phi(h,bs,idx,succ,pred,idom,children,DF)
    # 指令按块重排，块头插入 phi 占位
    out=[]; block_ins={}
    for j,(nm,body) in enumerate(bs):
        seq=[('phi',d,[]) for base,d in sorted(phis[j].items(),key=lambda x:x[1])]
        seq+= [h.ins[k] for k in body]
        block_ins[j]=seq
    # 版本栈重命名（支配树 DFS）
    stack={}; counter=[0]; out_ver={}
    def newver():
        counter[0]+=1; return SSA_BASE+10000+counter[0]
    def cur(base):
        return stack.get(base,[base])[-1]
    def rename_block(j):
        saved={k:list(v) for k,v in stack.items()}
        seq=block_ins[j]; res=[]
        for i in seq:
            if i[0]=='phi':
                nv=i[1]; base=[b for b,d in phis[j].items() if d==nv][0]
                stack.setdefault(base,[]).append(nv); res.append(('phi',nv,[]))
                continue
            d,u=defuse(i)
            li=list(i)
            start=1
            for v in d:
                nv=newver(); stack.setdefault(v,[]).append(nv)
                li[1]=nv; start=2
            for pos in range(start,len(li)):
                if isinstance(li[pos],int) and li[pos]>=100 and li[pos] in stack:
                    li[pos]=cur(li[pos])
            res.append(tuple(li))
        block_ins[j]=res
        out_ver[j]={b:(v[-1] if v else b) for b,v in stack.items()}
        for c in children[j]: rename_block(c)
        stack.clear(); stack.update(saved)
    rename_block(0)
    # 回填 φ 参数：前驱块出口版本
    phimap={}
    for j in range(len(bs)):
        for base,d in phis[j].items(): phimap[(j,base)]=d
    for j in range(len(bs)):
        seq=block_ins[j]; new=[]
        for i in seq:
            if i[0]=='phi':
                d=i[1]; base=[b for (jj,b),dd in phimap.items() if jj==j and dd==d][0]
                args=[]
                for p in pred[j]:
                    v=out_ver.get(p,{}).get(base,base)
                    args.append((bs[p][0],v))
                new.append(('phi',d,args))
            else: new.append(i)
        block_ins[j]=new
    # 拼回线性 HIR
    ins=[]
    for j,(nm,body) in enumerate(bs):
        ins.append(('label',nm)); ins+=block_ins[j]
    h2=type(h)(); h2.ins=ins; h2.nv=counter[0]; h2.labels=[nm for nm,_ in bs]
    stats=dict(blocks=len(bs),dom_rounds=rounds,phis=nphi,versions=counter[0],
               df_size=sum(len(x) for x in DF),idom=[idom[j] for j in range(len(bs))],
               ms=(time.perf_counter()-t0)*1000)
    return h2,stats

def sccp(h):
    """SSA 上的稀疏常量传播：常量格 → 迭代到不动点 → 折叠 + DCE。"""
    t=time.perf_counter(); consts={}; ch=True; rounds=0
    def val(d): return consts.get(d,None)
    while ch and rounds<16:
        ch=False; rounds+=1
        for i in h.ins:
            op=i[0]
            if op=='const':
                if i[1] not in consts: consts[i[1]]=i[2]; ch=True
            elif op=='copy':
                if i[2] in consts and i[1] not in consts: consts[i[1]]=consts[i[2]]; ch=True
            elif op=='bin':
                a,b=val(i[3]),val(i[4])
                if a is not None and b is not None and i[1] not in consts:
                    try:
                        c={'add':a+b,'sub':a-b,'mul':a*b,'and':a&b,'or':a|b,'xor':a^b,
                           'shl':a<<(b&63),'shr':a>>(b&63),'eq':int(a==b),'lt':int(a<b),
                           'shli':a<<(b&63),'div':a//b if b else 0,'mod':a%b if b else 0}[i[2]]
                        consts[i[1]]=c&((1<<64)-1); ch=True
                    except Exception: pass
    # DCE：保留副作用/控制；φ 与纯定义仅在被使用时保留
    used=set()
    for i in h.ins:
        du=defuse(i)
        if du: used.update(du[1])
        if i[0]=='phi': used.update(a[1] for a in i[2]) if len(i)>2 and isinstance(i[2],list) else None
    out=[]; killed=0
    for i in h.ins:
        du=defuse(i)
        keep=True
        if du and du[0] and i[0] in ('const','copy','bin','fconv','alloc','hload'):
            keep=du[0][0] in used
        if i[0]=='phi': keep=i[1] in used
        if keep:
            # 常量替换为 li
            if i[0]=='bin' and i[1] in consts: out.append(('const',i[1],consts[i[1]]))
            else: out.append(i)
        else: killed+=1
    h.ins=out
    return h,dict(rounds=rounds,consts=len(consts),killed=killed,ms=(time.perf_counter()-t)*1000)

def from_ssa(h):
    """φ 消除：每个 φ 参数变成前驱块末尾的 copy；SSA 名降级为普通 vreg。"""
    t=time.perf_counter()
    bs=[]; cur=('ENTRY',[])
    for i in h.ins:
        if i[0]=='label':
            if cur[1]: bs.append(cur)
            cur=(i[1],[])
        else: cur[1].append(i)
    if cur[1]: bs.append(cur)
    phis=[]; body={}
    for nm,seq in bs:
        ph=[i for i in seq if i[0]=='phi']; body[nm]=[i for i in seq if i[0]!='phi']
        for i in ph: phis.append((nm,i))
    # 每个前驱块末尾：插入 copy（放在最后一条控制指令之前）
    copies={nm:[] for nm,_ in bs}
    for nm,i in phis:
        for prednm,v in i[2]:
            if prednm in copies: copies[prednm].append(('copy',i[1],v))
    ins=[]
    for nm,seq in bs:
        ins.append(('label',nm)); seq=body[nm]
        # 找最后一条控制指令位置
        ctl=len(seq)
        for q in range(len(seq)-1,-1,-1):
            if seq[q][0] in ('br','jmp','ret'): ctl=q; break
        ins+=seq[:ctl]+copies[nm]+seq[ctl:]
    h2=type(h)(); h2.ins=ins; h2.labels=[nm for nm,_ in bs]
    return h2,dict(phis=len(phis),copies=sum(len(c) for c in copies.values()),
                   ms=(time.perf_counter()-t)*1000)

def dump(h):
    out=[]
    for i in h.ins:
        if i[0]=='label': out.append('%s:'%i[1])
        elif i[0]=='phi': out.append('  phi     v%d <- %s'%(i[1],', '.join('%s:v%d'%(p,v) for p,v in i[2])))
        else: out.append('  '+' '.join(str(x) for x in i))
    return '\n'.join(out)
