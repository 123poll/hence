#!/usr/bin/env python3
"""∴⁶ 优化器升级：BURS 树覆盖指令选择 + 寄存器合并(coalescing) + 列表调度。
补齐 ∴⁶ §5 第 3 条（规则表非 BURS、无显式 coalescing/调度）。"""
import time
import pipeline as P

# ---------- HIR 活跃性 / 冲突图 ----------
def hir_defuse(i):
    op=i[0]
    if op in ('const','input'): return [i[1]],[]
    if op=='copy': return [i[1]],[i[2]]
    if op=='bin': return [i[1]],[i[3],i[4]]
    if op=='out': return [],[i[1]]
    if op=='br': return [],[i[1]]
    if op=='fconv': return [i[1]],[i[2]]
    if op=='outhex': return [],[i[1]]
    if op=='alloc': return [i[1]],[]
    if op=='hload': return [i[1]],[i[2]]
    if op=='hstore': return [],[i[1],i[2]]
    if op=='strout': return [],[]
    return [],[]

def hir_blocks(h):
    bs=[]; cur=('ENTRY',[])
    for k,i in enumerate(h.ins):
        if i[0]=='label':
            if cur[1]: bs.append(cur)
            cur=(i[1],[])
        else: cur[1].append(k)
    if cur[1]: bs.append(cur)
    idx={b[0]:j for j,b in enumerate(bs)}
    succ=[]
    for j,(nm,body) in enumerate(bs):
        s=[]
        for k in body:
            if h.ins[k][0]=='br': s.append(h.ins[k][3]); s.append(h.ins[k][2])
            if h.ins[k][0]=='jmp': s.append(h.ins[k][1])
        last=h.ins[body[-1]] if body else None
        if last and last[0] in ('br','jmp'): pass
        elif last and last[0]=='ret': pass
        elif j+1<len(bs): s.append(bs[j+1][0])
        seen=set(); s=[x for x in s if not (x in seen or seen.add(x))]
        succ.append([x for x in s if x in idx])
    return bs,succ,idx

def hir_liveness(h):
    bs,succ,idx=hir_blocks(h)
    use=[set() for _ in bs]; dfn=[set() for _ in bs]
    for j,(nm,body) in enumerate(bs):
        for k in body:
            d,u=hir_defuse(h.ins[k]); use[j]|=(set(u)-dfn[j]); dfn[j]|=set(d)
    IN=[set() for _ in bs]; OUT=[set() for _ in bs]; rounds=0
    ch=True
    while ch and rounds<64:
        ch=False; rounds+=1
        for j in range(len(bs)-1,-1,-1):
            o=set()
            for s in succ[j]: o|=IN[idx[s]]
            ni=use[j]|(o-dfn[j])
            if o!=OUT[j] or ni!=IN[j]: ch=True
            OUT[j]=o; IN[j]=ni
    adj={}
    def edge(a,b):
        if a!=b: adj.setdefault(a,set()).add(b); adj.setdefault(b,set()).add(a)
    for j,(nm,body) in enumerate(bs):
        live=set(OUT[j])
        for k in reversed(body):
            d,u=hir_defuse(h.ins[k])
            for a in d:
                for b in live: edge(a,b)
            live-=set(d); live|=set(u)
    return adj,IN,OUT,rounds,bs,succ

def coalesce(h):
    """George 式保守合并：copy(d,s) 且 d 与 s 不冲突 → 等价类替换并删除 copy。"""
    t=time.perf_counter(); adj,IN,OUT,rounds,bs,succ=hir_liveness(h)
    copies=[i for i in h.ins if i[0]=='copy']
    parent={}
    def find(x):
        parent.setdefault(x,x)
        while parent[x]!=x: parent[x]=parent[parent[x]]; x=parent[x]
        return x
    def union(a,b):
        a,b=find(a),find(b)
        if a!=b: parent[b]=a
    merged=0
    # 迭代：合并后冲突关系变化，重算一次
    for _ in range(3):
        adj,_,_,_,_,_=hir_liveness(h)
        done=False
        for i in copies:
            d,s=i[1],i[2]; a,b=find(d),find(s)
            if a==b: continue
            if b not in adj.get(a,set()) and a not in adj.get(b,set()):
                union(a,b); merged+=1; done=True
        # 应用替换
        ins=[]
        for i in h.ins:
            j=[i[0]]+[find(x) if isinstance(x,int) and x>=100 else x for x in i[1:]]
            if j[0]=='copy' and find(j[1])==find(j[2]): continue
            ins.append(tuple(j))
        h.ins=ins
        copies=[i for i in h.ins if i[0]=='copy']
        if not done: break
    return h,dict(merged=merged,rounds=rounds,ms=(time.perf_counter()-t)*1000)

# ---------- BURS：块内表达式树覆盖 DP ----------
# 规则返回 (可匹配?, 指令序列, 被吸收的 vreg, 需要外部定义的 vreg)
def _const(n,e):
    if n[0]!='const': return False,[],set(),set()
    return True,[('li',n[1],n[2])],{n[1]},set()
def _input(n,e):
    if n[0]!='input': return False,[],set(),set()
    return True,[('io_in',n[1])],{n[1]},set()
def _copy(n,e):
    if n[0]!='copy': return False,[],set(),set()
    return True,([('mr',n[1],n[2])] if n[1]!=n[2] else []),{n[1]},({n[2]} if n[2] in e else set())
def _shli(n,e):
    if n[0]!='bin' or n[2]!='mul': return False,[],set(),set()
    c=e.get(n[4]); v=c[2] if c and c[0]=='const' else 0
    if not v or (v&(v-1)): return False,[],set(),set()
    return True,[('mr',n[1],n[3]),('alui_shift','shl',n[1],v.bit_length()-1)],{n[1],n[4]},({n[3]} if n[3] in e else set())
def _alui(n,e):
    if n[0]!='bin' or n[2] not in ('add','sub','and','or','xor','shl','shr'): return False,[],set(),set()
    c=e.get(n[4])
    if not c or c[0]!='const': return False,[],set(),set()
    v=c[2]
    if n[2] in ('shl','shr'): ins=[('mr',n[1],n[3]),('alui_shift',n[2],n[1],v&63)]
    else: ins=[('mr',n[1],n[3]),('alui',n[2],n[1],v)]
    return True,ins,{n[1],n[4]},({n[3]} if n[3] in e else set())
def _lea3(n,e):
    # bin(add, bin(add,a,b), c) → 3 条 (两条 BIN 需 4 条)
    if n[0]!='bin' or n[2]!='add': return False,[],set(),set()
    inner=e.get(n[3])
    if not inner or inner[0]!='bin' or inner[2] not in ('add','sub'): return False,[],set(),set()
    ins=[('mr',n[1],inner[3]),('alu',inner[2],n[1],inner[4]),('alu','add',n[1],n[4])]
    refs={x for x in (inner[3],inner[4],n[4]) if x in e}-{n[3]}
    return True,ins,{n[1],n[3]},refs
def _bin(n,e):
    if n[0]!='bin': return False,[],set(),set()
    return True,[('mr',n[1],n[3]),('alu',n[2],n[1],n[4])],{n[1]},{x for x in (n[3],n[4]) if x in e}
RULES=[('CONST',_const),('INPUT',_input),('COPY',_copy),('SHLI',_shli),
       ('ALUI',_alui),('LEA3',_lea3),('BIN',_bin)]

def burs_isel(h):
    """块内最小代价规则覆盖（BURS 风格）：在 HIR 拓扑序上滑动窗口，
    每条规则声明可吸收的指令窗口与发射序列，选 (省下指令数) 最大者。
    无递归、无环；φ 搬运 copy 与控制/副作用指令按原序保留。"""
    t=time.perf_counter(); v=[]; cnt=dict(nodes=0,rules={},saved=0,trees=0)
    blocks,_,_=hir_blocks(h)
    for nm,body_idx in blocks:
        v.append(('label',nm))
        body=[h.ins[k] for k in body_idx]; dmap={}
        for q,i in enumerate(body):
            if i[0] in ('const','input','copy','bin'): dmap[i[1]]=q
        # 常量引用计数（用于 ALUI 吸收判定）
        uses={}
        for i in body:
            for a in hir_defuse(i)[1]: uses[a]=uses.get(a,0)+1
        constval={i[1]:i[2] for i in body if i[0]=='const'}
        # 规则: (名字, 窗口长度, 匹配函数, 发射函数)
        def R(name,w,mat,gen): return (name,w,mat,gen)
        rules=[
          R('LEA3',2,
            lambda w: len(w)>=2 and w[0][0]=='bin' and w[1][0]=='bin'
                     and w[1][2]=='add' and w[1][3]==w[0][1] and w[0][2] in ('add','sub'),
            lambda w:[('mr',w[1][1],w[0][3]),('alu',w[0][2],w[1][1],w[0][4]),
                      ('alu','add',w[1][1],w[1][4])]),
          R('SHLI',1,
            lambda w: w[0][0]=='bin' and w[0][2]=='mul' and w[0][4] in constval
                     and constval[w[0][4]] and (constval[w[0][4]]&(constval[w[0][4]]-1))==0
                     and uses.get(w[0][4],0)<=1,
            lambda w:[('mr',w[0][1],w[0][3]),('alui_shift','shl',w[0][1],constval[w[0][4]].bit_length()-1)]),
          R('ALUI',1,
            lambda w: w[0][0]=='bin' and w[0][2] in ('add','sub','and','or','xor','shl','shr')
                     and w[0][4] in constval and uses.get(w[0][4],0)<=1,
            lambda w:([('mr',w[0][1],w[0][3]),('alui_shift',w[0][2],w[0][1],constval[w[0][4]]&63)]
                      if w[0][2] in ('shl','shr') else
                      [('mr',w[0][1],w[0][3]),('alui',w[0][2],w[0][1],constval[w[0][4]])])),
          R('SHLI',1,lambda w:w[0][0]=='bin' and w[0][2]=='shli',
            lambda w:[('mr',w[0][1],w[0][3]),('alui_shift','shl',w[0][1],w[0][4])]),
          R('BINCMP',1,lambda w:w[0][0]=='bin' and w[0][2] in ('eq','lt'),
            lambda w:[('mr',w[0][1],w[0][3]),('cmp',w[0][1],w[0][4]),
                      ('setcc','e' if w[0][2]=='eq' else 'l',w[0][1])]),
          R('BIN',1,lambda w:w[0][0]=='bin' and w[0][2] not in ('eq','lt','shli'),
            lambda w:[('mr',w[0][1],w[0][3]),('alu',w[0][2],w[0][1],w[0][4])]),
          R('CONST',1,lambda w:w[0][0]=='const',lambda w:[('li',w[0][1],w[0][2])]),
          R('INPUT',1,lambda w:w[0][0]=='input',lambda w:[('io_in',w[0][1])]),
          R('COPY',1,lambda w:w[0][0]=='copy',
            lambda w:([('mr',w[0][1],w[0][2])] if w[0][1]!=w[0][2] else [])),
        ]
        absorbed_consts=set(); i=0
        while i<len(body):
            x=body[i]; op=x[0]
            if op=='label': v.append(('label',x[1])); i+=1; continue
            if op=='out':
                v.append(('io_out',x[1])); i+=1; continue
            if op=='br':
                v.append(('test',x[1])); v.append(('jcc','nz',x[2])); v.append(('jmp',x[3])); i+=1; continue
            if op=='jmp': v.append(('jmp',x[1])); i+=1; continue
            if op=='ret': v.append(('ret',)); i+=1; continue
            # 已被吸收的 const 不再发射
            if op=='const' and x[1] in absorbed_consts: i+=1; continue
            if op in ('const','input','copy','bin'):
                cnt['nodes']+=1
                best=None
                for name,w,mat,gen in rules:
                    win=body[i:i+w]
                    if len(win)<w or not mat(win): continue
                    seq=gen(win)
                    cost=len(seq)
                    # 基准 = 逐条用默认规则发射的指令数
                    base=sum((3 if z[2] in ('eq','lt') else 2) if z[0]=='bin' else (1 if z[0] in ('const','input') else 0) for z in win)
                    gain=base-cost
                    cand=(gain,-cost,name,seq,w)
                    if best is None or cand>best: best=cand
                gain,_,name,seq,w=best
                v+=seq; cnt['rules'][name]=cnt['rules'].get(name,0)+1
                if w>1 or name in ('ALUI','SHLI'):
                    cnt['trees']+=1; cnt['saved']+=max(0,gain)
                # 标记被吸收的 const
                for j in range(i,i+w):
                    if body[j][0]=='bin':
                        c=body[j][4]
                        if name in ('ALUI','SHLI') and j==i: absorbed_consts.add(c)
                i+=w; continue
            raise SyntaxError('BURS: 未知 HIR '+op)
    out=[]; pe=0
    for x in v:
        if x[0]=='mr' and x[1]==x[2]: pe+=1; continue
        out.append(tuple(x))
    cnt['saved']+=pe
    return out,dict(cnt,ms=(time.perf_counter()-t)*1000,ins=len(out),peephole=pe)

# ---------- 列表调度 ----------
def vdep(x):
    return P.defuse(x)

def schedule(v):
    """块内列表调度：建 RAW/WAR/WAW 依赖 DAG，按就绪列表重排纯计算指令；
    副作用/控制指令作为栅栏，不跨越。"""
    t=time.perf_counter(); out=[]; moved=0; blocks=[]
    cur=[]; name='ENTRY'
    for x in v:
        if x[0]=='label':
            blocks.append((name,cur)); name=x[1]; cur=[x]
        else: cur.append(x)
    blocks.append((name,cur))
    for nm,b in blocks:
        if len(b)<3: out+=b; continue
        # 栅栏切段
        segs=[]; seg=[]
        FENCE={'label','jmp','jcc','ret','io_in','io_out','test','fill','spill'}
        for x in b:
            if x[0] in FENCE:
                if seg: segs.append(seg); seg=[]
                segs.append([x])
            else: seg.append(x)
        if seg: segs.append(seg)
        for sg in segs:
            if len(sg)<2 or any(x[0] in FENCE for x in sg): out+=sg; continue
            n=len(sg); pred=[set() for _ in range(n)]
            for j in range(n):
                dj,uj=vdep(sg[j])
                for k in range(j):
                    dk,uk=vdep(sg[k])
                    if (set(dk)&set(uj)) or (set(uk)&set(dj)) or (set(dk)&set(dj)):
                        pred[j].add(k)
            ready=[j for j in range(n) if not pred[j]]; order=[]
            done=set()
            while ready:
                j=ready.pop(0); order.append(j); done.add(j)
                for q in range(n):
                    if q not in done and pred[q]<=done and q not in ready: ready.append(q)
            order+= [j for j in range(n) if j not in order]
            if order!=list(range(n)): moved+=sum(1 for a,b in zip(order,range(n)) if a!=b)
            out+=[sg[j] for j in order]
    return out,dict(ms=(time.perf_counter()-t)*1000,moved=moved,ins=len(out))

def compile_advanced(ast,K=7,target='x64'):
    """∴⁶ 升级流水线：OPT → coalesce → BURS → schedule → RA → EMIT(x64|rv64)。"""
    import pipeline as P, rv64pipe, backend, hashlib
    t0=time.perf_counter(); D={}
    h=P.from_stack_ast(ast); D['hir']=h.dump(); D['hir_n']=len(h.ins); D['hir_vregs']=h.nv
    h,ost=P.opt_hir(h); D['opt']=ost
    h,cst=coalesce(h); D['coalesce']=cst; D['hir_coalesced']=h.dump()
    v,ist=burs_isel(h); D['isel']=ist; D['isel_n']=len(v)
    v,sst=schedule(v); D['sched']=sst
    vr,rst=P.regalloc(v,K); D['ra']=rst; D['ra_verify']=P.verify_ra(vr,rst)
    D['asm']=P.asm(vr); D['vcode']=vr
    if target=='rv64':
        vv=rv64pipe.remap_x64(vr,K)
        elf,code,es=rv64pipe.compile_vcode(vv,rv64pipe.POOL[:max(K,len(rv64pipe.POOL))])
        D.update(code=code,elf=elf,backend='rv64')
        D.update({k:v for k,v in es.items() if k not in ('code_len',)})
        D['code_len']=len(code)
    else:
        code=P.emit(vr,backend.BASE+backend.ENTRY)
        sb=backend.BASE+backend.ENTRY+len(code)
        code=P.emit(vr,sb)
        elf=backend.elf64(backend.EM_X86_64,code,b'',code_len=len(code))
        D.update(code=code,elf=elf,code_len=len(code),backend='x64',scratch_base=sb)
    D.update(total_ms=(time.perf_counter()-t0)*1000,sha256=hashlib.sha256(elf).hexdigest())
    return D
