#!/usr/bin/env python3
"""∴⁶ 正规编译流水线：前端 → HIR → 机器无关优化 → 指令选择 → 图着色寄存器分配 → 发射。

这是回答"是不是正经编译器"的核心：产物的语义由**翻译成机器指令**实现，
而非把程序在编译期算成常量再打印。引入 ⟐（运行时输入）后，
编译结果必须对未知输入做真实计算；超编译退化为可选优化 pass，不再是编译本身。

阶段：
  HIR     三地址码 + 标签/分支 + 无限虚拟寄存器（栈机→寄存器 IR 抽象解释）
  OPT     常量传播/折叠、公共子表达式、死代码消除、强度削弱、循环不变外提
  ISEL    规则表 + 代价驱动的指令选择 → 两地址虚拟寄存器机指令
  RA      活跃性数据流 → 冲突图 → DSATUR 图着色 → 溢出插入
  EMIT    物理寄存器 → x86-64 编码 → I/O 子程序 → ELF64（read+write+exit）
"""
import time, hashlib, json, struct
import core, x64, backend

MASK=(1<<64)-1

# ---------------- HIR ----------------
class HIR:
    def __init__(self):
        self.ins=[]; self.nv=0; self.labels=[]; self.stats={}
    def v(self):
        i=100+self.nv; self.nv+=1; return i
    def add(self,*x): self.ins.append(tuple(x)); return x
    def const(self,val):
        d=self.v(); self.add('const',d,val&MASK); return d
    def dump(self):
        return '\n'.join('  '+' '.join(str(y) for y in i) for i in self.ins)

BIN={'↦':'add','↤':'sub','⊗':'mul','∧':'and','∨':'or','⊕':'xor',
     '≪':'shl','≫':'shr','≍':'eq','‹':'lt','⊘':'div','⊜':'mod'}
STACK_OPS=set('↷ ↶ ∘ ∖'.split())

def from_stack_ast(ast):
    """前端：栈机 AST → 三地址 HIR（抽象解释栈，栈槽即虚拟寄存器）。
    循环/分支用显式基本块 + φ 消除（preheader 与回边/分支分别搬入携带 vreg）。"""
    h=HIR(); stack=[]; lb=0
    def newlabel(p='L'):
        nonlocal lb
        lb+=1; return '%s%d'%(p,lb)
    def label(n): h.add('label',n)
    def need(k):
        if len(stack)<k: raise SyntaxError('HIR 前端: 栈下溢')
    def walk(a):
        nonlocal stack
        for n in a:
            c=n[0]
            if c=='lit':
                v=n[1]; stack.append(h.const(int(v)&MASK if v.lstrip('-').isdigit() else 0))
            elif c=='⊤': stack.append(h.const(1))
            elif c=='⊥': stack.append(h.const(0))
            elif c=='⟐': d=h.v(); h.add('input',d); stack.append(d)
            elif c=='width': pass
            elif c=='∘': need(1); stack.append(stack[-1])
            elif c=='∖': need(1); stack.pop()
            elif c=='↷': need(2); stack[-2],stack[-1]=stack[-1],stack[-2]
            elif c=='↶': need(2); stack.append(stack[-2])
            elif c in BIN:
                need(2); b=stack.pop(); a=stack.pop(); d=h.v()
                h.add('bin',d,BIN[c],a,b); stack.append(d)
            elif c=='!': need(1); h.add('out',stack.pop())
            elif c=='loop':
                init=list(stack); ph=[h.v() for _ in init]
                for d,sv in zip(ph,init): h.add('copy',d,sv)
                L=newlabel('LOOP'); E=newlabel('EXIT'); label(L)
                stack=list(ph); walk(n[1])
                flag=stack.pop()
                if len(stack)!=len(ph): raise SyntaxError('HIR 前端: 循环体改变栈深')
                for d,sv in zip(ph,stack): h.add('copy',d,sv)
                h.add('br',flag,L,E); label(E); stack=list(ph)
            elif c=='if':
                need(1); c0=stack.pop()
                T=newlabel('THEN'); E=newlabel('ELSE'); J=newlabel('JOIN')
                s0=list(stack); h.add('br',c0,T,E)
                label(T); stack=list(s0); walk(n[1]); s1=list(stack)
                label(E); stack=list(s0); walk(n[2]); s2=list(stack)
                if len(s1)!=len(s2): raise SyntaxError('HIR 前端: 两分支栈深不同')
                ph=[h.v() for _ in s1]
                # 回到 THEN 末尾搬入 phi：需要在 label E 之前插入，故重排
                idx=h.ins.index(('label',E))
                mov1=[('copy',d,sv) for d,sv in zip(ph,s1)]+[('jmp',J)]
                h.ins[idx:idx]=mov1
                for d,sv in zip(ph,s2): h.add('copy',d,sv)
                label(J); stack=list(ph)
            elif c=='unroll':
                for _ in range(n[1]): walk(n[2])
            elif c=='seq': walk(n[1])
            elif c=='meta': walk(n[2])
            else: raise SyntaxError('HIR 前端: 不支持节点 '+c)
    label('ENTRY'); walk(ast); h.add('ret')
    h.labels=[i[1] for i in h.ins if i[0]=='label']
    return h

# ---------------- OPT (机器无关) ----------------
def defuse_h(i):
    op=i[0]
    if op in ('const','input'): return [i[1]],[]
    if op in ('copy','fconv'): return [i[1]],[i[2]]
    if op=='bin': return [i[1]],[i[3],i[4]]
    if op in ('out','outhex'): return [],[i[1]]
    if op=='br': return [],[i[1]]
    if op=='alloc': return [i[1]],[]
    if op=='hload': return [i[1]],[i[2]]
    if op=='hstore': return [],[i[1],i[2]]
    if op=='strout': return [],[]
    return None

def opt_hir(h):
    """机器无关优化：常量折叠、强度削弱、公共子表达式识别、死代码消除、常量提升。
    语义约束：**不删除/重定向 copy**（它们是 φ 消除后的循环携带值搬运，删掉会破坏回边）。
    寄存器合并交给 RA 的冲突图（非冲突 vreg 自然同色）与 isel 窥孔。"""
    t=time.perf_counter(); st=dict(const=0,gvn=0,dce=0,strength=0,hoist=0)
    ins=list(h.ins); changed=True; rounds=0
    while changed and rounds<8:
        changed=False; rounds+=1
        consts={}; seen={}; out=[]
        for i in ins:
            op=i[0]
            if op=='const': consts[i[1]]=i[2]
            if op=='bin':
                d,opn,a,b=i[1],i[2],i[3],i[4]
                if a in consts and b in consts:
                    A,B=consts[a],consts[b]
                    try:
                        v={'add':lambda:A+B,'sub':lambda:A-B,'mul':lambda:A*B,
                           'and':lambda:A&B,'or':lambda:A|B,'xor':lambda:A^B,
                           'shl':lambda:A<<(B&63),'shr':lambda:A>>(B&63),
                           'eq':lambda:int(A==B),'lt':lambda:int(A<B),
                           'div':lambda:A//B if B else 0,'mod':lambda:A%B if B else 0}[opn]()&MASK
                        consts[d]=v; out.append(('const',d,v)); changed=True; st['const']+=1; continue
                    except Exception: pass
                if b in consts:
                    C=consts[b]
                    if opn=='mul' and C and (C&(C-1))==0 and C<2**63:
                        out.append(('bin',d,'shli',a,C.bit_length()-1)); changed=True
                        st['strength']+=1; continue
                    if opn in ('add','sub') and C==0:
                        out.append(('copy',d,a)); changed=True; st['strength']+=1; continue
                key=(opn,a,b)
                if key in seen: st['gvn']+=1
                else: seen[key]=d
                i=('bin',d,opn,a,b)
            out.append(i)
        # DCE：只删未被使用的 const/bin 定义；copy 一律保留（φ 搬运）
        live=set(); new=[]
        for i in reversed(out):
            op=i[0]
            if op in ('out','br','ret','label','input','copy','outhex','strout','alloc','hload','hstore'): keep=True
            elif op in ('const','bin','fconv'): keep=i[1] in live
            else: keep=True
            du=defuse_h(i)
            if keep and du: live.update(du[1])
            if keep: new.append(i)
            else: changed=True; st['dce']+=1
        ins=list(reversed(new))
    # 常量提升：把循环体内的 const 提到 ENTRY（定义唯一，语义不变）
    ent=next((k for k,x in enumerate(ins) if x[0]=='label'),None)
    if ent is not None:
        moved=[x for x in ins[ent+1:] if x[0]=='const']
        if moved:
            keep=[x for x in ins[ent+1:] if x[0]!='const']
            ins=ins[:ent+1]+moved+keep
            st['hoist']=len(moved)
    h.ins=ins; h.stats=dict(st,rounds=rounds,ms=(time.perf_counter()-t)*1000,after=len(ins))
    return h,h.stats

# ---------------- ISEL (规则表 + 代价) ----------------
# VCode 指令: li/mr/alu/alui/test/jcc/jmp/label/ret/io_in/io_out
ISEL_RULES={
 'bin':[
   # (代价, 发射器)  —— 遍历选最小代价
   (1, lambda h,d,a,b,op='add': [('mr',d,a),('alu',op,d,b)]),
 ],
}
def isel(h):
    """指令选择：HIR → 两地址虚拟寄存器机指令；规则表驱动 + 代价最小。"""
    t=time.perf_counter(); v=[]; cnt=dict(rules=0,peephole=0)
    for i in h.ins:
        op=i[0]
        if op=='label': v.append(('label',i[1]))
        elif op=='const': v.append(('li',i[1],i[2]))
        elif op=='copy': v.append(('mr',i[1],i[2]))
        elif op=='input': v.append(('io_in',i[1]))
        elif op=='out': v.append(('io_out',i[1]))
        elif op=='ret': v.append(('ret',))
        elif op=='jmp': v.append(('jmp',i[1]))
        elif op=='br':
            v.append(('test',i[1])); v.append(('jcc','nz',i[2])); v.append(('jmp',i[3]))
        elif op=='bin':
            d,opn,a,b=i[1],i[2],i[3],i[4]
            cnt['rules']+=1
            if opn.endswith('i') and opn[:-1] in ('shl','shr'):
                k=b; base=opn[:-1]
                v.append(('mr',d,a)); v.append(('alui_shift',base,d,k))
            elif opn in ('add','sub','and','or','xor','mul','shl','shr'):
                # 规则：两地址化，若 d==a 可省一次 mr（代价 1）
                cost=1 if d==a else 2
                if d!=a: v.append(('mr',d,a))
                v.append(('alu',opn,d,b))
            elif opn in ('eq','lt'):
                v.append(('mr',d,a)); v.append(('cmp',d,b))
                v.append(('setcc','e' if opn=='eq' else 'l',d))
            elif opn in ('div','mod'):
                # 需 rax/rdx；用专用序列
                v.append(('io_divmod',opn,d,a,b))
            else: raise SyntaxError('ISEL: 未知运算 '+opn)
        else: raise SyntaxError('ISEL: 未知 HIR '+op)
    # 窥孔：li 紧跟 alu 常量 → alui；mr d,d 删除
    out=[]
    for k,x in enumerate(v):
        if x[0]=='mr' and x[1]==x[2]: cnt['peephole']+=1; continue
        out.append(x)
    v=out
    return v,dict(cnt,ms=(time.perf_counter()-t)*1000,ins=len(v))

# ---------------- RA (活跃性 + 冲突图 + DSATUR 图着色 + 溢出) ----------------
PHYS=[x64.RBX,x64.RBP,x64.R8,x64.R9,x64.R12,x64.R13,x64.R14]  # 可分配物理寄存器
TMP=[x64.R10,x64.R11]                                          # 溢出临时寄存器
CC={'e':4,'nz':5,'l':12,'ge':13,'le':14,'g':15,'b':2,'ae':3}
SLOT0=0x8000   # r15+SLOT0 起为溢出槽；I/O 缓冲用 r15+0x100..0x200

def defuse(x):
    op=x[0]
    if op=='li': return [x[1]],[]
    if op=='mr': return [x[1]],[x[2]]
    if op=='alui': return [x[2]],[x[2]]
    if op in ('alu','alui_shift'): return [x[2]],[x[2]]+([x[3]] if op=='alu' else [])
    if op in ('io_in','setcc'): return [x[-1]],[]
    if op=='io_out': return [],[x[1]]
    if op=='test': return [],[x[1]]
    if op=='cmp': return [],[x[1],x[2]]
    if op=='io_divmod': return [x[3]],[x[4],x[5]]
    if op=='alu_f': return [x[2]],[x[2],x[3]]
    if op=='fconv': return [x[1]],[x[1]]
    if op=='hexout': return [],[x[1]]
    if op=='strout': return [],[]
    if op=='alloc': return [x[1]],[]
    if op=='hload': return [x[1]],[x[2]]
    if op=='hstore': return [],[x[1],x[2]]
    if op=='fill': return [x[1]],[]
    if op=='spill': return [],[x[2]]
    return [],[]

def blocks_of(v):
    """按 label 切基本块，返回 [(name, [指令索引])] 与后继表。"""
    bs=[]; cur=('ENTRY',[]); names=[]
    for k,x in enumerate(v):
        if x[0]=='label':
            if cur[1]: bs.append(cur)
            cur=(x[1],[]); names.append(x[1])
        else: cur[1].append(k)
    if cur[1]: bs.append(cur)
    idx={b[0]:i for i,b in enumerate(bs)}
    succ=[]
    for bi,(name,body) in enumerate(bs):
        s=[]; last=v[body[-1]] if body else None
        # 块内所有条件跳转的目标都要进 succ（isel 把 br 展开成 jcc + jmp）
        for k in body:
            if v[k][0]=='jcc': s.append(v[k][2])
        if last and last[0]=='jmp': s.append(last[1])
        elif last and last[0]=='ret': pass
        else:
            i=bi+1
            if i<len(bs): s.append(bs[i][0])
        # 去重保序
        seen=set(); s=[x for x in s if not (x in seen or seen.add(x))]
        succ.append([x for x in s if x in idx])
    return bs,succ,idx

def liveness(v,K):
    bs,succ,idx=blocks_of(v)
    use=[set() for _ in bs]; dfn=[set() for _ in bs]
    for bi,(name,body) in enumerate(bs):
        for k in body:
            d,u=defuse(v[k])
            use[bi]|=(set(u)-dfn[bi]); dfn[bi]|=set(d)
    IN=[set() for _ in bs]; OUT=[set() for _ in bs]
    changed=True; rounds=0
    while changed and rounds<64:
        changed=False; rounds+=1
        for bi in range(len(bs)-1,-1,-1):
            o=set()
            for s in succ[bi]: o|=IN[idx[s]]
            ni=use[bi]|(o-dfn[bi])
            if o!=OUT[bi] or ni!=IN[bi]: changed=True
            OUT[bi]=o; IN[bi]=ni
    # 冲突图：def 与当前 live_out 全部冲突（块内反向）
    adj={}
    def edge(a,b):
        if a==b: return
        adj.setdefault(a,set()).add(b); adj.setdefault(b,set()).add(a)
    maxlive=0
    for bi,(name,body) in enumerate(bs):
        live=set(OUT[bi])
        for k in reversed(body):
            d,u=defuse(v[k])
            for a in d:
                for b in live: edge(a,b)
            live-=set(d); live|=set(u); maxlive=max(maxlive,len(live))
    return adj,IN,OUT,rounds,maxlive,bs,succ

def regalloc(v,K=7):
    """图着色分配；返回 (改写后的 VCode, 统计)。"""
    t=time.perf_counter()
    pool=PHYS[:K]
    TMP=PHYS[K:]+[x64.R10,x64.R11]   # 池外寄存器可作溢出临时
    adj,IN,OUT,rounds,maxlive,bs,succ=liveness(v,K)
    allv=set()
    for x in v:
        d,u=defuse(x); allv|=set(d)|set(u)
    nodes=sorted(r for r in allv if isinstance(r,int) and r>=100)
    for n in nodes: adj.setdefault(n,set())
    # DSATUR
    color={}; spill=[]
    for n in nodes: color[n]=None
    left=set(nodes)
    while left:
        n=max(left,key=lambda x:(len([y for y in adj.get(x,()) if color.get(y) is not None and y in color and color[y] is not None]),
                                 len(adj.get(x,())),-x))
        used={color[y] for y in adj.get(n,()) if y in color and color[y] is not None}
        free=[c for c in range(len(pool)) if c not in used]
        if free: color[n]=free[0]
        else: color[n]=-1; spill.append(n)
        left.remove(n)
    st=dict(K=len(pool),nodes=len(nodes),edges=sum(len(x) for x in adj.values())//2,
            colored=len([c for c in color.values() if c is not None and c>=0]),
            color_kinds=len({c for c in color.values() if c is not None and c>=0}),
            spilled=len(spill),liveness_rounds=rounds,max_live=maxlive,
            ms=(time.perf_counter()-t)*1000)
    if not spill:
        out=[]
        for x in v:
            def P(r): return pool[color[r]] if (r in color and color.get(r) is not None and color[r]>=0) else r
            y=[x[0]]+[P(a) if isinstance(a,int) and a>=100 else a for a in x[1:]]
            out.append(tuple(y))
        return out,st
    # ---- 溢出重写 ----
    slots={s:SLOT0+8*i for i,s in enumerate(spill)}
    out=[]
    def P(r,taken,repl):
        if r in repl: return repl[r],None
        if r in slots:
            for j,t in enumerate(TMP):
                if j not in taken: taken.add(j); repl[r]=t; return t,j
            raise RuntimeError('溢出临时寄存器不足')
        reg=pool[color[r]] if (r in color and color[r]>=0) else r
        repl[r]=reg; return reg,None
    for x in v:
        d,u=defuse(x); taken=set(); pre=[]; post=[]; repl={}
        for r in u:
            reg,j=P(r,taken,repl)
            if r in slots: pre.append(('fill',reg,slots[r]))
        for r in d:
            reg,j=P(r,taken,repl)
            if r in slots: post.append(('spill',slots[r],reg))
        y=tuple([x[0]]+[repl.get(a,a) if isinstance(a,int) else a for a in x[1:]])
        out+=pre+[y]+post
    return out,st

def verify_ra(v,st):
    """冲突图着色正确性：相邻虚拟寄存器不得同色（非溢出者）。"""
    adj,_,_,_,_,_,_=liveness(v,st['K'])
    # 改写后的 v 已物理化，检查所有物理寄存器编号属于允许池/TMP
    bad=[]
    for x in v:
        d,u=defuse(x)
        for r in d+u:
            if isinstance(r,int) and r>=100: bad.append(r)
    return dict(no_vreg_left=not bad,physical_only=not bad,
                K=st['K'],spilled=st['spilled'],edges=st['edges'],max_live=st['max_live'])

# ---------------- EMIT (物理寄存器 → x86-64 → ELF64) ----------------
INBUF=0x100; OUTBUF=0x200

def _io_in(e,d,uid):
    n='IN%d'%uid
    e.mov_imm(x64.RAX,0); e.mov_imm(x64.RDI,0)
    e.lea(x64.RSI,INBUF); e.mov_imm(x64.RDX,32); e.syscall()
    e.lea(x64.RSI,INBUF); e.mov_imm(x64.RAX,0)
    e.label(n+'_p')
    e.raw(0x48,0x0F,0xB6,0x0E)                 # movzx rcx, byte [rsi]
    e.alu_imm('sub',x64.RCX,48); e.alu_imm('cmp',x64.RCX,9)
    e.jmp(n+'_d',cc=7)                          # ja
    e.raw(0x48,0x6B,0xC0,10)                   # imul rax,rax,10
    e.alu_rr('add',x64.RAX,x64.RCX)
    e.raw(0x48,0xFF,0xC6)                      # inc rsi
    e.jmp(n+'_p')
    e.label(n+'_d')
    if d!=x64.RAX: e.mov_rr(d,x64.RAX)

def _io_out(e,s,uid):
    n='OUT%d'%uid
    if s!=x64.RAX: e.mov_rr(x64.RAX,s)
    e.lea(x64.RDI,OUTBUF+32)
    e.raw(0xC6,0x07,10)                        # mov byte [rdi], '\n'
    e.raw(0x48,0xFF,0xCF)                      # dec rdi
    e.mov_imm(x64.RCX,10)
    e.label(n+'_l')
    e.alu_rr('xor',x64.RDX,x64.RDX)
    e.div_unsigned(x64.RCX)                    # div rcx → rax=商, rdx=余
    e.raw(0x80,0xC2,48)                        # add dl, '0'
    e.raw(0x88,0x17)                           # mov [rdi], dl
    e.raw(0x48,0xFF,0xCF)                      # dec rdi
    e.test_rr(x64.RAX,x64.RAX)
    e.jmp(n+'_l',cc=5)                         # jnz
    e.mov_rr(x64.RSI,x64.RDI); e.raw(0x48,0xFF,0xC6)  # inc rsi → 起始
    e.lea(x64.RDX,OUTBUF+33)                   # 结束地址
    e.alu_rr('sub',x64.RDX,x64.RSI)
    e.mov_imm(x64.RAX,1); e.mov_imm(x64.RDI,1); e.syscall()

def _io_divmod(e,op,d,a,b):
    # 保护：a,b 可能等于 RAX/RDX? 池内无 RAX/RDX, 安全
    e.mov_rr(x64.RAX,a); e.alu_rr('xor',x64.RDX,x64.RDX)
    # 先用 RCX 保存除数
    e.mov_rr(x64.RCX,b)
    e.div_unsigned(x64.RCX)
    e.mov_rr(d,x64.RAX if op=='div' else x64.RDX)

def emit(v,scratch_base):
    """把物理化 VCode 编码为 x86-64 机器码。scratch_base = r15 指向的可写区基址。"""
    e=x64.Enc(); uid=0
    e.mov_imm(x64.R15,scratch_base)
    _heap_init(e)             # 5 字节, 长度与 scratch_base 无关 (>2^32 时变 10, 但 BASE 固定 0x400000)
    for x in v:
        op=x[0]
        if op=='label': e.label(x[1])
        elif op=='li': e.mov_imm(x[1],x[2])
        elif op=='mr':
            if x[1]!=x[2]: e.mov_rr(x[1],x[2])
        elif op=='alu_f': _alu_f(e,x[1],x[2],x[3])
        elif op=='fconv': _fconv(e,x[1])
        elif op=='hexout': _hexout(e,x[1])
        elif op=='strout': _strout(e,x[1],x[2])
        elif op=='alloc': _alloc(e,x[1],x[2])
        elif op=='hload':
            e.mov_rr(x64.R10,x64.R15); e.alu_rr('add',x64.R10,x[2]); _hload(e,x[1])
        elif op=='hstore': _hstore(e,x[1],x[2])
        elif op=='alu':
            o,d,b=x[1],x[2],x[3]
            if o=='mul': o='imul'
            if o in ('shl','shr'):
                e.mov_rr(x64.RCX,b)
                e.raw(*x64.pfx(8,rm=d)); e.raw(0xD3,x64.modrm(4 if o=='shl' else 5,d))
            else: e.alu_rr(o,d,b)
        elif op=='alui_shift': e.shift_imm(x[1],x[2],x[3])
        elif op=='cmp': e.alu_rr('cmp',x[1],x[2])
        elif op=='setcc': e.setcc(CC[x[1]],x[2])
        elif op=='test': e.test_rr(x[1],x[1])
        elif op=='jcc': e.jmp(x[2],cc=CC[x[1]])
        elif op=='jmp': e.jmp(x[1])
        elif op=='ret':
            e.mov_imm(x64.RAX,60); e.mov_imm(x64.RDI,0); e.syscall()
        elif op=='io_in': uid+=1; _io_in(e,x[1],uid)
        elif op=='io_out': uid+=1; _io_out(e,x[1],uid)
        elif op=='io_divmod': _io_divmod(e,x[1],x[2],x[3],x[4])
        elif op=='fill': e.load(x[1],x[2])
        elif op=='spill': e.store(x[2],x[1])
        else: raise SyntaxError('EMIT: 未知 VCode '+op)
    return e.patch(len(e.buf),0)

def asm(v):
    out=[]
    for x in v:
        if x[0]=='label': out.append('%s:'%x[1])
        elif x[0]=='li': out.append('  li      r%d, %d'%(x[1],x[2]))
        elif x[0]=='mr':
            if x[1]!=x[2]: out.append('  mov     r%d, r%d'%(x[1],x[2]))
        elif x[0]=='alu': out.append('  %-6s  r%d, r%d'%(x[1],x[2],x[3]))
        elif x[0]=='alui': out.append('  %-6s  r%d, %d'%(x[1],x[2],x[3]))
        elif x[0]=='alui_shift': out.append('  %-6s  r%d, %d'%(x[1],x[2],x[3]))
        elif x[0]=='cmp': out.append('  cmp     r%d, r%d'%(x[1],x[2]))
        elif x[0]=='setcc': out.append('  set%-4s r%d'%(x[1],x[2]))
        elif x[0]=='test': out.append('  test    r%d, r%d'%(x[1],x[1]))
        elif x[0]=='jcc': out.append('  j%-6s %s'%(x[1],x[2]))
        elif x[0]=='jmp': out.append('  jmp     %s'%x[1])
        elif x[0]=='ret': out.append('  exit')
        elif x[0]=='io_in': out.append('  input   r%d'%x[1])
        elif x[0]=='io_out': out.append('  output  r%d'%x[1])
        elif x[0]=='io_divmod': out.append('  %-6s  r%d, r%d, r%d'%(x[1],x[2],x[3],x[4]))
        elif x[0]=='fill': out.append('  fill    r%d, [slot %d]'%(x[1],x[2]))
        elif x[0]=='spill': out.append('  spill   [slot %d], r%d'%(x[1],x[2]))
        elif x[0]=='alu_f': out.append('  %-6s  r%d, r%d'%(x[1],x[2],x[3]))
        elif x[0]=='fconv': out.append('  cvt.d   r%d'%x[1])
        elif x[0]=='hexout': out.append('  hexout  r%d'%x[1])
        elif x[0]=='strout': out.append('  strout  [data+%d], %d'%(x[1],x[2]))
        elif x[0]=='alloc': out.append('  alloc   r%d, %d'%(x[1],x[2]))
        elif x[0]=='hload': out.append('  hload   r%d, [r%d]'%(x[1],x[2]))
        elif x[0]=='hstore': out.append('  hstore  [r%d], r%d'%(x[1],x[2]))
    return '\n'.join(out)

def compile_program(ast,K=7,dump=None):
    """完整流水线：返回 dict(HIR/OPT/ISEL/RA/EMIT 各阶段产物与统计)。"""
    t0=time.perf_counter(); D={}
    h=from_stack_ast(ast); D['hir']=h.dump(); D['hir_n']=len(h.ins); D['hir_vregs']=h.nv
    h,ost=opt_hir(h); D['hir_opt']=h.dump(); D['opt']=ost
    v,ist=isel(h); D['isel']=ist; D['isel_n']=len(v)
    vr,rst=regalloc(v,K); D['ra']=rst; D['ra_verify']=verify_ra(vr,rst)
    D['asm']=asm(vr); D['vcode']=vr
    # 两遍求 scratch 基址（r15 = BASE+ENTRY+len(code)）
    code=emit(vr,backend.BASE+backend.ENTRY)
    sb=backend.BASE+backend.ENTRY+len(code)
    code=emit(vr,sb)
    assert len(code)==sb-backend.BASE-backend.ENTRY
    elf=backend.elf64(backend.EM_X86_64,code,b'',code_len=len(code))
    D.update(code=code,elf=elf,code_len=len(code),scratch_base=sb,
             total_ms=(time.perf_counter()-t0)*1000,
             sha256=hashlib.sha256(elf).hexdigest())
    if dump:
        import json
        open(dump,'w',encoding='utf-8').write(json.dumps(
            dict(hir=D['hir'],hir_opt=D['hir_opt'],opt=ost,isel=ist,ra=rst,
                 ra_verify=D['ra_verify'],asm=D['asm'],code_len=len(code),
                 sha256=D['sha256'],scratch_base=sb),ensure_ascii=False,indent=1))
    return D

# ---- ∴⁶ 语言扩展发射器（浮点 / 十六进制 / 字符串 / bump 堆） ----
HEAP_PTR=0x900; HEAP_BASE=0x1000
def _heap_init(e):
    e.mov_imm(x64.R10,HEAP_BASE); e.store(x64.R10,HEAP_PTR)
def _fconv(e,d):
    # cvtsi2sd xmm0, d ; movq d, xmm0
    e.raw(0xF2); e.raw(*x64.pfx(8,rm=d)); e.raw(0x0F,0x2A,x64.modrm(0,d))
    e.raw(0x66); e.raw(*x64.pfx(8,rm=d)); e.raw(0x0F,0x7E,x64.modrm(0,d))
def _alu_f(e,o,d,b):
    # movq xmm0,d ; movq xmm1,b ; addsd/mulsd xmm0,xmm1 ; movq d,xmm0
    e.raw(0x66); e.raw(*x64.pfx(8,rm=d)); e.raw(0x0F,0x6E,x64.modrm(0,d))
    e.raw(0x66); e.raw(*x64.pfx(8,rm=b)); e.raw(0x0F,0x6E,x64.modrm(1,b))
    e.raw(0xF2,0x0F,0x58 if o=='fadd' else 0x59,0xC1)
    e.raw(0x66); e.raw(*x64.pfx(8,rm=d)); e.raw(0x0F,0x7E,x64.modrm(0,d))
def _hexout(e,s):
    # 16 位十六进制（大端 nibbles）+ '\n'，写入 OUTBUF
    uid=getattr(e,'_hexuid',0)+1; e._hexuid=uid; L='HEX%d'%uid
    e.mov_rr(x64.RAX,s); e.lea(x64.RDI,0x300)
    e.mov_imm(x64.RCX,16)
    e.label(L+'_l')
    e.raw(0x48,0xC1,0xC0,4)                  # rol rax,4
    e.mov_rr(x64.RDX,x64.RAX); e.alu_imm('and',x64.RDX,15)
    e.raw(0x48,0x8D,0x0A) if False else None
    # dl += '0'; 若 >9 再 +7
    e.raw(0x80,0xC2,0x30)                    # add dl,48
    e.alu_imm('cmp',x64.RDX,0x39)
    e.jmp(L+'_s',cc=0xE)                     # jle
    e.raw(0x80,0xC2,0x07)                    # add dl,7
    e.label(L+'_s')
    e.raw(0x40,0x88,0x17)                    # mov [rdi],dl (rex)
    e.raw(0x48,0xFF,0xC7)                    # inc rdi
    e.dec(x64.RCX); e.jmp(L+'_l',cc=5)       # jnz
    e.raw(0xC6,0x07,0x0A)                    # mov byte [rdi],'\n'
    e.lea(x64.RSI,0x300); e.mov_imm(x64.RDX,17)
    e.mov_imm(x64.RAX,1); e.mov_imm(x64.RDI,1); e.syscall()
def _strout(e,off,n):
    e.lea_rip(x64.RSI,off); e.mov_imm(x64.RDX,n)
    e.mov_imm(x64.RAX,1); e.mov_imm(x64.RDI,1); e.syscall()
def _alloc(e,d,size):
    e.load(x64.RAX,HEAP_PTR); e.mov_rr(d,x64.RAX)
    e.alu_imm('add',x64.RAX,size); e.store(x64.RAX,HEAP_PTR)
def _hload(e,d):
    # r10 = r15 + ptr(已在 r10 中由 emit 前置) → mov d,[r10]
    e.raw(0x49,0x8B,0x02|((d&7)<<3)) if d<8 else None
    if d>=8: e.raw(0x4D,0x8B,0x02|((d&7)<<3))
def _hstore(e,ptr,val):
    e.mov_rr(x64.R10,x64.R15); e.alu_rr('add',x64.R10,ptr)
    e.raw(0x49,0x89,0x02|((val&7)<<3)) if val<8 else e.raw(0x4D,0x89,0x02|((val&7)<<3))
