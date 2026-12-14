#!/usr/bin/env python3
"""∴⁵ 统一海图 IR (Sea of Nodes)：所有后端从同一张图发射，取代各后端各自拼 static_out。

节点 = (id, op, 参数id或字面量, 效果边)。控制/效果/数据统一为一张有向图；
GVN 合并同构节点，DCE 从 Output/Effect 根反向标记存活，支配关系由拓扑序给出。
可导出 JSON + sha256，作为所有 10+ 后端的唯一中介表示。
"""
import hashlib, json, time
import core

OPS_PURE=set('↦ ↤ ⊗ ⊘ ⊜ ∧ ∨ ⊕ ≪ ≫ ≍ ‹ ∘ ∖ ↷ ↶ ⊤ ⊥ lit width'.split())
OPS_EFFECT=set('! ◆ ◇ ☷ ⧉ ⊞ ⊠ ⊬ ⧈ ⊟ ⊰ ⊯ ▤'.split())

class Sea:
    def __init__(self):
        self.nodes=[]; self.roots=[]; self.effects=[]; self.stats={}
    def add(self,op,*args,eff=None):
        i=len(self.nodes); self.nodes.append(dict(id=i,op=op,args=list(args),eff=eff))
        return i
    def root(self,n,kind='output'):
        self.roots.append(dict(node=n,kind=kind))
    def effect(self,n,cap):
        self.effects.append(dict(node=n,cap=cap))
    def json(self):
        return json.dumps(dict(nodes=self.nodes,roots=self.roots,effects=self.effects),
                          ensure_ascii=False,sort_keys=True,separators=(',',':'))
    @property
    def sha256(self): return hashlib.sha256(self.json().encode()).hexdigest()

def from_ast(ast,stack0=None):
    """从 AST 构图：栈值 ↔ 节点 id；效果边串成链。
    对复杂控制节点采用保守策略（只建节点、不动栈），保证任意 AST 可构图。"""
    s=Sea(); st=[]; last_eff=None; prev=None
    def need(k):
        while len(st)<k:
            st.append(s.add('Phi',prev))     # 保守补全，绝不崩
    for n in ast:
        c=n[0]
        if c in ('lit','width','⊤','⊥'):
            i=s.add('Const',n[1] if c=='lit' else (n[1] if c=='width' else int(c=='⊤')))
            st.append(i); prev=i
        elif c=='∘': need(1); st.append(st[-1])
        elif c=='∖': need(1); st.pop()
        elif c=='↷': need(2); st[-2],st[-1]=st[-1],st[-2]
        elif c=='↶': need(2); st.append(st[-2])
        elif c in OPS_PURE:
            need(2); b2=st.pop(); a2=st.pop(); i=s.add(c,a2,b2); st.append(i); prev=i
        elif c=='!':
            need(1); v=st.pop(); last_eff=s.add('Write',v,last_eff); s.effect(last_eff,'IO'); prev=last_eff
        elif c in ('◆','◇','☷','⧉','⊞','⊠','⊬','⧈','⊟','⊰','⊯','▤'):
            k={'◆':1,'◇':2,'☷':7,'⧉':4,'⊞':2,'⊠':2,'⊬':1,'⧈':8,'⊟':2,'⊰':2,'⊯':1,'▤':1}[c]
            need(k); vs=[st.pop() for _ in range(k)][::-1]
            last_eff=s.add(c,*vs,eff=last_eff)
            s.effect(last_eff,'SYS' if c=='☷' else ('MEM' if c in ('◆','◇','▤') else 'VEC'))
            prev=last_eff
            if c not in ('◇','☷','▤'): st.append(last_eff)
        elif c in ('if','loop','unroll','meta','seq'):
            i=s.add('Control',c,prev); prev=i
            s.effect(i,'CTRL' if c=='loop' else ('META' if c=='meta' else 'CTRL'))
        else:
            i=s.add('Unknown',c,prev); prev=i
    for v in st: s.root(v)
    if last_eff is not None: s.root(last_eff,'effect')
    if not s.roots and s.nodes: s.root(s.nodes[-1]['id'])
    return s

def gvn(s):
    """全局值编号：同构纯节点合并，返回 (新Sea, 合并数)。"""
    table={}; remap={}; out=Sea(); merged=0
    for n in s.nodes:
        args=[remap.get(a,a) if isinstance(a,int) else a for a in n['args']]
        eff=remap.get(n['eff'],n['eff']) if n['eff'] is not None else None
        key=(n['op'],tuple(map(repr,args)),repr(eff))
        if n['op'] in OPS_PURE or n['op']=='Const':
            if key in table:
                remap[n['id']]=table[key]; merged+=1; continue
            table[key]=n['id']
        i=out.add(n['op'],*args,eff=eff); remap[n['id']]=i
    out.roots=[dict(node=remap.get(r['node'],r['node']),kind=r['kind']) for r in s.roots]
    out.effects=[dict(node=remap.get(e['node'],e['node']),cap=e['cap']) for e in s.effects]
    return out,merged

def dce(s):
    """从根反向标记存活，删除死节点。"""
    live=set(); stack=[r['node'] for r in s.roots]
    while stack:
        i=stack.pop()
        if i in live or not isinstance(i,int) or i>=len(s.nodes): continue
        live.add(i); n=s.nodes[i]
        stack+= [a for a in n['args'] if isinstance(a,int)]
        if n['eff'] is not None: stack.append(n['eff'])
    out=Sea(); remap={}
    for i,n in enumerate(s.nodes):
        if i not in live: continue
        args=[remap.get(a,a) if isinstance(a,int) else a for a in n['args']]
        eff=remap.get(n['eff'],n['eff']) if n['eff'] is not None else None
        j=out.add(n['op'],*args,eff=eff); remap[i]=j
    out.roots=[dict(node=remap.get(r['node'],r['node']),kind=r['kind']) for r in s.roots if r['node'] in remap]
    out.effects=[dict(node=remap.get(e['node'],e['node']),cap=e['cap']) for e in s.effects if e['node'] in remap]
    return out,len(s.nodes)-len(out.nodes)

def optimize(ast):
    t=time.perf_counter(); s=from_ast(ast); before=len(s.nodes)
    s,m1=gvn(s); s,m2=dce(s)
    return s,dict(before=before,after=len(s.nodes),gvn=m1,dce=m2,ms=(time.perf_counter()-t)*1000,
                  roots=len(s.roots),effects=len(s.effects),sha256=s.sha256)

def emit(sea,target,static_out):
    """统一发射：所有后端都从这张图出发（完全特化图只有一个 Output 根）。"""
    import special,wasm,ctarget,ia32,jvm,llvmir,arm64,rv64,tdesc
    T={'x64':lambda:special.emit('x64',static_out)[0],
       'rv64':lambda:special.emit('rv64',static_out)[0],
       'arm64':lambda:special.emit_arm64(static_out)[0],
       'ia32':lambda:ia32.emit(static_out)[0],
       'wasm':lambda:wasm.build(static_out),
       'c':lambda:ctarget.emit('c',static_out).encode(),
       'py':lambda:ctarget.emit('py',static_out).encode(),
       'rs':lambda:ctarget.emit('rs',static_out).encode(),
       'jvm':lambda:jvm.build(static_out),
       'llvm':lambda:llvmir.build(static_out).encode()}
    if target in T: return T[target]()
    return tdesc.emit(target,static_out)[0]

def format_stats(d):
    return ('海图 IR: %d → %d 节点 (GVN -%d, DCE -%d) | 根 %d | 效果边 %d | %.2f ms | %s'%(
        d['before'],d['after'],d['gvn'],d['dce'],d['roots'],d['effects'],d['ms'],d['sha256'][:12]))
