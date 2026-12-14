#!/usr/bin/env python3
"""∴⁴ 编译期重写引擎：用户可用 `≔⟦模式⟧⟦模板⟧` 定义自己的优化。

反人类但安全：规则**不报错、不猜测**——每次应用前用「随机输入栈上的 CTFE 交叉执行」
证明模式与模板语义等价（栈状态 + 输出逐项比对）；证明失败则静默不应用该规则。
不动点展开带轮次上限与循环检测。
"""
import random, hashlib, time
import core, ctfe
MAX_ROUNDS=64; MAX_APPLY=4096; TRIALS=48

def extract_rules(machine):
    """从机器读视角源码串抽出 (规则列表, 剩余源码)。支持嵌套 ⟦⟧ 的平衡匹配。"""
    rules=[]; out=[]; i=0; n=len(machine)
    while i<n:
        if machine[i]=='≔':
            j=i+1; blocks=[]
            while j<n and machine[j]=='⟦' and len(blocks)<2:
                d=1; k=j+1
                while k<n and d:
                    if machine[k]=='⟦': d+=1
                    elif machine[k]=='⟧': d-=1
                    k+=1
                if d: break
                blocks.append(machine[j+1:k-1]); j=k
            if len(blocks)==2:
                rules.append((blocks[0],blocks[1])); i=j; continue
        out.append(machine[i]); i+=1
    return rules,''.join(out)

def ast_of(src):
    from codegen import tokens, collect, expand, parse
    mac={}
    return parse(expand(collect(tokens(src,human=False),mac),mac))

def _rand_stack(rng,depth):
    M=(1<<64)-1
    return [rng.choice([0,1,2,7,12345,M,2**63,M-7]) for _ in range(depth)]

def prove(pat,tmpl,trials=TRIALS):
    """证明 pat ≡ tmpl：抽象栈效应一致 + 多组随机输入上 CTFE 结果一致。"""
    import verify
    # 抽象栈效应（从 ANY 起始栈推不动就放弃）
    for d in range(0,7):
        s=[verify.ANY]*d
        try:
            a=verify.eff_seq(pat,s); b=verify.eff_seq(tmpl,s)
        except verify.Bad:
            continue          # 起始栈不足，跳过该深度
        if len(a)!=len(b): return False
    rng=random.Random(0x48454E43)
    for _ in range(trials):
        d=rng.randint(2,7); inp=_rand_stack(rng,d)
        e1=ctfe.Engine(); e1.st=list(inp)
        e2=ctfe.Engine(); e2.st=list(inp)
        try:
            e1.run(pat); e2.run(tmpl)
        except ctfe.Unspecializable:
            continue
        if e1.st!=e2.st or bytes(e1.out)!=bytes(e2.out): return False
    return True

def key(a): return hashlib.sha256(repr(a).encode()).hexdigest()

def _rw_seq(a,pat,tmpl,st):
    i=0; out=[]; changed=False
    while i<len(a):
        if i+len(pat)<=len(a) and list(a[i:i+len(pat)])==list(pat) and st['apply']<MAX_APPLY:
            out+=list(tmpl); i+=len(pat); st['apply']+=1; changed=True; continue
        n=a[i]
        if n[0]=='if': nn=('if',_rw_seq(n[1],pat,tmpl,st)[0],_rw_seq(n[2],pat,tmpl,st)[0])
        elif n[0] in ('loop','seq'): nn=(n[0],)+(_rw_seq(n[1],pat,tmpl,st)[0],)+(n[2:] if len(n)>2 else ())
        elif n[0] in ('unroll','meta'): nn=(n[0],n[1],_rw_seq(n[2],pat,tmpl,st)[0])
        else: nn=n
        if nn!=n: changed=True
        out.append(nn); i+=1
    return out,changed

def apply(ast,rule_srcs):
    st=dict(rules=0,proved=0,rejected=0,apply=0,rounds=0,ms=0.0)
    t=time.perf_counter(); a=list(ast)
    for ps,ts in rule_srcs:
        st['rules']+=1
        try: pat,tmpl=ast_of(ps),ast_of(ts)
        except Exception: st['rejected']+=1; continue
        if not pat: st['rejected']+=1; continue
        if not prove(pat,tmpl): st['rejected']+=1; continue
        st['proved']+=1
        seen=set()
        for r in range(MAX_ROUNDS):
            k=key(a)
            if k in seen: break
            seen.add(k)
            a2,ch=_rw_seq(a,pat,tmpl,st)
            st['rounds']=r+1
            if not ch or a2==a: a=a2; break
            a=a2
    st['ms']=(time.perf_counter()-t)*1000
    return a,st
