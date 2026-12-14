#!/usr/bin/env python3
"""∴³ 验证层：编译前静态栈效应抽象解释 + 编译后定理证书。

不报错、不猜测：对 AST 做语法级栈深度/类型格推导，给出「良定义」判据；
再由 CTFE 的真实执行结果生成可验证的终止性/迭代上界/输出规模证书。
"""
import hashlib, json, time
import core, ctfe

# 类型格：未知 < 具体
INT='int'; STR='str'; VEC='vec'; ANY='any'
class Bad(Exception):
    def __init__(self,node,why): self.node=node; self.why=why

def eff(n,stack,depth=0,ctx=None):
    """返回执行节点后的抽象栈（类型列表）。stack 是 list[类型]。"""
    if depth>200: raise Bad(n,'嵌套过深')
    c=n[0]; s=list(stack)
    if ctx is not None: ctx['peak']=max(ctx['peak'],len(s))
    def need(k,who):
        if len(s)<k: raise Bad(who,'栈下溢(需要 %d, 实际 %d)'%(k,len(s)))
    if c in ('lit',):
        v=n[1]; s.append(INT if v.lstrip('-').isdigit() else STR)
    elif c in ('⊤','⊥'): s.append(INT)
    elif c=='width': pass
    elif c=='∘': need(1,c); s.append(s[-1])
    elif c=='∖': need(1,c); s.pop()
    elif c=='↷': need(2,c); s[-2],s[-1]=s[-1],s[-2]
    elif c=='↶': need(2,c); s.append(s[-2])
    elif c in ('↦','↤','⊗','⊘','⊜','∧','∨','⊕','≪','≫','≍','‹','⌣','‹'):
        need(2,c); s.pop(); s.pop(); s.append(INT if c not in ('⌣',) else ANY)
    elif c=='!': need(1,c); s.pop()
    elif c in ('◁','▷','↺'): need(1,c); s.pop(); s.append(ANY)
    elif c=='◆': need(1,c); s.pop(); s.append(INT)
    elif c=='◇': need(2,c); s.pop(); s.pop()
    elif c=='⧉': need(4,c); [s.pop() for _ in range(4)]; s.append(VEC)
    elif c in ('⊞','⊠'): need(2,c); s.pop(); s.pop(); s.append(VEC)
    elif c=='⊬': need(1,c); s.pop(); s+= [INT]*4
    elif c=='☷': need(7,c); [s.pop() for _ in range(7)]; s.append(INT)
    elif c=='if':
        need(1,c); s.pop(); t=list(s)
        a=eff_seq(n[1],t,depth+1,ctx); b=eff_seq(n[2],t,depth+1,ctx)
        if len(a)!=len(b): raise Bad(c,'分支合并栈深不一致 %d/%d'%(len(a),len(b)))
        s=[x if x==y else ANY for x,y in zip(a,b)]
    elif c=='loop':
        t=list(s); a=eff_seq(n[1],t,depth+1,ctx)
        need(1,c)  # 循环体须留标志
        if len(a)<1: raise Bad(c,'循环体未留标志')
        a=a[:-1]
        if len(a)!=len(t): raise Bad(c,'回边栈深不闭合 (%d→%d)'%(len(t),len(a)))
        s=[x if x==y else ANY for x,y in zip(t,a)]
    elif c=='unroll':
        for _ in range(n[1]): s=eff_seq(n[2],s,depth+1,ctx)
    elif c=='seq': s=eff_seq(n[1],s,depth+1,ctx)
    elif c=='meta': s=eff_seq(n[2],s,depth+1,ctx)
    else: raise Bad(c,'未知节点')
    return s

def eff_seq(a,stack,depth=0,ctx=None):
    s=list(stack)
    for n in a:
        s=eff(n,s,depth,ctx)
    return s

def analyze(ast,mac=None):
    t=time.perf_counter(); out=dict(well_defined=True,reason='',max_depth=0,residual_depth=0,
        nodes=core.count_ast(ast),checks=0,ms=0.0,types=[])
    try:
        s=[]; ctx={'peak':0}
        for n in ast:
            s=eff(n,s,0,ctx); out['checks']+=1
        out['max_depth']=ctx['peak']; out['residual_depth']=len(s)
        out['types']=s
        if s: out['reason']='结束残留 %d 个值（静默丢弃）'%len(s)
    except Bad as e:
        out['well_defined']=False; out['reason']='%s @ %s'%(e.why,e.node)
    out['ms']=(time.perf_counter()-t)*1000
    return out

def certificate(ast,mac,ir,ct_result,level=2,target='x64',opt_stats=None):
    """编译后证书：终止性、精确迭代上界、输出规模、指令数、哈希链。"""
    a=analyze(ast)
    doc=dict(
        schema='hence2/certificate/1',
        verdict='PROVEN' if (a['well_defined'] and ct_result.full) else 'STATIC-ONLY',
        well_defined=a['well_defined'], static_reason=a['reason'],
        max_stack_depth=a['max_depth'], residual_depth=a['residual_depth'],
        ast_nodes=a['nodes'], checks=a['checks'],
        termination='PROVEN' if ct_result.full else 'UNKNOWN',
        loop_iterations=ct_result.iters if ct_result.full else None,
        ctfe_steps=ct_result.steps if ct_result.full else None,
        io_calls=ct_result.prints, output_bytes=len(ct_result.static_out),
        optimization='-O%d'%level, target=target,
        ir_sha256=ir['sha256'], output_sha256=hashlib.sha256(ct_result.static_out).hexdigest(),
        opt_stats=opt_stats or {},
    )
    blob=json.dumps(doc,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
    return doc, hashlib.sha256(blob).hexdigest()

def format_cert(doc,sig):
    L=['--- ∴³ 静态证书 ---',
       '判定            : %s'%doc['verdict'],
       '栈效应良定义    : %s %s'%(doc['well_defined'],doc['static_reason']),
       '最大栈深        : %d | 结束残留 %d | 检查节点 %d'%(doc['max_stack_depth'],doc['residual_depth'],doc['checks']),
       '终止性          : %s | 循环迭代 %s | CTFE 步数 %s'%(
           doc['termination'],doc['loop_iterations'],doc['ctfe_steps']),
       'I/O             : %d 次调用 → %d 字节输出'%(doc['io_calls'],doc['output_bytes']),
       'IR sha256       : '+doc['ir_sha256'],
       '输出 sha256     : '+doc['output_sha256'],
       '证书 sha256     : '+sig]
    return '\n'.join(L)
