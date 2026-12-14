#!/usr/bin/env python3
"""∴³ 随机程序回归：生成栈平衡的随机程序，验证 CTFE≡运行时、确定性、双后端特化、不崩溃。"""
import sys,os,random,hashlib,time,subprocess
HERE=os.path.dirname(os.path.abspath(__file__));sys.path.insert(0,HERE)
import core,ctfe,opt,special,codegen,backend,rv64

OPS0=['⊤','⊥','lit']
# 良定义整数核心子集：CTFE 与运行时后端语义严格对齐
OPS1=['∘','∖','!']
OPS2=['↦','↤','⊗','∧','∨','⊕','≍','‹','↷','↶']

def gen(rng):
    """生成正向机器读串，保证栈深度合法且循环不发散。"""
    depth=0; out=[]
    for _ in range(rng.randint(6,40)):
        choices=[]
        if depth<8:
            choices+=OPS0
            if depth>=1: choices+=['∘']
            if depth>=2: choices+=['↷','↶']
        if depth>=1: choices+=OPS1
        if depth>=2: choices+=OPS2
        c=rng.choice([x for x in choices if x])
        if c=='lit': c='『%d』'%rng.randint(0,999)
        if c=='≪' or c=='≫': c='『%d』%s'%(rng.randint(0,50),c) if False else c
        # 计算深度
        d={'⊤':1,'⊥':1,'lit':1,'∘':1,'∖':-1,'!':-1,'↷':0,'↶':1}.get(c,-1 if c in OPS2 else 0)
        if depth+d<0: continue
        out.append(c); depth+=d
    while depth>0:
        out.append('!' if depth>0 else '∖'); depth-=1
    return ''.join(out)

def compile_from(machine,ctfe_on=True,target='x64'):
    ts=core.tokens(machine,human=False); mac={}
    ast=core.parse(core.expand(core.collect(ts,mac),mac))
    a,so=opt.optimize(ast,2); r=ctfe.specialize(a,enabled=ctfe_on)
    if r.full and ctfe_on: return special.emit(target,r.static_out)[0],r
    return codegen.compile_ast(r.prefix+r.rest if ctfe_on else a,r.static_out if ctfe_on else b'')[0],r

def execute(elf,i):
    p='/tmp/h1_fuzz_%d'%i; open(p,'wb').write(elf); os.chmod(p,0o755)
    try: return subprocess.run([p],capture_output=True,timeout=3)
    except subprocess.TimeoutExpired: return None

def run(n=200):
    rng=random.Random(20261213); ok=0; fail=[]; t=time.perf_counter(); full=0
    for i in range(n):
        M=gen(rng)
        try:
            e1,r1=compile_from(M,True); e0,_=compile_from(M,False)
            if r1.full: full+=1
            a=execute(e0,i); b=execute(e1,i)
            if a is None or b is None: fail.append((i,M,'timeout')); continue
            if a.returncode!=0 or b.returncode!=0: fail.append((i,M,'rc %d/%d'%(a.returncode,b.returncode))); continue
            if a.stdout!=b.stdout: fail.append((i,M,'out %r vs %r'%(a.stdout[:40],b.stdout[:40]))); continue
            e2,_=compile_from(M,True)
            if hashlib.sha256(e1).digest()!=hashlib.sha256(e2).digest(): fail.append((i,M,'非确定性')); continue
            if r1.full:
                er,cr,_=special.emit('rv64',r1.static_out)
                if any('?' in l for l in rv64.dis(cr)): fail.append((i,M,'rv64 解码失败')); continue
            ok+=1
        except Exception as ex: fail.append((i,M,type(ex).__name__+':'+str(ex)[:60]))
    print('fuzz: %d/%d 通过 | 编译期完整特化 %d | 耗时 %.2fs'%(ok,n,full,time.perf_counter()-t))
    for f in fail[:8]: print('  FAIL',f)
    return not fail
