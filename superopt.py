#!/usr/bin/env python3
"""∴³ 超编译器 (Supercompiler)：计数循环闭式化。

把编译期求值里的计数循环从 O(N) 模拟变成 O(1)/O(log N)。

严谨性来自**符号不动点证明**，不是数值外推猜测：
  1. 安全判据：循环体为纯栈算术（无 I/O/内存/嵌套控制/向量）
  2. 采样 k=0..PROBE-1 的状态，Newton 差分拟合每槽的整数多项式 S(k) (deg<=3)
  3. 把 S(k) 作为符号状态执行循环体，得到 S'(k)；
     验证 S'(k) ≡ S(k+1)（多项式恒等）→ 模型在**整个域**精确，而非局部拟合
  4. 符号执行同时给出标志条件 Cond(A,B)，精确求最小 k 使其为假 → 迭代数
  5. 结果栈由闭式给出；小规模再跑一遍真实执行交叉验证
  任何一步不成立即降级回解释执行，正确性不回退。
"""
import time

SAFE=set('↦ ↤ ⊗ ⊘ ⊜ ∧ ∨ ⊕ ≪ ≫ ≍ ‹ ⊤ ⊥ ∘ ∖ ↷ ↶ lit width'.split())
MAXDEG=3
PROBE=8
VERIFY=3000
LIMIT=10**18

# ---------- 多项式（Newton 前向差分形式, 全整数精确） ----------
class P:
    """S(k)=sum_j d[j]*C(k,j)，C 为二项式系数。"""
    __slots__=('d',)
    def __init__(self,d=0):
        if isinstance(d,int): d=[d]
        d=list(d)+[0]*(MAXDEG+1-len(d))
        self.d=tuple(d[:MAXDEG+1])
    def __call__(self,k):
        r=0; c=1
        for j,a in enumerate(self.d):
            if j: c=c*(k-j+1)//j
            r+=c*a
        return r
    @property
    def const(self): return all(x==0 for x in self.d[1:])
    @property
    def v0(self): return self.d[0]
    def shift(self):
        """S(k+1): C(k+1,j)=C(k,j)+C(k,j-1) → d'_j=d_j+d_{j+1}"""
        return P([self.d[j]+(self.d[j+1] if j+1<=MAXDEG else 0) for j in range(MAXDEG+1)])
    def __add__(s,o): return P([a+b for a,b in zip(s.d,o.d)])
    def __sub__(s,o): return P([a-b for a,b in zip(s.d,o.d)])
    def __mul__(s,o):
        if o.const: return P([x*o.v0 for x in s.d])
        if s.const: return P([x*s.v0 for x in o.d])
        # 非常数×非常数：转幂基(Fraction)相乘，再差分转回；拒绝非整数
        from fractions import Fraction as F
        from math import comb, factorial
        def to_pow(q):
            c=[F(0)]*(MAXDEG+1)
            for j,a in enumerate(q.d):
                pol=[F(1)]
                for t in range(j):
                    n=[F(0)]*(len(pol)+1)
                    for i,x in enumerate(pol): n[i]+=-t*x; n[i+1]+=x
                    pol=n
                for i,x in enumerate(pol): c[i]+=F(a)*x/F(factorial(j))
            return c
        x,y=to_pow(s),to_pow(o)
        if any(xx for xx in x[MAXDEG+1:]): return None
        if x[3] and (y[1] or y[2] or y[3]): return None
        if y[3] and (x[1] or x[2]): return None
        c=[F(0)]*(MAXDEG+1)
        for i,xx in enumerate(x):
            for j,yy in enumerate(y):
                if i+j<=MAXDEG: c[i+j]+=xx*yy
        if any(q.denominator!=1 for q in c): return None
        vals=[int(q) for q in c]
        cur=[sum(v*(k**j) for j,v in enumerate(vals)) for k in range(MAXDEG+1)]
        diffs=[]
        for order in range(MAXDEG+1):
            diffs.append(cur[0]); cur=[cur[i+1]-cur[i] for i in range(len(cur)-1)]
        return P(diffs)
    def __eq__(s,o): return s.d==o.d
    def __neg__(s): return P([-x for x in s.d])
    def __repr__(s): return 'N%s'%(s.d,)

def sx(x): return x-(1<<64) if (x&(1<<64)-1)>>63 else x&((1<<64)-1)
MASK=(1<<64)-1
def sgn(v): return v-(1<<64) if (v&MASK)>>63 else v&MASK

class Cond:
    """符号比较: truth(k) = (A(k) < B(k)) 或 (A(k) == B(k))"""
    __slots__=('A','B','op')
    def __init__(self,A,B,op): self.A,self.B,self.op=A,B,op

class GiveUp(Exception): pass

def fit(samples):
    """Newton 差分拟合；要求 deg<=MAXDEG 且采样点完全吻合。"""
    cur=list(samples); diffs=[]
    for order in range(len(samples)):
        diffs.append(cur[0]); cur=[cur[i+1]-cur[i] for i in range(len(cur)-1)]
    if any(diffs[MAXDEG+1:]): raise GiveUp('差分次数超限')
    p=P(diffs)
    if any(p(k)!=samples[k] for k in range(len(samples))): raise GiveUp('拟合残差')
    return p

# ---------- 符号栈执行 ----------
def sym_body(body,S,width=8):
    """符号执行循环体：S 是 [P]；返回 (新栈[元素], 标志元素)。"""
    st=list(S)
    def need(k):
        if len(st)<k: raise GiveUp('符号栈下溢')
    def asP(x):
        if not isinstance(x,P): raise GiveUp('条件参与算术')
        return x
    for n in body:
        c=n[0]
        if c=='lit': st.append(P(int(n[1])&MASK) if n[1].lstrip('-').isdigit() else None)
        elif c=='⊤': st.append(P(1))
        elif c=='⊥': st.append(P(0))
        elif c=='width': pass
        elif c=='∘': need(1); st.append(st[-1])
        elif c=='∖': need(1); st.pop()
        elif c=='↷': need(2); st[-2],st[-1]=st[-1],st[-2]
        elif c=='↶': need(2); st.append(st[-2])
        elif c=='!': raise GiveUp('循环体内有 I/O')
        elif c in ('↦','↤','⊗','∧','∨','⊕','⊘','⊜','≪','≫'):
            need(2); b=asP(st.pop()); a=asP(st.pop())
            if c=='↦': r=a+b
            elif c=='↤': r=a-b
            elif c=='⊗':
                r=a*b
                if r is None: raise GiveUp('乘法次数溢出')
            elif c=='∧': r=P(sgn(a.v0)&sgn(b.v0)) if a.const and b.const else None
            elif c=='∨': r=P(sgn(a.v0)|sgn(b.v0)) if a.const and b.const else None
            elif c=='⊕': r=P(sgn(a.v0)^sgn(b.v0)) if a.const and b.const else None
            elif c in ('⊘','⊜','≪','≫'): r=None
            if r is None: raise GiveUp('运算不可符号化: '+c)
            st.append(r)
        elif c=='≍' or c=='‹':
            need(2); b=asP(st.pop()); a=asP(st.pop())
            st.append(Cond(a,b,'<' if c=='‹' else '=='))
        else: raise GiveUp('不支持节点 '+c)
    if len(st)<1: raise GiveUp('循环体未留标志')
    flag=st.pop()
    return st,flag

def first_false(cond,lo=0):
    """求最小 k>=lo 使 cond.truth(k) 为假。"""
    if isinstance(cond,P):
        return lo if cond.const and not cond.v0 else None
    A,B,op=cond.A,cond.B,cond.op
    D=(B-A) if op=='<' else (B-A)   # '<' 假 ⟺ B(k)-A(k) <= 0 ; '==' 假需差 !=0
    if op=='==':
        # 差多项式：若恒 0 则永远真；否则找首个非零
        if all(x==0 for x in D.d): return None
        for k in range(lo,lo+100):
            if D(k)!=0: return k
        return None
    f=lambda k: D(k)
    if f(lo)<=0: return lo
    # 倍增长找变号区间
    a=lo; step=1
    while a+step<=LIMIT and f(a+step)>0: step*=2
    b=min(a+step,LIMIT)
    if f(b)>0: return None
    while a+1<b:
        m=(a+b)//2
        if f(m)>0: a=m
        else: b=m
    return b

# ---------- 主求解 ----------
def num_exec(body,st,width=8):
    """真实执行一段纯栈程序，返回 (新栈, 标志)。用独立最小解释器，避免依赖 ctfe.Engine。"""
    s=list(st)
    for n in body:
        c=n[0]
        if c=='lit': s.append(int(n[1])&MASK if n[1].lstrip('-').isdigit() else 0)
        elif c=='⊤': s.append(1)
        elif c=='⊥': s.append(0)
        elif c=='width': pass
        elif c=='∘': s.append(s[-1])
        elif c=='∖': s.pop()
        elif c=='↷': s[-2],s[-1]=s[-1],s[-2]
        elif c=='↶': s.append(s[-2])
        elif c in ('↦','↤','⊗','∧','∨','⊕','⊘','⊜','≪','≫','≍','‹'):
            b=s.pop(); a=s.pop()
            if c=='↦': r=a+b
            elif c=='↤': r=a-b
            elif c=='⊗': r=a*b
            elif c=='∧': r=a&b
            elif c=='∨': r=a|b
            elif c=='⊕': r=a^b
            elif c=='⊘': r=(abs(sgn(a))//abs(sgn(b)))*(1 if (sgn(a)<0)==(sgn(b)<0) else -1) if b else 0
            elif c=='⊜': r=a-abs(b)*(a//abs(b)) if b else 0
            elif c=='≪': r=a<<(b&63)
            elif c=='≫': r=sgn(a)>>(b&63)
            elif c=='≍': r=int(a==b)
            elif c=='‹': r=int(sgn(a)<sgn(b))
            s.append(r&((1<<(width*8))-1))
        else: return None,None
    if len(s)<1: return None,None
    return s[:-1],s[-1]

def solve_loop(body,st0,width=8):
    """返回 (迭代数, 结束栈) 或 None。"""
    if not body_safe(body): return None
    if not all(isinstance(v,int) for v in st0): return None
    try:
        # 1 采样
        states=[]; s=list(st0)
        for k in range(PROBE):
            states.append(list(s))
            ns,fl=num_exec(body,s,width)
            if ns is None or len(ns)!=len(st0): raise GiveUp('栈深变化')
            s=ns
        # 2 拟合
        poly=[fit([states[k][j] for k in range(PROBE)]) for j in range(len(st0))]
        # 3 符号不动点证明: S'(k) ≡ S(k+1)
        sp,flag=sym_body(body,poly,width)
        if len(sp)!=len(poly): raise GiveUp('符号栈深')
        for a,b in zip(sp,[p.shift() for p in poly]):
            if not (a==b): raise GiveUp('不动点不成立')
        # 4 精确终止
        k=first_false(flag,0)
        if k is None or k<0: raise GiveUp('无终止界')
        iters=k+1
        end=[p(iters) for p in poly]
        # 5 验证（小规模完整跑；大规模跑前缀 + 不动点已证明）
        if iters<=VERIFY:
            s=list(st0); f=1
            for i in range(iters):
                ns,f=num_exec(body,s,width)
                if ns is None: raise GiveUp('验证执行失败')
                s=ns
            if s!=end: raise GiveUp('闭式与真值不符')
        else:
            s=list(st0)
            for i in range(VERIFY):
                if s!=[p(i) for p in poly]: raise GiveUp('前缀不自洽')
                ns,f=num_exec(body,s,width)
                if ns is None or not f: raise GiveUp('前缀提前终止')
                s=ns
        return iters,end
    except (GiveUp,IndexError,ZeroDivisionError,OverflowError):
        return None

def body_safe(a):
    return all(n[0] in SAFE for n in a)

class SuperResult:
    def __init__(self):
        self.closed=0; self.iterations_saved=0; self.steps_est=0; self.fallback=0
        self.details=[]; self.ms=0.0

def install():
    """安装到 ctfe.Engine.run；返回 (统计对象, 卸载函数)。"""
    import ctfe
    SR=SuperResult(); orig=ctfe.Engine.run
    t0=time.perf_counter()
    def patched(self,a,_meta=0):
        if _meta>16: raise ctfe.Unspecializable('元执行嵌套过深')
        for n in a:
            if n[0]=='loop':
                r=solve_loop(n[1],self.st,self.width)
                if r is not None:
                    k,end=r
                    self.tick(); self.loops+=1; self.iters+=k
                    SR.closed+=1; SR.iterations_saved+=k
                    SR.steps_est+=k*(len(n[1])+1)
                    SR.details.append((k,len(n[1])))
                    self.st=list(end)
                    continue
                SR.fallback+=1
                self.loops+=1
                while True:
                    self.iters+=1; self.tick()
                    orig(self,n[1],_meta+1)
                    if not self.pop(): break
                continue
            if n[0]=='if':
                cond=self.pop(); orig(self,(n[1] if cond else n[2]),_meta+1); continue
            orig(self,[n],_meta)
    ctfe.Engine.run=patched
    def uninstall():
        ctfe.Engine.run=orig
        SR.ms=(time.perf_counter()-t0)*1000
    return SR,uninstall
