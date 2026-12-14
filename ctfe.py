#!/usr/bin/env python3
"""∴³ 编译期求值引擎 (CTFE / 部分求值 / 静态输出特化)。

能力：把整个程序（含 200 万次循环、分支、字符串、内存、向量）在**编译期**跑完，
把运行时的多次 write 合并成一次，把结果固化进静态数据池；运行时只剩
「一次 write + 一次 exit」。不能静态求值的片段自动降级，前缀常量物化后接常规代码生成。
"""
import time
MAX_STEPS = 60_000_000
MASK=(1<<64)-1

class Unspecializable(Exception): pass

def sxt(v): return v-(1<<64) if (v&MASK)>>63 else v&MASK

def fmt(v):
    if isinstance(v,bytes): return v+b'\n'
    return (str(sxt(v))+'\n').encode()

class Engine:
    def __init__(self,limit=MAX_STEPS):
        self.st=[]; self.out=bytearray(); self.mem={}; self.vec=[]
        self.steps=0; self.loops=0; self.iters=0; self.prints=0
        self.limit=limit
        self.width=8
        self.input_src=b''      # ∴⁵ 自指输入源码
        self.artifact=None     # ∴⁵ 最终产物字节池（⟭）
    def tick(self):
        self.steps+=1
        if self.steps>self.limit: raise Unspecializable('编译期步数超限')
    def pop(self):
        if not self.st: raise Unspecializable('静态栈下溢')
        return self.st.pop()
    def num(self,v):
        if not isinstance(v,int): raise Unspecializable('混合类型, 保守降级')
        return v & MASK
    def mask(self,v): return v & ((1<<(self.width*8))-1)
    def run(self,a,_meta=0):
        if _meta>16: raise Unspecializable('元执行嵌套过深')
        for n in a:
            c=n[0]; self.tick()
            if c=='lit':
                v=n[1]; self.st.append(int(v)&MASK if v.lstrip('-').isdigit() else v.encode('utf-8'))
            elif c=='width': self.width=WIDTHB[n[1]]
            elif c=='』': self.st.append('』'.encode())
            elif c=='⟐': raise Unspecializable('运行时输入 ⟐ 不可编译期求值')
            elif c=='⟬': self.st.append(bytes(self.input_src))
            elif c=='⤚':
                self.st.append(bytes(self.out)); self.out=bytearray()
            elif c=='⤓':
                v=self.pop(); self.st.append(len(v) if isinstance(v,bytes) else (len(v[1]) if isinstance(v,tuple) else 0))
            elif c=='⤒':
                i=self.num(self.pop()); v=self.st.pop()
                if not isinstance(v,bytes): raise Unspecializable('⤒ 需要字节串')
                self.st.append(v[i%len(v)] if v else 0)
            elif c=='⥅':
                j=self.num(self.pop()); i=self.num(self.pop()); v=self.st.pop()
                if not isinstance(v,bytes): raise Unspecializable('⥅ 需要字节串')
                self.st.append(v[i:i+j])
            elif c=='⧗':
                import hashlib as _h
                v=self.st.pop()
                if not isinstance(v,bytes): raise Unspecializable('⧗ 需要字节串')
                self.st.append(int.from_bytes(_h.sha256(v).digest()[:8],'little'))
            elif c=='⧖':
                # 编译期「字节串 → ELF64 字节串」：与 special.emit_x64 完全同源
                v=self.st.pop()
                if not isinstance(v,bytes): raise Unspecializable('⧖ 需要字节串')
                import special as _sp
                self.st.append(_sp.emit('x64',v)[0])
            elif c=='⧘':
                # 编译期「字节串 → ELF64 字节串」但不含 exit（可嵌入函数镜像）
                v=self.st.pop()
                if not isinstance(v,bytes): raise Unspecializable('⧘ 需要字节串')
                import special as _sp
                self.st.append(_sp.emit_x64_memcpy(v)+v)
            elif c=='⟭':
                v=self.st[-1]
                if not isinstance(v,bytes): raise Unspecializable('⟭ 需要字节串')
                self.artifact=bytes(v)
            elif c=='⊤': self.st.append(1)
            elif c=='⊥': self.st.append(0)
            elif c in BIN: self.bin(c)
            elif c=='∘': self.st.append(self.st[-1] if self.st else 0)
            elif c=='∖': self.pop()
            elif c=='↷':
                b=self.pop();a=self.pop();self.st.append(b);self.st.append(a)
            elif c=='↶':
                if len(self.st)<2: raise Unspecializable('over 下溢')
                self.st.append(self.st[-2])
            elif c=='!':
                v=self.pop(); self.out+=fmt(v); self.prints+=1
            elif c=='⌣':
                b=self.pop();a=self.pop()
                self.st.append(fmt_raw(a)+fmt_raw(b))
            elif c=='◁' or c=='▷':
                v=self.pop()
                if isinstance(v,bytes): self.st.append(v[:1] if c=='◁' else v[1:])
                else: self.st.append(v)
            elif c=='↺':
                v=self.pop(); self.st.append(len(v) if isinstance(v,bytes) else v)
            elif c=='◆':
                off=self.num(self.pop()); self.st.append(self.mem.get(off,0))
            elif c=='◇':
                off=self.num(self.pop()); v=self.pop(); self.mem[off]=self.num(v)
            elif c=='⧉':
                self.st.append(('vec',[self.num(self.pop())&0xffffffff for _ in range(4)][::-1]))
            elif c=='⊞' or c=='⊠':
                b=self.pop();a=self.pop()
                if not(isinstance(a,tuple) and isinstance(b,tuple)): raise Unspecializable('非向量')
                x,y=a[1],b[1]
                z=[(x[i]+y[i] if c=='⊞' else x[i]*y[i])&0xffffffff for i in range(4)]
                self.st.append(('vec',z))
            elif c=='⊬':
                v=self.pop()
                if not isinstance(v,tuple): raise Unspecializable('非向量')
                self.st+=v[1]
            elif c=='if':
                cond=self.pop(); self.run(n[1] if cond else n[2])
            elif c=='loop':
                self.loops+=1
                while True:
                    self.iters+=1; self.tick()
                    self.run(n[1])
                    flag=self.pop()
                    if not flag: break
            elif c=='unroll':
                for _ in range(n[1]): self.run(n[2])
            elif c=='meta': self.run(n[2],_meta+1)
            elif c=='seq': self.run(n[1])
            elif c=='⌘':
                b=self.pop();a=self.pop()
                self.st.append(fmt_raw(a)+fmt_raw(b))
            elif c=='⟑':
                if not self.st or not isinstance(self.st[-1],bytes):
                    raise Unspecializable('⟑ 需要编译期源码串')
                v=self.st.pop()
                try:
                    import core as _core
                    self.run(_core.parse(_core.expand(_core.collect(_core.tokens(v.decode('utf-8','replace'),human=False),{}),{})),_meta+1)
                except Exception:
                    self.st.append(v); raise
            elif c=='▤':
                n=self.num(self.pop()); self.st.append(0x9000+self.vec.__len__()*8 if False else 0)
                self.st[-1]=0x9000+16*len(self.vec); self.vec.append(n)
            elif c=='⧈':
                self.st.append(('vec8',[self.num(self.pop())&0xffffffff for _ in range(8)][::-1]))
            elif c=='⊟' or c=='⊠':
                b=self.pop();a=self.pop()
                if not(isinstance(a,tuple) and isinstance(b,tuple)): raise Unspecializable('非向量')
                x,yl=a[1],b[1]; L=len(x)
                z=[(x[i]+yl[i] if c=='⊟' else x[i]*yl[i])&0xffffffff for i in range(L)]
                self.st.append(('vec8' if L==8 else 'vec',z))
            elif c=='⊰':
                b=self.pop();a=self.pop()
                if not isinstance(a,tuple): raise Unspecializable('非向量')
                self.st.append(('vec8' if len(a[1])==8 else 'vec',[(x*y)&0xffffffff for x,y in zip(a[1],b[1])]))
            elif c=='⊯':
                v=self.pop()
                if not isinstance(v,tuple): raise Unspecializable('非向量')
                self.st+=v[1]
            elif c=='☷': raise Unspecializable('裸 syscall 不参与编译期求值')
            else: raise Unspecializable('未知节点 '+c)

    def bin(self,op):
        b=self.pop();a=self.pop()
        A,B=self.num(a),self.num(b)
        if op=='↦': r=A+B
        elif op=='↤': r=A-B
        elif op=='⊗': r=A*B
        elif op=='⊘': r=(abs(sxt(A))//abs(sxt(B)))*(1 if (sxt(A)<0)==(sxt(B)<0) else -1) if B else 0
        elif op=='⊜': r=A-abs(B)*(A//abs(B)) if B else 0
        elif op=='∧': r=A&B
        elif op=='∨': r=A|B
        elif op=='⊕': r=A^B
        elif op=='≪': r=A<<(B&63)
        elif op=='≫': r=sxt(A)>>(B&63)
        elif op=='≍': r=int(A==B)
        elif op=='‹': r=int(sxt(A)<sxt(B))
        else: raise Unspecializable(op)
        self.st.append(self.mask(r))

WIDTHB={'¹':1,'²':2,'⁴':4,'⁸':8}
BIN=set('↦ ↤ ⊗ ⊘ ⊜ ∧ ∨ ⊕ ≪ ≫ ≍ ‹'.split())
def fmt_raw(v): return v if isinstance(v,bytes) else str(v).encode()

class Result:
    def __init__(self):
        self.full=False; self.static_out=b''; self.prefix=[]; self.rest=[]
        self.steps=0; self.loops=0; self.iters=0; self.prints=0; self.ms=0.0
        self.stack=[]; self.reason=''

def materialize(st):
    """把静态栈物化回 AST 节点序列，保持栈深度与顺序。"""
    out=[]
    for v in st:
        if isinstance(v,tuple) and v[0] in ('vec','vec8'):
            out += [('lit',str(x)) for x in v[1]] + [('⧈' if v[0]=='vec8' else '⧉',)]
        elif isinstance(v,bytes):
            out.append(('lit',v.decode('utf-8','replace')))
        elif isinstance(v,int): out.append(('lit',str(v)))
        else: return None
    return out

def specialize(ast,limit=MAX_STEPS,enabled=True,input_src=b''):
    """顶层部分求值：逐节点静态执行，遇不可特化节点即切到运行时后端。
    full=True  → 整程序编译期算完，运行时只需打印 static_out。
    full=False → 已固化的输出写入 static_out，物化静态栈到 prefix，rest 交后端。"""
    r=Result()
    if not enabled:
        r.rest=ast; r.reason='已禁用'; return r
    e=Engine(limit); e.input_src=input_src; t=time.perf_counter(); i=0
    try:
        while i<len(ast):
            e.run([ast[i]]); i+=1
        r.full=True
    except Unspecializable as ex:
        r.reason=str(ex)
    r.ms=(time.perf_counter()-t)*1000
    if e.artifact is not None: e.out=bytearray(e.artifact)
    r.steps=e.steps; r.loops=e.loops; r.iters=e.iters; r.prints=e.prints
    r.rest=ast[i:] if not r.full else []
    if r.full:
        r.static_out=bytes(e.out); r.stack=e.st[:]
        return r
    pref=materialize(e.st)
    if pref is None:
        r.static_out=b''; r.prefix=[]; r.rest=ast; r.reason+=' (栈无法物化, 全量降级)'
    else:
        r.static_out=bytes(e.out); r.prefix=pref; r.stack=e.st[:]
    return r
