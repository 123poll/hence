#!/usr/bin/env python3
"""∴⁰ (Hence Zero) — 零层语言编译器。
源码是倒序书写的指令串；编译器直接编码 x86-64 机器码并封装 ELF64。
不调用 as/ld/gcc，不链接 libc，不产生运行时、不产生 ABI、不产生栈帧。
"""
import sys, os, re, struct, subprocess, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x64, backend
from x64 import RAX,RCX,RDX,RBX,RSP,RBP,RSI,RDI,R8,R9,R10,R11,R12,R13,R14,R15,POOL

# ---------- 1. 词法：两种读法 ----------
COUNT = ('⊛','∶','⟰','☷')          # 后接 ⊤×n 表示编号/次数/syscall 号
WIDTH = {'¹':1,'²':2,'⁴':4,'⁸':8}

def _clean(s): return re.sub(r'[\n\r\t\v\f]','',s)

def tokens(src, human=True):
    s=_clean(src); out=[]; i=len(s)-1 if human else 0
    step=-1 if human else 1
    op = (lambda a,b: s.rfind(b,0,a)) if human else (lambda a,b: s.index(b,a))
    while (i>=0) if human else (i<len(s)):
        c=s[i]
        # 元源码块：⟪…⟫（human 视角起点 ⟪，终点 ⟫）
        if c=='⟪':
            d=1; j=i+step
            while d and ((j>=0) if human else (j<len(s))):
                if s[j]=='⟪': d+=1
                elif s[j]=='⟫': d-=1
                j+=step
            if d: raise SyntaxError('未闭合元源码块')
            a,b=(j+2,i) if human else (i+1,j-1)
            t=s[a:b][::-1] if human else s[a:b]
            out.append(('M',t)); i=j; continue
        # 定界符在 human 视角整体反转：起点是 『/⟦，终点是 』/⟧
        if c=='『':
            j=op(i,'』');
            if j<0: raise SyntaxError('未闭合字面量')
            a,b=(j+1,i) if human else (i+1,j)
            t=s[a:b][::-1] if human else s[a:b]
            out.append(('L',t)); i=(j-1) if human else (j+1); continue
        if c=='⟦':
            d=1; j=i+step
            while d and ((j>=0) if human else (j<len(s))):
                if s[j]=='⟦': d+=1
                elif s[j]=='⟧': d-=1
                j+=step
            if d: raise SyntaxError('未闭合块')
            a,b=(j+2,i) if human else (i+1,j-1)
            inner=s[a:b]
            out.append(('B',tokens(inner,human))); i=j; continue
        if c in COUNT:
            j=i+step; n=0
            while ((j>=0) if human else (j<len(s))) and s[j]=='⊤': n+=1; j+=step
            out.append((c,n)); i=j; continue
        if c in WIDTH: out.append(('W',c)); i+=step; continue
        out.append((c,None)); i+=step
    return out

def flip(machine_src): return _clean(machine_src)[::-1]

def flat(ts):
    r=[]
    for c,v in ts:
        if c=='B': r.append('⟦'+''.join(flat(v))+'⟧')
        elif c=='M': r.append('⟪'+v+'⟫')
        elif c=='L': r.append('『'+v+'』')
        elif c in COUNT: r.append(c+'⊤'*v)
        elif c=='W': r.append(v)
        else: r.append(c)
    return r

# ---------- 2. 编译期展开 ----------
def collect(ts,mac):
    rest=[];i=0
    while i<len(ts):
        if ts[i][0]=='∶':
            if i+1>=len(ts) or ts[i+1][0]!='B': raise SyntaxError('∶ 后必须是块')
            mac[ts[i][1]]=ts[i+1][1]; i+=2
        else: rest.append(ts[i]); i+=1
    return rest

def expand(ts,mac,d=0):
    if d>64: raise SyntaxError('宏展开过深')
    out=[]
    for t in ts:
        if t[0]=='⊛':
            if t[1] not in mac: raise SyntaxError('未定义组合子 #%d'%t[1])
            out+=expand(mac[t[1]],mac,d+1)
        elif t[0]=='B': out.append(('B',expand(t[1],mac,d+1)))
        else: out.append(t)
    return out

def parse(ts):
    out=[];i=0
    while i<len(ts):
        c=ts[i][0]
        if c=='?':
            if i+2>=len(ts) or ts[i+1][0]!='B' or ts[i+2][0]!='B': raise SyntaxError('? 后要两个块')
            out.append(('if',parse(ts[i+1][1]),parse(ts[i+2][1]))); i+=3
        elif c=='⟲':
            if i+1>=len(ts) or ts[i+1][0]!='B': raise SyntaxError('⟲ 后要一个块')
            out.append(('loop',parse(ts[i+1][1]))); i+=2
        elif c=='⟰':
            if i+1>=len(ts) or ts[i+1][0]!='B': raise SyntaxError('⟰ 后要一个块')
            out.append(('unroll',ts[i][1],parse(ts[i+1][1]))); i+=2
        elif c=='L': out.append(('lit',ts[i][1])); i+=1
        elif c=='M': out.append(('meta',ts[i][1],parse(tokens(ts[i][1],human=False)))); i+=1
        elif c=='W': out.append(('width',ts[i][1])); i+=1
        elif c=='B': out.append(('seq',parse(ts[i][1]))); i+=1
        else: out.append((c,)); i+=1
    return out

# ---------- 3. 代码生成 ----------
MASK=(1<<64)-1
def sx(x): return x-(1<<64) if (x&MASK)>>63 else x
FOLD={'↦':lambda a,b:a+b,'↤':lambda a,b:a-b,'⊗':lambda a,b:a*b,
      '⊘':lambda a,b:(abs(a)//abs(b))*(1 if ((a&MASK)>>63)==((b&MASK)>>63) else -1) if b else 0,
      '⊜':lambda a,b:a-abs(b)*(a//abs(b)) if b else 0,
      '∧':lambda a,b:a&b,'∨':lambda a,b:a|b,'⊕':lambda a,b:a^b,
      '≪':lambda a,b:a<<(b&63),'≫':lambda a,b:a>>(b&63),
      '≍':lambda a,b:int(a==b),'‹':lambda a,b:int(sx(a)<sx(b))}
ALU={'↦':'add','↤':'sub','⊗':'imul','∧':'and','∨':'or','⊕':'xor'}
CMP={'≍':4,'‹':0xC}          # sete / setl
CC_JZ=5; CC_JNZ=5
BUF=0x8000; BUF_END=BUF+64; VEC=0x9000

class CG:
    def __init__(self):
        self.e=x64.Enc(); self.pool=bytearray(); self.pmap={}
        self.vs=[]; self.used=set(); self.free_sp=[]; self.sp_next=0
        self.w=8; self.folds=0; self.instr=0; self.spills=0; self.unrolls=0; self.reserved=set()
        self.lid=0; self.vec_next=VEC; self.marks=[]
    # -- 数据池 --
    def padd(self,data):
        if data in self.pmap: return self.pmap[data],len(data)
        off=len(self.pool); self.pool+=data; self.pmap[data]=off
        return off,len(data)
    def getstr(self,v):
        if v[0]=='s': return bytes(self.pool[v[1]:v[1]+v[2]])
        if v[0]=='c':
            x=v[1]; return str(x-(1<<64) if (x&MASK)>>63 else x).encode()
        return b''
    # -- 寄存器 --
    def alloc(self,exclude=()):
        for p in POOL:
            if p not in self.used and p not in exclude and p not in self.reserved:
                self.used.add(p); return p
        for v in reversed(self.vs):
            if v[0]=='r' and v[1] not in exclude and v[1] not in self.reserved:
                p=v[1]; off=self.nsp(); self.e.store(p,off,8); self.instr+=1
                self.used.discard(p); v[:]=['m',off]; self.spills+=1
                self.used.add(p); return p
        raise RuntimeError('寄存器耗尽')
    def nsp(self):
        if self.free_sp: return self.free_sp.pop()
        o=self.sp_next; self.sp_next+=8; return o
    def freev(self,v):
        if v[0]=='r': self.used.discard(v[1])
        elif v[0]=='m': self.free_sp.append(v[1])
    def spill_all(self):
        for v in self.vs:
            if v[0]=='r':
                p=v[1]; off=self.nsp(); self.e.store(p,off,8); self.instr+=1
                self.used.discard(p); v[:]=['m',off]; self.spills+=1
    def ensure(self,v,exclude=()):
        if v[0]=='r': return v[1]
        p=self.alloc(exclude)
        if v[0]=='c': self.e.mov_imm(p,v[1],self.w); self.instr+=1
        elif v[0]=='m': self.e.load(p,v[1],8); self.instr+=1
        elif v[0]=='s': self.e.lea_rip(p,v[1]); self.instr+=1
        elif v[0] in ('v','v8'): self.e.lea(p,v[1]) if v[2] else self.e.lea_rip(p,v[1]); self.instr+=1
        return p
    def pushc(self,n): self.vs.append(['c',n])
    def pushr(self,p): self.vs.append(['r',p]); self.used.add(p)
    def pop(self): return self.vs.pop()
    def release2(self,a,b,pa,pb):
        self.freev(a); self.freev(b); self.used.discard(pa); self.used.discard(pb)
    # -- 基本运算 --
    def binop(self,op):
        b=self.pop(); a=self.pop()
        if a[0]=='c' and b[0]=='c' and op in FOLD:
            m=(1<<(self.w*8))-1
            self.pushc(FOLD[op](a[1],b[1])&m); self.folds+=1
            self.freev(a); self.freev(b); return
        if op in CMP:
            pa=self.ensure(a); pb=self.ensure(b,{pa})
            d=self.alloc({pa,pb})
            self.e.alu_rr('cmp',pa,pb,self.w); self.instr+=1
            self.e.setcc(CMP[op],d); self.instr+=1
            self.release2(a,b,pa,pb); self.pushr(d); return
        if op in ('⊘','⊜'):
            self.divmod(op,a,b); return
        if op in ('≪','≫'):
            n=b[1] if b[0]=='c' else 1
            pa=self.ensure(a); d=self.alloc({pa})
            self.e.mov_rr(d,pa,self.w); self.e.shift_imm('shl' if op=='≪' else 'sar',d,n,self.w); self.instr+=2
            self.release2(a,b,pa,pa); self.pushr(d); return
        pa=self.ensure(a); pb=self.ensure(b,{pa})
        inplace = a[0]=='r' and a[1] not in self.reserved
        if inplace: d=pa
        else:
            d=self.alloc({pa,pb}); self.e.mov_rr(d,pa,self.w); self.instr+=1
        if b[0]=='c' and op in ALU and -(1<<31)<=b[1]<(1<<31):
            self.e.alu_imm(ALU[op],d,b[1],self.w); self.instr+=1
        else:
            self.e.alu_rr(ALU[op],d,pb,self.w); self.instr+=1
        if inplace: self.freev(b); self.used.discard(pb)
        else: self.release2(a,b,pa,pb)
        self.pushr(d)
    def divmod(self,op,a,b):
        if a[0]=='c' and b[0]=='c':
            self.pushc(FOLD[op](a[1],b[1])); self.folds+=1; self.freev(a); self.freev(b); return
        pa=self.ensure(a,{RDX}); pb=self.ensure(b,{pa,RDX})
        self.e.mov_rr(RAX,pa,8); self.instr+=1
        self.e.idiv(pb,8); self.instr+=3
        d=self.alloc({pa,pb,RDX})
        self.e.mov_rr(d,RDX if op=='⊜' else RAX,8); self.instr+=1
        self.e.pop(RDX)
        self.release2(a,b,pa,pb); self.pushr(d)
    # -- 打印 --
    def write(self,off,n):
        self.e.mov_imm(RDI,1); self.e.lea_rip(RSI,off); self.e.mov_imm(RDX,n)
        self.e.mov_imm(RAX,1); self.e.syscall(); self.instr+=5
    def print_num(self,p):
        e=self.e; n=self.lid; self.lid+=1
        e.mov_rr(RAX,p,8); e.push(RDX); e.mov_imm(R10,10)
        e.lea(R11,BUF_END); e.test_rr(RAX,RAX,8)
        e.jmp('pos%d'%n,0xD); e.neg(RAX); e.dec(R11); e.mov_abs8_imm(R11,0x2D)
        e.label('pos%d'%n); e.label('loop%d'%n)
        e.xor_rr(RDX,RDX,4); e.div_unsigned(R10); e.add_rm8_imm(RDX,0x30)
        e.dec(R11); e.store_reg8(R11,RDX); e.test_rr(RAX,RAX,8)
        e.jmp('loop%d'%n,0x5)
        e.store_imm8(BUF_END,0x0A)
        e.mov_imm(RDI,1); e.mov_rr(RSI,R11,8); e.lea(RDX,BUF_END+1)
        e.sub_rr(RDX,R11,8); e.mov_imm(RAX,1); e.syscall(); e.pop(RDX)
        self.instr+=22
    def bang(self):
        # write/itoa 要占用 rdi/rsi/rdx/rax/r10/r11，先把其它活值换出
        self.spill_all()
        v=self.pop()
        if v[0]=='s' or v[0]=='c':
            data=self.getstr(v)+b'\n'; off,n=self.padd(data); self.write(off,n)
        else:
            p=self.ensure(v); self.print_num(p); self.freev(v); self.used.discard(p)
    # -- 边界规范化（循环/分支合并点） --
    def snapshot(self):
        # 回边/分支合并点：把编译期常量物化成运行时槽，保证状态可更新
        self.spill_all()
        for v in self.vs:
            if v[0]=='c':
                off=self.nsp(); p=self.alloc()
                self.e.mov_imm(p,v[1],8); self.e.store(p,off,8); self.instr+=2
                self.used.discard(p); v[:]=['m',off]
        return [v[:] for v in self.vs]
    def loop_entry(self):
        # 回边绑定：把每个循环携带值固定到物理寄存器，块内禁止换出
        self.spill_all(); start=[]; fixed=[]
        for v in self.vs:
            if v[0] in ('c','m'):
                p=self.alloc()
                if v[0]=='c': self.e.mov_imm(p,v[1],8)
                else: self.e.load(p,v[1],8); self.free_sp.append(v[1])
                self.instr+=1; start.append(['r',p]); fixed.append(p)
            else:
                start.append(v[:]); fixed.append(None)
        for p in fixed:
            if p is not None: self.reserved.add(p)
        return start,fixed
    def loop_normalize(self,fixed):
        keep={p for p in fixed if p is not None}
        for i,p in enumerate(fixed):
            if p is None: continue
            v=self.vs[i] if i<len(self.vs) else ['c',0]
            q=self.ensure(v,exclude=keep)
            if q!=p: self.e.mov_rr(p,q,8); self.instr+=1; self.used.discard(q)
            self.freev(v); self.vs[i]=['r',p]; self.used.add(p)
        del self.vs[len(fixed):]
    def normalize(self,entry):
        for i,ev in enumerate(entry):
            v=self.vs[i] if i<len(self.vs) else ['c',0]
            if ev[0]=='m':
                p=self.ensure(v); self.e.store(p,ev[1],8); self.instr+=1
                self.freev(v); self.used.discard(p)
                self.vs[i]=['m',ev[1]]
            else:
                self.freev(v); self.vs[i]=v[:]
        del self.vs[len(entry):]
    # -- 主生成 --
    def gen(self,ast):
        for idx,n in enumerate(ast):
            _o=self.e.off
            c=n[0]
            if c=='lit':
                v=n[1]
                if v.lstrip('-').isdigit(): self.pushc(int(v))
                else: off,l=self.padd(v.encode('utf-8')); self.vs.append(['s',off,l])
            elif c=='width': self.w=WIDTH[n[1]]
            elif c=='⊤': self.pushc(1)
            elif c=='⊥': self.pushc(0)
            elif c in FOLD: self.binop(c)
            elif c=='∘': self.vs.append(self.vs[-1][:]) if self.vs[-1][0]=='c' else self.dup()
            elif c=='∖': self.freev(self.pop())
            elif c=='↷':
                a,b=self.vs[-2],self.vs[-1]; self.vs[-2],self.vs[-1]=b,a
            elif c=='↶': self.vs.append(self.vs[-2][:]) if self.vs[-2][0]=='c' else self.over()
            elif c=='!': self.bang()
            elif c=='⌣':
                b=self.pop(); a=self.pop(); off,l=self.padd(self.getstr(a)+self.getstr(b))
                self.freev(a); self.freev(b); self.vs.append(['s',off,l])
            elif c=='↺':
                v=self.pop(); self.pushc(len(self.getstr(v))); self.freev(v)
            elif c=='◁' or c=='▷':
                v=self.pop(); d=self.getstr(v); d=d[:1] if c=='◁' else d[1:]
                off,l=self.padd(d); self.freev(v); self.vs.append(['s',off,l])
            elif c=='◆':
                a=self.pop(); off=a[1] if a[0]=='c' else 0
                p=self.alloc(); self.e.load(p,off,self.w); self.instr+=1; self.pushr(p); self.freev(a)
            elif c=='◇':
                a=self.pop(); v=self.pop(); off=a[1] if a[0]=='c' else 0
                p=self.ensure(v); self.e.store(p,off,self.w); self.instr+=1
                self.freev(v); self.freev(a); self.used.discard(p)
            elif c=='⧉':
                vs=[self.pop() for _ in range(4)][::-1]
                data=struct.pack('<4i',*[v[1]&0xffffffff if v[0]=='c' else 0 for v in vs])
                off,_=self.padd(data)
                for v in vs: self.freev(v)
                self.vs.append(['v',off,False])
            elif c=='⊞' or c=='⊠':
                b=self.pop(); a=self.pop()
                if a[0]!='v' or b[0]!='v': raise SyntaxError('向量运算需要两个向量句柄')
                (self.e.movdqu_load(0,a[1]) if a[2] else self.e.movdqu_rip(0,a[1]))
                (self.e.movdqu_load(1,b[1]) if b[2] else self.e.movdqu_rip(1,b[1]))
                self.e.sse_rr('paddd' if c=='⊞' else 'pmulld',0,1); self.instr+=3
                off=self.vec_next; self.vec_next+=16
                self.e.movdqu_store(0,off); self.instr+=1
                self.vs.append(['v',off,True])
            elif c=='⊬':
                v=self.pop()
                for i in range(4):
                    p=self.alloc()
                    if v[2]: self.e.load(p,v[1]+4*i,4)
                    else: self.e.load_rip(p,v[1]+4*i,4)
                    self.instr+=1; self.pushr(p)
            elif c=='⌘':
                b=self.pop(); a=self.pop(); off,l=self.padd(self.getstr(a)+self.getstr(b))
                self.freev(a); self.freev(b); self.vs.append(['s',off,l])
            elif c=='⟑':
                v=self.pop()
                if v[0]!='s': raise SyntaxError('⟑ 需要编译期源码串')
                code=self.getstr(v).decode('utf-8','replace'); self.freev(v)
                import core as _core
                self.gen(_core.parse(_core.expand(_core.collect(tokens(code,human=False),{}),{})))
            elif c=='▤':
                v=self.pop(); n=v[1] if v[0]=='c' else 0
                base=self.vec_next; self.vec_next+=8*max(0,n)
                self.freev(v); self.pushc(base)
            elif c=='⧈':
                vs=[self.pop() for _ in range(8)][::-1]
                data=struct.pack('<8i',*[v[1]&0xffffffff if v[0]=='c' else 0 for v in vs])
                off,_=self.padd(data)
                for v in vs: self.freev(v)
                self.vs.append(['v8',off,False])
            elif c=='⊟' or c=='⊰':
                b=self.pop(); a=self.pop()
                if a[0]!='v8' or b[0]!='v8': raise SyntaxError('AVX2 运算需要两个 8 宽向量句柄')
                (self.e.movdqu_load(0,a[1],w=32) if a[2] else self.e.movdqu_rip(0,a[1],w=32))
                (self.e.movdqu_load(1,b[1],w=32) if b[2] else self.e.movdqu_rip(1,b[1],w=32))
                self.e.vex_rr('vpaddd' if c=='⊟' else 'vpmulld',0,0,1); self.instr+=3
                off=self.vec_next; self.vec_next+=32
                self.e.movdqu_store(0,off,w=32); self.instr+=1
                self.vs.append(['v8',off,True])
            elif c=='⊯':
                v=self.pop()
                for i in range(8):
                    p=self.alloc()
                    if v[2]: self.e.load(p,v[1]+4*i,4)
                    else: self.e.load_rip(p,v[1]+4*i,4)
                    self.instr+=1; self.pushr(p)
                self.freev(v)
            elif c=='』':
                off,l=self.padd('』'.encode()); self.vs.append(['s',off,l])
            elif c=='☷':
                self.spill_all()
                vals=[self.pop() for _ in range(7)][::-1]   # rax,rdi,rsi,rdx,r10,r8,r9
                regs=[RAX,RDI,RSI,RDX,R10,R8,R9]
                for v,r in zip(vals,regs):
                    p=self.ensure(v); self.e.mov_rr(r,p,8); self.instr+=1
                    self.freev(v); self.used.discard(p)
                self.e.syscall(); self.instr+=1
                d=self.alloc(); self.e.mov_rr(d,RAX,8); self.instr+=1; self.pushr(d)
            elif c=='if':
                cond=self.pop()
                if cond[0]=='c':
                    self.freev(cond); self.gen(n[1] if cond[1] else n[2]); continue
                entry=self.snapshot()
                p=self.ensure(cond); self.e.test_rr(p,p,8); self.instr+=1
                k=self.lid; self.lid+=1
                self.e.jmp('else%d'%k,0x4)     # jz
                self.vs=[v[:] for v in entry]; self.gen(n[1]); self.normalize(entry)
                self.e.jmp('end%d'%k); self.e.label('else%d'%k)
                self.vs=[v[:] for v in entry]; self.gen(n[2]); self.normalize(entry)
                self.e.label('end%d'%k); self.freev(cond); self.used.discard(p)
            elif c=='loop':
                old_res=set(self.reserved)
                start,fixed=self.loop_entry(); k=self.lid; self.lid+=1
                self.e.label('loop%d'%k)
                self.vs=[v[:] for v in start]; self.gen(n[1])
                flag=self.pop()
                if flag[0]=='c' and not flag[1]:
                    self.freev(flag); self.loop_normalize(fixed)
                    self.reserved=old_res; continue
                p=self.ensure(flag); self.loop_normalize(fixed)
                self.e.test_rr(p,p,8); self.e.jmp('loop%d'%k,0x5)  # jnz
                self.instr+=1; self.freev(flag); self.used.discard(p)
                self.reserved=old_res
            elif c=='unroll':
                self.unrolls+=n[1]
                for _ in range(n[1]): self.gen(n[2])
            elif c=='meta': self.gen(n[2])
            elif c=='seq': self.gen(n[1])
            else: raise SyntaxError('未知指令 '+c)
            self.marks.append((_o,self.e.off,c,repr(n)[:48],idx))
    def dup(self):
        p=self.ensure(self.vs[-1]); d=self.alloc({p})
        self.e.mov_rr(d,p,self.w); self.instr+=1; self.vs.append(['r',d]); self.used.add(d)
    def over(self):
        src=self.vs[-2]; p=self.ensure(src); d=self.alloc({p})
        self.e.mov_rr(d,p,self.w); self.instr+=1; self.vs.append(['r',d]); self.used.add(d)
    def finish(self):
        self.e.mov_imm(RDI,0); self.e.mov_imm(RAX,60); self.e.syscall(); self.instr+=3
        return self.e.patch(len(self.e.buf),len(self.pool))

def compile_all(src,human=True):
    ts=tokens(src,human); mac={}; ast=parse(expand(collect(ts,mac),mac))
    cg=CG(); cg.gen(ast)
    code0=cg.finish(); pool=bytes(cg.pool)
    # 前插 r15 初始化（固定 6 字节）, 再把所有 fixup 整体平移
    scratch_base=x64.BASE+x64.ENTRY_OFF+6+len(code0)+len(pool)
    e=x64.Enc(); e.mov_imm(R15,scratch_base)
    prefix=bytes(e.buf); assert len(prefix)==6
    code=prefix+code0
    ee=x64.Enc(); ee.buf=bytearray(code)
    ee.fix_jmp=[(p+6,n) for p,n in cg.e.fix_jmp]
    ee.fix_rip=[(p+6,o) for p,o in cg.e.fix_rip]
    ee.labels={k:v+6 for k,v in cg.e.labels.items()}
    final=ee.patch(len(code),len(pool))
    return backend.elf64(backend.EM_X86_64,final,pool,code_len=len(final)),final,pool,cg,ast,mac,scratch_base

def compile_ast(ast, static_prefix=b''):
    """从 AST 直接生成 ELF (编译期求值降级/部分求值后的路径)。"""
    cg=CG()
    if static_prefix:
        off,_=cg.padd(static_prefix); cg.write(off,len(static_prefix))
    cg.gen(ast)
    code0=cg.finish(); pool=bytes(cg.pool)
    scratch_base=x64.BASE+x64.ENTRY_OFF+6+len(code0)+len(pool)
    e=x64.Enc(); e.mov_imm(R15,scratch_base)
    prefix=bytes(e.buf); assert len(prefix)==6
    code=prefix+code0
    ee=x64.Enc(); ee.buf=bytearray(code)
    ee.fix_jmp=[(p+6,n) for p,n in cg.e.fix_jmp]
    ee.fix_rip=[(p+6,o) for p,o in cg.e.fix_rip]
    ee.labels={k:v+6 for k,v in cg.e.labels.items()}
    final=ee.patch(len(code),len(pool))
    return backend.elf64(backend.EM_X86_64,final,pool,code_len=len(final)),final,pool,cg,scratch_base

# ---------- 4. CLI ----------
HELP='''∴⁰ h0c — 直接到机器码的零层语言编译器

用法:
  h0c.py build <file.h0> [-o 输出] [--run] [--asm] [--hex] [--stats]
  h0c.py flip  <正向源码串>            生成倒序(人类书写)源码
  h0c.py show  <file.h0>              机器读视角 + 展开统计
  h0c.py verify <可执行文件>           检查 ELF 结构

选项:
  --run     编译后直接执行
  --asm     objdump 反汇编（可选检查，不参与编译）
  --hex     打印机器码十六进制
  --stats   打印编译期统计
  -o        输出文件名（默认 <file>.elf）
'''
def main():
    a=sys.argv[1:]
    if not a or a[0] in ('-h','--help'): print(HELP); return
    cmd=a[0]
    if cmd=='flip': print(flip(a[1])); return
    if cmd=='verify':
        p=a[1]; print(subprocess.run(['readelf','-l','-d',p],capture_output=True,text=True).stdout)
        print(subprocess.run(['ldd',p],capture_output=True,text=True).stdout.strip()); return
    path=a[1]; src=open(path,encoding='utf-8').read()
    if cmd=='show' or '--show' in a:
        print('机器读视角:',''.join(flat(tokens(src))))
    elf,code,pool,cg,ast,mac,base=compile_all(src)
    if cmd=='show':
        print('组合子:',len(mac),' 展开次数:',cg.unrolls,' 发射指令:',cg.instr)
        print('编译期折叠:',cg.folds,' 溢出:',cg.spills,' 机器码:',len(code),'字节', ' 数据池:',len(pool),'字节')
        return
    out=(a[a.index('-o')+1] if '-o' in a else path+'.elf')
    open(out,'wb').write(elf); os.chmod(out,0o755)
    print('已生成',out,'(%d 字节, 单 LOAD 段, 无 INTERP, 无 libc)'%len(elf))
    if '--hex' in a: print('机器码:',code.hex())
    if '--asm' in a:
        r=subprocess.run(['objdump','-d','-M','intel',out],capture_output=True,text=True)
        print(r.stdout[r.stdout.find('Disassembly'):] if 'Disassembly' in r.stdout else r.stdout)
    if '--stats' in a:
        print('--- 编译期 ---')
        print('组合子 %d | 展开 %d | 常量折叠 %d | 溢出 %d'%(len(mac),cg.unrolls,cg.folds,cg.spills))
        print('发射机器指令 %d 条 -> %d 字节 | 数据池 %d 字节 | scratch 基址 0x%x'%(cg.instr,len(code),len(pool),base))
        print('ELF 总计 %d 字节, 入口 0x%x, 无重定位/无符号表/无 section header'%(len(elf),x64.BASE+x64.ENTRY_OFF))
    if '--run' in a or '--bench' in a:
        t=time.perf_counter(); r=subprocess.run([out],capture_output=True); dt=time.perf_counter()-t
        sys.stdout.buffer.write(r.stdout)
        if '--bench' in a: print('--- 执行 %.3f ms (含 execve) ---'%(dt*1000))

if __name__=="__main__":
    main()
