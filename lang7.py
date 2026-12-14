#!/usr/bin/env python3
"""∴⁶ 语言能力补齐：IEEE754 双精度浮点、十六进制/字符串 I/O、bump 堆与函数式内存访问。
新原语（只在正规流水线启用，旧 CTFE/静态封装路径不受影响）：
  𝔽  int→double(位模式)   ⨁ fadd   ⨂ fmul   ⁊ 输出 16 位十六进制位模式
  『text』‼ 输出静态字符串  『N』⍮ 分配 N 字节(返回相对基址指针)
  ⍿ 堆读 [ptr]            ⍾ 堆写 [ptr]=val
"""
import sys,os,struct,hashlib,time
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import pipeline as P, opt7, backend, core

EXT_BIN={'⨁':'fadd','⨂':'fmul'}
BIN=P.BIN

def hir_of(ast):
    h=P.HIR(); stack=[]; lb=0; data=bytearray(); strs=[]
    def newlabel(p='L'):
        nonlocal lb
        lb+=1; return '%s%d'%(p,lb)
    def label(n): h.add('label',n)
    def need(k):
        if len(stack)<k: raise SyntaxError('∴⁶ 前端: 栈下溢')
    def walk(a):
        nonlocal stack
        for n in a:
            c=n[0]
            if c=='lit':
                v=n[1]
                # 字符串字面量单独标记，供 ‼/⍮ 使用
                if not v.lstrip('-').isdigit(): stack.append(('S',v))
                else: stack.append(h.const(int(v)&P.MASK))
                continue
            if c=='⊤': stack.append(h.const(1))
            elif c=='⊥': stack.append(h.const(0))
            elif c=='⟐': d=h.v(); h.add('input',d); stack.append(d)
            elif c=='width': pass
            elif c=='∘': need(1); stack.append(stack[-1])
            elif c=='∖': need(1); stack.pop()
            elif c=='↷': need(2); stack[-2],stack[-1]=stack[-1],stack[-2]
            elif c=='↶': need(2); stack.append(stack[-2])
            elif c=='𝔽':
                need(1); s=stack.pop()
                if isinstance(s,tuple): raise SyntaxError('𝔽 需要整数')
                d=h.v(); h.add('fconv',d,s); stack.append(d)
            elif c in BIN or c in EXT_BIN:
                need(2); b=stack.pop(); a=stack.pop()
                if isinstance(a,tuple) or isinstance(b,tuple): raise SyntaxError('运算需要整数')
                d=h.v(); h.add('bin',d,EXT_BIN[c] if c in EXT_BIN else BIN[c],a,b); stack.append(d)
            elif c=='!': need(1); h.add('out',stack.pop())
            elif c=='⁊': need(1); h.add('outhex',stack.pop())
            elif c=='‼':
                need(1); s=stack.pop()
                if not (isinstance(s,tuple) and s[0]=='S'): raise SyntaxError('‼ 需要字符串字面量')
                t=s[1].encode(); off=len(data); data.extend(t); strs.append((off,len(t)))
                h.add('strout',off,len(t))
            elif c=='⍮':
                need(1); s=stack.pop(); size=8
                if isinstance(s,tuple) and s[0]=='S': size=int(s[1])&0xffff
                else:
                    for ins in reversed(h.ins):
                        if ins[0]=='const' and ins[1]==s: size=ins[2]&0xffff; break
                d=h.v(); h.add('alloc',d,size); stack.append(d)
            elif c=='⍿':
                need(1); ptr=stack.pop(); d=h.v(); h.add('hload',d,ptr); stack.append(d)
            elif c=='⍾':
                need(2); val=stack.pop(); ptr=stack.pop(); h.add('hstore',ptr,val)
            elif c=='loop':
                init=list(stack); ph=[h.v() for _ in init]
                for d,sv in zip(ph,init): h.add('copy',d,sv)
                L=newlabel('LOOP'); E=newlabel('EXIT'); label(L)
                stack=list(ph); walk(n[1]); flag=stack.pop()
                if len(stack)!=len(ph): raise SyntaxError('循环体改变栈深')
                for d,sv in zip(ph,stack): h.add('copy',d,sv)
                h.add('br',flag,L,E); label(E); stack=list(ph)
            elif c=='if':
                need(1); c0=stack.pop(); T=newlabel('THEN'); E=newlabel('ELSE'); J=newlabel('JOIN')
                s0=list(stack); h.add('br',c0,T,E)
                label(T); stack=list(s0); walk(n[1]); s1=list(stack)
                label(E); stack=list(s0); walk(n[2]); s2=list(stack)
                if len(s1)!=len(s2): raise SyntaxError('两分支栈深不同')
                ph=[h.v() for _ in s1]; idx=h.ins.index(('label',E))
                h.ins[idx:idx]=[('copy',d,sv) for d,sv in zip(ph,s1)]+[('jmp',J)]
                for d,sv in zip(ph,s2): h.add('copy',d,sv)
                label(J); stack=list(ph)
            elif c=='unroll':
                for _ in range(n[1]): walk(n[2])
            elif c=='seq': walk(n[1])
            elif c=='meta': walk(n[2])
            else: raise SyntaxError('∴⁶ 前端: 不支持节点 '+c)
    label('ENTRY'); walk(ast); h.add('ret')
    h.labels=[i[1] for i in h.ins if i[0]=='label']
    return h,bytes(data),strs

def isel(h):
    """扩展版 BURS：在 opt7 规则表上追加 ∴⁶ 原语规则。"""
    import types
    v=[]; cnt=dict(ext=0,rules={})
    blocks,_,_=opt7.hir_blocks(h)
    for nm,body_idx in blocks:
        v.append(('label',nm))
        body=[h.ins[k] for k in body_idx]
        for i in body:
            op=i[0]
            if op=='label': continue
            if op=='const': v.append(('li',i[1],i[2]))
            elif op=='input': v.append(('io_in',i[1]))
            elif op=='copy':
                if i[1]!=i[2]: v.append(('mr',i[1],i[2]))
            elif op=='bin':
                if i[2] in ('fadd','fmul'):
                    v.append(('mr',i[1],i[3])); v.append(('alu_f',i[2],i[1],i[4]))
                elif i[2] in ('eq','lt'):
                    v.append(('mr',i[1],i[3])); v.append(('cmp',i[1],i[4]))
                    v.append(('setcc','e' if i[2]=='eq' else 'l',i[1]))
                else:
                    v.append(('mr',i[1],i[3])); v.append(('alu',i[2],i[1],i[4]))
            elif op=='fconv': v.append(('mr',i[1],i[2])); v.append(('fconv',i[1])); cnt['ext']+=1
            elif op=='out': v.append(('io_out',i[1]))
            elif op=='outhex': v.append(('hexout',i[1])); cnt['ext']+=1
            elif op=='strout': v.append(('strout',i[1],i[2])); cnt['ext']+=1
            elif op=='alloc': v.append(('alloc',i[1],i[2])); cnt['ext']+=1
            elif op=='hload': v.append(('hload',i[1],i[2])); cnt['ext']+=1
            elif op=='hstore': v.append(('hstore',i[1],i[2])); cnt['ext']+=1
            elif op=='br':
                v.append(('test',i[1])); v.append(('jcc','nz',i[2])); v.append(('jmp',i[3]))
            elif op=='jmp': v.append(('jmp',i[1]))
            elif op=='ret': v.append(('ret',))
            else: raise SyntaxError('∴⁶ ISEL: 未知 HIR '+op)
            cnt['rules'][op]=cnt['rules'].get(op,0)+1
    return v,dict(cnt,ins=len(v))

def compile(ast,K=7):
    t0=time.perf_counter(); D={}
    h,data,strs=hir_of(ast)
    D['hir']=h.dump(); D['hir_n']=len(h.ins); D['hir_vregs']=h.nv
    h,ost=P.opt_hir(h); D['opt']=ost
    h,cst=opt7.coalesce(h); D['coalesce']=cst
    v,ist=isel(h); D['isel']=ist
    v,sst=opt7.schedule(v); D['sched']=sst
    vr,rst=P.regalloc(v,K); D['ra']=rst; D['ra_verify']=P.verify_ra(vr,rst)
    D['vcode']=vr; D['asm']=P.asm(vr)
    base=backend.BASE+backend.ENTRY+400
    for _ in range(6):
        code=P.emit(vr,base)
        nb=backend.BASE+backend.ENTRY+len(code)+len(data)
        if nb==base: break
        base=nb
    elf=backend.elf64(backend.EM_X86_64,code,data,code_len=len(code))
    D.update(code=code,pool=data,elf=elf,code_len=len(code),scratch_base=base,
             data_bytes=len(data),strings=len(strs),
             total_ms=(time.perf_counter()-t0)*1000,sha256=hashlib.sha256(elf).hexdigest())
    return D
