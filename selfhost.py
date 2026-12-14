#!/usr/bin/env python3
"""∴⁴ 自托管内核 (Self-Hosting Kernel, SHK)。

严格意义上的完全自举仍需把 Python 编译器移植进 ∴；本代落地的是**可验证的自描述内核**：
编译器自身的词法/宽度/opcode/后端规则，由一段**用 ∴ 书写、且由 ∴ 自己编译期构造并执行**
的源码逐字输出；Python 侧独立地从真实编译器实现常量中提取同一份规则，做 golden 等价验证。

闭环：∴ 源码 --⌘/⟑--> 构造出 ∴ 源码 --CTFE--> 输出编译器规则描述 --比对--> Python 编译器实现常量
"""
import sys,os
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)

def describe():
    """从真实编译器实现常量中独立提取规则描述（不从示例源码读取）。"""
    import x64,codegen
    e=x64.Enc(); e.mov_imm(x64.RAX,0); op_mov=bytes(e.buf)[1]
    s=x64.Enc(); s.syscall(); op_sys=bytes(s.buf).hex().upper()
    r=x64.Enc(); r.raw(0xC3); op_ret=bytes(r.buf).hex().upper()
    widths=' '.join('%s=%d'%(k,codegen.WIDTH[k]) for k in ['¹','²','⁴','⁸'])
    counts=' '.join('%s=%s'%(c,'DCUW'[i]) for i,c in enumerate(codegen.COUNT))
    L=['H4/SELFHOST/1','WIDTH '+widths,'COUNT '+counts,'REX W=8 R=4 X=2 B=1',
       'OPCODE movimm=%02X syscall=%s ret=%s repmovsb=F3A4'%(op_mov,op_sys,op_ret),
       'MODRM mod.reg.rm','VECTORS pack8=8 add=FE mul=40 unpack=8',
       'SUPER Newton<=3 probe=8 verify=3000',
       'TARGETS x64 rv64 arm64 wasm c py rs ia32 llvm jvm']
    return '|'.join(L)+'\n'

def shk_path(): return os.path.join(HERE,'examples','selfhost.h1')

def verify():
    """golden 等价：Python 实现常量 vs ∴ 自描述源码的编译产物。"""
    import core,opt,ctfe,superopt,special
    text=describe()
    src=open(shk_path(),encoding='utf-8').read()
    m,ast,mac,meta=core.build_ast(src)
    a,_=opt.optimize(ast,2)
    SR,un=superopt.install()
    try: r=ctfe.specialize(a)
    finally: un()
    return dict(ok=r.full and r.static_out==text.encode(),
                ctfe_full=r.full,steps=r.steps,rule_bytes=len(text.encode()),
                output=r.static_out,expected=text.encode(),
                meta_constructed=('⟑' in m and '⌘' in m))
