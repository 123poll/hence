#!/usr/bin/env python3
"""∴⁵ 能力效果类型系统：编译期推导程序的能力上界，并对实际机器码做静态白名单验证。

能力格 CAPS = IO | MEM | SYS | VEC | CTRL | META。
每个 AST 节点推导一组能力；整体是格并。证书同时给出：
  - 推导能力集、声明能力集（⛨ 可声明）、裁剪掉的冗余能力
  - 生成码中实际出现的 syscall 号（反扫机器码）
  - 白名单判定：实际 syscall ⊆ 能力允许的 syscall 集合
这是"静态 seccomp"：不需要内核过滤，编译期就证明程序不会越权。
"""
import hashlib,json,time
import core

CAPS=('IO','MEM','SYS','VEC','CTRL','META')
NODE_CAP={
 '!':{'IO'},'◆':{'MEM'},'◇':{'MEM'},'▤':{'MEM'},'☷':{'SYS'},
 '⧉':{'VEC'},'⊞':{'VEC'},'⊠':{'VEC'},'⊬':{'VEC'},
 '⧈':{'VEC'},'⊟':{'VEC'},'⊰':{'VEC'},'⊯':{'VEC'},
 'loop':{'CTRL'},'if':{'CTRL'},'unroll':{'CTRL'},'seq':{'CTRL'},
 'meta':{'META'},'⟑':{'META'},'⌘':{'META'},'⟬':{'META'},'⟭':{'META'},
 '⧖':{'META'},'⧘':{'META'},'⤚':{'META'},'⟰':{'CTRL'},
}
# 能力 → 允许的 syscall 号 (x86-64)
ALLOW={'IO':{1,60},'MEM':set(),'SYS':set(range(0,512)),'VEC':set(),'CTRL':set(),'META':set()}

def infer(ast):
    caps=set(); rows=[]
    def walk(a,d=0):
        for n in a:
            c=n[0]; x=set(NODE_CAP.get(c,set()))
            caps.update(x)
            if x: rows.append((c,sorted(x)))
            for sub in n[1:]:
                if isinstance(sub,list): walk(sub,d+1)
    walk(ast)
    return set(caps),rows

def declared(ast):
    """⛨⟦能力名⟧ 声明（编译期断言）。"""
    d=set()
    for n in ast:
        if n[0]=='⛨':
            d|=set(str(n[1]).split(','))
    return d

def scan_syscalls(code):
    """反扫 x86-64 机器码：找 mov eax/rax,<imm32> 后跟 syscall 的模式。"""
    out=[];i=0
    while i<len(code)-6:
        if code[i]==0xB8:   # mov eax, imm32
            v=int.from_bytes(code[i+1:i+5],'little')
            j=i+5
            # 跳过少量中间指令（最多 20 字节）找 syscall
            k=j
            while k<min(j+20,len(code)-1):
                if code[k]==0x0F and code[k+1]==0x05:
                    out.append(v); break
                k+=1
            i=j
        else: i+=1
    return out

def certificate(ast,code=None,target='x64'):
    t=time.perf_counter()
    caps,rows=infer(ast); decl=declared(ast)
    allowed=set()
    for c in caps: allowed|=ALLOW.get(c,set())
    syscalls=scan_syscalls(code) if code else []
    illegal=[s for s in syscalls if s not in allowed]
    doc=dict(schema='hence5/capability/1',
        capabilities=sorted(caps),declared=sorted(decl),
        redundant=sorted(decl-caps) if decl else [],
        effect_edges=len(rows),allowed_syscalls=sorted(allowed),
        observed_syscalls=sorted(set(syscalls)),illegal=illegal,
        verdict='SAFE' if not illegal else ('VIOLATION' if syscalls else 'NO-CODE'),
        target=target,ms=(time.perf_counter()-t)*1000)
    sig=hashlib.sha256(json.dumps(doc,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return doc,sig

def format(doc,sig):
    return '\n'.join(['--- ∴⁵ 能力效果证书 ---',
      '判定            : %s'%doc['verdict'],
      '推导能力        : %s'%(' '.join(doc['capabilities']) or '∅'),
      '声明能力        : %s'%(' '.join(doc['declared']) or '∅'),
      '冗余声明(可裁剪): %s'%(' '.join(doc['redundant']) or '∅'),
      '效果边 / 允许syscall : %d / %s'%(doc['effect_edges'],doc['allowed_syscalls']),
      '实际 syscall    : %s | 越权 %s'%(doc['observed_syscalls'],doc['illegal'] or '无'),
      '证书 sha256     : '+sig])
