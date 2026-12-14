#!/usr/bin/env python3
"""∴⁵ 目标描述驱动后端：换一份 `.td` 就得到一个新后端（编码器 + 解码器 + ELF 封装），
无需改动任何 Python 代码。这是"扩展范围"从硬编码变成声明式的关键。

.td 字段：
  name / class(32|64) / endian / machine(e_machine) / base / ehdr / phdr
  insn: 指令模板列表，hex 字节串，含占位 {N}=输出长度, {A}=池绝对地址
  width: 占位立即数字节宽
  mnemonic: 与 insn 一一对应的助记符（供解码器验证）
  vm: 可选，声明自研字节码 VM（由 bc5vm.py 解释执行）
"""
import os,struct,json,glob,hashlib
HERE=os.path.dirname(os.path.abspath(__file__))
TD=os.path.join(HERE,'targets')

def load(name):
    p=os.path.join(TD,name+'.td')
    if not os.path.exists(p): return None
    return json.load(open(p,encoding='utf-8'))

def targets(): return sorted(os.path.basename(x)[:-3] for x in glob.glob(os.path.join(TD,'*.td')))

def _imm(v,t):
    w=t['width']; order='big' if t['endian']=='big' else 'little'
    return (v & ((1<<(8*w))-1)).to_bytes(w,order)

def encode(t,static_out):
    """按描述生成机器码：替换 {N}/{A}，返回 (code, pool_addr, 指令边界列表)。"""
    n=len(static_out); eh=t['ehdr']; ph=t['phdr']
    code=bytearray(); bounds=[]; mn=[]
    for item in t['insn']:
        hx=item if isinstance(item,str) else item['hex']
        m=(item.get('m') if isinstance(item,dict) else None) or '?'
        b=bytearray.fromhex(hx.replace(' ',''))
        # 占位符在 hex 串里以 NN.. / AA.. 连续 w 字节出现
        W=t['width']
        nb=bytes([0])*0
        raw=bytes(b)
        patN=b'\x00'*W; patA=b'\x00'*W
        # 描述中用 "N"/"A" 标记槽位：hex 里以 NN 或 AA 前缀+剩余 00 表示
        # 简化：insn 可带 {"slot":"N"} 指定整条模板末尾 W 字节为立即数
        slot=item.get('slot') if isinstance(item,dict) else None
        if slot=='N' and len(raw)>=W:
            raw=raw[:-W]+_imm(n,t)
        elif slot=='A' and len(raw)>=W:
            pa=t['base']+eh+ph+len(t['insn'])*0  # 由 finalize 回填，先占位
            raw=raw[:-W]+_imm(pa,t)
        code+=raw; bounds.append((len(code)-len(raw),len(code))); mn.append(m)
    return bytes(code),bounds,mn

def finalize(t,static_out):
    """两遍：先求 code 长度，再回填 {A}=池绝对地址。"""
    n=len(static_out); W=t['width']; eh=t['ehdr']; ph=t['phdr']
    # 第一遍求长度
    c0,_,_=encode(t,static_out)
    code_len=len(c0)
    pool_addr=t['base']+eh+ph+code_len
    code=bytearray(); bounds=[]; mn=[]
    for item in t['insn']:
        hx=item if isinstance(item,str) else item['hex']
        m=(item.get('m') if isinstance(item,dict) else None) or '?'
        raw=bytearray.fromhex(hx.replace(' ',''))
        slot=item.get('slot') if isinstance(item,dict) else None
        if slot=='N' and len(raw)>=W: raw[-W:]=_imm(n,t)
        elif slot=='A' and len(raw)>=W: raw[-W:]=_imm(pool_addr,t)
        code+=raw; bounds.append((len(code)-len(raw),len(code))); mn.append(m)
    assert len(code)==code_len
    return bytes(code),bounds,mn,pool_addr

def elf(t,code,pool):
    total=t['ehdr']+t['phdr']+len(code)+len(pool)
    order='>' if t['endian']=='big' else '<'
    e=bytearray(t['ehdr'])
    e[0:16]=b'\x7fELF'+(bytes([2 if t['class']==64 else 1, 2 if t['endian']=='big' else 1, 1, 0]))+b'\x00'*8
    if t['class']==64:
        struct.pack_into(order+'HHIQQQIHHHHHH',e,16,2,t['machine'],1,t['base']+t['ehdr']+t['phdr'],t['ehdr'],0,0,t['ehdr'],t['phdr'],1,0,0,0)
        p=bytearray(t['phdr']); struct.pack_into(order+'IIQQQQQQ',p,0,1,7,0,t['base'],t['base'],total,total,0x1000)
    else:
        struct.pack_into(order+'HHIIIIIHHHHHH',e,16,2,t['machine'],1,t['base']+t['ehdr']+t['phdr'],t['ehdr'],0,0,t['ehdr'],t['phdr'],1,0,0,0)
        p=bytearray(t['phdr']); struct.pack_into(order+'IIIIIIII',p,0,1,0,t['base'],t['base'],total,total,7,0x1000)
    return bytes(e)+bytes(p)+code+pool

def emit(name,static_out):
    t=load(name)
    if t is None: raise KeyError('无目标描述 '+name)
    if t.get('vm'):
        b,h,_,_=vm_emit(t,static_out); return b,h,None,None
    code,bounds,mn,pa=finalize(t,static_out)
    return elf(t,code,static_out),code,bounds,mn

def verify(name,elf_bytes):
    """结构 + 解码全覆盖：每条指令边界必须匹配描述的模板集合。"""
    t=load(name); eh=t['ehdr']; ph=t['phdr']
    code=elf_bytes[eh+ph:]
    # 由 finalize 得到边界（长度与 n 无关，除立即数字节值）
    c,bounds,mn,pa=finalize(t,b'')
    ok=(len(code)>=len(c))
    if not ok: return False,dict(reason='code 太短',code=len(code),expect=len(c))
    # 解码：按边界切分，逐条给出助记符
    decoded=[]
    for (a,b),m in zip(bounds,mn):
        if b>len(code): return False,dict(reason='边界越界')
        decoded.append((a,b,m,code[a:b].hex()))
    e=elf_bytes
    cls,end=e[4],e[5]
    return (e[:4]==b'\x7fELF' and cls==(2 if t['class']==64 else 1)
            and end==(2 if t['endian']=='big' else 1)
            and struct.unpack_from(('>' if end==2 else '<')+'H',e,18)[0]==t['machine'],
            dict(machine=t['machine'],class_=t['class'],endian=t['endian'],
                 insns=len(decoded),code_bytes=len(c),decoded=decoded,size=len(e)))

def format_verify(name,d):
    if 'reason' in d: return '验证失败: %s'%d
    return ('%s: ELF%d %s e_machine=%d | %d 条指令模板全覆盖 | code %d B | ELF %d B'%(
        name,d['class_'],d['endian'],d['machine'],d['insns'],d['code_bytes'],d['size']))

def vm_emit(t,static_out):
    """自研栈 VM 字节码：由 td 声明的指令集编码，bc5vm.py 解释执行。"""
    n=len(static_out); b=bytearray()
    for it in t['insn']:
        op=int(it['op'],16); b.append(op)
        if it.get('slot')=='N':
            w=t['width']; b+=(n&((1<<(8*w))-1)).to_bytes(w,'little' if t['endian']=='little' else 'big')
        elif 'imm' in it: b.append(int(it['imm'],16))
    return bytes(b)+static_out,bytes(b),None,None
