#!/usr/bin/env python3
"""∴³ 可复现构建清单：把源码、IR、机器码、ELF、编译期证书串成一条哈希链，
并支持 --reproduce 从清单重跑构建逐字段比对。清单不含时间戳，故确定性可验证。"""
import hashlib,json,os,subprocess,sys
import backend

TOOLCHAIN='hence2/1.0'
def sha(b): return hashlib.sha256(b).hexdigest()

def make(paths,elf_bytes,ir,ct,opt_stats,cert_doc=None,cert_sig=None,extra=None):
    code_len=backend.code_len_of(elf_bytes)
    doc=dict(schema='hence2/manifest/1',toolchain=TOOLCHAIN,
        inputs=[dict(path=p,sha256=sha(open(p,'rb').read())) for p in paths],
        ir_sha256=ir['sha256'],
        elf_sha256=sha(elf_bytes),
        code_sha256=sha(elf_bytes[backend.ENTRY:backend.ENTRY+code_len]) if code_len else '',
        output_sha256=hashlib.sha256(ct.static_out).hexdigest(),
        ctfe_steps=ct.steps,ctfe_iterations=ct.iters,ctfe_prints=ct.prints,
        optimization=opt_stats,
        certificate=cert_doc,certificate_sig=cert_sig,
        extra=extra or {})
    return doc

def text(doc):
    L=['--- ∴³ 构建清单 ---','  工具链      : '+doc['toolchain'],'  输入:']
    for i in doc['inputs']: L.append('    %s  %s'%(i['sha256'][:16],i['path']))
    L+=['  IR sha256  : '+doc['ir_sha256'],'  ELF sha256 : '+doc['elf_sha256'],
        '  机器码     : '+doc['code_sha256'][:16],'  输出       : '+doc['output_sha256'][:16],
        '  CTFE       : %d 步 / %d 迭代 / %d 次 I/O'%(doc['ctfe_steps'],doc['ctfe_iterations'],doc['ctfe_prints'])]
    if doc.get('certificate_sig'): L.append('  证书       : '+doc['certificate_sig'][:16]+' ('+doc['certificate']['verdict']+')')
    return '\n'.join(L)

def reproduce(doc,build_fn):
    """build_fn(paths) -> (elf_bytes, ir, ct, opt_stats)"""
    paths=[i['path'] for i in doc['inputs']]
    for i in doc['inputs']:
        if not os.path.exists(i['path']): return False,['缺失输入 %s'%i['path']]
        if sha(open(i['path'],'rb').read())!=i['sha256']: return False,['输入被修改 %s'%i['path']]
    elf,ir,ct,so=build_fn(paths)
    bad=[]
    if sha(elf)!=doc['elf_sha256']: bad.append('ELF 不一致')
    if ir['sha256']!=doc['ir_sha256']: bad.append('IR 不一致')
    if hashlib.sha256(ct.static_out).hexdigest()!=doc['output_sha256']: bad.append('输出不一致')
    if ct.steps!=doc['ctfe_steps']: bad.append('CTFE 步数不一致')
    return not bad,bad
