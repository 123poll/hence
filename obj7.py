#!/usr/bin/env python3
"""∴⁶ 独立编译与目标文件链接：补齐 ∴⁶ §5 第 4 条「无独立编译/目标文件链接」。

H6OBJ 格式（小端，自带符号表与重定位表）：
  magic 8B 'H6OBJ\\0\\0\\0' | text_len u32 | sym_count u32 | rel_count u32
  sym[]  : name_len u8, name, offset u32, flags u8 (1=定义 0=未定义)
  rel[]  : where u32, symidx u32, type u8 (1=R_PC32, 2=R_ABS32), addend i32
  text[]
链接器：段布局 → 全局符号表（强符号/未定义报错）→ 重定位应用 → ELF64。
"""
import struct, os, sys, hashlib
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import pipeline, backend, x64, core

MAGIC=b'H6OBJ\x00\x00\x00'
R_PC32=1; R_ABS32=2
S_DEF=1; S_UNDEF=0

def write_obj(path,text,syms,rels):
    b=bytearray(MAGIC); b+=struct.pack('<III',len(text),len(syms),len(rels))
    for name,off,fl in syms:
        n=name.encode(); b+=bytes([len(n)])+n+struct.pack('<I',off)+bytes([fl])
    for w,s,t,a in rels: b+=struct.pack('<IIBi',w,s,t,a)
    b+=text; open(path,'wb').write(bytes(b))
    return bytes(b)

def read_obj(path):
    d=open(path,'rb').read()
    if d[:8]!=MAGIC: raise ValueError('不是 H6OBJ: '+path)
    tl,sc,rc=struct.unpack_from('<III',d,8); p=20; syms=[]; rels=[]
    for _ in range(sc):
        n=d[p]; p+=1; name=d[p:p+n].decode(); p+=n
        off,=struct.unpack_from('<I',d,p); p+=4; fl=d[p]; p+=1
        syms.append((name,off,fl))
    for _ in range(rc):
        w,s,t,a=struct.unpack_from('<IIBi',d,p); p+=13; rels.append((w,s,t,a))
    text=d[p:p+tl]
    if len(text)!=tl: raise ValueError('text 截断')
    return dict(path=path,text=text,syms=syms,rels=rels)

def format_obj(o):
    return ('%s | text %d B | 符号 %d (%s) | 重定位 %d | sha256 %s'%(
        os.path.basename(o['path']),len(o['text']),len(o['syms']),
        ','.join('%s%s'%('+' if f else '-',n) for n,_,f in o['syms']),
        len(o['rels']),hashlib.sha256(o['text']).hexdigest()[:12]))

def compile_module(ast,export=None,K=7):
    """用正规流水线生成一个可重定位模块（text 中基址立即数标记为 R_ABS32）。"""
    D=pipeline.compile_program(ast,K=K)
    code=bytearray(D['code']); syms=[]; rels=[]
    syms.append((export or 'main',0,S_DEF))
    # `mov r15d, imm32` 位于开头: 41 bf <imm32>
    if code[:2]==b'\x41\xbf':
        syms.append(('__scratch_base',0,S_UNDEF))
        rels.append((2,len(syms)-1,R_ABS32,0))
    return bytes(code),syms,rels,D

def make_main_module(callee='compute',K=7):
    """主模块：call callee 然后 exit；call 的 rel32 标记为 R_PC32。"""
    e=x64.Enc(); e.raw(0xE8); e.u32(0)                  # call rel32 占位
    e.mov_imm(x64.RAX,60); e.mov_imm(x64.RDI,0); e.syscall()
    text=e.patch(len(e.buf),0)
    syms=[('main',0,S_DEF),(callee,0,S_UNDEF)]
    rels=[(1,1,R_PC32,0)]
    return text,syms,rels

def link(objs,entry='main',verbose=False):
    """合并段、解析符号、应用重定位、生成 ELF64。返回 (elf, report)。"""
    offs=[]; cur=0; text=bytearray()
    for o in objs:
        offs.append(cur); text+=o['text']; cur+=len(o['text'])
    gsym={}; undef=[]
    for i,o in enumerate(objs):
        for name,off,fl in o['syms']:
            if fl==S_DEF:
                if name in gsym and gsym[name][0]!=i: raise ValueError('重复强符号: '+name)
                gsym[name]=(i,backend.BASE+backend.ENTRY+offs[i]+off)
            else: undef.append((i,name))
    gsym['__scratch_base']=(-1,backend.BASE+backend.ENTRY+len(text))
    if entry not in gsym: raise ValueError('入口符号未定义: '+entry)
    errs=[name for i,name in undef if name not in gsym]
    applied=[]
    for i,o in enumerate(objs):
        for w,si,t,a in o['rels']:
            name=o['syms'][si][0]
            if name not in gsym: raise ValueError('未解析符号: '+name)
            _,addr=gsym[name]; pos=offs[i]+w
            if t==R_ABS32:
                v=(addr+a)&((1<<32)-1); struct.pack_into('<I',text,pos,v)
            else:
                # R_PC32: 相对 next_ip = 段内 pos+4；最终虚拟地址 BASE+ENTRY+pos+4
                nip=backend.BASE+backend.ENTRY+pos+4
                v=(addr+a-nip)&((1<<32)-1); struct.pack_into('<I',text,pos,v)
            applied.append((name,'R_ABS32' if t==R_ABS32 else 'R_PC32',pos,v))
    elf=backend.elf64(backend.EM_X86_64,bytes(text),b'',code_len=len(text))
    # 入口指向 entry 符号
    ent=gsym[entry][1]
    struct.pack_into('<Q',elf if isinstance(elf,bytearray) else bytearray(elf),24,ent) if False else None
    b=bytearray(elf); struct.pack_into('<Q',b,24,ent); elf=bytes(b)
    rep=dict(objs=len(objs),text=len(text),symbols=len(gsym),
             undefined=len(undef),errors=errs,entry=entry,
             relocs=len(applied),applied=applied,entry_off=ent-backend.BASE-backend.ENTRY,layout=[(os.path.basename(o['path']),offs[i],len(o['text'])) for i,o in enumerate(objs)],
             sha256=hashlib.sha256(elf).hexdigest())
    return elf,rep

def format_report(r,verbose=False):
    L=['--- ∴⁶ 静态链接报告 ---',
       '模块 %d | 合并 text %d B | 全局符号 %d | 重定位 %d | 未定义引用 %d'%(
           r['objs'],r['text'],r['symbols'],r['relocs'],r['undefined']),
       '入口 %s @ text+%d | 未解析错误: %s'%(r['entry'],r['entry_off'],r['errors'] or '无'),
       '段布局: '+', '.join('%s@%d+%d'%x for x in r['layout'])]
    if verbose:
        L.append('重定位明细:')
        L+=['  %-16s %-8s @%-4d = 0x%08x'%x for x in r['applied']]
    return '\n'.join(L)
