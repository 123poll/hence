#!/usr/bin/env python3
"""∴³ WebAssembly 后端：同一份编译期静态输出 → 合法 .wasm 模块 (WASI fd_write)。
自写 LEB128 / section 编码 + 内置结构验证器；Node 24 宿主可直接实例化运行。"""
import struct

def uleb(n):
    out=bytearray()
    while True:
        b=n&0x7f; n>>=7
        if n: out.append(b|0x80)
        else: out.append(b); break
    return bytes(out)
def sleb(n):
    out=bytearray(); more=True
    while more:
        b=n&0x7f; n>>=7
        if (n==0 and not (b&0x40)) or (n==-1 and (b&0x40)): more=False
        else: b|=0x80
        out.append(b)
    return bytes(out)
def name(s): b=s.encode('utf-8'); return uleb(len(b))+b
def sec(i,payload): return bytes([i])+uleb(len(payload))+payload
def vec(items): return uleb(len(items))+b''.join(items)

# 类型: (i32,i32,i32,i32)->i32  ;  ()->()
T_FD=0; T_START=1
def build(static_out,iovec_off=1024):
    n=len(static_out)
    types=vec([b'\x60'+uleb(4)+b'\x7f'*4+uleb(1)+b'\x7f',
               b'\x60'+uleb(0)+uleb(0)])
    imports=vec([name('wasi_snapshot_preview1')+name('fd_write')+b'\x00'+uleb(T_FD)])
    funcs=vec([uleb(T_START)])
    memory=vec([b'\x00'+uleb(1)])          # min 1 page, 无 max
    # code: i32.const fd / iovs / iovs_len / nwritten ; call 0 ; drop ; end
    body=(b'\x41'+sleb(1)+b'\x41'+sleb(iovec_off)+b'\x41'+sleb(1)+
          b'\x41'+sleb(iovec_off+8)+b'\x10'+uleb(0)+b'\x1a'+b'\x0b')
    locals_=uleb(0)
    codes=vec([uleb(len(locals_+body))+locals_+body])
    # data: 输出 + iovec 结构
    data=vec([uleb(0)+b'\x41'+sleb(0)+b'\x0b'+uleb(n)+static_out,
              uleb(0)+b'\x41'+sleb(iovec_off)+b'\x0b'+uleb(8)+struct.pack('<II',0,n)])
    exports=vec([name('_start')+b'\x00'+uleb(1), name('memory')+b'\x02'+uleb(0)])
    m=b'\x00asm\x01\x00\x00\x00'
    m+=sec(1,types)+sec(2,imports)+sec(3,funcs)+sec(5,memory)+sec(7,exports)+sec(10,codes)+sec(11,data)
    return m

# ---- 内置结构验证器 ----
def verify(m):
    if m[:8]!=b'\x00asm\x01\x00\x00\x00': return False,['magic/version 错误']
    p=8; seen=[]; info=[]
    while p<len(m):
        sid=m[p]; p+=1
        ln,q=0,0
        while True:
            b=m[p]; p+=1; ln|=(b&0x7f)<<(7*q); q+=1
            if not (b&0x80): break
        payload=m[p:p+ln]; p+=ln
        seen.append(sid); info.append((sid,len(payload)))
    order=[x for x in seen if x!=0]
    if order!=sorted(order): return False,['section 顺序非法: %s'%order]
    if p!=len(m): return False,['尾部多余字节']
    need={1,2,3,5,7,10,11}
    if not need.issubset(set(seen)): return False,['缺少 section: %s'%(need-set(seen))]
    return True,info

def format_info(m):
    ok,info=verify(m)
    names={1:'type',2:'import',3:'function',5:'memory',7:'export',10:'code',11:'data'}
    return ('合法 .wasm 模块 (%d 字节) | %s | 结构校验 %s'%(
        len(m),' '.join('%s=%dB'%(names.get(i,i),n) for i,n in info),'PASS' if ok else 'FAIL'))
