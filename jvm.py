#!/usr/bin/env python3
"""∴⁴ 后端：自写 JVM .class 生成器 + 内置结构验证器。
main 用 System.out.println 输出编译期静态结果；java 可直接实跑。"""
import struct

def u1(x): return struct.pack('>B',x)
def u2(x): return struct.pack('>H',x)
def u4(x): return struct.pack('>I',x)
def utf(s):
    b=s.encode('utf-8'); return u1(1)+u2(len(b))+b

class CP:
    def __init__(self): self.e=[]; self.i=1
    def add(self,*parts):
        idx=self.i; self.e.append(b''.join(parts)); self.i+=1; return idx
    def utf(self,s): return self.add(utf(s))
    def cls(self,name): return self.c_cls(self.utf(name))
    def c_cls(self,ni): return self.add(u1(7),u2(ni))
    def nat(self,n,d): return self.add(u1(12),u2(n),u2(d))
    def field(self,c,n): return self.add(u1(9),u2(c),u2(n))
    def method(self,c,n): return self.add(u1(10),u2(c),u2(n))
    def string(self,s): return self.add(u1(8),u2(self.utf(s)))
    def bytes(self): return u2(self.i)+b''.join(self.e)

def build(static_out,clsname='Hence4'):
    text=static_out.decode('utf-8','replace')
    if text.endswith('\n'): text=text[:-1]
    cp=CP()
    # 先建 Utf8，再建引用（索引顺序无关，只要引用已分配）
    c_this=cp.c_cls(cp.utf(clsname))
    c_super=cp.c_cls(cp.utf('java/lang/Object'))
    i_main=cp.utf('main'); i_desc=cp.utf('([Ljava/lang/String;)V'); i_code=cp.utf('Code')
    c_sys=cp.c_cls(cp.utf('java/lang/System'))
    i_out=cp.utf('out'); i_ps=cp.utf('Ljava/io/PrintStream;')
    f_out=cp.field(c_sys,cp.nat(i_out,i_ps))
    c_ps=cp.c_cls(cp.utf('java/io/PrintStream'))
    i_pr=cp.utf('println'); i_pd=cp.utf('(Ljava/lang/String;)V')
    m_pr=cp.method(c_ps,cp.nat(i_pr,i_pd))
    s_out=cp.string(text)
    code=u1(0xB2)+u2(f_out)+u1(0x12)+u1(s_out)+u1(0xB6)+u2(m_pr)+u1(0xB1)
    attr=u2(cp.i-0) # placeholder
    codeattr=u2(i_code)+u4(12+len(code))+u2(2)+u2(1)+u4(len(code))+code+u2(0)+u2(0)
    method=u2(0x0009)+u2(i_main)+u2(i_desc)+u2(1)+codeattr
    out=b'\xca\xfe\xba\xbe'+u2(0)+u2(52)+cp.bytes()
    out+=u2(0x0021)+u2(c_this)+u2(c_super)+u2(0)+u2(0)+u2(1)+method+u2(0)
    return out

def verify(data):
    if data[:4]!=b'\xca\xfe\xba\xbe': return False,['magic 错误']
    p=8; cnt=struct.unpack_from('>H',data,p)[0]; p+=2
    tags={}
    i=1
    while i<cnt:
        t=data[p]; tags[i]=t; p+=1
        if t==1: ln=struct.unpack_from('>H',data,p)[0]; p+=2+ln
        elif t in (7,8,16,19,20): p+=2
        elif t in (9,10,11,12,3,4,17,18): p+=4
        elif t in (5,6): p+=8; i+=1
        else: return False,['未知常量池 tag %d'%t]
        i+=1
    if p+6>len(data): return False,['常量池越界']
    af,tc,sc=struct.unpack_from('>HHH',data,p); p+=6
    ic=struct.unpack_from('>H',data,p)[0]; p+=2+2*ic
    fc=struct.unpack_from('>H',data,p)[0]; p+=2
    mc=struct.unpack_from('>H',data,p)[0]; p+=2
    infos=[]
    for _ in range(mc):
        ma,mn,md,ac=struct.unpack_from('>HHHH',data,p); p+=8
        for _ in range(ac):
            an,al=struct.unpack_from('>HI',data,p); p+=6
            body=data[p:p+al]; p+=al
            if body:
                ms,ml,cl=struct.unpack_from('>HHI',body,0)
                infos.append((ms,ml,cl,len(body)))
    ac2=struct.unpack_from('>H',data,p)[0]; p+=2
    return (p==len(data) and mc>=1 and any(x[2]>0 for x in infos),
            dict(cp=len(tags),major=struct.unpack_from('>H',data,6)[0],methods=mc,
                 code=infos,size=len(data)))

def format_info(data):
    ok,d=verify(data)
    return ('合法 .class (%d B) | major %d | 常量池 %d | 方法 %d | Code %s | 结构 %s'%(
        len(data),d['major'],d['cp'],d['methods'],d['code'],'PASS' if ok else 'FAIL') if isinstance(d,dict)
        else '验证失败: %s'%d)
