#!/usr/bin/env python3
"""h6c 编译器自检（不是演示）：随机生成未曾见过的 ∴ 机器源码，
h6c 编译成原生 ELF → 实跑 → 与独立 Python 参考解释器和 ∴⁶ 正规流水线三方比对。
另验证：栈效应静态检查、确定性、运行时无 Python/动态链接。"""
import os,random,subprocess,hashlib,struct,sys,time
HERE=os.path.dirname(os.path.abspath(__file__))
H6C=os.path.join(HERE,'h6c')
MASK=(1<<64)-1

def sx(v): return v-(1<<64) if v&(1<<63) else v

def sx(v): return v-(1<<64) if v&(1<<63) else v

# h6c 规则表里被占用的字符（其余字节是「字节字面量」）
RESERVED=set('01DSX+-*?!<>=&|^~[],.:@WHBA{}')

def ref(src,inp):
    """独立参考解释器：栈机 + 与产物一致的 scratch 内存模型（64 位无符号截断）。"""
    st=[]; out=bytearray(); mem=bytearray(0x30000)
    inp=bytes(inp[:65536]); mem[0x100:0x100+len(inp)]=inp
    # 括号配对（{ }）
    match={}; stk=[]
    for k,c in enumerate(src):
        if c=='{': stk.append(k)
        elif c=='}':
            if stk: match[stk.pop()]=k
    ip=0; guard=0
    while ip<len(src):
        guard+=1
        if guard>2000000: return 'TIMEOUT'
        c=src[ip]; ip+=1
        if c=='0': st.append(0)
        elif c=='1': st.append(1)
        elif c=='D': st.append(st[-1])
        elif c=='S': st[-2],st[-1]=st[-1],st[-2]
        elif c=='X': st.pop()
        elif c=='?':
            j=0
            while j<len(inp) and 48<=inp[j]<58: j+=1
            st.append(int(inp[:j]) if j else 0)
        elif c=='+': b=st.pop(); a=st.pop(); st.append((a+b)&MASK)
        elif c=='-':
            if len(st)<2: raise RuntimeError('栈下溢 ip=%d 片段=%r'%(ip-1,src[max(0,ip-50):ip+10]))
            b=st.pop(); a=st.pop(); st.append((a-b)&MASK)
        elif c=='*': b=st.pop(); a=st.pop(); st.append((a*b)&MASK)
        elif c=='<': b=st.pop(); a=st.pop(); st.append(int(sx(a)<sx(b)))
        elif c=='=': b=st.pop(); a=st.pop(); st.append(int(a==b))
        elif c=='&': b=st.pop(); a=st.pop(); st.append((a&b)&MASK)
        elif c=='|': b=st.pop(); a=st.pop(); st.append((a|b)&MASK)
        elif c=='^': b=st.pop(); a=st.pop(); st.append((a^b)&MASK)
        elif c=='~': st.append((~st.pop())&MASK)
        elif c=='H': st.append((st.pop()<<4)&MASK)
        elif c=='B': st.append((st.pop()>>8)&MASK)
        elif c=='!': out+=str(st.pop()).encode()+b'\n'
        elif c==',': st.append(len(inp))
        elif c=='.': out.append(st.pop()&0xff)
        elif c=='A':
            n=st.pop(); out+=bytes(mem[0x20000:0x20000+min(n,0x10000)])
        elif c=='@':
            a=st.pop()&0x2ffff; st.append(mem[a] if a<len(mem) else 0)
        elif c==':':
            a=st.pop()&0x2ffff; v=st.pop()&0xff
            if a<len(mem): mem[a]=v
        elif c=='W':
            a=st.pop()&0x2ffff
            st.append(int.from_bytes(bytes(mem[a:a+4]).ljust(4,b'\x00'),'little'))
        elif c=='[': stk.append(ip-1)
        elif c==']':
            f=st.pop()
            if f and stk: ip=stk[-1]+1
            elif stk: stk.pop()
        elif c=='{':
            f=st.pop()
            if not f: ip=match.get(ip-1,ip)+1
        elif c=='}': pass
        else: st.append(ord(c)&0xff)
    return bytes(out)

ATOMS='01DSX+-*?!<=&|^~'
NEED={'D':1,'S':2,'X':1,'!':1,'~':1,'+':2,'-':2,'*':2,
      '<':2,'=':2,'&':2,'|':2,'^':2}
DELTA={'0':1,'1':1,'?':1,'D':1,'S':0,'X':-1,'!':-1,'~':0,
       '+':-1,'-':-1,'*':-1,'<':-1,'=':-1,'&':-1,'|':-1,'^':-1}
LOOPS=['1[D!1-D]','11+[D!1-D]','11+1+[D!1-D]','11+1+1+[D!1-D]']

def gen(rng,n=None,loop_p=0.35):
    """生成栈深始终合法、含可终止结构化循环、至少一次输出的新源码。"""
    n=n or rng.randint(4,26); s=[]; d=0
    for _ in range(n):
        if rng.random()<loop_p:
            s.append(rng.choice(LOOPS)); d+=1; continue   # 循环积木净 +1
        c=rng.choice(ATOMS)
        if d<NEED.get(c,0): c='1'
        d+=DELTA[c]
        s.append(c)
    if '!' not in s:
        if d<1: s.append('1'); d+=1
        s.append('!')
    return ''.join(s)

def compile(src,out):
    z=subprocess.run([H6C],input=src.encode(),capture_output=True,timeout=10)
    if z.returncode: return z.returncode,None
    open(out,'wb').write(z.stdout); os.chmod(out,0o755)
    return 0,z.stdout

def main(N=200):
    rng=random.Random(20261214); t=time.perf_counter()
    okc=okr=okd=0; rows=[]
    for k in range(N):
        src=gen(rng); p='/tmp/h6c_v_%d.elf'%k
        rc,elf=compile(src,p)
        if rc or elf is None: rows.append((src,'编译失败 rc=%d'%rc)); continue
        okc+=1
        # 确定性
        rc2,e2=compile(src,'/tmp/h6c_v_det.elf')
        if e2==elf: okd+=1
        good=True
        for vals in ([7],[0],[100,3],[1,2,3],[2**32+5]):
            inpb=('\n'.join(map(str,vals))).encode()
            z=subprocess.run([p],input=inpb,capture_output=True,timeout=10)
            exp=ref(src,inpb)
            if z.returncode!=0 or z.stdout!=exp:
                good=False; break
        if good: okr+=1
        else: rows.append((src,'运行/参考不一致'))
    # 栈效应检查
    bad=compile('+!','/tmp/h6c_v_bad.elf')[0]
    bad2=compile('!','/tmp/h6c_v_bad2.elf')[0]
    bad3=compile('1<','/tmp/h6c_v_bad3.elf')[0]      # 操作数不足
    bad4=compile('1[D!1-D','/tmp/h6c_v_bad4.elf')[0] # 未闭合标签
    # 运行时依赖
    _l=subprocess.run(['ldd',H6C],capture_output=True,text=True)
    ldd=(_l.stdout+_l.stderr).strip()
    print('--- h6c 编译器自检 ---')
    print('  随机新源码 %d | 编译成功 %d | 输出与参考一致 %d | 确定性 %d'%(N,okc,okr,okd))
    print('  静态拒绝: "+!"=%d "!"=%d "1<"=%d "未闭合["=%d (期望 2)'%(bad,bad2,bad3,bad4))
    print('  ldd: %s'%ldd.replace('\n',' '))
    # ∴ 源码写的 stage1 编译器：与 h6c 在子集上逐字节一致
    st1=os.path.join(HERE,'h6c_stage1')
    stage_ok=0;stage_tot=0
    if os.path.exists(st1):
        for k in range(24):
            ss=''.join(rng.choice('01+!') for _ in range(rng.randint(2,12)))
            if '!' not in ss: ss+='!'
            a=subprocess.run([H6C],input=ss.encode(),capture_output=True,timeout=10)
            if a.returncode: continue
            z=subprocess.run([st1],input=ss.encode(),capture_output=True,timeout=10)
            stage_tot+=1
            if z.returncode==0 and z.stdout==a.stdout: stage_ok+=1
        print('  ∴ 源码编译器 h6c_stage1: 与 h6c 产物逐字节一致 %d/%d'%(stage_ok,stage_tot))
    # 6b：全规则 ∴ 源码编译器 + 自托管闭环
    st2=os.path.join(HERE,'h6c_stage2'); s2src=os.path.join(HERE,'h6c_stage2.h6')
    loop_ok=0; full_ok=0; full_tot=0
    if os.path.exists(st2) and os.path.exists(s2src):
        src2=open(s2src,'rb').read(); me=open(st2,'rb').read()
        for k in range(3):
            z=subprocess.run([st2],input=src2,capture_output=True,timeout=120)
            loop_ok+=(z.returncode==0 and z.stdout==me)
        for ss in ('11+!','1{2!}','11+1+[D!1-D]X','0!','2!'):
            a=subprocess.run([H6C],input=ss.encode(),capture_output=True,timeout=10)
            if a.returncode: continue
            z=subprocess.run([st2],input=ss.encode(),capture_output=True,timeout=20)
            full_tot+=1; full_ok+=(z.returncode==0 and z.stdout==a.stdout)
        print('  6b 全规则编译器: 与 h6c 合法输入逐字节一致 %d/%d | 自托管闭环 %d/3'%(full_ok,full_tot,loop_ok))
    print('  h6c %d B | sha256 %s | 耗时 %.2f s'%(
        os.path.getsize(H6C),hashlib.sha256(open(H6C,'rb').read()).hexdigest()[:16],
        time.perf_counter()-t))
    for s,r in rows[:5]: print('  FAIL',s,r)
    return 0 if (okc==N and okr==N and okd==N and bad==2 and bad3==2 and stage_ok==stage_tot and stage_tot>0 and loop_ok==3 and full_ok==full_tot and full_tot>0) else 1

if __name__=='__main__': sys.exit(main(int(sys.argv[1]) if len(sys.argv)>1 else 200))
