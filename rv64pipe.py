#!/usr/bin/env python3
"""∴⁶ RV64 正规流水线后端：与 x64 共用同一套前端/OPT/ISEL/RA 产出的 VCode，
本模块只做「池索引 → RV64 物理寄存器」映射 + 指令编码 + 跳转回填。
配套 riscv_sim.py 的 RV64IM 解释器可实跑。"""
import rv64, backend

ZERO=0; A0=10; A1=11; A2=12; A7=17; T0=5; T1=6; T2=7
POOL=list(range(18,28))          # 10 个可分配寄存器（避开 a*/t0/t1/t2/syscall）
TMP=[28,29,30,31]
INBUF=0x100; OUTBUF=0x200
LIW=None

class Enc:
    """RV64 编码器 + label/跳转回填（分支用 1 word 占位，末尾 patch）。"""
    def __init__(self,pool):
        self.pool=pool; self.e=rv64.Enc(); self.labels={}; self.fix=[]
    @property
    def w(self): return len(self.e.w)
    def R(self,d): return self.pool[d] if isinstance(d,int) and 0<=d<len(self.pool) else d
    def label(self,n): self.labels[n]=self.w
    def placeholder(self,kind,rs1,rs2,target):
        i=self.w; self.e.addi(ZERO,ZERO,0)
        self.fix.append((i,kind,rs1,rs2,target))
    def patch(self):
        F={'beq':0,'bne':1,'blt':4,'bge':5,'bltu':6,'bgeu':7,'jal':'J'}
        for i,kind,rs1,rs2,target in self.fix:
            off=(self.labels[target]-i)*4
            if kind=='jal': self.e.w[i]=rv64.J(off,ZERO,0x6f)
            else: self.e.w[i]=rv64.B(off,rs2,rs1,F[kind],0x63)
        return self.e.bytes()

def _read_dec(e,d,uid):
    """read(0,buf,32) + 十进制解析 → d。T2=10，T1=字符，x28=digit 判定。"""
    E=e.e; L='IN%d'%uid; JUD=TMP[0]
    E.li(A7,63); E.li(A0,0); E.addi(A1,T0,INBUF); E.li(A2,32); E.ecall()
    E.addi(A1,T0,INBUF); E.li(d,0); E.li(T2,10)
    e.label(L+'_p')
    E.raw(rv64.I(0,A1,4,T1,0x03))          # lbu t1,0(a1)
    E.raw(rv64.I(-48,T1,0,T1,0x13))       # addi t1,t1,-48
    E.raw(rv64.I(10,T1,3,JUD,0x13))       # sltiu jud,t1,10
    e.placeholder('beq',JUD,ZERO,L+'_d')
    E.raw(rv64.R(1,T2,d,0,d,0x33))        # mul d,d,10
    E.add(d,d,T1)
    E.addi(A1,A1,1)
    e.placeholder('jal',ZERO,ZERO,L+'_p')
    e.label(L+'_d')

def _write_dec(e,s,uid):
    """十进制 itoa 到 OUTBUF + write(1,...)。A1=写指针，A2=被除数，T2=10。"""
    E=e.e; L='OUT%d'%uid
    E.addi(A1,T0,OUTBUF+32); E.li(T1,10)
    E.raw(rv64.S(0,T1,A1,0,0x23))         # sb '\n'
    E.addi(A1,A1,-1); E.li(T2,10); E.addi(A2,s,0)
    e.label(L+'_l')
    E.raw(rv64.R(1,T2,A2,6,T1,0x33))      # remu t1,a2,10
    E.raw(rv64.R(1,T2,A2,5,A2,0x33))      # divu a2,a2,10
    E.addi(T1,T1,48)
    E.raw(rv64.S(0,T1,A1,0,0x23))         # sb t1,0(a1)
    E.addi(A1,A1,-1)
    e.placeholder('bne',A2,ZERO,L+'_l')
    E.addi(A1,A1,1); E.li(A0,1); E.addi(A2,T0,OUTBUF+33)
    E.sub(A2,A2,A1)
    E.li(A7,64); E.ecall()

def emit(v,pool,base):
    e=Enc(pool); P=e.R
    t=rv64.Enc(); t.li(T0,base); base_words=len(t.w)
    e.e.w.extend(t.w)                       # 基址：scratch 起始地址
    test=None; cmp_=None; uid=0
    for x in v:
        op=x[0]
        if op=='label': e.label(x[1]); continue
        if op=='li': e.e.li(P(x[1]),x[2]&((1<<64)-1)); continue
        if op=='mr':
            if P(x[1])!=P(x[2]): e.e.addi(P(x[1]),P(x[2]),0)
            continue
        if op=='alu':
            o,d,b=x[1],P(x[2]),P(x[3])
            F={'imul':(1,0),'add':(0,0),'sub':(0x20,0),'and':(0,7),'or':(0,6),
               'xor':(0,4),'shl':(0,1),'shr':(0,5)}
            f7,f3=F.get(o,(0,0)); e.e.raw(rv64.R(f7,b,d,f3,d,0x33)); continue
        if op=='alui':
            o,d,n=x[1],P(x[2]),x[3]&((1<<32)-1)
            F={'add':(0,0),'sub':(0,0),'and':(7,0),'or':(6,0),'xor':(4,0)}
            f3,_=F.get(o,(0,0)); imm=(-n)&0xfff if o=='sub' else n&0xfff
            e.e.raw(rv64.I(imm,d,f3,d,0x13)); continue
        if op=='alui_shift':
            o,d,n=x[1],P(x[2]),x[3]&63
            e.e.raw(rv64.I(n,d,1 if o=='shl' else 5,d,0x13)); continue
        if op=='cmp': cmp_=(P(x[1]),P(x[2])); continue
        if op=='setcc':
            a,b=cmp_ or (ZERO,ZERO); cmp_=None; d=P(x[2]); cc=x[1]
            if cc=='e':
                e.e.raw(rv64.R(0,b,a,4,T1,0x33)); e.e.raw(rv64.I(1,T1,3,d,0x13))
            elif cc=='l': e.e.raw(rv64.R(0,b,a,2,d,0x33))
            elif cc=='ge':
                e.e.raw(rv64.R(0,b,a,2,T1,0x33)); e.e.raw(rv64.I(1,T1,4,d,0x13))
            continue
        if op=='test': test=P(x[1]); continue
        if op=='jcc':
            kind={'nz':'bne','e':'beq','l':'bne','ge':'beq'}.get(x[1],'bne')
            e.placeholder(kind,test or ZERO,ZERO,x[2]); continue
        if op=='jmp': e.placeholder('jal',ZERO,ZERO,x[1]); continue
        if op=='ret': e.e.li(A7,93); e.e.li(A0,0); e.e.ecall(); continue
        if op=='io_in': uid+=1; _read_dec(e,P(x[1]),uid); continue
        if op=='io_out': uid+=1; _write_dec(e,P(x[1]),uid); continue
        if op=='io_divmod':
            d,a,b=P(x[2]),P(x[3]),P(x[4])
            e.e.raw(rv64.R(1,b,a,5 if x[1]=='div' else 6,d,0x33)); continue
        if op=='fill': e.e.ld(P(x[1]),T0,x[2]); continue
        if op=='spill': e.e.sd(P(x[2]),T0,x[1]); continue
        raise SyntaxError('RV64 EMIT: 未知 VCode '+op)
    return e,base_words

def remap_x64(v,K=7):
    """x64 物理化 VCode → RV64 池索引 VCode。"""
    import pipeline as P
    xp=P.PHYS[:K]
    def R(a):
        if not isinstance(a,int): return a
        if a in xp: return xp.index(a)
        if a in P.TMP: return 28+P.TMP.index(a)
        return a
    o=[]
    for x in v:
        op=x[0]
        m={'label':lambda:x,'li':lambda:(op,R(x[1]),x[2]),
           'alu':lambda:(op,x[1],R(x[2]),R(x[3])),
           'alui':lambda:(op,x[1],R(x[2]),x[3]),
           'alui_shift':lambda:(op,x[1],R(x[2]),x[3]),
           'fill':lambda:(op,R(x[1]),x[2]),'spill':lambda:(op,x[1],R(x[2])),
           'mr':lambda:(op,R(x[1]),R(x[2])),'cmp':lambda:(op,R(x[1]),R(x[2])),
           'setcc':lambda:(op,x[1],R(x[2])),'test':lambda:(op,R(x[1])),
           'io_in':lambda:(op,R(x[1])),'io_out':lambda:(op,R(x[1])),
           'jcc':lambda:x,'jmp':lambda:x,'ret':lambda:x,
           'io_divmod':lambda:(op,x[1],R(x[2]),R(x[3]),R(x[4]))}
        o.append(tuple(m[op]() if op in m else x))
    return o

def compile_vcode(v,pool=None):
    pool=pool or POOL
    # 不动点求 scratch 基址（li T0,imm 的条数会随值变化）
    base=backend.BASE+backend.ENTRY+200
    for _ in range(8):
        e,bw=emit(v,pool,base); code=e.patch()
        nb=backend.BASE+backend.ENTRY+len(code)
        if nb==base: break
        base=nb
    elf=backend.elf64(backend.EM_RISCV,code,b'',code_len=len(code))
    return elf,code,dict(code_len=len(code),scratch_base=base,pool=len(pool),
                         labels=len(e.labels),fixups=len(e.fix))
