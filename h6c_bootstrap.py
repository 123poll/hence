#!/usr/bin/env python3
"""stage0 引导器：只在构建期运行一次。生成 h6c —— 一个原生 x86-64 ELF 编译器。

h6c 运行时不依赖 Python / gcc / as / ld / libc：
  read(stdin) → 逐字节词法 → 256 项规则表查表（指令选择）
  → 栈效应检查（深度不得为负）→ 发射 x86-64 字节 → 填 ELF64 头 → write(stdout)

∴ 机器源码（符号的单字节 ASCII 编码，人类侧仍需倒序书写）：
  0=⊥  1=⊤  +=↦  -=↤  *=⊗  D=∘  S=↷  X=∖  ?=⟐(运行时输入)  !=输出
"""
import struct, os, sys, hashlib
import x64

E=x64.Enc
R=x64
OUT=0x20000; SRC=0x100; N=0x08; I=0x10; DEPTH=0x18; OLEN=0x20
SCRATCH=0x500000; MEMSZ=0x200000

def _r(fn):
    e=E(); fn(e); return bytes(e.patch(0,0))   # 规则串内部无 label/rip 引用

def rules():
    d={}
    d['prologue']=(lambda e:e.mov_imm(R.R15,SCRATCH))
    d['0']=lambda e:e.raw(0x6A,0x00)
    d['1']=lambda e:e.raw(0x6A,0x01)
    def bin(op):
        return lambda e:(e.pop(R.RAX),e.pop(R.RBX),e.alu_rr(op,R.RAX,R.RBX),e.push(R.RAX))
    d['+']=bin('add'); d['*']=bin('imul')
    d['-']=lambda e:(e.pop(R.RAX),e.pop(R.RBX),e.alu_rr('sub',R.RBX,R.RAX),e.push(R.RBX))
    d['D']=lambda e:(e.pop(R.RAX),e.push(R.RAX),e.push(R.RAX))
    d['S']=lambda e:(e.pop(R.RAX),e.pop(R.RBX),e.push(R.RAX),e.push(R.RBX))
    d['X']=lambda e:e.pop(R.RAX)
    # 比较 / 位运算（发射串自含，无需回填）
    def cmpop(cc):
        def f(e):
            e.pop(R.RAX); e.pop(R.RBX); e.alu_rr('cmp',R.RBX,R.RAX)
            e.setcc(cc,R.RBX); e.push(R.RBX)
        return f
    d['<']=cmpop(0xC)          # setl  : a<b
    d['=']=cmpop(0x4)          # sete  : a==b
    def bit(op):
        return lambda e:(e.pop(R.RAX),e.pop(R.RBX),e.alu_rr(op,R.RBX,R.RAX),e.push(R.RBX))
    d['&']=bit('and'); d['|']=bit('or'); d['^']=bit('xor')
    d['~']=lambda e:(e.pop(R.RAX),e.raw(0x48,0xF7,0xD0),e.push(R.RAX))  # not
    def inp_byte(e):
        # ',' : 循环 read 到 EOF/满，push 累计长度（修长输入短读）
        e.mov_imm(R.R8,0)
        e.label('RB')
        e.mov_imm(R.RAX,0); e.mov_imm(R.RDI,0)
        e.lea(R.RSI,0x100); e.alu_rr('add',R.RSI,R.R8)
        e.mov_imm(R.RDX,65536); e.alu_rr('sub',R.RDX,R.R8)
        e.syscall()
        e.test_rr(R.RAX,R.RAX); e.jmp('RD',cc=0xE)   # jle
        e.alu_rr('add',R.R8,R.RAX)
        e.alu_imm('cmp',R.R8,65536); e.jmp('RD',cc=0x3)
        e.jmp('RB')
        e.label('RD'); e.push(R.R8)
    d[',']=inp_byte
    def out_byte(e):
        # '.' : pop val → mov byte [r15+0x900],al → write(1,...,1)
        e.pop(R.RAX)
        e.raw(0x41,0x88,0x87,0x00,0x40,0x01,0x00)   # [r15+0x14000]
        e.mov_imm(R.RAX,1); e.mov_imm(R.RDI,1); e.lea(R.RSI,0x14000)
        e.mov_imm(R.RDX,1); e.syscall()
    d['.']=out_byte
    def load8(e):
        # '@' : pop addr → push byte [r15+addr]
        e.pop(R.RAX); e.mov_rr(R.RBX,R.R15); e.alu_rr('add',R.RBX,R.RAX)
        e.raw(0x48,0x0F,0xB6,0x1B); e.push(R.RBX)
    d['@']=load8
    def store8(e):
        # ':' : pop addr, pop val → mov byte [r15+addr],bl
        e.pop(R.RAX); e.pop(R.RBX); e.alu_rr('add',R.RAX,R.R15)
        e.raw(0x40,0x88,0x18)
    d[':']=store8
    def load32(e):
        # 'W' : pop addr → push dword [r15+addr] (零扩展)
        e.pop(R.RAX); e.mov_rr(R.RBX,R.R15); e.alu_rr('add',R.RBX,R.RAX)
        e.raw(0x8B,0x1B); e.push(R.RBX)
    d['W']=load32
    def shl4(e):
        # 'H' : pop → push (v<<4)
        e.pop(R.RAX); e.shift_imm('shl',R.RAX,4); e.push(R.RAX)
    d['H']=shl4
    def shr8(e):
        # 'B' : pop → push (v>>8)
        e.pop(R.RAX); e.shift_imm('shr',R.RAX,8); e.push(R.RAX)
    d['B']=shr8
    def flush(e):
        # 'A' : pop len → write(1,[r15+0x20000],len)
        e.pop(R.RDX); e.mov_imm(R.RAX,1); e.mov_imm(R.RDI,1)
        e.lea(R.RSI,0x20000); e.syscall()
    d['A']=flush
    def inp(e):
        e.mov_imm(R.RAX,0); e.mov_imm(R.RDI,0); e.lea(R.RSI,0x100)
        e.mov_imm(R.RDX,32); e.syscall()
        e.lea(R.RSI,0x100); e.mov_imm(R.RAX,0); e.mov_imm(R.RCX,10)
        e.label('P')
        e.raw(0x48,0x0F,0xB6,0x16)                  # movzx rdx,byte [rsi]
        e.alu_imm('sub',R.RDX,48)
        e.alu_imm('cmp',R.RDX,10)
        e.jmp('D',cc=0x7)                           # ja → 非数字结束
        e.alu_rr('imul',R.RAX,R.RCX)
        e.alu_rr('add',R.RAX,R.RDX)
        e.raw(0x48,0xFF,0xC6)                       # inc rsi
        e.jmp('P')
        e.label('D'); e.push(R.RAX)
    d['?']=inp
    def out(e):
        e.pop(R.RAX)
        e.lea(R.RDI,0x15000); e.mov_imm(R.RCX,10)
        e.raw(0xC6,0x07,0x0A)                       # mov byte [rdi],'\n'
        e.raw(0x48,0xFF,0xCF)                       # dec rdi
        e.label('L')
        e.mov_imm(R.RDX,0); e.div_unsigned(R.RCX)   # rax=商, rdx=余
        e.alu_imm('add',R.RDX,48)
        e.raw(0x40,0x88,0x17)                       # mov [rdi],dl
        e.raw(0x48,0xFF,0xCF)
        e.test_rr(R.RAX,R.RAX); e.jmp('L',cc=0x5)   # jnz
        e.raw(0x48,0xFF,0xC7)                       # inc rdi
        e.mov_rr(R.RSI,R.RDI)
        e.lea(R.RDX,0x15001); e.alu_rr('sub',R.RDX,R.RSI)
        e.mov_imm(R.RAX,1); e.mov_imm(R.RDI,1); e.syscall()
    d['!']=out
    d['exit']=lambda e:(e.mov_imm(R.RAX,60),e.mov_imm(R.RDI,0),e.syscall())
    # 栈效应 delta
    delta={'0':1,'1':1,'+':-1,'-':-1,'*':-1,'D':1,'S':0,'X':-1,'?':1,'!':-1,
           '<':-1,'=':-1,'&':-1,'|':-1,'^':-1,'~':0,'[':0,']':-1,
           ',':1,'.':-1,'@':0,':':-2,'W':0,'H':0,'B':0,'A':-1,'{':-1,'}':0}
    kinds={'[':1,']':2,'{':4,'}':5}   # 1=回跳点 2=条件回跳 4=if开 5=if合
    need={'D':1,'S':2,'X':1,'!':1,'~':1,']':1,'.':1,'@':1,':':2,'W':1,'H':1,'B':1,'A':1,'{':1,
          '+':2,'-':2,'*':2,'<':2,'=':2,'&':2,'|':2,'^':2}
    return d,delta,kinds,need

def build():
    d,delta,kinds,need=rules()
    rdata=bytearray(); pos={}; rt={}; lens={}
    # prologue 与 exit 也放 rdata，但不进规则表
    order=['prologue']+[k for k in d if k not in ('prologue','exit')]+['exit']
    for k in order:
        e=E(); d[k](e); b=bytes(e.patch(0,0))
        pos[k]=len(rdata); lens[k]=len(b); rdata+=b
        if k in delta: rt[k]=(pos[k],len(b),delta[k])
    # 256 项规则表：off u32 / len u32 / delta i32 / pad
    rtab=bytearray(256*16)
    # 标签栈必须避开源码缓冲 [r15+0x100 .. +0x10100] 与输出缓冲 0x20000
    LBL=0x12000; LBCNT=0x12800; LBL2=0x13000; LBCNT2=0x13800
    for ch,(off,ln,dl) in rt.items():
        struct.pack_into('<IIiI',rtab,ord(ch)*16,off,ln,dl,kinds.get(ch,0)|(need.get(ch,0)<<8))
    for ch,k in kinds.items():
        struct.pack_into('<IIiI',rtab,ord(ch)*16,0,0,delta[ch],k|(need.get(ch,0)<<8))
    # 其余 231 个字符作为「字节字面量」：push imm8(ord(c))
    used={ord(c) for c in rt}|{ord(c) for c in kinds}
    for c in range(256):
        if c in used: continue
        e=E(); e.raw(0x6A,c); b=bytes(e.patch(0,0))
        off=len(rdata); rdata+=b
        struct.pack_into('<IIiI',rtab,c*16,off,len(b),1,0)
    # 产物 ELF 头模板（120B）
    hdr=bytearray(120)
    hdr[0:16]=b'\x7fELF\x02\x01\x01\x00'+b'\x00'*8
    struct.pack_into('<HHIQQQIHHHHHH',hdr,16,2,62,1,0x400078,64,0,0,64,56,1,0,0,0)
    struct.pack_into('<IIQQQQQQ',hdr,64,1,7,0,0x400000,0x400000,0,0,0x1000)
    HDRT=0; RTAB=len(hdr); RDATA=RTAB+len(rtab)
    pool=bytes(hdr)+bytes(rtab)+bytes(rdata)

    e=E()
    def ms(off,val): e.mov_imm(R.RAX,val); e.store(R.RAX,off)
    def cp_from_pool(pool_off,ln,dst_off_reg=None):
        e.lea_rip(R.RSI,pool_off); e.mov_imm(R.RCX,ln)
        if dst_off_reg is None:
            e.lea(R.RDI,OUT)
        else:
            e.load(R.RDI,OLEN); e.lea(R.RBX,OUT); e.alu_rr('add',R.RDI,R.RBX)
        e.raw(0xF3,0xA4)                              # rep movsb
    e.mov_imm(R.R15,SCRATCH)
    e.raw(0x4C,0x8D,0x25); e.ripdisp(RTAB)   # lea r12,[rip+RTAB]（x64.lea_rip 丢 REX.R）
    # read
    e.mov_imm(R.R8,0)
    e.label('RB')
    e.mov_imm(R.RAX,0); e.mov_imm(R.RDI,0)
    e.lea(R.RSI,SRC); e.alu_rr('add',R.RSI,R.R8)
    e.mov_imm(R.RDX,65536); e.alu_rr('sub',R.RDX,R.R8)
    e.syscall()
    e.test_rr(R.RAX,R.RAX); e.jmp('RD',cc=0xE)
    e.alu_rr('add',R.R8,R.RAX)
    e.alu_imm('cmp',R.R8,65536); e.jmp('RD',cc=0x3)
    e.jmp('RB')
    e.label('RD'); e.store(R.R8,N)
    ms(I,0); ms(DEPTH,0); ms(OLEN,120)
    cp_from_pool(HDRT,120)
    # 追加 prologue
    cp_from_pool(RDATA+pos['prologue'],lens['prologue'],True)
    e.load(R.RAX,OLEN); e.alu_imm('add',R.RAX,lens['prologue']); e.store(R.RAX,OLEN)

    e.label('LOOP')
    e.load(R.RAX,I); e.load(R.RDX,N); e.alu_rr('cmp',R.RAX,R.RDX); e.jmp('DONE',cc=0x3)  # jae
    e.lea(R.RSI,SRC); e.alu_rr('add',R.RSI,R.RAX)
    e.raw(0x44,0x0F,0xB6,0x16)                      # movzx r10d,byte [rsi]
    e.mov_rr(R.RAX,R.R10); e.shift_imm('shl',R.RAX,4); e.alu_rr('add',R.RAX,R.R12)
    e.raw(0x44,0x8B,0x00)                           # mov r8d,[rax]
    e.raw(0x44,0x8B,0x48,0x04)                      # mov r9d,[rax+4]
    e.raw(0x48,0x63,0x48,0x08)                     # movsxd rcx,dword [rax+8] (delta 有符号)
    e.raw(0x44,0x8B,0x58,0x0C)                     # mov r11d,[rax+12] (meta)
    e.mov_rr(R.R14,R.R11); e.shift_imm('shr',R.R14,8)   # r14 = need
    e.alu_imm('and',R.R11,0xff)                     # r11 = kind
    e.load(R.RDX,DEPTH); e.alu_rr('cmp',R.RDX,R.R14); e.jmp('ERR',cc=0x2)  # jb 操作数不足
    e.test_rr(R.R11,R.R11); e.jmp('KIND',cc=0x5)    # jnz → 结构化标签处理
    e.test_rr(R.R9,R.R9); e.jmp('NEXT',cc=0x4)      # jz  (无规则且无 kind)
    e.load(R.RDX,DEPTH); e.alu_rr('add',R.RDX,R.RCX); e.jmp('ERR',cc=0x8)  # js
    e.store(R.RDX,DEPTH)
    e.lea_rip(R.RSI,RDATA); e.alu_rr('add',R.RSI,R.R8)
    e.load(R.RDI,OLEN); e.lea(R.RBX,OUT); e.alu_rr('add',R.RDI,R.RBX)
    e.mov_rr(R.RCX,R.R9); e.raw(0xF3,0xA4)
    e.load(R.RAX,OLEN); e.alu_rr('add',R.RAX,R.R9); e.store(R.RAX,OLEN)
    e.jmp('NEXT')

    # ---- KIND=1 '[' : 只记录当前输出偏移到标签栈，不发射字节 ----
    e.label('KIND')
    e.alu_imm('cmp',R.R11,4); e.jmp('IFOPEN',cc=0x4)
    e.alu_imm('cmp',R.R11,5); e.jmp('IFCLOSE',cc=0x4)
    e.alu_imm('cmp',R.R11,1); e.jmp('OPEN',cc=0x4)  # je
    # ---- KIND=2 ']' : pop rax; test; jnz <回跳点>，rel32 运行时回填 ----
    e.load(R.RDX,DEPTH); e.alu_rr('add',R.RDX,R.RCX); e.jmp('ERR',cc=0x8)
    e.store(R.RDX,DEPTH)
    e.load(R.RAX,LBCNT); e.test_rr(R.RAX,R.RAX); e.jmp('ERR',cc=0x4)  # 标签栈空 → 拒绝
    e.dec(R.RAX); e.store(R.RAX,LBCNT)
    e.lea(R.RDX,LBL)
    e.raw(0x4C,0x8B,0x2C,0xC2)                      # mov r13,[rdx+rax*8] (回跳点)
    e.load(R.RDI,OLEN); e.lea(R.RBX,OUT); e.alu_rr('add',R.RDI,R.RBX)
    tmpl=[0x58,0x48,0x85,0xC0,0x0F,0x85,0,0,0,0] # pop rax / test / jnz rel32
    for k,b in enumerate(tmpl): e.raw(0xC6,0x47,k,b)  # mov byte [rdi+k], imm8
    e.load(R.RAX,OLEN); e.alu_imm('add',R.RAX,10)
    e.alu_rr('sub',R.R13,R.RAX)                     # rel = start - (OLEN+10)
    e.raw(0x44,0x89,0x6F,0x06)                      # mov [rdi+6], r13d
    e.load(R.RAX,OLEN); e.alu_imm('add',R.RAX,10); e.store(R.RAX,OLEN)
    e.jmp('NEXT')
    e.label('OPEN')
    e.load(R.RAX,LBCNT); e.lea(R.RDX,LBL); e.load(R.R13,OLEN)
    e.raw(0x4C,0x89,0x2C,0xC2)                      # mov [rdx+rax*8], r13
    e.raw(0x48,0xFF,0xC0); e.store(R.RAX,LBCNT)
    e.jmp('NEXT')

    # ---- KIND=4 '{' : pop cond; test; jz rel32（占位，'}' 时回填） ----
    e.label('IFOPEN')
    e.load(R.RDX,DEPTH); e.alu_rr('add',R.RDX,R.RCX); e.jmp('ERR',cc=0x8)
    e.store(R.RDX,DEPTH)
    e.load(R.RDI,OLEN); e.lea(R.RBX,OUT); e.alu_rr('add',R.RDI,R.RBX)
    tmpl2=[0x58,0x48,0x85,0xC0,0x0F,0x84,0,0,0,0]  # pop/test/jz rel32
    for k,b in enumerate(tmpl2): e.raw(0xC6,0x47,k,b)
    e.load(R.RAX,LBCNT2); e.lea(R.RDX,LBL2); e.load(R.R13,OLEN)
    e.raw(0x4C,0x89,0x2C,0xC2); e.raw(0x48,0xFF,0xC0); e.store(R.RAX,LBCNT2)
    e.load(R.RAX,OLEN); e.alu_imm('add',R.RAX,10); e.store(R.RAX,OLEN)
    e.jmp('NEXT')
    # ---- KIND=5 '}' : 回填对应 jz 的 rel32 ----
    e.label('IFCLOSE')
    e.load(R.RAX,LBCNT2); e.test_rr(R.RAX,R.RAX); e.jmp('ERR',cc=0x4)
    e.dec(R.RAX); e.store(R.RAX,LBCNT2)
    e.lea(R.RDX,LBL2); e.raw(0x4C,0x8B,0x2C,0xC2)   # r13 = 占位时 OLEN
    e.mov_rr(R.RDI,R.R13); e.lea(R.RBX,OUT); e.alu_rr('add',R.RDI,R.RBX)
    # rel = cur_OLEN - (open_OLEN + 10)
    e.load(R.RAX,OLEN); e.alu_imm('sub',R.RAX,10); e.alu_rr('sub',R.RAX,R.R13)
    e.raw(0x89,0x47,0x06)                              # mov [rdi+6], eax
    e.jmp('NEXT')

    e.label('NEXT')
    e.load(R.RAX,I); e.raw(0x48,0xFF,0xC0); e.store(R.RAX,I); e.jmp('LOOP')

    e.label('DONE')
    e.load(R.RAX,LBCNT); e.test_rr(R.RAX,R.RAX); e.jmp('ERR',cc=0x5)
    e.load(R.RAX,LBCNT2); e.test_rr(R.RAX,R.RAX); e.jmp('ERR',cc=0x5)
    e.lea_rip(R.RSI,RDATA+pos['exit']); e.load(R.RDI,OLEN); e.lea(R.RBX,OUT)
    e.alu_rr('add',R.RDI,R.RBX); e.mov_imm(R.RCX,lens['exit']); e.raw(0xF3,0xA4)
    e.load(R.RAX,OLEN); e.alu_imm('add',R.RAX,lens['exit']); e.store(R.RAX,OLEN)
    e.store(R.RAX,OUT+96)                           # p_filesz
    ms(OUT+104,MEMSZ)                               # p_memsz
    e.mov_imm(R.RAX,1); e.mov_imm(R.RDI,1); e.lea(R.RSI,OUT); e.load(R.RDX,OLEN); e.syscall()
    e.mov_imm(R.RAX,60); e.mov_imm(R.RDI,0); e.syscall()
    e.label('ERR')
    e.mov_imm(R.RAX,60); e.mov_imm(R.RDI,2); e.syscall()
    code=e.patch(len(e.buf),0)
    elf=x64.elf(code,pool,scratch=1<<21)
    return elf,code,pool,dict(rtab=len(rtab),rdata=len(rdata),rules=len(rt),
                              pro=pos['0'],exit_off=pos['exit'],code=len(code),
                              elf=len(elf),sha=hashlib.sha256(elf).hexdigest())

if __name__=='__main__':
    elf,code,pool,st=build()
    out=sys.argv[1] if len(sys.argv)>1 else 'h6c'
    open(out,'wb').write(elf); os.chmod(out,0o755)
    print('已生成 %s'%out)
    for k,v in st.items(): print('  %-9s %s'%(k,v))
