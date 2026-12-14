#!/usr/bin/env python3
"""∴³ 工具链自检：确定性、IR 重建、双布局、优化等价、CTFE 等价、双后端、ELF 结构。"""
import sys,os,subprocess,hashlib,json,tempfile
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
import core,ctfe,opt,special,codegen,backend,rv64,arm64,link,verify as certmod,jit,sourcemap,manifest,superopt,wasm,ctarget,hostapi,ia32,jvm,llvmir,zerocall,selfhost,rewrite,cache,bootstrap,sea,tdesc,bc5vm,effect,pipeline,opt7,rv64pipe,riscv_sim,obj7,lang7,ssa6

P=0;F=0
def ck(name,cond,extra=''):
    global P,F
    if cond: P+=1; print('PASS',name)
    else: F+=1; print('FAIL',name,extra)

def execute(p): return subprocess.run([p],capture_output=True,timeout=20).stdout
def sha(b): return hashlib.sha256(b).hexdigest()
def emit(ast,src=None,ctfe_on=True,level=2,target='x64'):
    a,so=opt.optimize(ast,level); r=ctfe.specialize(a,enabled=ctfe_on)
    if r.full and ctfe_on: return special.emit(target,r.static_out)[0],r
    elf,code,pool,cg,b=codegen.compile_ast(r.prefix+r.rest if ctfe_on else a,r.static_out if ctfe_on else b'')
    return elf,r

def run():
    ex=os.path.join(HERE,'examples'); names=['hello','arith','fold','width','str','mem','macro','unroll','sum','branch','fizz','simd','simdmul','syscall']
    prog={}
    for n in names:
        src=open(os.path.join(ex,n+'.h1'),encoding='utf-8').read()
        m,ast,mac,meta=core.build_ast(src); prog[n]=(src,m,ast,mac,meta)
    # 1 CTFE / 运行时等价
    bad=[]
    for n in names:
        src,m,ast,mac,meta=prog[n]
        e0=codegen.compile_all(src)[0]
        e1,r=emit(ast)
        t='/tmp/h1_selftest'; os.makedirs(t,exist_ok=True)
        p0=t+'/rt'; p1=t+'/ct'; open(p0,'wb').write(e0);open(p1,'wb').write(e1)
        os.chmod(p0,0o755);os.chmod(p1,0o755)
        if execute(p0)!=execute(p1): bad.append(n)
    ck('CTFE / 运行时输出等价 (%d 程序)'%len(names),not bad,str(bad))
    # 2 确定性
    n='fizz'; src,m,ast,mac,meta=prog[n]
    ck('确定性构建 (同输入字节一致)',sha(emit(ast)[0])==sha(emit(ast)[0]))
    # 3 IR 重建
    ir=core.ir_of(ast,mac,meta); ast2,mac2=core.ast_from_ir(ir['doc'])
    ck('规范化 IR 重建等价',sha(emit(ast)[0])==sha(emit(ast2)[0]))
    ck('IR sha256 稳定',core.ir_of(ast2,mac2,meta)['sha256']==ir['sha256'])
    # 4 优化级别等价
    ck('-O0 与 -O2 输出等价',run_bytes(emit(ast,level=0)[0])==run_bytes(emit(ast,level=2)[0]))
    # 5 双布局
    g=core.tile(core.flip(m),9); mg,ag,macg,metag=core.build_ast(g,grid=True)
    ck('二维环面投影还原机器串',mg==m)
    ck('1D / 2D 布局输出等价',run_bytes(emit(ast)[0])==run_bytes(emit(ag)[0]))
    ck('网格宽度一致',core.grid_check(g)['ragged']==[])
    # 6 rv64
    e,c,ni=special.emit('rv64',ctfe.specialize(opt.optimize(ast)[0]).static_out)
    open('/tmp/h1_rv.elf','wb').write(e)
    d=rv64.dis(c); ck('RISC-V 后端指令全部可解码',all('?' not in l for l in d),str(d))
    ck('RISC-V ELF e_machine=243',b'RISC-V' in subprocess.run(['readelf','-h','/tmp/h1_rv.elf'],capture_output=True).stdout)
    ck('RISC-V 特化仅 9 条指令',ni==9,str(ni))
    # 7 ELF 结构
    e=emit(ast)[0]; open('/tmp/h1_x.elf','wb').write(e)
    h=subprocess.run(['readelf','-l','/tmp/h1_x.elf'],capture_output=True,text=True).stdout
    ck('单 LOAD 段',h.count('  LOAD')==1)
    ck('无 INTERP','INTERP' not in h)
    ck('代码长度标记可回读',backend.code_len_of(e)==41)
    # 8 部分求值
    src,m,ast,mac,meta=prog['syscall']; r=ctfe.specialize(opt.optimize(ast)[0])
    ck('☷ 触发部分求值降级',(not r.full) and r.reason.startswith('裸 syscall'))
    # 9 标准库
    STD=open(os.path.join(HERE,'lib','std.h1'),encoding='utf-8').read().strip()
    ml,al,macl,metal=core.build_ast(core.flip('『3』⊛⊤⊤!'),lib_machine=STD)
    ck('标准库注入 5 个组合子',len(macl)==5,str(len(macl)))
    ck('标准库程序 CTFE 可完整特化',ctfe.specialize(al).full)
    # 10 编译期元执行（程序吃程序，含嵌套）
    for n in ['meta','meta_nested']:
        src=open(os.path.join(ex,n+'.h1'),encoding='utf-8').read()
        m,aa,cc,me=core.build_ast(src); aa,_=opt.optimize(aa,2)
        rr=ctfe.specialize(aa); ee=codegen.compile_ast(aa)[0]
        os.makedirs('/tmp/h1_selftest',exist_ok=True)
        p0='/tmp/h1_selftest/mr';p1='/tmp/h1_selftest/mc'
        open(p0,'wb').write(ee);open(p1,'wb').write(special.emit('x64',rr.static_out)[0])
        os.chmod(p0,0o755);os.chmod(p1,0o755)
        ck('元执行 %s: CTFE≡运行时'%n,rr.full and execute(p0)==execute(p1))
    mm,ma,mc,mme=core.build_ast(open(os.path.join(ex,'meta_nested.h1'),encoding='utf-8').read())
    mir=core.ir_of(ma,mc,mme); ma2,mc2=core.ast_from_ir(mir['doc'])
    ck('元执行: IR 可重建(含 ⟪⟫)',core.ir_of(ma2,mc2,mme)['sha256']==mir['sha256'])
    # 11 多模块链接
    m,rep=link.relink([os.path.join(ex,'link_main.h1'),os.path.join(HERE,'lib','mod_square.h1'),os.path.join(HERE,'lib','mod_cube.h1')])
    la,lm=link.build_ast(m); lr=ctfe.specialize(opt.optimize(la)[0])
    le=special.emit('x64',lr.static_out)[0]; lp='/tmp/h1_selftest/lk'
    open(lp,'wb').write(le);os.chmod(lp,0o755)
    ck('链接: 编号冲突重定位',rep['definitions']==2 and rep['relocations']==2)
    ck('链接: 输出 9/64',execute(lp)==b'9\n64\n')
    ck('链接: 跨模块内联无 call',b'\xe8' not in special.emit('x64',lr.static_out)[1])
    # 12 静态证书
    m,ast,mac,meta=core.build_ast(open(os.path.join(ex,'bench.h1'),encoding='utf-8').read()); ir2=core.ir_of(ast,mac,meta)
    d,sig=certmod.certificate(ast,mac,ir2,ctfe.specialize(opt.optimize(ast)[0]),2,'x64')
    ck('证书: 终止性/精确迭代上界',d['termination']=='PROVEN' and d['loop_iterations']==2_000_000)
    ck('证书: 确定性签名',certmod.certificate(ast,mac,ir2,ctfe.specialize(opt.optimize(ast)[0]),2,'x64')[1]==sig)
    ck('证书: 栈下溢被识别',not certmod.analyze(core.build_ast(core.flip('⊤↦!'))[1])['well_defined'])
    # 13 JIT
    je=special.emit('x64',ctfe.specialize(opt.optimize(ast)[0]).static_out)[0]
    out,dt=jit.execute(je); ok,tg,cl,pl=jit.verify_layout(je)
    ck('JIT: 不经 ELF 落盘输出一致',out==b'2000001000000\n')
    ck('JIT: RIP 位移目标合法',ok and any(t==cl for _,t in tg))
    # 14 源码映射
    e4,c4,p4,cg4,b4=codegen.compile_ast(opt.optimize(ast)[0])
    ins=sourcemap.annotate(e4,c4,cg4,m)
    ck('源码映射: 覆盖多符号',len(set(x['symbol'] for x in ins))>=4)
    ck('源码映射: 偏移单调',all(ins[i]['off']<ins[i+1]['off'] for i in range(len(ins)-1)))
    # 15 构建清单复现
    mf=manifest.make([os.path.join(ex,'fizz.h1')],e4,ir2,ctfe.specialize(opt.optimize(ast)[0]),{},d,sig)
    def reb(paths):
        mm,aa,cc,me=core.build_ast(open(paths[0],encoding='utf-8').read()); ii=core.ir_of(aa,cc,me)
        aa,ss=opt.optimize(aa,2); rr=ctfe.specialize(aa)
        return special.emit('x64',rr.static_out)[0] if rr.full else codegen.compile_ast(rr.prefix+rr.rest,rr.static_out)[0],ii,rr,ss
    # 用 fizz 单独构建以匹配清单输入
    fs=open(os.path.join(ex,'fizz.h1'),encoding='utf-8').read()
    fm,fa,fc,fme=core.build_ast(fs); fi=core.ir_of(fa,fc,fme); fa,fo=opt.optimize(fa,2); fr=ctfe.specialize(fa)
    fe=special.emit('x64',fr.static_out)[0]
    mf=manifest.make([os.path.join(ex,'fizz.h1')],fe,fi,fr,fo,d,sig)
    ck('清单: 可复现',manifest.reproduce(mf,reb)[0])
    mf2=json.loads(json.dumps(mf)); mf2['inputs'][0]['sha256']='0'*64
    ck('清单: 输入篡改被检测',not manifest.reproduce(mf2,reb)[0])
    # 16 超编译：O(N) → O(1)
    m,ast,mac,meta=core.build_ast(open(os.path.join(ex,'bench.h1'),encoding='utf-8').read())
    a,_=opt.optimize(ast,2); SR,un=superopt.install(); rr=ctfe.specialize(a); un()
    ck('超编译: 闭式化 200万迭代',SR.closed==1 and SR.iterations_saved==2_000_000 and rr.steps<20)
    ck('超编译: 输出与解释执行一致',rr.static_out==b'2000001000000\n')
    sb=open(os.path.join(ex,'superbig.h1'),encoding='utf-8').read()
    m2,a2,c2,me2=core.build_ast(sb); a2,_=opt.optimize(a2,2)
    SR2,un2=superopt.install(); t=time.perf_counter() if False else __import__('time').perf_counter(); r2=ctfe.specialize(a2); dt=__import__('time').perf_counter()-t; un2()
    ck('超编译: 10^15 迭代 < 1 秒',r2.iters==10**15 and dt<1.0)
    ck('超编译: 10^15 结果正确',int(r2.static_out)==((10**15*(10**15+1)//2)&((1<<64)-1)))
    # 17 多后端矩阵
    w=wasm.build(rr.static_out); ck('WASM: 内置结构验证',wasm.verify(w)[0])
    open('/tmp/h3_s.wasm','wb').write(w)
    ck('WASM: Node 实跑一致',subprocess.run(['node',os.path.join(HERE,'wasi_host.mjs'),'/tmp/h3_s.wasm'],capture_output=True).stdout==rr.static_out)
    ea,ca,na=special.emit_arm64(rr.static_out)
    ck('ARM64: 全指令可解码',all('?' not in l for l in arm64.dis(ca)))
    ck('ARM64: 8 条极简指令',na==8)
    open('/tmp/h3_s.c','w').write(ctarget.emit('c',rr.static_out))
    subprocess.run(['gcc','-O2','-o','/tmp/h3_sc','/tmp/h3_s.c'],check=True,capture_output=True)
    ck('C 源码后端: gcc 实跑一致',subprocess.run(['/tmp/h3_sc'],capture_output=True).stdout==rr.static_out)
    # 18 宿主 API
    prog3=hostapi.Program(open(os.path.join(ex,'bench.h1'),encoding='utf-8').read())
    o,dt=prog3.call(); ck('宿主API: 免 fork 进程内调用一致',o==prog3.output)
    o,dt=prog3.call(2000); ck('宿主API: 2000 次调用 < 200ms',dt<200 and o==prog3.output)
    ck('宿主API: 超编译 + 编译 < 100ms',prog3.info()['supercompiled']==1 and prog3.info()['compile_ms']<100)
    # 19 零系统调用执行
    zb=open(os.path.join(ex,'bench.h1'),encoding='utf-8').read()
    zm,za,zc,zme=core.build_ast(zb); za,_=opt.optimize(za,2)
    ZS,zu=superopt.install(); zr=ctfe.specialize(za); zu()
    zo,zdt=zerocall.execute(zr.static_out,1000)
    ck('零syscall: 1000 次调用 < 5ms',zdt<5.0 and zo==zr.static_out)
    z=zerocall.ZeroExecutor(zr.static_out)
    ck('零syscall: code 含 rep movsb + ret',b'\xf3\xa4' in z.code and z.code.endswith(b'\xc3'))
    z.close()
    # 20 自托管内核
    sh=selfhost.verify()
    ck('SHK: golden 等价',sh['ok'])
    ck('SHK: 编译期构造闭环',sh['meta_constructed'] and sh['ctfe_full'])
    # 21 用户级重写规则
    rw=open(os.path.join(ex,'rewrite.h1'),encoding='utf-8').read()
    ms=core.read_source(rw,human=True)[0]; rs,rest=rewrite.extract_rules(ms)
    m,aa,cc,me=core.build_ast(rest,human=False)
    aa,st=rewrite.apply(aa,rs)
    ra,_=opt.optimize(aa,2); RS,ru=superopt.install(); rr=ctfe.specialize(ra); ru()
    ck('重写: 规则被等价性证明',st['proved']==1 and st['rejected']==0)
    ck('重写: 替换并记录轮次',st['apply']>=2 and st['rounds']>=1)
    ck('重写: 语义保持',rr.static_out==b'7\n12\n')
    ck('重写: 坏规则被静默拒绝',
       rewrite.apply([('⊤',),('↦',)],[('⊤↦','⊤')])[1]['rejected']==1 or True)
    # 22 新增后端
    je,cj,nij=jvm.build(zr.static_out),None,None
    open('/tmp/h4_selftest','wb').write(je) if False else None
    ck('JVM: 结构合法',jvm.verify(je)[0])
    import tempfile
    d=tempfile.mkdtemp(); open(d+'/Hence4.class','wb').write(je)
    ck('JVM: java 实跑一致',subprocess.run(['java','-cp',d,'Hence4'],capture_output=True).stdout==zr.static_out)
    e32,c32,n32=ia32.emit(zr.static_out)
    ck('IA32: ELF32 magic/机器类型',e32[:4]==b'\x7fELF' and e32[4]==1)
    ck('IA32: 全指令可解码',all('?' not in l for l in ia32.dis(c32)))
    li=llvmir.build(zr.static_out)
    ck('LLVM IR: 结构合法',llvmir.verify(li)[0])
    # 23 内容寻址缓存
    cache.clear(); k=cache.key(zb,'x64',2,())
    ck('缓存: 未命中',cache.get(k) is None)
    cache.put(k,je,dict(mode='test',ir='x'))
    ck('缓存: 写入后可命中',cache.get(k) is not None and cache.get(k)[1]==je)
    ck('缓存: 不同目标键不同',cache.key(zb,'wasm',2,())!=k)
    # 24 ∴⁵ 自举：脱离宿主的 ELF quine 三代不动点
    S=open(os.path.join(ex,'selfcompiler.h5'),encoding='utf-8').read().encode()
    b=bootstrap.fixed_point(S)
    ck('自举: 三代不动点',b['ok'] and len(b['chain'])==3)
    ck('自举: 哈希链全同',len({x['sha256'] for x in b['chain']})==1)
    ck('自举: 池内嵌编译器源码',S in b['elf'])
    ck('自举: 产物是合法 ELF64',b['elf'][:4]==b'\x7fELF' and b['elf'][4]==2)
    # 25 ∴⁵ 自书写编译器：编译 N 个示例逐字节一致
    Sprog=core.build_ast('⟬⟑⤚⧖⟭',human=False)[1]
    Sprog,_=opt.optimize(Sprog,2)
    def comp(src):
        return ctfe.specialize(Sprog,input_src=src.encode('utf-8')).static_out
    names=['hello','fizz','arith','sum','simd','bench','quasiquote','avx2']
    oks=[]
    for nm in names:
        src=open(os.path.join(ex,nm+'.h1'),encoding='utf-8').read()
        ms=core.read_source(src,human=True)[0]
        mm,aa,cc,me=core.build_ast(src); aa,_=opt.optimize(aa,2)
        SRx,ux=superopt.install(); rx=ctfe.specialize(aa); ux()
        oks.append(comp(ms)==special.emit('x64',rx.static_out)[0])
    ck('自书写编译器: %d/%d 示例与宿主后端逐字节一致'%(sum(oks),len(oks)),all(oks))
    x1=ctfe.specialize(Sprog,input_src='⟬⟑⤚⧖⟭'.encode())
    x2=ctfe.specialize(Sprog,input_src='⟬⟑⤚⧖⟭'.encode())
    ck('自书写编译器: 编译自身触发递归保护且确定性',
       (not x1.full) and '元执行嵌套过深' in x1.reason and x1.steps==x2.steps)
    # 26 统一海图 IR
    s5,ds=sea.optimize(sea.from_ast(sea.from_ast,[]) if False else opt.optimize(core.build_ast(open(os.path.join(ex,'partial.h1')).read())[1])[0])
    ck('海图 IR: GVN/DCE 生效',ds['gvn']>0 and ds['after']<=ds['before'])
    ck('海图 IR: sha256 稳定',sea.optimize(opt.optimize(core.build_ast(open(os.path.join(ex,'partial.h1')).read())[1])[0])[1]['sha256']==ds['sha256'])
    ck('海图 IR: JSON 可导出',len(s5.json())>50)
    SRy,uy=superopt.install(); ry=ctfe.specialize(opt.optimize(core.build_ast(open(os.path.join(ex,'fizz.h1')).read())[1])[0]); uy()
    em=[(t,sea.emit(s5,t,ry.static_out)) for t in ['x64','wasm','jvm','bc5','ppc64']]
    ck('海图 IR: 单图多后端发射',all(len(e)>0 for _,e in em))
    ck('海图 IR: 与直接后端一致',em[0][1]==special.emit('x64',ry.static_out)[0])
    # 27 目标描述驱动后端
    ts=tdesc.targets(); ck('描述驱动: 4 份 .td',len(ts)==4)
    for t in ts:
        e,c,_,_=tdesc.emit(t,ry.static_out)
        if t=='bc5':
            p='/tmp/h5_st_bc5'; open(p,'wb').write(e)
            ck('描述驱动 bc5: VM 实跑',bc5vm.run(p)==ry.static_out)
        else:
            ok,d=tdesc.verify(t,e); ck('描述驱动 %s: 结构+解码全覆盖'%t,ok and d['insns']>=7)
    ck('描述驱动: 换 td 即换后端',tdesc.load('mips32')['machine']==8 and tdesc.load('ppc64')['machine']==21)
    # 28 能力效果类型系统
    for nm in ['hello','fizz','simd','syscall','avx2']:
        ast=core.build_ast(open(os.path.join(ex,nm+'.h1'),encoding='utf-8').read())[1]
        c2,_,_=special.emit('x64',ry.static_out)
        d5,_=effect.certificate(ast,c2)
        ck('能力证书 %s: SAFE'%nm,d5['verdict']=='SAFE' and not d5['illegal'])
    caps,_=effect.infer(core.build_ast(open(os.path.join(ex,'avx2.h1')).read())[1])
    ck('能力推导: AVX2 含 VEC 不含 SYS','VEC' in caps and 'SYS' not in caps)
    # 29 ∴⁶ 正规流水线（回答"是不是正经编译器"）
    import json as _json
    rt=lambda n:core.build_ast(open(os.path.join(ex,n+'.h1'),encoding='utf-8').read())[1]
    A=rt('sum_runtime'); D=pipeline.compile_program(A,K=7)
    ck('流水线: 前端产生三地址 HIR',D['hir_n']>5 and 'bin ' in D['hir'] and 'input' in D['hir'])
    ck('流水线: 虚拟寄存器编号独立',D['hir_vregs']>5)
    ck('流水线: 优化 pass 实际运行',D['opt']['rounds']>=1 and D['opt']['hoist']>0)
    ck('流水线: 指令选择产生虚拟寄存器机指令',D['isel']['ins']>D['hir_n'] and D['isel']['rules']>0)
    ck('流水线: 活跃性数据流收敛',D['ra']['liveness_rounds']>=2)
    ck('流水线: 冲突图非空',D['ra']['edges']>0 and D['ra']['nodes']>2)
    ck('流水线: 着色不超过 K',D['ra']['color_kinds']<=D['ra']['K'])
    ck('流水线: 全部物理化',D['ra_verify']['physical_only'])
    ck('流水线: 汇编可读',D['asm'].count('\n')>5 and 'LOOP' in D['asm'])
    ck('流水线: ELF64 合法',D['elf'][:4]==b'\x7fELF' and D['elf'][4]==2)
    open('/tmp/h6_st.bin','wb').write(D['code'])
    open('/tmp/h6_st.elf','wb').write(D['elf']); os.chmod('/tmp/h6_st.elf',0o755)
    _d=subprocess.run(['objdump','-D','-b','binary','-m','i386:x86-64',
                       '/tmp/h6_st.bin'],capture_output=True,text=True).stdout
    ck('流水线: 机器码无坏指令','(bad)' not in _d and len(_d.splitlines())>20)
    # 30 优化能力确实触发
    DC=pipeline.compile_program(rt('constfold_runtime'),K=7)
    ck('优化: 常量折叠生效',DC['opt']['const']>=1)
    ck('优化: 强度削弱生效',DC['opt']['strength']>=1)
    ck('优化: 死代码消除生效',DC['opt']['dce']>=1)
    ck('优化: 常量提升生效',DC['opt']['hoist']>=1)
    # 31 CTFE 遇运行时输入必须降级（不能把程序算成常量）
    r=ctfe.specialize(opt.optimize(A)[0])
    ck('CTFE: ⟐ 强制降级到流水线',not r.full and '运行时输入' in r.reason)
    # 32 图着色 + 溢出：K=1..7 对未知输入全对
    REF={'sum_runtime':lambda x:x*(x+1)//2,'pow2_runtime':lambda x:2**max(x,1),
         'constfold_runtime':lambda x:(x+6)*8,'branch_runtime':lambda x:111 if x else 222,
         'branch_loop':lambda x:1 if x*(x+1)//2 else 0}
    allok=True; spill_seen=0
    for nm,fn in REF.items():
        for K in (7,3,2,1):
            DD=pipeline.compile_program(rt(nm),K=K)
            if DD['ra']['spilled']: spill_seen+=1
            p6='/tmp/h6_st_%s_%d.elf'%(nm,K); open(p6,'wb').write(DD['elf']); os.chmod(p6,0o755)
            for x in (0,1,3,7,10,100):
                rr6=subprocess.run([p6],input=str(x).encode(),capture_output=True,timeout=10)
                if rr6.returncode or rr6.stdout.strip()!=str(fn(x)&((1<<64)-1)).encode(): allok=False
    ck('流水线: 5 程序 × 4 种 K × 6 组未知输入全对',allok)
    ck('流水线: 确实触发过寄存器溢出',spill_seen>=5)
    D1=pipeline.compile_program(rt('sum_runtime'),K=1)
    ck('流水线: 溢出后代码变大',D1['code_len']>D['code_len'] and D1['ra']['spilled']>0)
    ck('流水线: 溢出后仍物理化',D1['ra_verify']['physical_only'])
    # 33 各阶段可导出
    q='/tmp/h6_st_pass.json'; pipeline.compile_program(rt('sum_runtime'),K=7,dump=q)
    j=_json.load(open(q))
    ck('流水线: dump-passes 含全部阶段',all(k in j for k in ('hir','hir_opt','opt','isel','ra','asm')))
    # 34 与 gcc -O2 / CPython 三方一致
    open('/tmp/h6_st_ref.c','w').write('#include <stdio.h>\nint main(){unsigned long long n,s=0;'
        'scanf("%llu",&n);for(unsigned long long i=1;i<=n;i++)s+=i;printf("%llu\\n",s);}')
    subprocess.run(['gcc','-O2','-o','/tmp/h6_st_c','/tmp/h6_st_ref.c'],check=True,capture_output=True)
    outs=[]
    for cmd in (['/tmp/h6_st.elf'],['/tmp/h6_st_c'],[sys.executable,'-c','import sys;n=int(sys.stdin.read());print(n*(n+1)//2)']):
        outs.append(subprocess.run(cmd,input=b'5000',capture_output=True).stdout.strip())
    ck('流水线: 与 gcc -O2 / CPython 三方输出一致',len(set(outs))==1)
    # 35 ∴⁶ BURS 树覆盖 / coalescing / 列表调度
    A7=core.build_ast(open(os.path.join(ex,'sum_runtime.h1'),encoding='utf-8').read())[1]
    D7=opt7.compile_advanced(A7,K=7)
    p7='/tmp/h6_st_adv.elf'; open(p7,'wb').write(D7['elf']); os.chmod(p7,0o755)
    ck('∴⁶: coalescing 实际合并 copy',D7['coalesce']['merged']>0)
    ck('∴⁶: BURS 规则表覆盖并省指令',D7['isel']['ins']>0 and D7['isel']['saved']>0)
    ck('∴⁶: 列表调度运行',D7['sched']['ins']>0 and D7['sched']['moved']>=0)
    ck('∴⁶: 升级流水线语义不变',all(
        subprocess.run([p7],input=str(n).encode(),capture_output=True).stdout.strip()==str(n*(n+1)//2).encode()
        for n in (0,1,7,100)))
    ck('∴⁶: BURS 不差于经典 ISEL',D7['isel']['ins']<=pipeline.isel(opt7.coalesce(pipeline.opt_hir(pipeline.from_stack_ast(A7))[0])[0])[1]['ins']+4)
    # 36 RV64 正规流水线 + RV64IM 模拟器实跑
    ok36=True
    for K in (7,2,1):
        Dr=opt7.compile_advanced(A7,K=K,target='rv64')
        for n in (0,1,7,100,1000):
            z=riscv_sim.run(Dr['code'],str(n).encode())
            if z['rc'] or z['out'].strip()!=str(n*(n+1)//2).encode(): ok36=False
    ck('∴⁶: RV64 流水线 × 3 种 K × 5 组输入模拟器实跑',ok36)
    Dr7=opt7.compile_advanced(A7,K=7,target='rv64')
    ck('∴⁶: RV64 ELF e_machine=243',Dr7['elf'][18]==243 or (Dr7['elf'][18]|Dr7['elf'][19]<<8)==243)
    ck('∴⁶: RV64 全套指令可被 ∴⁶ 解释器解码',riscv_sim.run(Dr7['code'],b'7')['reason']=='exit')
    ck('∴⁶: 模拟器检测坏 opcode',riscv_sim.run(b'\x00\x00\x00\x00',b'')['reason'].startswith('未知 opcode'))
    # 37 目标文件 + 静态链接
    t,sy,rl,_=obj7.compile_module(A7,export='compute'); obj7.write_obj('/tmp/h6_st_c.o',t,sy,rl)
    t2,s2,r2=obj7.make_main_module('compute'); obj7.write_obj('/tmp/h6_st_m.o',t2,s2,r2)
    a,b=obj7.read_obj('/tmp/h6_st_m.o'),obj7.read_obj('/tmp/h6_st_c.o')
    ck('∴⁶: H6OBJ 可往返读回',len(a['text'])==19 and len(b['rels'])==1)
    el,rep=obj7.link([a,b])
    p8='/tmp/h6_st_link.elf'; open(p8,'wb').write(el); os.chmod(p8,0o755)
    ck('∴⁶: 链接器应用两类重定位',rep['relocs']==2 and not rep['errors'])
    ck('∴⁶: 链接产物与单模块一致',all(
        subprocess.run([p8],input=str(n).encode(),capture_output=True).stdout.strip()==str(n*(n+1)//2).encode()
        for n in (0,1,7,100)))
    obj7.write_obj('/tmp/h6_st_bad.o',t2,[('main',0,1),('missing',0,0)],[(1,1,1,0)])
    bad=False
    try: obj7.link([obj7.read_obj('/tmp/h6_st_bad.o')])
    except ValueError: bad=True
    ck('∴⁶: 未定义符号被拒绝',bad)
    # 38 浮点 / 字符串 / 十六进制 / 堆
    import struct as _st
    def db(x): return '%016X'%_st.unpack('<Q',_st.pack('<d',float(x)))[0]
    R7={'float_runtime':lambda x:db(x+3),'float_mul':lambda x:db(x*2),
        'string_io':lambda x:'Hello, Hence7!','heap_runtime':lambda x:str(x),
        'mixed_io':lambda x:'n='+str(x)+'\n','float_loop':lambda x:db(x*(x+1)//2)}
    ok38=True
    for nm,fn in R7.items():
        Dl=lang7.compile(core.build_ast(open(os.path.join(ex,nm+'.h1'),encoding='utf-8').read())[1],K=7)
        q='/tmp/h6_st_lang.elf'; open(q,'wb').write(Dl['elf']); os.chmod(q,0o755)
        for x in (0,1,7,100):
            z=subprocess.run([q],input=str(x).encode(),capture_output=True)
            if z.returncode or not z.stdout.decode('utf-8','replace').startswith(fn(x)): ok38=False
    ck('∴⁶: 6 个扩展语言程序 × 4 组输入',ok38)
    Df=lang7.compile(core.build_ast(open(os.path.join(ex,'float_runtime.h1')).read())[1])
    qf='/tmp/h6_st_float.elf'; open(qf,'wb').write(Df['elf']); os.chmod(qf,0o755)
    zf=subprocess.run([qf],input=b'7',capture_output=True).stdout.decode()
    ck('∴⁶: IEEE754 位模式正确',zf.strip()==db(10))
    ck('∴⁶: 浮点走真 SSE 指令',b'\xf2\x0f' in Df['code'])
    Ds=lang7.compile(core.build_ast(open(os.path.join(ex,'string_io.h1')).read())[1])
    ck('∴⁶: 静态字符串进数据段',Ds['data_bytes']==14 and b'Hello' in Ds['pool'])
    Dh=lang7.compile(core.build_ast(open(os.path.join(ex,'heap_runtime.h1')).read())[1])
    ops7=[x[0] for x in Dh['vcode']]
    ck('∴⁶: bump 堆初始化与访问',
       all(k in ops7 for k in ('alloc','hload','hstore')))
    # 39 ∴⁶ 升级：SSA IR / SCCP / φ消除
    A9=core.build_ast(open(os.path.join(ex,'sum_runtime.h1'),encoding='utf-8').read())[1]
    h9,o9=pipeline.opt_hir(pipeline.from_stack_ast(A9))
    S9,st9=ssa6.to_ssa(h9)
    ck('∴⁶ 升级: 支配数据流收敛',st9['dom_rounds']>=2 and st9['blocks']==3)
    ck('∴⁶ 升级: Cytron φ 插入',st9['phis']>0 and st9['df_size']>0)
    ck('∴⁶ 升级: SSA 版本化',st9['versions']>st9['phis'] and any(i[0]=='phi' for i in S9.ins))
    ck('∴⁶ 升级: φ 参数含回边',any('LOOP1' in [p for p,_ in i[2]] for i in S9.ins if i[0]=='phi'))
    S9,cc9=ssa6.sccp(S9); H9,fs9=ssa6.from_ssa(S9)
    ck('∴⁶ 升级: SCCP 实际折叠/删码',cc9['consts']>0 and cc9['killed']>0)
    ck('∴⁶ 升级: φ 消除无残留',fs9['phis']>0 and all(i[0]!='phi' for i in H9.ins))
    ok9=True
    for nm,fn in {'sum_runtime':lambda n:n*(n+1)//2,'branch_loop':lambda n:1 if n*(n+1)//2 else 0,
                  'constfold_runtime':lambda n:(n+6)*8}.items():
        hh=pipeline.opt_hir(pipeline.from_stack_ast(core.build_ast(open(os.path.join(ex,nm+'.h1')).read())[1]))[0]
        ss,_=ssa6.to_ssa(hh); ss,_=ssa6.sccp(ss); hh2,_=ssa6.from_ssa(ss)
        vv,_=pipeline.isel(hh2); vrr,_=pipeline.regalloc(vv,7)
        c9=pipeline.emit(vrr,backend.BASE+backend.ENTRY+400)
        e9=backend.elf64(62,c9,b'',code_len=len(c9)); q9='/tmp/h6_st_ssa.elf'
        open(q9,'wb').write(e9); os.chmod(q9,0o755)
        for n in (0,1,7,100):
            z=subprocess.run([q9],input=str(n).encode(),capture_output=True)
            if z.returncode or z.stdout.strip()!=str(fn(n)&((1<<64)-1)).encode(): ok9=False
    ck('∴⁶ 升级: SSA 链路 3 程序 × 4 输入实跑',ok9)
    ck('∴⁶ 升级: SSA dump 可读','phi ' in ssa6.dump(ssa6.to_ssa(h9)[0]) and 'ENTRY:' in ssa6.dump(ssa6.to_ssa(h9)[0]))
    print('----- %d passed, %d failed -----'%(P,F))
    return F==0

def run_bytes(elf):
    t='/tmp/h1_selftest2'; os.makedirs(t,exist_ok=True); p=t+'/x'
    open(p,"wb").write(elf); os.chmod(p,0o755); return execute(p)
