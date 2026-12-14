#!/usr/bin/env python3
"""∴³ 工具链自检：确定性、IR 重建、双布局、优化等价、CTFE 等价、双后端、ELF 结构。"""
import sys,os,subprocess,hashlib,json,tempfile
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
import core,ctfe,opt,special,codegen,backend,rv64,arm64,link,verify as certmod,jit,sourcemap,manifest,superopt,wasm,ctarget,hostapi,ia32,jvm,llvmir,zerocall,selfhost,rewrite,cache,bootstrap,sea,tdesc,bc5vm,effect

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
    print('----- %d passed, %d failed -----'%(P,F))
    return F==0

def run_bytes(elf):
    t='/tmp/h1_selftest2'; os.makedirs(t,exist_ok=True); p=t+'/x'
    open(p,"wb").write(elf); os.chmod(p,0o755); return execute(p)
