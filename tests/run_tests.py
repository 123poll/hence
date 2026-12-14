#!/usr/bin/env python3
"""∴³ 回归测试：示例一致性、结构、确定性、双布局、双后端、CLI 冒烟。"""
import sys,os,subprocess,hashlib,json
HERE=os.path.dirname(os.path.abspath(__file__));ROOT=os.path.dirname(HERE)
sys.path.insert(0,ROOT);sys.path.insert(0,HERE)
import core,opt,ctfe,special,codegen,backend,rv64,arm64,link,verify as certmod,jit,sourcemap,manifest,wasm,ctarget,hostapi,superopt,rewrite,selfhost,zerocall,ia32,jvm,llvmir,cache,bootstrap,sea,tdesc,bc5vm,effect,pipeline,opt7,rv64pipe,riscv_sim,obj7,lang7,ssa6
EX=os.path.join(ROOT,'examples'); P=0;F=0
EXT7={'float_runtime','float_mul','string_io','heap_runtime','mixed_io','float_loop'}

def ck(n,c,x=''):
    global P,F
    if c: P+=1
    else: F+=1; print('   FAIL',n,x)

def sh(cmd): return subprocess.run(cmd,capture_output=True,text=True,cwd=ROOT)
def execute(elf):
    p='/tmp/h1_test.elf';open(p,'wb').write(elf);os.chmod(p,0o755)
    return subprocess.run([p],capture_output=True,timeout=20)

def main():
    names=sorted(x[:-3] for x in os.listdir(EX) if x.endswith('.h1'))
    print('示例:',len(names))
    for n in names:
        if n=='link_main': continue   # 由链接器单独测试
        if n in EXT7:
            import struct as _st
            def db(x): return '%016X'%_st.unpack('<Q',_st.pack('<d',float(x)))[0]
            R7={'float_runtime':lambda x:db(x+3),'float_mul':lambda x:db(x*2),
                'string_io':lambda x:'Hello, Hence7!','heap_runtime':lambda x:str(x),
                'mixed_io':lambda x:'n='+str(x)+'\n','float_loop':lambda x:db(x*(x+1)//2)}[n]
            ast7=core.build_ast(open(os.path.join(EX,n+'.h1'),encoding='utf-8').read())[1]
            for K in (7,2):
                D=lang7.compile(ast7,K=K)
                q='/tmp/h6_rt_%s_%d.elf'%(n,K); open(q,'wb').write(D['elf']); os.chmod(q,0o755)
                oks=[]
                for x in (0,1,7,100):
                    z=subprocess.run([q],input=str(x).encode(),capture_output=True,timeout=10)
                    oks.append(z.returncode==0 and z.stdout.decode('utf-8','replace').startswith(R7(x)))
                ck('%s: K=%d 浮点/字符串/堆/富I/O 全对'%(n,K),all(oks))
                ck('%s: K=%d 物理化'%(n,K),D['ra_verify']['physical_only'])
            ck('%s: 扩展指令真实发射'%n,lang7.compile(ast7,K=7)['isel']['ext']>0)
            continue
        if n.endswith('_runtime') or n=='branch_loop':
            # ∴⁶ 正规流水线：对未知输入做真实计算
            src=open(os.path.join(EX,n+'.h1'),encoding='utf-8').read()
            mm,aa,cc,me=core.build_ast(src)
            REF={'sum_runtime':lambda x:x*(x+1)//2,'pow2_runtime':lambda x:2**max(x,1),
                 'constfold_runtime':lambda x:(x+6)*8,'branch_runtime':lambda x:111 if x else 222,
                 'branch_loop':lambda x:1 if x*(x+1)//2 else 0}
            fn=REF[n]
            for K in (7,4,2,1):
                D=pipeline.compile_program(aa,K=K)
                p2='/tmp/h6_rt_%s_%d.elf'%(n,K); open(p2,'wb').write(D['elf']); os.chmod(p2,0o755)
                oks=[]
                for x in (0,1,3,7,10,100):
                    r=subprocess.run([p2],input=str(x).encode(),capture_output=True,timeout=10)
                    oks.append(r.returncode==0 and r.stdout.strip()==str(fn(x)&((1<<64)-1)).encode())
                ck('%s: K=%d 未知输入全对'%(n,K),all(oks))
                ck('%s: K=%d 物理化完成'%(n,K),D['ra_verify']['physical_only'])
            D7=pipeline.compile_program(aa,K=7); D1=pipeline.compile_program(aa,K=1)
            ck('%s: 溢出使代码变大但语义不变'%n,D1['code_len']>D7['code_len'])
            ck('%s: 冲突图非空'%n,D7['ra']['edges']>0 and D7['ra']['liveness_rounds']>=1)
            continue
        if n in ('rewrite','selfhost'):
            rs=open(os.path.join(EX,n+'.h1'),encoding='utf-8').read()
            ms=core.read_source(rs,human=True)[0]
            rule_srcs,rest=rewrite.extract_rules(ms)
            mm,aa,cc,me=core.build_ast(rest,human=False)
            if rule_srcs: aa,rw=rewrite.apply(aa,rule_srcs)
            aa,_=opt.optimize(aa,2)
            SRu,unu=superopt.install(); rr=ctfe.specialize(aa); unu()
            ee=special.emit('x64',rr.static_out)[0]
            ck(n+': 编译期完整特化',rr.full)
            ck(n+': 输出可实跑',execute(ee).returncode==0 and len(execute(ee).stdout)>0)
            if n=='rewrite': ck('rewrite: 规则被证明并应用',rw['proved']==1 and rw['apply']>=1)
            if n=='selfhost': ck('selfhost: golden 等价',rr.static_out==selfhost.describe().encode())
            continue
        if n=='superbig':
            # 运行时后端需 10^15 次迭代，物理上不可实跑；只验证闭式产物
            sb=open(os.path.join(EX,'superbig.h1'),encoding='utf-8').read()
            m3,a3,c3,me3=core.build_ast(sb); a3,_=opt.optimize(a3,2)
            SR3,un3=superopt.install(); t=__import__('time').perf_counter(); rr3=ctfe.specialize(a3); dtc=__import__('time').perf_counter()-t; un3()
            ee3=special.emit('x64',rr3.static_out)[0]
            ck('superbig: 闭式编译 < 1s',rr3.iters==10**15 and dtc<1.0)
            ck('superbig: 64位结果正确',execute(ee3).stdout.strip()==str((10**15*(10**15+1)//2)&((1<<64)-1)).encode())
            ck('superbig: ELF 极小',len(ee3)<250)
            continue
        src=open(os.path.join(EX,n+'.h1'),encoding='utf-8').read(); g=(n=='grid')
        lib=open(os.path.join(ROOT,'lib','std.h1'),encoding='utf-8').read().strip() if n=='std' else ''
        m,ast,mac,meta=core.build_ast(src,g,lib)
        a,so=opt.optimize(ast,2); r=ctfe.specialize(a)
        e0=codegen.compile_ast(core.parse(core.expand(core.collect(core.tokens(m,human=False),{}),{})) if False else ast)[0]
        e1=special.emit('x64',r.static_out)[0] if r.full else codegen.compile_ast(r.prefix+r.rest,r.static_out)[0]
        ck(n+': 输出一致',execute(e0).stdout==execute(e1).stdout)
        ck(n+': 退出码 0',execute(e1).returncode==0)
        ck(n+': 单 LOAD','LOAD' in sh(['readelf','-l','/tmp/h1_test.elf']).stdout)
        ck(n+': 确定性',hashlib.sha256(e1).digest()==hashlib.sha256((special.emit('x64',r.static_out)[0] if r.full else codegen.compile_ast(r.prefix+r.rest,r.static_out)[0])).digest())
        if r.full:
            er,cr,ni=special.emit('rv64',r.static_out)
            ck(n+': rv64 可解码',all('?' not in l for l in rv64.dis(cr)))
    # 链接器（编号冲突 + 按序号导入）
    m,rep=link.relink([os.path.join(EX,'link_main.h1'),os.path.join(ROOT,'lib','mod_square.h1'),os.path.join(ROOT,'lib','mod_cube.h1')])
    ast,mac=link.build_ast(m)
    r=ctfe.specialize(opt.optimize(ast)[0])
    el=special.emit('x64',r.static_out)[0] if r.full else codegen.compile_ast(r.prefix+r.rest,r.static_out)[0]
    ck('link: 冲突编号重定位',rep['definitions']==2 and rep['relocations']==2)
    ck('link: 输出 9/64',execute(el).stdout==b'9\n64\n',repr(execute(el).stdout))
    # 静态证书
    src=open(os.path.join(EX,'bench.h1'),encoding='utf-8').read()
    m2,a2,c2,me2=core.build_ast(src); d,sig=certmod.certificate(a2,c2,core.ir_of(a2,c2,me2),ctfe.specialize(opt.optimize(a2)[0]))
    ck('cert: 终止性 PROVEN',d['termination']=='PROVEN' and d['loop_iterations']==2_000_000)
    ck('cert: 坏程序被识别',not certmod.analyze(core.build_ast(core.flip('⊤↦!'))[1])['well_defined'])
    # JIT 与布局
    el2=special.emit('x64',ctfe.specialize(opt.optimize(a2)[0]).static_out)[0]
    out,dt=jit.execute(el2); ok,tg,cl,pl=jit.verify_layout(el2)
    ck('jit: 输出与 ELF 一致',out==b'2000001000000\n')
    ck('jit: RIP 目标合法',ok and len(tg)>=1)
    # 源码映射
    e3,co3,po3,cg3,b3=codegen.compile_ast(opt.optimize(a2)[0])
    ins=sourcemap.annotate(e3,co3,cg3,m2)
    ck('map: 覆盖多个源码符号',len(set(d['symbol'] for d in ins))>=4)
    # 超编译：闭式化 + 超大 N
    src=open(os.path.join(EX,'bench.h1'),encoding='utf-8').read()
    m,ast,mac,meta=core.build_ast(src); a,_=opt.optimize(ast,2)
    SR,un=superopt.install(); r=ctfe.specialize(a); un()
    ck('superopt: bench 闭式化',SR.closed==1 and SR.iterations_saved==2_000_000 and r.steps<20)
    ck('superopt: 输出一致',r.static_out==b'2000001000000\n')
    sb=open(os.path.join(EX,'superbig.h1'),encoding='utf-8').read()
    m2,a2,c2,me2=core.build_ast(sb); a2,_=opt.optimize(a2,2)
    SR2,un2=superopt.install(); t0=time.perf_counter() if False else __import__('time').perf_counter(); r2=ctfe.specialize(a2); dt=__import__('time').perf_counter()-t0; un2()
    ck('superopt: 10^15 迭代 < 1s',SR2.closed==1 and r2.iters==10**15 and dt<1.0)
    ck('superopt: 10^15 结果(64位截断)',int(r2.static_out)==((10**15*(10**15+1)//2)&((1<<64)-1)))
    # WASM 后端
    w=wasm.build(r.static_out); ok,info=wasm.verify(w)
    ck('wasm: 结构合法',ok)
    tmpw='/tmp/h3_t.wasm'; open(tmpw,'wb').write(w)
    wo=subprocess.run(['node',os.path.join(ROOT,'wasi_host.mjs'),tmpw],capture_output=True).stdout
    ck('wasm: Node 实跑一致',wo==r.static_out)
    # ARM64 / RV64 解码
    ea,ca,na=special.emit_arm64(r.static_out)
    open('/tmp/a64chk.elf','wb').write(ea)
    ck('arm64: ELF e_machine',b'AArch64' in subprocess.run(['readelf','-h','/tmp/a64chk.elf'],capture_output=True).stdout)
    ck('arm64: 全指令可解码',all('?' not in l for l in arm64.dis(ca)))
    er,cr,nr=special.emit('rv64',r.static_out)
    ck('rv64: 全指令可解码',all('?' not in l for l in rv64.dis(cr)))
    # 源码后端
    cs=ctarget.emit('c',r.static_out); open('/tmp/h3_t.c','w').write(cs)
    subprocess.run(['gcc','-O2','-o','/tmp/h3_tc','/tmp/h3_t.c'],check=True,capture_output=True)
    ck('ctarget: gcc 实跑一致',subprocess.run(['/tmp/h3_tc'],capture_output=True).stdout==r.static_out)
    ps=ctarget.emit('py',r.static_out); open('/tmp/h3_t.py','w').write(ps)
    ck('pytarget: CPython 实跑一致',subprocess.run([sys.executable,'/tmp/h3_t.py'],capture_output=True).stdout==r.static_out)
    ck('rusttarget: 生成合法源码','fn main()' in ctarget.emit('rs',r.static_out))
    # 宿主 API (免 fork / 免 execve)
    prog4=hostapi.Program(src); o,dt=prog4.call()
    ck('hostapi: 进程内调用一致',o==prog4.output)
    o,dt=prog4.call(1000)
    ck('hostapi: 1000 次调用 < 100ms',dt<100 and o==prog4.output)
    ck('hostapi: 超编译生效',prog4.info()['supercompiled']==1)
    # CLI
    ck('CLI build',sh(['python3','h3.py','build','examples/hello.h1','--run']).returncode==0)
    ck('CLI stats/dis',sh(['python3','h3.py','build','examples/sum.h1','--stats','--dis','--no-ctfe']).returncode==0)
    ck('CLI rv64',sh(['python3','h3.py','build','examples/fizz.h1','--target','rv64','--dis']).returncode==0)
    ck('CLI grid',sh(['python3','h3.py','build','examples/grid.h1','--grid','--run']).returncode==0)
    ck('CLI std',sh(['python3','h3.py','build','examples/std.h1','--with-std','--run']).returncode==0)
    ck('CLI with-std =5', '组合子      : 5' in sh(['python3','h3.py','build','examples/std.h1','--with-std','--stats']).stdout)
    sh(['python3','h3.py','build','examples/fizz.h1','-O0','-o','/tmp/h1_o0.elf'])
    sh(['python3','h3.py','build','examples/fizz.h1','-O2','-o','/tmp/h1_o2.elf'])
    ck('CLI O0=O2',subprocess.run(['/tmp/h1_o0.elf'],capture_output=True).stdout==subprocess.run(['/tmp/h1_o2.elf'],capture_output=True).stdout)
    ck('CLI tile',sh(['python3','h3.py','tile','『olleh』!','-W','5']).returncode==0)
    ck('CLI show',sh(['python3','h3.py','show','examples/hello.h1']).returncode==0)
    ck('CLI verify',sh(['python3','h3.py','verify','examples/hello.h1.elf']).returncode==0)
    ck('CLI dis',sh(['python3','h3.py','dis','examples/hello.h1.elf']).returncode==0)
    ck('CLI certify',sh(['python3','h3.py','certify','examples/fizz.h1']).returncode==0)
    ck('CLI map',sh(['python3','h3.py','map','examples/sum.h1','--no-ctfe']).returncode==0)
    ck('CLI jit',sh(['python3','h3.py','jit','examples/hello.h1']).returncode==0)
    ck('CLI link',sh(['python3','h3.py','link','examples/link_main.h1','lib/mod_square.h1','lib/mod_cube.h1','--run']).returncode==0)
    ck('CLI manifest+reproduce',
       sh(['python3','h3.py','build','examples/fizz.h1','--manifest','/tmp/h1_mf.json']).returncode==0 and
       sh(['python3','h3.py','reproduce','/tmp/h1_mf.json']).returncode==0 and
       'PASS' in sh(['python3','h3.py','reproduce','/tmp/h1_mf.json']).stdout)
    ck('CLI targets',sh(['python3','h3.py','targets']).returncode==0)
    ck('CLI hostapi',sh(['python3','h3.py','hostapi','examples/bench.h1']).returncode==0)
    ck('CLI wasm',sh(['python3','h3.py','build','examples/hello.h1','--target','wasm','--run']).returncode==0)
    ck('CLI c',sh(['python3','h3.py','build','examples/hello.h1','--target','c','--run']).returncode==0)
    ck('CLI arm64',sh(['python3','h3.py','build','examples/hello.h1','--target','arm64','--dis']).returncode==0)
    ck('CLI all',sh(['python3','h3.py','build','examples/fizz.h1','--target','all','-o','/tmp/h3_all.elf']).returncode==0 and len([x for x in os.listdir('/tmp') if x.startswith('h3_all_')])>=7)
    ck('CLI selfhost',sh(['python3','h4.py','selfhost']).returncode==0 and
       'True' in sh(['python3','h4.py','selfhost']).stdout)
    ck('CLI zerocall',sh(['python3','h4.py','zerocall','examples/hello.h1','--bench']).returncode==0)
    ck('CLI cache',sh(['python3','h4.py','cache','clear']).returncode==0)
    ck('CLI jvm',sh(['python3','h4.py','build','examples/hello.h1','--target','jvm','--run']).returncode==0)
    ck('CLI llvm',sh(['python3','h4.py','build','examples/hello.h1','--target','llvm']).returncode==0)
    ck('CLI ia32',sh(['python3','h4.py','build','examples/hello.h1','--target','ia32']).returncode==0)
    ck('CLI rewrite',sh(['python3','h4.py','build','examples/rewrite.h1','--run','--stats']).returncode==0 and
       '证明通过 1' in sh(['python3','h4.py','build','examples/rewrite.h1','--stats']).stdout)
    ck('CLI selfhost.h1',sh(['python3','h4.py','build','examples/selfhost.h1','--run']).returncode==0)
    ck('CLI --cache 二次命中',
       sh(['python3','h4.py','build','examples/fizz.h1','--cache']).returncode==0 and
       '缓存命中' in sh(['python3','h4.py','build','examples/fizz.h1','--cache']).stdout)
    ck('CLI --zerocall',sh(['python3','h4.py','build','examples/hello.h1','--zerocall']).returncode==0)
    ck('CLI build --pipeline',sh(['python3','h6.py','build','examples/sum_runtime.h1','--pipeline','--stats','-S','-o','/tmp/h6_cli.elf']).returncode==0 and
       '寄存器分配' in sh(['python3','h6.py','build','examples/sum_runtime.h1','--pipeline','--stats','-o','/tmp/h6_cli.elf']).stdout)
    ck('CLI --runtime-check',sh(['python3','h6.py','build','examples/branch_loop.h1','--runtime-check','-o','/tmp/h6_rc.elf']).returncode==0 and
       '判定: PASS' in sh(['python3','h6.py','build','examples/branch_loop.h1','--runtime-check','-o','/tmp/h6_rc.elf']).stdout)
    ck('CLI --reg-count 1',sh(['python3','h6.py','build','examples/sum_runtime.h1','--reg-count','1','--runtime-check','-o','/tmp/h6_k1.elf']).returncode==0)
    ck('CLI --dump-passes',sh(['python3','h6.py','build','examples/sum_runtime.h1','--dump-passes','/tmp/h6_pass.json']).returncode==0 and
       os.path.exists('/tmp/h6_pass.json'))
    ck('CLI pipeline',sh(['python3','h6.py','pipeline','examples/constfold_runtime.h1']).returncode==0)
    ck('CLI runtimecheck',sh(['python3','h6.py','runtimecheck','examples/pow2_runtime.h1']).returncode==0)
    ck('CLI compare',sh(['python3','h6.py','compare','examples/sum_runtime.h1']).returncode==0 and
       '三方输出一致: True' in sh(['python3','h6.py','compare','examples/sum_runtime.h1']).stdout)
    ck('CLI --input',sh(['python3','h6.py','build','examples/sum_runtime.h1','--run','--input','100']).returncode==0 and
       '5050' in sh(['python3','h6.py','build','examples/sum_runtime.h1','--run','--input','100']).stdout)
    _t,_s,_r=obj7.make_main_module('compute'); obj7.write_obj('/tmp/h6_cli_m.o',_t,_s,_r)
    ck('6b 自托管闭环',sh(['python3','-c',
        "import subprocess;s=open('h6c_stage2.h6','rb').read();"
        "z=subprocess.run(['./h6c_stage2'],input=s,capture_output=True,timeout=120);"
        "print(z.stdout==open('h6c_stage2','rb').read())"]).stdout.strip()=='True')
    ck('6b 全规则编译器与 h6c 一致',sh(['python3','-c',
        "import subprocess;a=subprocess.run(['./h6c'],input=b'11+1+[D!1-D]X',capture_output=True);"
        "z=subprocess.run(['./h6c_stage2'],input=b'11+1+[D!1-D]X',capture_output=True);"
        "print(a.stdout==z.stdout)"]).stdout.strip()=='True')
    ck('∴ 源码书写的编译器本体',os.path.getsize('h6c_stage1.h6')>5000 and
       b'11+!' and sh(['python3','-c',
         "import subprocess;a=subprocess.run(['./h6c'],input=b'11+!',capture_output=True);"
         "z=subprocess.run(['./h6c_stage1'],input=b'11+!',capture_output=True);"
         "print(a.stdout==z.stdout)"]).stdout.strip()=='True')
    ck('h6c 原生编译器差分验证',
       sh(['python3','h6c_verify.py','120']).returncode==0 and
       '输出与参考一致 120' in sh(['python3','h6c_verify.py','120']).stdout)
    ck('h6c 引导重建确定性',
       sh(['python3','h6c_bootstrap.py','/tmp/h6_cli_rebuild']).returncode==0 and
       open('h6c','rb').read()==open('/tmp/h6_cli_rebuild','rb').read())
    ck('h6c 真回跳（结构化循环）',
       sh(['python3','-c',
           "import subprocess;z=subprocess.run(['./h6c'],input=b'11+1+[D!1-D]X',capture_output=True);"
           "open('/tmp/h6_cli_loop.elf','wb').write(z.stdout);import os;os.chmod('/tmp/h6_cli_loop.elf',0o755);"
           "print(subprocess.run(['/tmp/h6_cli_loop.elf'],capture_output=True).stdout.decode())"]).stdout.strip()=='3\n2\n1')
    ck('CLI ssa',sh(['python3','h6.py','ssa','examples/sum_runtime.h1']).returncode==0 and
       'SSA (SCCP 后)' in sh(['python3','h6.py','ssa','examples/sum_runtime.h1']).stdout)
    ck('CLI build --ssa',sh(['python3','h6.py','build','examples/sum_runtime.h1','--ssa','--runtime-check','-o','/tmp/h6_cli_ssa.elf']).returncode==0 and
       '判定: PASS' in sh(['python3','h6.py','build','examples/sum_runtime.h1','--ssa','--runtime-check','-o','/tmp/h6_cli_ssa.elf']).stdout)
    ck('CLI advanced',sh(['python3','h6.py','advanced','examples/sum_runtime.h1']).returncode==0 and
       'BURS 树覆盖' in sh(['python3','h6.py','advanced','examples/sum_runtime.h1']).stdout)
    ck('CLI multibackend',sh(['python3','h6.py','multibackend','examples/sum_runtime.h1']).returncode==0 and
       '全部一致' in sh(['python3','h6.py','multibackend','examples/sum_runtime.h1']).stdout)
    ck('CLI obj/linkobj',
       sh(['python3','h6.py','obj','examples/sum_runtime.h1','--export','compute','-o','/tmp/h6_cli_c.o']).returncode==0 and
       sh(['python3','h6.py','linkobj','/tmp/h6_cli_m.o','/tmp/h6_cli_c.o','-o','/tmp/h6_cli_l.elf','--run','--input','7']).returncode==0)
    ck('CLI lang',sh(['python3','h6.py','lang','examples/float_runtime.h1']).returncode==0 and
       '∴⁶ 扩展语言' in sh(['python3','h6.py','lang','examples/float_runtime.h1']).stdout)
    ck('CLI build --advanced --runtime-check',
       sh(['python3','h6.py','build','examples/sum_runtime.h1','--advanced','--runtime-check','-o','/tmp/h6_cli_a.elf']).returncode==0 and
       '判定: PASS' in sh(['python3','h6.py','build','examples/sum_runtime.h1','--advanced','--runtime-check','-o','/tmp/h6_cli_a.elf']).stdout)
    ck('CLI build 扩展语言自动分流',
       sh(['python3','h6.py','build','examples/heap_runtime.h1','--run','--input','7','-o','/tmp/h6_cli_h.elf']).returncode==0 and
       '7' in sh(['python3','h6.py','build','examples/heap_runtime.h1','--run','--input','7','-o','/tmp/h6_cli_h.elf']).stdout)
    ck('CLI isa',sh(['python3','h6.py','isa','/tmp/h6_mb_rv64_7.elf','--input','7']).returncode==0)
    ck('CLI bootstrap',sh(['python3','h5.py','bootstrap']).returncode==0 and
       '三代不动点: True' in sh(['python3','h5.py','bootstrap']).stdout)
    ck('CLI sea',sh(['python3','h5.py','sea','examples/partial.h1']).returncode==0)
    ck('CLI tdesc',sh(['python3','h5.py','tdesc']).returncode==0)
    ck('CLI capability',sh(['python3','h5.py','capability','examples/fizz.h1']).returncode==0 and
       'SAFE' in sh(['python3','h5.py','capability','examples/fizz.h1']).stdout)
    ck('CLI selfcompile',sh(['python3','h5.py','selfcompile','examples/fizz.h1']).returncode==0 and
       '一致 True' in sh(['python3','h5.py','selfcompile','examples/fizz.h1']).stdout)
    ck('CLI 描述驱动后端',
       sh(['python3','h5.py','build','examples/hello.h1','--target','mips32']).returncode==0 and
       sh(['python3','h5.py','build','examples/hello.h1','--target','ppc64']).returncode==0 and
       sh(['python3','h5.py','build','examples/hello.h1','--target','s390x']).returncode==0 and
       sh(['python3','h5.py','build','examples/hello.h1','--target','bc5','--run']).returncode==0)
    ck('CLI --sea --capability',sh(['python3','h5.py','build','examples/sum.h1','--sea','--capability','--stats']).returncode==0)
    ck('CLI all 产出 14 种',
       sh(['python3','h5.py','build','examples/fizz.h1','--target','all','-o','/tmp/h5_all.elf']).returncode==0 and
       len([x for x in os.listdir('/tmp') if x.startswith('h5_all_')])>=14)
    ck('CLI selftest',sh(['python3','h3.py','selftest']).returncode==0)
    ck('CLI fuzz',sh(['python3','h3.py','fuzz','100']).returncode==0)
    ir='examples/hello.h1.ir'
    sh(['python3','h3.py','build','examples/hello.h1','--emit-ir',ir])
    ck('CLI emit-ir',os.path.exists(ir))
    ck('CLI from-ir',sh(['python3','h3.py','build','examples/hello.h1','--from-ir',ir,'--run']).returncode==0)
    os.remove(ir)
    # 无 INTERP
    ck('无 INTERP','INTERP' not in sh(['readelf','-l','examples/hello.h1.elf']).stdout)
    ck('ldd 非动态','not a dynamic' in sh(['ldd','examples/hello.h1.elf']).stdout+sh(['ldd','examples/hello.h1.elf']).stderr)
    print('----- %d passed, %d failed -----'%(P,F))
    sys.exit(1 if F else 0)
main()
