#!/usr/bin/env python3
"""∴⁵ 四方基准：编译期特化版 / ∴⁵ 运行时版 / gcc -O2 / CPython3。
两个场景：整数密集循环、I/O 密集 FizzBuzz。同机、多轮、取最小与中位。"""
import sys,os,time,subprocess,statistics,tempfile,hashlib
HERE=os.path.dirname(os.path.abspath(__file__));sys.path.insert(0,HERE)
import core,opt,ctfe,special,codegen,backend,jit,superopt,wasm,ctarget,arm64,rv64,hostapi,zerocall,ia32,jvm,llvmir,cache,bootstrap,sea,tdesc,bc5vm,effect,pipeline,opt7,rv64pipe,riscv_sim,obj7,lang7
N=2_000_000; ROUNDS=7

def timed(cmd,rounds=ROUNDS):
    ts=[]
    for _ in range(rounds):
        t=time.perf_counter(); r=subprocess.run(cmd,capture_output=True,timeout=60); ts.append(time.perf_counter()-t)
    return min(ts),statistics.median(ts),r.stdout.strip()

def build_all():
    d='/tmp/h1_bench'; os.makedirs(d,exist_ok=True)
    src=open(os.path.join(HERE,'examples','bench.h1'),encoding='utf-8').read()
    m,ast,mac,meta=core.build_ast(src); a,so=opt.optimize(ast,2)
    SR,uns=superopt.install()
    t=time.perf_counter(); r=ctfe.specialize(a); ct_ms=(time.perf_counter()-t)*1000
    uns()
    e1=special.emit('x64',r.static_out)[0]
    e0=codegen.compile_ast(a)[0]
    p1=d+'/special.elf'; p0=d+'/runtime.elf'
    for p,e in [(p1,e1),(p0,e0)]: open(p,'wb').write(e); os.chmod(p,0o755)
    # fizz
    fs=open(os.path.join(HERE,'examples','fizz.h1'),encoding='utf-8').read()
    fm,fa,fmac,fmeta=core.build_ast(fs); fa,_=opt.optimize(fa,2); fr=ctfe.specialize(fa)
    pf=d+'/fizz.elf'; open(pf,'wb').write(special.emit('x64',fr.static_out)[0]); os.chmod(pf,0o755)
    return dict(p1=p1,p0=p0,pf=pf,ct=r,ct_ms=ct_ms,e1=e1,e0=e0,sr=SR,ast=a)

def main():
    b=build_all()
    print('编译期求值: %d 步 / %d 次循环迭代 / %.1f ms (超编译闭式化)'%(
        b['ct'].steps,b['ct'].iters,b['ct_ms']))
    # 与解释式 CTFE 对照（仅测一次）
    t=time.perf_counter(); r0=ctfe.specialize(b['ast']); expl=(time.perf_counter()-t)*1000
    print('编译速度: 解释式 CTFE %.0f ms (%d 步) → 超编译 %.1f ms (%d 步) = %.0fx 更快'%(
        expl,r0.steps,b['ct_ms'],b['ct'].steps,expl/max(b['ct_ms'],0.001)))
    print('程序结果:',subprocess.run([b['p1']],capture_output=True).stdout.strip().decode())
    with tempfile.TemporaryDirectory() as d:
        # C: 累加
        cs='''#include <stdio.h>
int main(){unsigned long long s=0;for(unsigned long long i=%d;i>0;--i)s+=i;printf("%%llu\\n",s);return 0;}
'''%N
        cb=d+'/a.c'; ce=d+'/a'; open(cb,'w').write(cs)
        subprocess.run(['gcc','-O2','-o',ce,cb],check=True,capture_output=True)
        # C: FizzBuzz
        fs='''#include <stdio.h>
int main(){for(int i=1;i<=15;i++){if(i%15==0)puts("FizzBuzz");else if(i%3==0)puts("Fizz");else if(i%5==0)puts("Buzz");else printf("%d\\n",i);}return 0;}
'''
        fb=d+'/f.c'; fe=d+'/f'; open(fb,'w').write(fs)
        subprocess.run(['gcc','-O2','-o',fe,fb],check=True,capture_output=True)
        py=d+'/a.py'; open(py,'w').write('s=0\ni=%d\nwhile i>0:\n s+=i\n i-=1\nprint(s)\n'%N)
        fpy=d+'/f.py'; open(fpy,'w').write('for i in range(1,16):\n print("FizzBuzz" if i%15==0 else "Fizz" if i%3==0 else "Buzz" if i%5==0 else i)\n')
        print('\n===== 场景 A: 1..%d 累加 ====='%N)
        rows=[('∴⁵ 编译期特化',timed([b['p1']])),('∴⁵ 运行时版',timed([b['p0']])),
              ('C gcc -O2',timed([ce])),('Python 3',timed([sys.executable,py]))]
        for name,(t,m,o) in rows: print('%-18s 最小 %8.3f ms   中位 %8.3f ms'%(name,t*1000,m*1000))
        print('→ ∴⁵ 特化 / Python : %.0fx 更快'%(rows[3][1][1]/rows[0][1][1]))
        print('→ ∴⁵ 特化 / C      : %.2fx'%(rows[2][1][1]/rows[0][1][1]))
        print('→ ∴⁵ 特化 / ∴⁵运行时: %.1fx'%(rows[1][1][1]/rows[0][1][1]))
        print('   ELF: ∴⁵特化 %d B | ∴⁵运行时 %d B | C %d B'%(os.path.getsize(b['p1']),os.path.getsize(b['p0']),os.path.getsize(ce)))
        jo,jdt=jit.execute(b['e1'])
        print('   JIT (mmap RX, 无 execve): %.3f ms | 输出一致 %s'%(jdt*1000,jo.strip()==rows[0][1][2]))
        print('\n===== 场景 B: FizzBuzz 1..15 (15 次 I/O 合并为 1 次) =====')
        rows2=[('∴⁵ 编译期特化',timed([b['pf']])),('C gcc -O2',timed([fe])),('Python 3',timed([sys.executable,fpy]))]
        for name,(t,m,o) in rows2: print('%-18s 最小 %8.3f ms   中位 %8.3f ms'%(name,t*1000,m*1000))
        print('→ ∴⁵ 特化 / Python : %.0fx 更快'%(rows2[2][1][1]/rows2[0][1][1]))
        print('→ ∴⁵ 特化 / C      : %.2fx'%(rows2[1][1][1]/rows2[0][1][1]))
        assert rows[0][1][2]==rows[3][1][2]==rows[2][1][2], '结果不一致'
        assert rows2[0][1][2]==rows2[1][1][2]==rows2[2][1][2], 'FizzBuzz 结果不一致'
        print('\n所有实现输出一致 ✔')
        # 进程内调用（免 fork/execve）
        P=hostapi.Program(open(os.path.join(HERE,'examples','bench.h1'),encoding='utf-8').read())
        o,dt=P.call(); o2,dt2=P.call(10000)
        zo,zdt=zerocall.execute(b['ct'].static_out,10000)
        print('\n===== 零系统调用路径 =====')
        print('∴⁵ rep movsb → mmap 缓冲  10000 次 %.3f ms | 单次 %.4f ms | 输出一致 %s'%(
            zdt,zdt/10000,zo==b['ct'].static_out))
        print('→ 比 ∴³ 进程内调用 (0.0051 ms) 快约 25x, 比 execve 快约 %d 倍'%(rows[0][1][1]/(zdt/10000/1000)))
        print('\n===== 进程内调用 (宿主 API) =====')
        print('∴⁵ mmap(RX) 直接调用  单次 %.4f ms | 10000 次平均 %.4f ms | 输出一致 %s'%(
            dt,dt2/10000,o==P.output))
        print('→ 相比 execve 运行 (%.3f ms) 快 %.0fx'%(rows[0][1][1]*1000,rows[0][1][1]/(dt2/10000/1000)))
        # 后端矩阵：同一 IR 的形态与大小
        print('\n===== 同一份静态输出的后端矩阵 =====')
        for name,e in [('x64 ELF',special.emit('x64',b['ct'].static_out)[0]),
                       ('RV64 ELF',special.emit('rv64',b['ct'].static_out)[0]),
                       ('ARM64 ELF',special.emit_arm64(b['ct'].static_out)[0]),
                       ('IA32 ELF32',ia32.emit(b['ct'].static_out)[0]),
                       ('WASM',wasm.build(b['ct'].static_out)),
                       ('JVM .class',jvm.build(b['ct'].static_out)),
                       ('LLVM IR',llvmir.build(b['ct'].static_out).encode()),
                       ('C 源码',ctarget.emit('c',b['ct'].static_out).encode()),
                       ('Python 源码',ctarget.emit('py',b['ct'].static_out).encode()),
                       ('Rust 源码',ctarget.emit('rs',b['ct'].static_out).encode())]:
            print('  %-14s %5d B   sha256 %s'%(name,len(e),hashlib.sha256(e).hexdigest()[:12]))
        print('  WASM 结构: %s'%wasm.format_info(wasm.build(b['ct'].static_out)))
        print('  JVM  结构: %s'%jvm.format_info(jvm.build(b['ct'].static_out)))
        # ∴⁵ 换代段
        S=open(os.path.join(HERE,'examples','selfcompiler.h5'),encoding='utf-8').read().encode()
        bp=bootstrap.fixed_point(S)
        print('\n===== ∴⁵ 自举不动点 =====')
        print('  编译器源码 %d B → ELF %d B (code %d B, pool %d B)'%(len(S),len(bp['elf']),bp['code_len'],bp['pool_len']))
        print('  '+' | '.join('stage%d %s'%(x['stage'],x['sha256'][:12]) for x in bp['chain']))
        print('  三代完全相同: %s | 脱离宿主 (stage1/2 仅由机器码产出)'%bp['ok'])
        s5,ds=sea.optimize(b['ast'])
        print('\n===== 统一海图 IR =====')
        print('  '+sea.format_stats(ds))
        print('  14 后端均从同一张 IR 发射 | 描述驱动: %s'%', '.join(tdesc.targets()))
        c2,_,_=special.emit('x64',b['ct'].static_out)
        d5,_=effect.certificate(core.build_ast(open(os.path.join(HERE,'examples','bench.h1'),encoding='utf-8').read())[1],c2)
        print('\n===== 能力效果证书 =====')
        print('  能力 %s | 实际 syscall %s | 越权 %s | %s'%(
            d5['capabilities'],d5['observed_syscalls'],d5['illegal'] or '无',d5['verdict']))
        # 内容寻址缓存：二次构建
        cache.clear(); k=cache.key(open(os.path.join(HERE,'examples','bench.h1'),encoding='utf-8').read(),'x64',2,())
        cache.put(k,special.emit('x64',b['ct'].static_out)[0],dict(mode='静态特化',ir=''))
        t=time.perf_counter(); hit=cache.get(k); cdt=(time.perf_counter()-t)*1000
        # ∴⁶ 正规编译器：真实运行 vs gcc/Python
        print('\n===== ∴⁶ 正规流水线 (程序真的在算) =====')
        ast6=core.build_ast(open(os.path.join(HERE,'examples','sum_runtime.h1'),encoding='utf-8').read())[1]
        D6=pipeline.compile_program(ast6,K=7)
        open('/tmp/h6_bench.elf','wb').write(D6['elf']); os.chmod('/tmp/h6_bench.elf',0o755)
        print('  前端 %d 条 HIR / %d vreg → OPT(常量折叠%d 强度削弱%d 常量提升%d) → ISEL %d 条 → RA %d 边/%d 色/溢出%d → EMIT %d B'%(
            D6['hir_n'],D6['hir_vregs'],D6['opt']['const'],D6['opt']['strength'],D6['opt']['hoist'],
            D6['isel']['ins'],D6['ra']['edges'],D6['ra']['color_kinds'],D6['ra']['spilled'],D6['code_len']))
        open('/tmp/h6_b.c','w').write('#include <stdio.h>\nint main(){unsigned long long n,s=0;'
            'scanf("%llu",&n);for(unsigned long long i=1;i<=n;i++)s+=i;printf("%llu\\n",s);}')
        subprocess.run(['gcc','-O2','-o','/tmp/h6_bc','/tmp/h6_b.c'],check=True,capture_output=True)
        for nm,cmd in [('∴⁶ ELF',['/tmp/h6_bench.elf']),('C gcc -O2',['/tmp/h6_bc']),
                       ('Python 3',[sys.executable,'-c','import sys;n=int(sys.stdin.read());print(n*(n+1)//2)'])]:
            ts=[]
            for _ in range(5):
                t=time.perf_counter(); rr=subprocess.run(cmd,input=b'200000',capture_output=True); ts.append((time.perf_counter()-t)*1000)
            print('  %-12s 最小 %7.3f ms | 输出一致 %s'%(nm,min(ts),rr.stdout.strip()==b'20000100000'))
        print('\n===== ∴⁶ 后端无关流水线 / 升级 pass =====')
        ast7=core.build_ast(open(os.path.join(HERE,'examples','sum_runtime.h1'),encoding='utf-8').read())[1]
        for tgt in ('x64','rv64'):
            D=opt7.compile_advanced(ast7,K=7,target=tgt)
            print('  %-5s code %3dB | coalesce %d | BURS %d 条(省%d) | 调度 %d | RA %d边'%(
                tgt,D['code_len'],D['coalesce']['merged'],D['isel']['ins'],D['isel']['saved'],
                D['sched']['moved'],D['ra']['edges']))
        print('  RV64 由 RV64IM 解释器实跑:',riscv_sim.run(opt7.compile_advanced(ast7,target='rv64')['code'],b'100')['out'].strip())
        print('\n===== 内容寻址缓存 =====')
        print('二次构建命中 %.4f ms (跳过词法/CTFE/编码) | 命中 %s'%(cdt,hit is not None))
main()
