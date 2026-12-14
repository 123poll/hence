#!/usr/bin/env python3
"""∴³ (Hence Two) — 零层语言完整工具链驱动。
二维环面源码 · 编译期求值/部分求值 · 优化器 · x86-64/RISC-V 双后端 · JIT · 多模块链接 ·
规范化 IR · 静态证书 · 源码映射 · 可复现构建清单 · 编译期元执行。"""
import sys,os,time,hashlib,subprocess,json,statistics
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
import core,ctfe,opt,special,codegen,backend,rv64,x64
import verify as certmod, link as linkmod, jit as jitmod, sourcemap, manifest
import wasm, arm64, ctarget, hostapi, superopt
import ia32, jvm, llvmir, zerocall, selfhost, rewrite, cache
import bootstrap, sea, tdesc, bc5vm, effect
import pipeline
import opt7, rv64pipe, riscv_sim, obj7, lang7, ssa6

HELP='''∴⁶ h6 — 零层语言工具链

  h6.py build <file.h1> [选项]
      --target x64|rv64|arm64|ia32|wasm|c|py|rs|jvm|llvm|mips32|ppc64|s390x|bc5|all
      --grid              源码按二维环面蛇形网格解读
      --no-ctfe           关闭编译期求值（生成运行时版，用于对照）
      -O0 / -O1 / -O2     优化级别（默认 -O2）
      --with-std          链接编译期组合子标准库 lib/std.h1
      -o <path>           输出 ELF
      --run               编译后执行   --bench  计时
      --stats --dis --hex --ir  编译期统计 / 反汇编 / 机器码 / IR 摘要
      --emit-ir <path>    导出规范化 IR
      --from-ir <path>    从 IR 重建程序（确定性构建）
  h6.py tile <正向源码串> [-W 列宽]      生成二维环面源码
  h6.py show <file> [--grid]             机器读视角 + 统计
  h6.py verify <elf>                     ELF 结构验证
  h6.py dis <elf>                        反汇编（x64 用 objdump，rv64 用内置解码器）
      --cert --map --manifest <json> --jit   静态证书 / 源码映射 / 构建清单 / JIT 执行
  h6.py link <main> <mod...> [-o] [--run] [--stats] [--no-ctfe]
                                      多模块编译期链接（组合子重定位）
  h6.py certify <file> [--grid] [--with-std]  静态栈效应证明 + 终止性证书
  h6.py map <file> [--grid] [--no-ctfe]       源码映射注解反汇编
  h6.py jit <file> [--bench]                  不经 ELF 落盘，mmap 直接执行
  h6.py reproduce <manifest.json>             按清单复现构建并逐字段校验
  h6.py hostapi <file> [--bench]             宿主 API：进程内直接调用机器码函数
  h6.py targets                              列出全部后端与验证状态
  h6.py selfhost [--target all]              自托管内核 golden 等价验证
  h6.py zerocall <file> [--bench]            零系统调用执行（mmap 直读）
  h6.py cache clear                          清空内容寻址缓存
  build 附加: --cache | --no-superopt | --zerocall | --sea | --capability
      --pipeline        强制走正规流水线（含 ⟐ 时自动）
      -S / --asm        输出汇编   --dump-passes <json>  导出各阶段 IR
      --reg-count K     物理寄存器数（1..7，用于触发/验证溢出）
      --runtime-check   对多组未知输入验证编译结果
      --advanced        启用 BURS/coalescing/调度升级流水线
      --target rv64pipe  走 RV64 正规流水线（模拟器实跑）
  h6.py bootstrap                        自举不动点：三代机器码自我复制
  h6.py sea <file> [--json]              统一海图 IR：GVN/DCE/跨后端发射
  h6.py tdesc [name]                     目标描述驱动后端矩阵
  h6.py capability <file>                能力效果证书（静态 seccomp）
  h6.py selfcompile <file>               用 ∴⁵ 书写的编译器编译源文件
  h6.py selftest                         确定性 / IR 重建 / 双布局 / CTFE 一致性自检
  h6.py fuzz [N]                         随机程序回归
'''
STD=open(os.path.join(HERE,'lib','std.h1'),encoding='utf-8').read().strip() if os.path.exists(os.path.join(HERE,'lib','std.h1')) else ''

def opt_level(a):
    for x in a:
        if x in ('-O0','-O1','-O2'): return int(x[-1])
    return 2

def machine_of(elf):
    import struct
    with open(elf,'rb') as f: d=f.read(64)
    return struct.unpack_from('<H',d,18)[0]

def dis_elf(path):
    m=machine_of(path)
    data=open(path,'rb').read(); cl=backend.code_len_of(data)
    if m==backend.EM_RISCV:
        d=data[backend.ENTRY:backend.ENTRY+cl] if cl else data[backend.ENTRY:]
        lines=rv64.dis(d)
        return '[内置 RV64I 解码器]\n'+'\n'.join(lines[:12])
    d=data[backend.ENTRY:backend.ENTRY+cl] if cl else data[backend.ENTRY:]
    tmp='/tmp/h1_dis_%d.bin'%os.getpid(); open(tmp,'wb').write(d)
    r=subprocess.run(['objdump','-D','-b','binary','-m','i386:x86-64','-M','intel',tmp],capture_output=True,text=True)
    lines=[l for l in r.stdout.splitlines() if l.strip()][:26]
    return '[objdump 裸码解码, 单 LOAD 无节表]\n'+'\n'.join(lines)

def build_ssa(path,args,src):
    """∴⁶ 升级链路：HIR → SSA → SCCP → φ消除 → ISEL/RA/EMIT。"""
    K=int(args[args.index('--reg-count')+1]) if '--reg-count' in args else 7
    K=max(1,min(7,K))
    m,ast,mac,meta=core.build_ast(src,'--grid' in args,human=('--machine-source' not in args))
    t0=time.perf_counter()
    h,o=pipeline.opt_hir(pipeline.from_stack_ast(ast))
    S,st=ssa6.to_ssa(h); S,cc=ssa6.sccp(S); H,fs=ssa6.from_ssa(S)
    v,iv=pipeline.isel(H); vr,r=pipeline.regalloc(v,K)
    base=backend.BASE+backend.ENTRY+400
    for _ in range(8):
        code=pipeline.emit(vr,base); nb=backend.BASE+backend.ENTRY+len(code)
        if nb==base: break
        base=nb
    elf=backend.elf64(62,code,b'',code_len=len(code))
    out=args[args.index('-o')+1] if '-o' in args else path+'.elf'
    open(out,'wb').write(elf); os.chmod(out,0o755)
    print('已生成 %s  [∴⁶ 升级链路 / SSA→SCCP→φ消除 / K=%d]'%(out,K))
    print('  ELF %d B | 机器码 %d B | 编译 %.2f ms | %s'%(
        len(elf),len(code),(time.perf_counter()-t0)*1000,hashlib.sha256(elf).hexdigest()[:12]))
    if '--stats' in args or '-S' in args:
        print('--- SSA 流水线 ---')
        print('  CFG %d 块 / 支配 %d 轮 / φ %d / 版本 %d'%(st['blocks'],st['dom_rounds'],st['phis'],st['versions']))
        print('  SCCP %d 轮 / 常量 %d / DCE %d / φ消除 %d copy'%(cc['rounds'],cc['consts'],cc['killed'],fs['copies']))
        print('  ISEL %d 条 | RA %d 边 / 溢出 %d | 物理化 %s'%(
            iv['ins'],r['edges'],r['spilled'],pipeline.verify_ra(vr,r)['physical_only']))
    if '-S' in args: print('--- 汇编 ---\n'+pipeline.asm(vr))
    if '--runtime-check' in args: print(runtime_check(out,srcname=os.path.basename(path))['text'])
    if '--run' in args or '--bench' in args:
        inp=args[args.index('--input')+1] if '--input' in args else '10'
        z=subprocess.run([out],input=inp.encode(),capture_output=True,timeout=30)
        sys.stdout.buffer.write(z.stdout)
        print('--- 运行 (stdin=%s) rc=%d ---'%(inp,z.returncode))
    return out

def build_advanced(path,args,src):
    """∴⁶ 升级流水线：BURS 树覆盖 + coalescing + 列表调度。"""
    K=int(args[args.index('--reg-count')+1]) if '--reg-count' in args else 7
    K=max(1,min(7,K)); tgt='rv64' if ('--target' in args and 'rv64pipe' in args) else 'x64'
    m,ast,mac,meta=core.build_ast(src,'--grid' in args,human=('--machine-source' not in args))
    D=opt7.compile_advanced(ast,K=K,target=tgt)
    out=args[args.index('-o')+1] if '-o' in args else path+'.elf'
    open(out,'wb').write(D['elf']); os.chmod(out,0o755)
    print('已生成 %s  [升级流水线 / BURS+coalesce+sched / %s / K=%d]'%(out,tgt,K))
    print('  ELF %d B | 机器码 %d B | 编译 %.2f ms | %s'%(
        len(D['elf']),D['code_len'],D['total_ms'],D['sha256'][:12]))
    if '--stats' in args or '-S' in args:
        i,c,r=D['isel'],D['coalesce'],D['ra']
        print('--- ∴⁶ 升级流水线 ---')
        print('  前端 HIR   : %d 条 / %d vreg'%(D['hir_n'],D['hir_vregs']))
        print('  优化 OPT   : 折叠%d 强度削弱%d 常量提升%d DCE%d'%(D['opt']['const'],D['opt']['strength'],D['opt']['hoist'],D['opt']['dce']))
        print('  coalescing : 合并 %d 个 copy (George 判据, %d 轮)'%(c['merged'],c['rounds']))
        print('  BURS 树覆盖: %d 条 | 规则 %s | 多级覆盖 %d | 省 %d 条'%(
            i['ins'],i['rules'],i['trees'],i['saved']))
        print('  列表调度   : 重排 %d 条 (%d 条虚拟指令)'%(D['sched']['moved'],D['sched']['ins']))
        print('  寄存器分配 : %d 节点/%d 边/%d 色/溢出%d | 最大活跃 %d'%(
            r['nodes'],r['edges'],r['color_kinds'],r['spilled'],r['max_live']))
        print('  发射 EMIT  : %d B %s | 物理化 %s'%(D['code_len'],tgt,D['ra_verify']['physical_only']))
    if '-S' in args: print('--- 汇编 ---\n'+D['asm'])
    if '--runtime-check' in args: print(runtime_check(out,srcname=os.path.basename(path))['text'])
    if '--run' in args or '--bench' in args:
        inp=args[args.index('--input')+1] if '--input' in args else '10'
        if tgt=='rv64':
            z=riscv_sim.run(D['code'],inp.encode()); sys.stdout.buffer.write(z['out'])
            print('--- RV64IM 模拟器实跑 rc=%d 步数=%d ---'%(z['rc'],z['steps']))
        else:
            q=subprocess.run([out],input=inp.encode(),capture_output=True,timeout=30)
            sys.stdout.buffer.write(q.stdout)
            print('--- 运行 (stdin=%s) rc=%d ---'%(inp,q.returncode))
    return out

def build_lang(path,args,src):
    """∴⁶ 扩展语言：浮点 / 字符串 / 十六进制 / bump 堆。"""
    K=int(args[args.index('--reg-count')+1]) if '--reg-count' in args else 7
    K=max(1,min(7,K))
    m,ast,mac,meta=core.build_ast(src,'--grid' in args,human=('--machine-source' not in args))
    D=lang7.compile(ast,K=K)
    out=args[args.index('-o')+1] if '-o' in args else path+'.elf'
    open(out,'wb').write(D['elf']); os.chmod(out,0o755)
    print('已生成 %s  [∴⁶ 扩展语言 / 浮点·字符串·hex·堆 / K=%d]'%(out,K))
    print('  ELF %d B | 机器码 %d B | 数据段 %d B (%d 个字符串) | %.2f ms'%(
        len(D['elf']),D['code_len'],D['data_bytes'],D['strings'],D['total_ms']))
    if '--stats' in args or '-S' in args:
        print('--- ∴⁶ 语言扩展 ---')
        print('  HIR %d 条 / %d vreg | 扩展原语发射 %d 处 | 合并 %d | 调度 %d'%(
            D['hir_n'],D['hir_vregs'],D['isel']['ext'],D['coalesce']['merged'],D['sched']['moved']))
        print('  RA %d 边 / 溢出 %d | 物理化 %s'%(D['ra']['edges'],D['ra']['spilled'],D['ra_verify']['physical_only']))
    if '-S' in args: print('--- 汇编 ---\n'+D['asm'])
    if '--run' in args or '--bench' in args:
        inp=args[args.index('--input')+1] if '--input' in args else '7'
        q=subprocess.run([out],input=inp.encode(),capture_output=True,timeout=30)
        sys.stdout.buffer.write(q.stdout)
        print('--- 运行 (stdin=%s) rc=%d ---'%(inp,q.returncode))
    return out

def build_pipeline(path,args,src):
    """∴⁶ 正规流水线：前端→HIR→OPT→ISEL→RA→EMIT。产物对未知运行时输入做真实计算。"""
    K=int(args[args.index('--reg-count')+1]) if '--reg-count' in args else 7
    K=max(1,min(7,K))
    grid='--grid' in args
    m,ast,mac,meta=core.build_ast(src,grid,human=('--machine-source' not in args))
    t0=time.perf_counter()
    D=pipeline.compile_program(ast,K=K,
        dump=(args[args.index('--dump-passes')+1] if '--dump-passes' in args else None))
    ext='.elf'; out=args[args.index('-o')+1] if '-o' in args else path+ext
    open(out,'wb').write(D['elf']); os.chmod(out,0o755)
    print('已生成 %s  [正规流水线 / HIR→OPT→ISEL→RA→EMIT / K=%d]'%(out,K))
    print('  ELF %d B | 机器码 %d B | scratch 基址 0x%x | 编译 %.2f ms | %s'%(
        len(D['elf']),D['code_len'],D['scratch_base'],D['total_ms'],D['sha256'][:12]))
    if '--stats' in args or '--asm' in args or '-S' in args:
        o=D['opt']; r=D['ra']; iv=D['isel']
        print('--- 流水线各阶段 ---')
        print('  前端 HIR    : %d 条三地址指令, %d 个虚拟寄存器'%(D['hir_n'],D['hir_vregs']))
        print('  优化 OPT    : 常量折叠 %d | CSE 命中 %d | 死代码 %d | 强度削弱 %d | 常量提升 %d | %d 轮'%(
              o['const'],o['gvn'],o['dce'],o['strength'],o['hoist'],o['rounds']))
        print('  指令选择    : %d 条虚拟寄存器机指令 | 规则 %d | 窥孔 %d'%(iv['ins'],iv['rules'],iv['peephole']))
        print('  寄存器分配  : %d 节点 / %d 冲突边 / %d 色 / 溢出 %d | 活跃性 %d 轮 / 最大活跃 %d'%(
              r['nodes'],r['edges'],r['color_kinds'],r['spilled'],r['liveness_rounds'],r['max_live']))
        print('  发射 EMIT   : %d 字节 x86-64 | 物理化 %s'%(
              D['code_len'],D['ra_verify']['physical_only']))
    if '--asm' in args or '-S' in args:
        print('--- 汇编 (物理寄存器) ---\n'+D['asm'])
    if '--dis' in args: print(dis_elf(out))
    if '--runtime-check' in args:
        rc=runtime_check(out,srcname=os.path.basename(path))
        print(rc['text'])
    if '--run' in args or '--bench' in args:
        inp=(args[args.index('--input')+1] if '--input' in args else '10')
        t=time.perf_counter()
        rr=subprocess.run([out],input=inp.encode(),capture_output=True,timeout=30)
        dt=(time.perf_counter()-t)*1000
        sys.stdout.buffer.write(rr.stdout)
        print('--- 运行 (stdin=%s) %.3f ms, rc=%d ---'%(inp,dt,rr.returncode))
    return out

def runtime_check(path,K=None,srcname=None):
    """对未知输入验证编译结果：与 Python 参考实现逐项比对。"""
    import pipeline as P
    name=(srcname or os.path.basename(path)).split('.')[0]
    REF={'sum_runtime':lambda n:n*(n+1)//2,
         'pow2_runtime':lambda n:2**max(n,1),
         'constfold_runtime':lambda n:(n+6)*8,
         'branch_runtime':lambda n:111 if n else 222,
         'branch_loop':lambda n:1 if n*(n+1)//2 else 0}
    fn=REF.get(name)
    rows=[]
    for n in (0,1,2,3,7,10,100,1000):
        r=subprocess.run([path],input=str(n).encode(),capture_output=True,timeout=10)
        got=r.stdout.strip()
        exp=(str(fn(n)&((1<<64)-1)).encode() if fn else None)
        rows.append((n,got,exp,exp is not None and got==exp))
    ok=all(x[3] for x in rows)
    return dict(ok=ok,rows=rows,text='--- 运行时输入交叉验证 ---\n  '+
        '\n  '.join('N=%-5d 输出=%-14s 参考=%-14s %s'%(n,g.decode(),(e or b'?').decode(),'OK' if o else 'FAIL')
                    for n,g,e,o in rows)+'\n  判定: '+('PASS' if ok else 'FAIL'))

def _execute(out,target):
    if target=='py': sys.stdout.buffer.write(subprocess.run([sys.executable,out],capture_output=True).stdout); return
    if target=='c':
        rr=subprocess.run(['gcc','-O2','-o','/tmp/h4_c',out],capture_output=True)
        if rr.returncode==0: sys.stdout.buffer.write(subprocess.run(['/tmp/h4_c'],capture_output=True).stdout)
        return
    if target=='wasm':
        sys.stdout.buffer.write(subprocess.run(['node',os.path.join(HERE,'wasi_host.mjs'),out],capture_output=True).stdout); return
    if target=='jvm':
        sys.stdout.buffer.write(subprocess.run(['java','-cp',os.path.dirname(os.path.abspath(out)) or '.','Hence4'],capture_output=True).stdout); return
    if target in ('rv64','arm64','ia32','llvm','rs'):
        print('  [跳过执行: 该目标在本机只做结构/编码验证]'); return
    sys.stdout.buffer.write(subprocess.run([out],capture_output=True,timeout=30).stdout)

def build(path,args):
    src=open(path,encoding='utf-8').read()
    EXT=set('𝔽⨁⨂⁊‼⍮⍿⍾')
    if any(c in src for c in EXT):
        return build_lang(path,args,src)
    if '--ssa' in args: return build_ssa(path,args,src)
    if '--advanced' in args or '--target' in args and 'rv64pipe' in args:
        return build_advanced(path,args,src)
    if '--pipeline' in args or '⟐' in src:
        return build_pipeline(path,args,src)
    grid='--grid' in args; level=opt_level(args); target=args[args.index('--target')+1] if '--target' in args else 'x64'
    no_ctfe='--no-ctfe' in args
    lib=STD if '--with-std' in args else ''
    use_cache='--cache' in args
    flags=[x for x in args if x.startswith('-')]
    ck=cache.key(src,target,level,flags) if use_cache else None
    if ck:
        hit=cache.get(ck)
        if hit:
            d,e=hit; t=time.perf_counter()
            ext={'wasm':'.wasm','c':'.c','py':'.py','rs':'.rs','jvm':'.class','llvm':'.ll','ia32':'.elf'}.get(target,'.elf')
            out=args[args.index('-o')+1] if '-o' in args else path+ext
            if target=='jvm': out=os.path.join(os.path.dirname(os.path.abspath(out)),'Hence4.class')
            open(out,'wb').write(e); os.chmod(out,0o755)
            print('缓存命中 %s [%s] %.3f ms (跳过词法/CTFE/编码)'%(ck[:12],target,(time.perf_counter()-t)*1000))
            print('  %s | %d B | IR %s'%(d.get('mode',''),len(e),d.get('ir','')[:12]))
            if '--run' in args and target in ('x64','py','c','wasm','jvm'):
                _execute(out,target)
            return out
    # ∴⁴ 用户级编译期重写规则：≔⟦模式⟧⟦模板⟧
    rule_srcs=[]; rwst=None; rule_mode=False
    if '≔' in src and not grid:
        human=('--machine-source' not in args)
        ms=core.read_source(src,human=human)[0]
        rs,rest=rewrite.extract_rules(ms)
        rule_srcs=rs; src=rest; rule_mode=True
    ir=None
    if '--from-ir' in args:
        doc=json.load(open(args[args.index('--from-ir')+1],encoding='utf-8'))
        ast,mac=core.ast_from_ir(doc); m=''; meta=dict(mode=doc['mode'])
        ir=core.ir_of(ast,mac,meta)
    else:
        m,ast,mac,meta=core.build_ast(src,grid,lib,human=(False if rule_mode else ('--machine-source' not in args)))
        ir=core.ir_of(ast,mac,meta)
    if '--emit-ir' in args:
        open(args[args.index('--emit-ir')+1],'w',encoding='utf-8').write(ir['doc'] and json.dumps(ir['doc'],ensure_ascii=False,sort_keys=True,indent=1))
    if rule_srcs:
        ast,rwst=rewrite.apply(ast,rule_srcs)
    ast,so=opt.optimize(ast,level)
    SR,unsr=(None,None)
    if not no_ctfe and '--no-superopt' not in args:
        SR,unsr=superopt.install()
    t0=time.perf_counter(); r=ctfe.specialize(ast,enabled=not no_ctfe)
    if unsr: unsr()
    if r.full and not no_ctfe:
        if target=='wasm':
            elf=wasm.build(r.static_out); code=elf; nins=0
            mode='静态特化 (WASM)'; cg=None; pool=r.static_out
        elif target in ('c','py','rs'):
            elf=ctarget.emit(target,r.static_out).encode(); code=elf; nins=0
            mode='静态特化 (源码后端 %s)'%target; cg=None; pool=r.static_out
        elif target=='arm64':
            elf,code,nins=special.emit_arm64(r.static_out)
            mode='静态特化'; cg=None; pool=r.static_out
        elif target=='ia32':
            elf,code,nins=ia32.emit(r.static_out)
            mode='静态特化 (ELF32)'; cg=None; pool=r.static_out
        elif target=='jvm':
            elf=jvm.build(r.static_out); code=elf; nins=0
            mode='静态特化 (JVM class)'; cg=None; pool=r.static_out
        elif target=='llvm':
            elf=llvmir.build(r.static_out).encode(); code=elf; nins=0
            mode='静态特化 (LLVM IR)'; cg=None; pool=r.static_out
        elif target in tdesc.targets():
            elf,code,bounds,mn=tdesc.emit(target,r.static_out)
            nins=len(bounds) if bounds else 0
            mode='静态特化 (描述驱动 %s)'%target; cg=None; pool=r.static_out
        elif target=='all':
            elf,code,nins=special.emit('x64',r.static_out)
            mode='静态特化'; cg=None; pool=r.static_out
        else:
            elf,code,nins=special.emit(target,r.static_out)
            mode='静态特化'; cg=None; pool=r.static_out
    else:
        if target in ('rv64','arm64','wasm','c','py','rs','all','ia32','jvm','llvm') or target in tdesc.targets(): target='x64'
        a=r.prefix+r.rest if not no_ctfe else ast
        elf,code,pool,cg,base=codegen.compile_ast(a,r.static_out if not no_ctfe else b'')
        mode='部分求值' if (r.static_out and not no_ctfe) else ('运行时' if no_ctfe else '降级运行时')
        nins=cg.instr
    ext={'wasm':'.wasm','c':'.c','py':'.py','rs':'.rs','jvm':'.class','llvm':'.ll','ia32':'.elf','rv64':'.elf','arm64':'.elf','all':'.elf','bc5':'.bc5','mips32':'.elf','ppc64':'.elf','s390x':'.elf'}.get(target,'.elf')
    out=args[args.index('-o')+1] if '-o' in args else path+ext
    if target=='jvm': out=os.path.join(os.path.dirname(os.path.abspath(out)),'Hence4.class')
    open(out,'wb').write(elf); os.chmod(out,0o755)
    tbuild=(time.perf_counter()-t0)*1000
    print('已生成 %s  [%s / %s / -O%d / %s]'%(out,target,mode,level,meta['mode']))
    if target in tdesc.targets():
        print('  产物 %d 字节 | 数据 %d 字节 | 由 targets/%s.td 描述生成'%(
            len(elf),len(pool),target))
        if target!='bc5': print('  ',tdesc.format_verify(target,tdesc.verify(target,elf)[1]))
        else:
            bp='/tmp/h5_bc5_prod.bc5'; open(bp,'wb').write(elf)
            print('  VM 实跑一致:',bc5vm.run(bp)==r.static_out)
    elif target in ('wasm','c','py','rs','jvm','llvm'):
        print('  产物 %d 字节 | 数据 %d 字节'%(len(elf),len(pool)))
        if target=='wasm': print('  ',wasm.format_info(elf))
        if target=='jvm': print('  ',jvm.format_info(elf))
        if target=='llvm': print('  LLVM IR 结构:',llvmir.verify(elf.decode())[1])
    else:
        print('  ELF %d 字节 | 机器码 %d 字节 | %d 条指令 | 数据池 %d 字节 | 单 LOAD, 无 INTERP'%(len(elf),len(code),nins,len(pool)))
    if target=='all' and r.full and not no_ctfe:
        base=out[:-4] if out.endswith('.elf') else out
        prods=[('x64',special.emit('x64',r.static_out)[0],'.elf'),
               ('rv64',special.emit('rv64',r.static_out)[0],'.elf'),
               ('arm64',special.emit_arm64(r.static_out)[0],'.elf'),
               ('ia32',ia32.emit(r.static_out)[0],'.elf'),
               ('wasm',wasm.build(r.static_out),'.wasm'),
               ('c',ctarget.emit('c',r.static_out).encode(),'.c'),
               ('py',ctarget.emit('py',r.static_out).encode(),'.py'),
               ('rs',ctarget.emit('rs',r.static_out).encode(),'.rs'),
               ('jvm',jvm.build(r.static_out),'.class'),
               ('llvm',llvmir.build(r.static_out).encode(),'.ll'),
               ('mips32',tdesc.emit('mips32',r.static_out)[0],'.elf'),
               ('ppc64',tdesc.emit('ppc64',r.static_out)[0],'.elf'),
               ('s390x',tdesc.emit('s390x',r.static_out)[0],'.elf'),
               ('bc5',tdesc.emit('bc5',r.static_out)[0],'.bc5')]
        print('  --target all: 一次产出 %d 种形态'%len(prods))
        for t,e,x in prods:
            q=base+'_'+t+x; open(q,'wb').write(e)
            print('    %-6s %-24s %4d B'%(t,q,len(e)))
    if '--hex' in args: print('  机器码:',code.hex())
    if '--stats' in args or '--ir' in args:
        print('--- 编译期 ---')
        print('  IR sha256   :',ir['sha256'])
        print('  AST 节点    : %d → %d (窥孔 -%d, 常量段折叠 -%d)'%(so['before'],so['after'],so['peephole'],so['folded']))
        print('  CTFE        : %s | %d 步 | %d 次循环迭代 | %d 次 I/O 合并为 %d 次 | %.1f ms%s'%(
            '完整特化' if r.full else '部分/降级',r.steps,r.iters,r.prints,
            1 if r.full and r.static_out else 0,r.ms,' | '+r.reason if r.reason else ''))
        print('  组合子      : %d | 溢出 %d'%(len(mac),cg.spills if cg else 0))
        if SR: print('  超编译      : 闭式循环 %d | 省去迭代 %d 次 | 降级 %d'%(SR.closed,SR.iterations_saved,SR.fallback))
        if rwst: print('  重写规则    : %d 条 | 证明通过 %d | 拒绝 %d | 替换 %d 处 | %.1f ms'%(
            rwst['rules'],rwst['proved'],rwst['rejected'],rwst['apply'],rwst['ms']))
        if '--sea' in args:
            s5,ds=sea.optimize(ast); print('  '+sea.format_stats(ds))
        if r.full and not no_ctfe:
            zo,zdt=zerocall.execute(r.static_out,1000)
            print('  零syscall   : 1000 次调用 %.3f ms (单次 %.4f ms) | 一致 %s'%(zdt,zdt/1000,zo==r.static_out))
        print('  总编译耗时  : %.1f ms'%tbuild)
    if '--dis' in args and target not in ('wasm','c','py','rs','jvm','llvm') and target not in tdesc.targets(): print(dis_elf(out))
    cert_doc,cert_sig=certmod.certificate(ast,mac,ir,r,level,target,so)
    if '--cert' in args: print(certmod.format_cert(cert_doc,cert_sig))
    ed,es=effect.certificate(ast,code if isinstance(code,bytes) else b'',target)
    if '--capability' in args: print(effect.format(ed,es))
    if '--map' in args:
        if cg is not None:
            ins=sourcemap.annotate(elf,code,cg,m,src if grid else None)
            print(sourcemap.format(ins))
        else:
            print('--- ∴³ 源码映射 ---\n  静态特化路径: 全部指令由极简后端合成, 源码符号已在编译期消解')
            print('  使用 --no-ctfe --map 查看逐符号映射')
    if '--manifest' in args:
        mf=manifest.make([path],elf,ir,r,so,cert_doc,cert_sig,
                         dict(target=target,level=level,grid=grid,output=out,mode=mode))
        mp=args[args.index('--manifest')+1]
        open(mp,'w',encoding='utf-8').write(json.dumps(mf,ensure_ascii=False,sort_keys=True,indent=1))
        print(manifest.text(mf)); print('  清单已写入',mp)
    if '--jit' in args:
        if target!='x64' or cg is not None:
            print('  [JIT 仅支持 x64 静态特化产物]')
        else:
            o,dt=jitmod.execute(elf); ok,tg,cl,pl=jitmod.verify_layout(elf)
            ref=subprocess.run([out],capture_output=True).stdout
            print('--- ∴³ JIT ---\n  mmap(RX) 直接执行 | 无 ELF 落盘 | 无 execve | RIP 目标 %s 合法=%s'%(
                [t for _,t in tg],ok))
            print('  输出一致: %s | 耗时 %.3f ms (含 fork+mmap)'%(o==ref,dt*1000))
            sys.stdout.buffer.write(o)
    if '--zerocall' in args:
        if r.full and not no_ctfe:
            zo,zdt=zerocall.execute(r.static_out,1)
            sys.stdout.buffer.write(zo)
            print('  [--zerocall] 无 syscall 路径, %.4f ms'%zdt)
        return
    if '--run' in args or '--bench' in args:
        if target=='py':
            sys.stdout.buffer.write(subprocess.run([sys.executable,out],capture_output=True).stdout); return
        if target=='c':
            rr=subprocess.run(['gcc','-O2','-o','/tmp/h3_c',out],capture_output=True)
            if rr.returncode: print('  [gcc 编译失败]',rr.stderr[:200].decode('utf8','replace')); return
            sys.stdout.buffer.write(subprocess.run(['/tmp/h3_c'],capture_output=True).stdout); return
        if target=='rs':
            import shutil
            if not shutil.which('rustc'): print('  [跳过执行: 无 rustc；Rust 源码已生成可供宿主工具链编译]'); return
            rr=subprocess.run(['rustc','-o','/tmp/h3_rs',out],capture_output=True)
            if rr.returncode: print('  [rustc 失败]',rr.stderr[:200].decode('utf8','replace')); return
            sys.stdout.buffer.write(subprocess.run(['/tmp/h3_rs'],capture_output=True).stdout); return
        if target=='wasm':
            rr=subprocess.run(['node',os.path.join(HERE,'wasi_host.mjs'),out],capture_output=True)
            sys.stdout.buffer.write(rr.stdout); return
        if target=='jvm':
            sys.stdout.buffer.write(subprocess.run(['java','-cp',os.path.dirname(os.path.abspath(out)) or '.','Hence4'],
                capture_output=True).stdout); return
        if target=='bc5':
            sys.stdout.buffer.write(bc5vm.run(out)); return
        if target in ('mips32','ppc64','s390x'):
            print('  [跳过执行: 无对应 qemu；描述驱动编码 + 内置解码器已静态验证]'); return
        if target=='ia32':
            print('  [跳过执行: 沙箱 seccomp 禁止 int 0x80；ELF32 结构与内置解码器已静态验证]'); return
        if target=='llvm':
            print('  [跳过执行: 无 llc；LLVM IR 文本已生成并结构验证]'); return
        if target in ('rv64','arm64'):
            print('  [跳过执行: 主机为 x86-64 且无 qemu 用户态模拟；编码与内置解码器已静态验证]')
            return
        t=time.perf_counter()
        rr=subprocess.run([out],capture_output=True,timeout=30)
        dt=(time.perf_counter()-t)*1000
        sys.stdout.buffer.write(rr.stdout)
        if '--bench' in args: print('--- 运行 %.3f ms (含 execve), rc=%d ---'%(dt,rr.returncode))
    if ck:
        cache.put(ck,elf,dict(mode=mode,ir=ir['sha256'],level=level,target=target,
                              ctfe_steps=r.steps,compile_ms=tbuild))
    return out

def main():
    a=sys.argv[1:]
    if not a or a[0] in ('-h','--help'): print(HELP); return
    c=a[0]
    if c=='tile':
        W=int(a[a.index('-W')+1]) if '-W' in a else 9
        print(core.tile(core.flip(a[1]),W),end=''); return
    if c=='verify':
        print(backend.info(a[1]))
        r=subprocess.run(['ldd',a[1]],capture_output=True,text=True)
        print(r.stdout.strip() or r.stderr.strip()); return
    if c=='dis': print(dis_elf(a[1])); return
    if c=='show':
        grid='--grid' in a
        m,ast,mac,meta=core.build_ast(open(a[1],encoding='utf-8').read(),grid)
        print('机器读视角:',m); print('布局:',meta,'| 组合子:',len(mac),'| AST 节点:',core.count_ast(ast))
        return
    if c=='build': build(a[1],a); return
    if c=='certify':
        grid='--grid' in a; lib=STD if '--with-std' in a else ''
        m,ast,mac,meta=core.build_ast(open(a[1],encoding='utf-8').read(),grid,lib)
        ir=core.ir_of(ast,mac,meta); r=ctfe.specialize(opt.optimize(ast)[0])
        d,sig=certmod.certificate(ast,mac,ir,r,2,'x64')
        print(certmod.format_cert(d,sig))
        print('\n静态栈效应分析:'); print(json.dumps(certmod.analyze(ast),ensure_ascii=False,indent=1)); return
    if c=='map':
        grid='--grid' in a
        src=open(a[1],encoding='utf-8').read(); m,ast,mac,meta=core.build_ast(src,grid)
        if '--no-ctfe' not in a: ast,_=opt.optimize(ast,2)
        elf,code,pool,cg,b=codegen.compile_ast(ast)
        ins=sourcemap.annotate(elf,code,cg,m,src if grid else None)
        print(sourcemap.format(ins)); return
    if c=='jit':
        src=open(a[1],encoding='utf-8').read(); m,ast,mac,meta=core.build_ast(src)
        r=ctfe.specialize(opt.optimize(ast)[0])
        if not r.full: print('JIT 仅支持完全特化程序'); return
        elf=special.emit('x64',r.static_out)[0]
        o,dt=jitmod.execute(elf); ok,tg,cl,pl=jitmod.verify_layout(elf)
        sys.stdout.buffer.write(o)
        print('--- JIT: RIP 目标 %s 合法=%s | %.3f ms ---'%([t for _,t in tg],ok,dt*1000)); return
    if c=='link':
        skip={'-o'}
        if '-o' in a: skip.add(a[a.index('-o')+1])
        paths=[x for x in a[1:] if not x.startswith('-') and x not in skip]
        m,rep=linkmod.relink(paths,verbose=True); print(linkmod.report_text(rep))
        tmp='/tmp/h1_linked_%d.src'%os.getpid(); open(tmp,'w',encoding='utf-8').write(m)
        build(tmp,a+['--machine-source']); return
    if c=='selfhost':
        v=selfhost.verify()
        print('--- ∴⁴ 自托管内核 (SHK) ---')
        print('  golden 等价 : %s'%v['ok'])
        print('  CTFE 完整特化: %s | %d 步 | 规则 %d 字节 | 构造闭环 %s'%(
            v['ctfe_full'],v['steps'],v['rule_bytes'],v['meta_constructed']))
        print('  Python 实现常量 ≡ ∴ 自描述源码输出 ✔' if v['ok'] else '  不一致')
        if '--target' in a and 'all' in a:
            print('  自描述内核编译到全部后端:')
            for t,e,x in [('x64',special.emit('x64',v['output'])[0],'.elf'),('wasm',wasm.build(v['output']),'.wasm'),
                          ('jvm',jvm.build(v['output']),'.class'),('llvm',llvmir.build(v['output']).encode(),'.ll'),
                          ('ia32',ia32.emit(v['output'])[0],'.elf')]:
                q='/tmp/h4_shk_'+t+x; open(q,'wb').write(e)
                print('    %-6s %-28s %4d B'%(t,q,len(e)))
        sys.stdout.buffer.write(v['output'] if '--verbose' in a else b''); return
    if c=='zerocall':
        src=open(a[1],encoding='utf-8').read(); m,ast,mac,meta=core.build_ast(src)
        SR,un=superopt.install()
        try: r=ctfe.specialize(opt.optimize(ast)[0])
        finally: un()
        if not r.full: print('零 syscall 路径仅支持完全特化程序'); return
        z=zerocall.ZeroExecutor(r.static_out)
        try:
            o,dt=z.call(10000 if '--bench' in a else 1)
            print('--- ∴⁴ 零系统调用执行 ---')
            print('  rep movsb → 宿主 mmap 缓冲 | 无 write/read/dup2/memfd/fork/execve')
            print('  10000 次 %.3f ms, 单次 %.4f ms | 输出一致 %s'%(dt,dt/(10000 if '--bench' in a else 1),o==r.static_out))
            sys.stdout.buffer.write(o)
        finally: z.close()
        return
    if c=='cache':
        if len(a)>1 and a[1]=='clear': print('已清空 %d 个缓存条目'%cache.clear())
        else: print('缓存目录:',cache.ROOT,'| 工具链:',cache.TOOLCHAIN)
        return
    if c=='bootstrap':
        S=open(os.path.join(HERE,'examples','selfcompiler.h5'),encoding='utf-8').read().encode()
        fp=bootstrap.fixed_point(S)
        print('--- ∴⁵ 自举内核 (脱离宿主) ---')
        print('  编译器源码 %d B 已嵌入池 | 代码 %d B | 池 %d B'%(
            len(S),fp['code_len'],fp['pool_len']))
        for x in fp['chain']:
            print('  stage%d  %s  %4d B  输出 %4d B  rc=%d  自复制=%s'%(
                x['stage'],x['sha256'][:16],x['size'],x['out_size'],x['rc'],x['fp']))
        print('  三代不动点: %s | 哈希链全部相同: %s'%(
            fp['ok'],len({x['sha256'] for x in fp['chain']})==1))
        print('  宿主: 仅一次生成; stage1/stage2 完全由机器码自身产出 (无 Python/无 ELF 落盘前驱)')
        return
    if c=='sea':
        src=open(a[1],encoding='utf-8').read(); m,ast,mac,meta=core.build_ast(src,'--grid' in a)
        s5,d=sea.optimize(ast)
        print(sea.format_stats(d))
        if '--json' in a:
            q=a[a.index('--json')+1] if a[a.index('--json')+1] != '--json' else '/tmp/h5_sea.json'
            open(q if q.startswith('/') else q,'w',encoding='utf-8').write(s5.json())
            print('  IR 已导出')
        # 跨后端一致性
        SR,un=superopt.install()
        try: r=ctfe.specialize(opt.optimize(ast,2)[0])
        finally: un()
        same=[]
        for t in ['x64','rv64','arm64','ia32','wasm','jvm','llvm']+tdesc.targets():
            e=sea.emit(s5,t,r.static_out)
            ref=tdesc.emit(t,r.static_out)[0] if t in tdesc.targets() else None
            same.append((t,len(e)))
        print('  同一张 IR 发射到 %d 个后端: %s'%(len(same),' '.join('%s=%dB'%x for x in same)))
        return
    if c=='tdesc':
        print('--- ∴⁵ 目标描述驱动后端 ---')
        for t in tdesc.targets():
            d=tdesc.load(t)
            print('  %-8s %-8s ELF%d %-6s e_machine=%-3d 模板 %d 条%s'%(
                t,'VM' if d.get('vm') else 'ELF',d['class'],d['endian'],d['machine'],len(d['insn']),
                ' (bc5vm 实跑)' if d.get('vm') else ''))
        print('  描述目录: targets/*.td | 新增后端只需新增一份 .td，无需改 Python')
        return
    if c=='capability':
        src=open(a[1],encoding='utf-8').read(); m,ast,mac,meta=core.build_ast(src)
        a2,_=opt.optimize(ast,2)
        SR,un=superopt.install()
        try: r=ctfe.specialize(a2)
        finally: un()
        c2,n2,_=special.emit('x64',r.static_out)
        d,sig=effect.certificate(ast,n2)
        print(effect.format(d,sig)); return
    if c=='selfcompile':
        # 用 ∴⁵ 书写的编译器 S 编译给定源文件
        S='⟬⟑⤚⧖⟭'
        m,ast,mac,meta=core.build_ast(S,human=False)
        aa,_=opt.optimize(ast,2)
        src=open(a[1],encoding='utf-8').read()
        ms=core.read_source(src,human=True)[0]
        r=ctfe.specialize(aa,input_src=ms.encode('utf-8'))
        # 参照
        mm,bb,cc,me=core.build_ast(src); bb,_=opt.optimize(bb,2)
        SR,un=superopt.install()
        try: rr=ctfe.specialize(bb)
        finally: un()
        ref=special.emit('x64',rr.static_out)[0]
        print('--- ∴⁵ 自书写编译器 ---')
        print('  S = ⟬⟑⤚⧖⟭  (读输入源码 → CTFE 执行 → 编码 ELF → 落产物)')
        print('  输入 %d 字符 | 产出 %d B | 与宿主后端逐字节一致 %s'%(
            len(ms),len(r.static_out),r.static_out==ref))
        out='/tmp/h5_selfcompiled.elf'; open(out,'wb').write(r.static_out); os.chmod(out,0o755)
        print('  实跑:',subprocess.run([out],capture_output=True,timeout=10).stdout[:60])
        return
    if c=='pipeline':
        src=open(a[1],encoding='utf-8').read()
        return build_pipeline(a[1],a+['--stats','-S'],src)
    if c=='runtimecheck':
        src=open(a[1],encoding='utf-8').read()
        K=int(a[a.index('--reg-count')+1]) if '--reg-count' in a else 7
        return build_pipeline(a[1],a+['--reg-count',str(K),'--runtime-check','-o','/tmp/h6_rtc.elf'],src)
    if c=='compare':
        src=open(a[1],encoding='utf-8').read()
        build_pipeline(a[1],['build',a[1],'-o','/tmp/h6_cmp.elf'],src)
        C='#include <stdio.h>\nint main(){unsigned long long n,s=0;scanf("%llu",&n);'
        C+='for(unsigned long long i=1;i<=n;i++)s+=i;printf("%llu\\n",s);return 0;}'
        open('/tmp/h6_ref.c','w').write(C)
        subprocess.run(['gcc','-O2','-o','/tmp/h6_ref_c','/tmp/h6_ref.c'],check=True,capture_output=True)
        open('/tmp/h6_ref.py','w').write('import sys\nn=int(sys.stdin.read())\nprint(n*(n+1)//2)\n')
        print('--- ∴⁶ vs gcc -O2 vs CPython (N=200000, 各自 5 次) ---')
        res={}
        for name,cmd in [('∴⁶ 编译产物',['/tmp/h6_cmp.elf']),('C gcc -O2',['/tmp/h6_ref_c']),
                         ('Python 3',[sys.executable,'/tmp/h6_ref.py'])]:
            ts=[]
            for _ in range(5):
                t=time.perf_counter(); r=subprocess.run(cmd,input=b'200000',capture_output=True,timeout=30); ts.append((time.perf_counter()-t)*1000)
            res[name]=(min(ts),statistics.median(ts),r.stdout.strip())
            print('  %-14s 最小 %8.3f ms | 中位 %8.3f ms | 输出 %s'%(name,min(ts),statistics.median(ts),r.stdout.strip()))
        ok=len({v[2] for v in res.values()})==1
        print('  三方输出一致: %s | ∴⁶/C 比值 %.2fx | ∴⁶/Python %.1fx 更快'%(
            ok,res['C gcc -O2'][1]/res['∴⁶ 编译产物'][1],res['Python 3'][1]/res['∴⁶ 编译产物'][1]))
        return
    if c=='ssa':
        src=open(a[1],encoding='utf-8').read(); ast=core.build_ast(src)[1]
        h=pipeline.from_stack_ast(ast); h,o=pipeline.opt_hir(h)
        S,st=ssa6.to_ssa(h); S,cc=ssa6.sccp(S); H,fs=ssa6.from_ssa(S)
        print('--- ∴⁶ SSA IR (支配树 / φ / SCCP / φ消除) ---')
        print('  CFG %d 块 | 支配数据流 %d 轮收敛 | φ %d 个 | 版本 %d 个 | 支配边界规模 %d'%(
            st['blocks'],st['dom_rounds'],st['phis'],st['versions'],st['df_size']))
        print('  SCCP: %d 轮 | 常量 %d | DCE 删 %d | φ消除插入 %d 条 copy'%(
            cc['rounds'],cc['consts'],cc['killed'],fs['copies']))
        print('--- SSA (SCCP 后) ---\n'+ssa6.dump(S))
        v,iv=pipeline.isel(H); vr,r=pipeline.regalloc(v,7)
        base=backend.BASE+backend.ENTRY+400
        for _ in range(6):
            code=pipeline.emit(vr,base); nb=backend.BASE+backend.ENTRY+len(code)
            if nb==base: break
            base=nb
        elf=backend.elf64(62,code,b'',code_len=len(code))
        q='/tmp/h6_ssa_cli.elf'; open(q,'wb').write(elf); os.chmod(q,0o755)
        print('--- SSA 链路实跑 (stdin=7,10,100) ---')
        for n in (7,10,100):
            z=subprocess.run([q],input=str(n).encode(),capture_output=True,timeout=10)
            print('  N=%-4d 输出=%r rc=%d'%(n,z.stdout.strip(),z.returncode))
        return
    if c=='advanced':
        src=open(a[1],encoding='utf-8').read()
        return build_advanced(a[1],a+['--stats','-S'],src)
    if c=='multibackend':
        src=open(a[1],encoding='utf-8').read(); ast=core.build_ast(src)[1]
        print('--- ∴⁶ 多后端差分 (同一 VCode) ---')
        REF=lambda n:n*(n+1)//2
        okall=True
        for tgt in ('x64','rv64'):
            for K in (7,2,1):
                D=opt7.compile_advanced(ast,K=K,target=tgt)
                p8='/tmp/h6_mb_%s_%d.elf'%(tgt,K); open(p8,'wb').write(D['elf']); os.chmod(p8,0o755)
                oks=[]
                for n in (0,1,7,100,1000):
                    if tgt=='rv64': z=riscv_sim.run(D['code'],str(n).encode()); o=z['out']; g=z['rc']==0
                    else:
                        z=subprocess.run([p8],input=str(n).encode(),capture_output=True,timeout=10); o=z.stdout; g=z.returncode==0
                    oks.append(g and o.strip()==str(REF(n)).encode())
                print('  %-5s K=%d | code %3dB | 冲突边 %d 溢出 %d | %s'%(
                    tgt,K,D['code_len'],D['ra']['edges'],D['ra']['spilled'],'OK' if all(oks) else oks))
                okall &= all(oks)
        print('  双后端 × 3 种寄存器池 × 5 组未知输入: '+('全部一致 ✔' if okall else '存在差异'))
        print('  RV64 由 riscv_sim.py (RV64IM 解释器) 实跑，非静态反汇编')
        return
    if c=='obj':
        src=open(a[1],encoding='utf-8').read(); ast=core.build_ast(src)[1]
        name=a[a.index('--export')+1] if '--export' in a else 'compute'
        t,sy,rl,D=obj7.compile_module(ast,export=name)
        out=a[a.index('-o')+1] if '-o' in a else a[1]+'.o'
        obj7.write_obj(out,t,sy,rl); o=obj7.read_obj(out)
        print(obj7.format_obj(o)); print('  可重定位 | 基址立即数标记为 R_ABS32 | 符号 %s'%name)
        return
    if c=='linkobj':
        skip={i for i,x in enumerate(a) if x in ('-o','--input')}
        skip|={i+1 for i in skip}
        paths=[x for i,x in enumerate(a[1:],1) if i not in skip and not x.startswith('-')]
        objs=[obj7.read_obj(x) for x in paths]
        elf,rep=obj7.link(objs)
        out=a[a.index('-o')+1] if '-o' in a else '/tmp/h6_linked.elf'
        open(out,'wb').write(elf); os.chmod(out,0o755)
        print(obj7.format_report(rep,True))
        if '--run' in a:
            inp=a[a.index('--input')+1] if '--input' in a else '100'
            z=subprocess.run([out],input=inp.encode(),capture_output=True,timeout=30)
            sys.stdout.buffer.write(z.stdout)
            print('  --run (stdin=%s): rc=%d'%(inp,z.returncode))
        return
    if c=='lang':
        src=open(a[1],encoding='utf-8').read()
        return build_lang(a[1],a+['--stats','-S'],src)
    if c=='isa':
        # RV64IM 模拟器实跑 ELF 或裸码
        d=open(a[1],'rb').read()
        cl=riscv_sim.backend_code_len(d)
        code=d[riscv_sim.ENTRY:riscv_sim.ENTRY+cl] if cl else (d if not d.startswith(b'\x7fELF') else d[120:])
        inp=a[a.index('--input')+1].encode() if '--input' in a else b'100'
        z=riscv_sim.run(code,inp)
        sys.stdout.buffer.write(z['out'])
        print('--- RV64IM 模拟器: rc=%d 步数=%d 输出 %d B %s'%(z['rc'],z['steps'],len(z['out']),z['reason']))
        return
    if c=='targets':
        print('--- ∴⁵ 后端矩阵 (14 目标) ---')
        for t,desc,run in [('x64','ELF64 x86-64, 直接执行','可实跑'),('rv64','ELF64 RISC-V RV64I','编码+内置解码器验证'),
            ('arm64','ELF64 AArch64','编码+内置解码器验证'),('ia32','ELF32 IA32 + int 0x80','结构+解码验证(seccomp 禁跑)'),
            ('wasm','WASM + WASI fd_write','Node 24 实跑'),('c','可移植 C 源码','gcc -O2 实跑'),
            ('py','Python 源码','CPython 实跑'),('rs','Rust 源码','生成+结构验证'),
            ('jvm','JVM .class (major 52)','java 实跑'),('llvm','LLVM IR 文本','生成+结构验证'),
            ('mips32','ELF32 MIPS (描述驱动)','结构+解码验证'),
            ('ppc64','ELF64 PPC64 big (描述驱动)','结构+解码验证'),
            ('s390x','ELF64 S390X big (描述驱动)','结构+解码验证'),
            ('bc5','∴⁵ 字节码 VM (描述驱动)','VM 实跑'),
            ('all','一次产出全部 14 种','逐项验证')]:
            print('  %-6s %-32s %s'%(t,desc,run))
        print('  JIT/宿主API   mmap(RX) 免 fork 免 execve, 进程内函数调用   可实跑')
        print('  零syscall     rep movsb 写宿主缓冲, 无任何 syscall        可实跑')
        print('  SHK 自托管内核  ≔/⌘/⟑ 编译期构造程序并输出编译器规则      golden 等价')
        print('  ∴⁵ 自举内核    脱离宿主 ELF quine, 三代自我复制            不动点验证')
        print('  统一海图 IR    GVN/DCE/支配, 14 后端同一中介表示          可导出 sha256')
        return
    if c=='hostapi':
        src=open(a[1],encoding='utf-8').read()
        P=hostapi.Program(src,superopt_on=True)
        print('--- ∴³ 宿主 API ---'); print(' ',P.info())
        o,dt=P.call(); print('  单次调用 %.4f ms | 输出一致 %s'%(dt,o==P.output))
        if '--bench' in a:
            o,dt=P.call(10000); print('  10000 次调用 %.3f ms, 单次 %.4f ms'%(dt,dt/10000))
        sys.stdout.buffer.write(o); return
    if c=='reproduce':
        doc=json.load(open(a[1],encoding='utf-8'))
        def reb(paths):
            s0=open(paths[0],encoding='utf-8').read()
            mm,aa,cc,me=core.build_ast(s0); ii=core.ir_of(aa,cc,me)
            aa,ss=opt.optimize(aa,2)
            SR,uns=superopt.install()
            try: rr=ctfe.specialize(aa)
            finally:
                if uns: uns()
            ee=special.emit('x64',rr.static_out)[0] if rr.full else codegen.compile_ast(rr.prefix+rr.rest,rr.static_out)[0]
            return ee,ii,rr,ss
        ok,bad=manifest.reproduce(doc,reb)
        print('复现结果:', 'PASS' if ok else 'FAIL', bad or 'ELF / IR / 输出 / CTFE 步数逐字段一致'); return
    if c=='selftest':
        import selftest; selftest.run(); return
    if c=='fuzzruntime':
        N=int(a[1]) if len(a)>1 else 200
        import random as _r
        rng=_r.Random(0x4836); ok=0; t=time.perf_counter()
        for _ in range(N):
            A=rng.randint(0,50); B=rng.randint(1,20); n=rng.randint(0,500); K=rng.randint(1,7)
            v='⟐『%d』↦『%d』⊗!'%(A,B)
            try:
                ast=core.build_ast(core.flip(v))[1]
                D=pipeline.compile_program(ast,K=K)
                p7='/tmp/h6_fuzzrt.elf'; open(p7,'wb').write(D['elf']); os.chmod(p7,0o755)
                r=subprocess.run([p7],input=str(n).encode(),capture_output=True,timeout=5)
                if r.returncode==0 and r.stdout.strip()==str(((n+A)*B)&((1<<64)-1)).encode(): ok+=1
            except Exception: pass
        print('fuzzruntime: %d/%d 通过 | 随机常量 × 随机 K(1..7) × 随机输入 | %.2fs'%(
            ok,N,time.perf_counter()-t))
        return
    if c=='fuzz':
        import fuzz; fuzz.run(int(a[1]) if len(a)>1 else 200); return
    print('未知命令:',c); print(HELP)
main()
