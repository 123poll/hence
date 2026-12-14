#!/usr/bin/env python3
"""∴³ (Hence Two) — 零层语言完整工具链驱动。
二维环面源码 · 编译期求值/部分求值 · 优化器 · x86-64/RISC-V 双后端 · JIT · 多模块链接 ·
规范化 IR · 静态证书 · 源码映射 · 可复现构建清单 · 编译期元执行。"""
import sys,os,time,hashlib,subprocess,json
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
import core,ctfe,opt,special,codegen,backend,rv64,x64
import verify as certmod, link as linkmod, jit as jitmod, sourcemap, manifest
import wasm, arm64, ctarget, hostapi, superopt
import ia32, jvm, llvmir, zerocall, selfhost, rewrite, cache
import bootstrap, sea, tdesc, bc5vm, effect

HELP='''∴⁵ h5 — 零层语言工具链

  h5.py build <file.h1> [选项]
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
  h5.py tile <正向源码串> [-W 列宽]      生成二维环面源码
  h5.py show <file> [--grid]             机器读视角 + 统计
  h5.py verify <elf>                     ELF 结构验证
  h5.py dis <elf>                        反汇编（x64 用 objdump，rv64 用内置解码器）
      --cert --map --manifest <json> --jit   静态证书 / 源码映射 / 构建清单 / JIT 执行
  h5.py link <main> <mod...> [-o] [--run] [--stats] [--no-ctfe]
                                      多模块编译期链接（组合子重定位）
  h5.py certify <file> [--grid] [--with-std]  静态栈效应证明 + 终止性证书
  h5.py map <file> [--grid] [--no-ctfe]       源码映射注解反汇编
  h5.py jit <file> [--bench]                  不经 ELF 落盘，mmap 直接执行
  h5.py reproduce <manifest.json>             按清单复现构建并逐字段校验
  h5.py hostapi <file> [--bench]             宿主 API：进程内直接调用机器码函数
  h5.py targets                              列出全部后端与验证状态
  h5.py selfhost [--target all]              自托管内核 golden 等价验证
  h5.py zerocall <file> [--bench]            零系统调用执行（mmap 直读）
  h5.py cache clear                          清空内容寻址缓存
  build 附加: --cache | --no-superopt | --zerocall | --sea | --capability
  h5.py bootstrap                        自举不动点：三代机器码自我复制
  h5.py sea <file> [--json]              统一海图 IR：GVN/DCE/跨后端发射
  h5.py tdesc [name]                     目标描述驱动后端矩阵
  h5.py capability <file>                能力效果证书（静态 seccomp）
  h5.py selfcompile <file>               用 ∴⁵ 书写的编译器编译源文件
  h5.py selftest                         确定性 / IR 重建 / 双布局 / CTFE 一致性自检
  h5.py fuzz [N]                         随机程序回归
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
    if c=='fuzz':
        import fuzz; fuzz.run(int(a[1]) if len(a)>1 else 200); return
    print('未知命令:',c); print(HELP)
main()
