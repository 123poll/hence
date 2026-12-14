#!/bin/sh
cd "$(dirname "$0")" || exit 1
echo "================== ∴⁶ demo (继续升级·补齐版) =================="
printf '\n[1] 工具链自检 (131 项)\n';  python3 h6.py selftest || exit 1
printf '\n[2] 随机程序回归\n';         python3 h6.py fuzz 300 || exit 1
printf '\n[3] 随机运行时差分 fuzz\n'; python3 h6.py fuzzruntime 400 || exit 1
printf '\n[4] 正规流水线各阶段\n';    python3 h6.py pipeline examples/sum_runtime.h1 | head -14 || exit 1
printf '\n[5] ★ SSA IR / SCCP / φ消除 链路\n'; python3 h6.py ssa examples/sum_runtime.h1 | head -34 || exit 1
printf '\n[6] ★ build --ssa 实跑验证\n'; python3 h6.py build examples/sum_runtime.h1 --ssa --runtime-check --input 100 -o /tmp/h6d_ssa.elf | tail -12 || exit 1
printf '\n[7] ★ 升级流水线 (BURS/coalesce/调度)\n'; python3 h6.py advanced examples/sum_runtime.h1 | head -16 || exit 1
printf '\n[8] ★ 双后端差分 (RV64 模拟器实跑)\n'; python3 h6.py multibackend examples/sum_runtime.h1 || exit 1
printf '\n[9] ★ 独立编译 + 静态链接\n'; python3 h6.py obj examples/sum_runtime.h1 --export compute -o /tmp/h6d_c.o; python3 -c "import sys;sys.path.insert(0,'.');import obj7;t,s,r=obj7.make_main_module('compute');obj7.write_obj('/tmp/h6d_m.o',t,s,r)"; python3 h6.py linkobj /tmp/h6d_m.o /tmp/h6d_c.o -o /tmp/h6d.elf --run --input 100 || exit 1
printf '\n[10] ★ 浮点 / 字符串 / 十六进制 / 堆\n'; for f in float_runtime float_mul string_io heap_runtime mixed_io float_loop; do printf '  %-16s ' $f; python3 h6.py build examples/$f.h1 --run --input 7 -o /tmp/h6d_$f.elf 2>/dev/null | tail -2 | tr '\n' ' '; echo; done
printf '\n[11] ★ RV64IM 模拟器\n';      python3 h6.py isa /tmp/h6_mb_rv64_7.elf --input 7 || exit 1
printf '\n[12] 与 gcc -O2 / CPython 对比\n'; python3 h6.py compare examples/sum_runtime.h1 | tail -6 || exit 1
printf '\n[13] 未知输入交叉验证\n';    python3 h6.py runtimecheck examples/branch_loop.h1 --reg-count 2 | tail -12 || exit 1
printf '\n[14] 溢出路径 K=1\n';        python3 h6.py build examples/sum_runtime.h1 --reg-count 1 --advanced --stats --runtime-check | tail -18 || exit 1
printf '\n[15] 后端矩阵\n';            python3 h6.py targets | head -20 || exit 1
printf '\n[16] 自举不动点\n';          python3 h6.py bootstrap | tail -6 || exit 1
printf '\n[17] 自书写编译器\n';        python3 h6.py selfcompile examples/fizz.h1 || exit 1
printf '\n[18] 统一海图 IR / 描述驱动 / 能力证书\n'; python3 h6.py sea examples/partial.h1 | head -3; python3 h6.py tdesc; python3 h6.py capability examples/avx2.h1 | head -6 || exit 1
printf '\n[19] 零 syscall / 超编译 / 重写规则\n'; python3 h6.py zerocall examples/fizz.h1 --bench | head -4; python3 h6.py build examples/superbig.h1 --run --stats | head -5; python3 h6.py build examples/rewrite.h1 --run --stats | head -12 || exit 1
printf '\n[20] 一次产出 14 种形态\n'; python3 h6.py build examples/fizz.h1 --target all -o /tmp/h6demo.elf | tail -17 || exit 1
printf '\n[21] 构建清单与复现\n';    python3 h6.py build examples/fizz.h1 --manifest /tmp/h6mf.json >/dev/null && python3 h6.py reproduce /tmp/h6mf.json || exit 1
printf '\n[22] 基准 + ∴⁶ 段\n';     python3 bench.py | tail -34 || exit 1
printf '\n[23] 完整回归\n';           ./tests/run_tests.sh || exit 1
echo "================== done =================="
