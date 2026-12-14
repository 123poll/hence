#!/bin/sh
cd "$(dirname "$0")" || exit 1
echo "================== ∴⁵ demo (换代版) =================="
printf '\n[1] 工具链自检 (83 项)\n';     python3 h5.py selftest || exit 1
printf '\n[2] 随机程序回归\n';            python3 h5.py fuzz 300 || exit 1
printf '\n[3] 后端矩阵 (14 目标)\n';     python3 h5.py targets || exit 1
printf '\n[4] ★ 自举不动点：三代机器码自我复制\n'; python3 h5.py bootstrap || exit 1
printf '\n[5] ★ 自书写编译器编译源文件\n'; python3 h5.py selfcompile examples/fizz.h1 || exit 1
printf '\n[6] ★ 统一海图 IR\n';          python3 h5.py sea examples/partial.h1 || exit 1
printf '\n[7] ★ 目标描述驱动后端\n';     python3 h5.py tdesc || exit 1
printf '\n[8] ★ 能力效果证书\n';         python3 h5.py capability examples/avx2.h1 || exit 1
printf '\n[9] 零系统调用执行\n';         python3 h5.py zerocall examples/fizz.h1 --bench | head -6 || exit 1
printf '\n[10] 超编译 10^15 次迭代\n';   python3 h5.py build examples/superbig.h1 --run --stats || exit 1
printf '\n[11] 用户级重写规则\n';        python3 h5.py build examples/rewrite.h1 --run --stats || exit 1
printf '\n[12] 自托管内核 golden 等价\n'; python3 h5.py selfhost --target all || exit 1
printf '\n[13] 描述驱动 VM 后端实跑\n';  python3 h5.py build examples/fizz.h1 --target bc5 --run | head -8 || exit 1
printf '\n[14] 描述驱动 ELF 后端\n';     for t in mips32 ppc64 s390x; do python3 h5.py build examples/hello.h1 --target $t --stats | head -4; done || exit 1
printf '\n[15] 一次产出 14 种形态\n';   python3 h5.py build examples/fizz.h1 --target all -o /tmp/h5demo.elf | tail -18 || exit 1
printf '\n[16] 静态证书 + 源码映射\n';  python3 h5.py certify examples/bench.h1 | head -10; python3 h5.py map examples/sum.h1 --no-ctfe | head -6 || exit 1
printf '\n[17] 多模块链接\n';            python3 h5.py link examples/link_main.h1 lib/mod_square.h1 lib/mod_cube.h1 --run --stats | tail -10 || exit 1
printf '\n[18] 构建清单与复现\n';       python3 h5.py build examples/fizz.h1 --manifest /tmp/h5mf.json >/dev/null && python3 h5.py reproduce /tmp/h5mf.json || exit 1
printf '\n[19] 基准 + 换代段\n';        python3 bench.py || exit 1
printf '\n[20] 完整回归 (195 项)\n';   ./tests/run_tests.sh || exit 1
echo "================== done =================="
