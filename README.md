# ∴⁵ Hence Five

**A small experimental language and compiler toolchain for exploring compile-time computation, self-description, and portable code generation.**

Hence Five combines a Python-hosted compiler with a compact symbolic language, compile-time evaluation, a shared Sea-of-Nodes IR, and a multi-target backend. It is an experiment in compiler construction—not a production compiler or a fully self-hosting toolchain.

[简体中文](#简体中文) · [Quick start](#quick-start) · [Architecture](#architecture) · [Limitations](#limitations)

## What makes it interesting

- **Compile-time evaluation:** specialize supported programs during compilation and compare generated output with runtime execution.
- **A shared IR:** build a Sea-of-Nodes representation with value numbering and dead-code elimination, then inspect or export it.
- **Multiple output targets:** generate artifacts for 14 named targets; execution and validation depth varies by target.
- **Self-description experiments:** compile sample programs written in ∴⁵ and run a small ELF self-copying fixed-point demonstration.
- **Inspectable checks:** deterministic build checks, IR export, backend validation, and a capability/syscall analysis command.

## Quick start

Requires Python 3. Run a sample program on Linux x86-64:

```sh
python3 h5.py build examples/hello.h1 --target x64 --run
```

Explore the toolchain:

```sh
python3 h5.py targets
python3 h5.py sea examples/partial.h1
python3 h5.py selfcompile examples/fizz.h1
python3 h5.py bootstrap
python3 h5.py capability examples/hello.h1
```

Run the built-in checks:

```sh
python3 h5.py selftest
bash tests/run_tests.sh
```

Some optional targets and demos use external tools such as Node.js, GCC, or Java. Availability depends on the selected command and target.

## Architecture

### Language and compile-time execution

The `.h1` examples exercise compile-time evaluation, rewriting, specialization, and program output. The compiler can also compile a small compiler-logic program written in ∴⁵:

```sh
python3 h5.py selfcompile examples/fizz.h1
```

The project reports byte-for-byte agreement with the host backend for eight sample programs. This does **not** mean the Python compiler itself is compiled by ∴⁵.

### Shared Sea-of-Nodes IR

`sea.py` represents data and effect dependencies in a graph. Its current optimization and inspection features include common-subexpression value numbering, dead-code elimination, deterministic JSON export, and emission to supported targets.

```sh
python3 h5.py sea examples/partial.h1 --json /tmp/partial-ir.json
```

### Targets and target descriptions

The toolchain names 14 targets: `x64`, `rv64`, `arm64`, `ia32`, `wasm`, `c`, `py`, `rs`, `jvm`, `llvm`, `mips32`, `ppc64`, `s390x`, and `bc5`.

The implementation and validation depth is not uniform. Several targets have executable examples or runtime checks; others currently provide encoding, decoding, or structural validation only. The `.td` files for the newly described targets cover a deliberately small instruction template, not general-purpose instruction selection.

### Self-description and capability analysis

`bootstrap.py` demonstrates a small ELF payload that reproduces itself across stages. Separately, `selfcompile` compiles supported ∴⁵ source programs. These are useful compiler experiments, but they do not form a complete self-hosting compiler.

`h5.py capability <file>` reports inferred effects and checks selected syscall patterns against an allowlist. This is a **static analysis aid only**: it does not install kernel filtering, sandbox a program, or provide a security guarantee.

## Validation

The built-in self-test suite currently reports **83 passed, 0 failed**:

```sh
python3 h5.py selftest
```

The regression suite currently reports **195 passed, 0 failed**:

```sh
bash tests/run_tests.sh
```

Results can vary with available host tools and environment.

## Limitations

- The compiler, CTFE engine, and code generators are hosted in Python; the compiler is not fully self-hosting.
- Compiling the compiler itself reaches a deliberate meta-execution depth guard; a complete self-compilation bootstrap is not implemented.
- Several non-host targets are validated structurally rather than executed on their native hardware or an emulator.
- The target-description backend supports only a minimal template today, not arbitrary control flow or a complete instruction selector.
- Capability and syscall checks are limited static analyses, not enforcement mechanisms.
- Performance depends on the workload, host, and measurement method. Treat benchmark figures as exploratory rather than portable comparisons.

## 简体中文

**Hence Five（∴⁵）是一个用于探索编译期计算、自描述与多目标代码生成的实验性语言和编译工具链。**

它以 Python 作为宿主，包含 ∴⁵ 符号语言、编译期求值、统一的海图（Sea-of-Nodes）IR，以及多个代码生成目标。项目重点是可检查的编译器实验，不是生产级编译器，也尚未实现完整自举。

### 主要特点

- 编译期求值与特化，可对照部分程序的编译期和运行时结果。
- 统一海图 IR，支持值编号、死代码消除和确定性 JSON 导出。
- 声明 14 个代码生成目标；各目标的实现与验证成熟度不同。
- 自描述实验：编译用 ∴⁵ 编写的示例程序，并演示小型 ELF 自复制不动点。
- 提供自检、回归、IR 导出和能力/系统调用静态分析命令。

### 快速开始

需要 Python 3。在 Linux x86-64 上编译并运行示例：

```sh
python3 h5.py build examples/hello.h1 --target x64 --run
```

运行自检和回归：

```sh
python3 h5.py selftest
bash tests/run_tests.sh
```

其他常用命令：

```sh
python3 h5.py targets
python3 h5.py sea examples/partial.h1
python3 h5.py selfcompile examples/fizz.h1
python3 h5.py bootstrap
python3 h5.py capability examples/hello.h1
```

部分目标和演示需要 Node.js、GCC 或 Java 等外部工具。

### 项目边界

- 宿主编译器、CTFE 引擎和代码生成器仍由 Python 实现；用 ∴⁵ 编写的编译器逻辑能编译示例，但这不等于 Python 编译器已由 ∴⁵ 完全取代。
- 编译器编译自身会触发元执行深度保护；尚未形成完整自编译闭环。
- 若干目标目前只有编码、解码或结构验证，没有在对应硬件或模拟器上实跑。
- `.td` 描述驱动后端目前仅覆盖极简模板，并非完整指令选择器。
- 能力/系统调用检查只是有限的静态分析，不会设置内核过滤或隔离运行程序，也不构成安全保证。
- 性能数据受工作负载、主机和测量方法影响，不应视为可移植的性能承诺。

## License

MIT. See [LICENSE](LICENSE).
