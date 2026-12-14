# ∴⁶ᵃ — Hence Six a：慢磨小版本

> **版本号规则**：数字进位（∴⁶ → ∴⁷）只留给特别大的跨步，不因小改进跳号；
> 小步升级用字母后缀 ∴⁶ᵃ / ∴⁶ᵇ / … / ∴⁶ᶻ，按轮次往后排。
> 文件名 `h6.py`、`h6c` 等是工具名，不是版本号，不跟着改。

> 本代 **∴⁶ᵃ** 收录从「仍叫 6」之后的几轮慢磨，每轮只做够用的一块：
> - 补齐与 SSA IR（§4b、§8 之前）
> - 把编译器本体搬出 Python → 原生 ELF `h6c`（§8）
> - 给 `h6c` 补结构化循环与静态检查精度（§8b）
> - 把编译器源码写进 ∴，产出 `h6c_stage1.h6`（§8c）
>
> 这些合起来仍不是"大跨步"，所以**不叫 7，叫 6a**。下次再磨一轮就是 6b。

> 上一代 `∴⁶` 把主线改成正规编译流水线，并在 §5 列了**仍缺什么**。
> 这一轮逐条去补：不是加选项，是把「只有 x64 有真后端 / 规则表 ISEL / 无 SSA / 无链接器 /
> 无浮点堆与富 I/O / 无 RISC-V 实跑」这些洞填成可实跑、可验证的子系统。

---

## 0. 补齐对照（对 ∴⁶ §5）

| ∴⁶ §5 的缺口 | ∴⁶ 状态 |
|---|---|
| 1. 只有 x86-64 走正规流水线 | ✅ **RV64 走同一套前端/HIR/OPT/ISEL/RA**，独立 RV64IM 发射器；另有 RV64IM 指令集解释器**实跑** |
| 2. 宿主编译器仍是 Python | ❌ 仍缺（诚实保留） |
| 3. 规则表非 BURS、无 coalescing/调度 | ✅ **BURS 风格最小代价树覆盖** + **George coalescing** + **块内列表调度** |
| 4. 无浮点 / 堆 / 函数栈帧；I/O 只十进制整数 | ✅ **IEEE754 双精度**、**bump 堆 + 堆读写**、**字符串 / 十六进制 / 静态数据段**；函数栈帧与结构体仍缺 |
| 4b. 无独立编译与目标文件链接 | ✅ **H6OBJ 可重定位目标文件 + 静态链接器**（符号解析、R_PC32/R_ABS32、未定义报错） |
| 5. （已补齐，见 §4b）线性块级 CFG → 可选 SSA | ✅ **SSA IR**：CFG/支配树/支配边界/Cytron φ/版本重命名/**SCCP**/φ 消除，且能走完整链路实跑 |
| 6. 描述驱动后端极简模板、无 qemu 实跑 | ✅ **RV64 由自写 RV64IM 解释器实跑**（非反汇编）；其余架构仍无实跑 |

数字：自检 **105 → 131**，回归 **253 → 292**，示例 **33 → 39**，正规流水线后端 **1 → 2**，语言原语 **+9**，
新增 **SSA 中间表示**（本轮继续升级的部分）。

---

## 1. 后端无关正规流水线（`rv64pipe.py` + `riscv_sim.py`）

∴⁶ 的 x64 流水线产生的**同一份物理化 VCode**，经 `rv64pipe.remap_x64` 重映射到 RV64 寄存器池后，
由独立编码器发射为 RV64IM ELF64：10 个可分配寄存器、4 个溢出临时、`ecall` 裸系统调用、内联十进制解析与 itoa。

关键是写了 **RV64IM 指令集解释器**（32 寄存器、内存、ecall read/write/exit），
让历代"无 qemu，只做编码与静态反汇编验证"变成**真跑**：

```
h6.py multibackend examples/sum_runtime.h1
  x64   K=7 | code 236B | 冲突边 10 溢出 0 | OK
  x64   K=2 | code 292B | 冲突边 10 溢出 3 | OK
  x64   K=1 | code 327B | 冲突边 10 溢出 4 | OK
  rv64  K=7 | code 192B | 冲突边 10 溢出 0 | OK
  rv64  K=2 | code 224B | 冲突边 10 溢出 3 | OK
  rv64  K=1 | code 244B | 冲突边 10 溢出 4 | OK
  双后端 × 3 种寄存器池 × 5 组未知输入: 全部一致 ✔
```

`h6.py isa <elf>` 可单独让解释器跑 RV64 ELF；`python3 h6.py build ... --advanced --target rv64pipe` 走 RV64 升级流水线。

---

## 2. 优化器升级（`opt7.py`）

| pass | 做法 | sum_runtime 实测 |
|---|---|---|
| **coalescing** | HIR 活跃性 → 冲突图 → George 判据合并 copy 两端 → union-find 替换 | 合并 **4** 个 φ 搬运 |
| **BURS 树覆盖** | 块内 HIR 拓扑序滑动窗口，规则声明窗口/发射序列，选**省下指令数最多**者；规则含 `LEA3`（两级加法树）、`ALUI`、`SHLI`、`BINCMP` | 经典 23 条 → **17 条**，省 2 条 + 窥孔 |
| **列表调度** | 块内 RAW/WAR/WAW 依赖 DAG + 就绪列表；副作用/控制为栅栏不跨越 | 重排 **2** 条 |

```
h6.py advanced examples/sum_runtime.h1
  前端 HIR   : 17 条 / 9 vreg
  coalescing : 合并 4 个 copy (George 判据, 3 轮)
  BURS 树覆盖: 17 条 | 多级覆盖 / 省 2 条
  列表调度   : 重排 2 条
  寄存器分配 : 5 节点/10 边/5 色/溢出 0
```

---

## 3. 独立编译与静态链接（`obj7.py`）

`H6OBJ` 自带符号表（定义/未定义）与重定位表；链接器做段布局 → 全局符号解析 → 重定位应用 → ELF64。

```
h6.py obj examples/sum_runtime.h1 --export compute -o compute.o
h6.py linkobj main.o compute.o -o linked.elf --run --input 100

模块 2 | 合并 text 296 B | 全局符号 3 | 重定位 2 | 未定义引用 2
入口 main @ text+0 | 未解析错误: 无
  compute        R_PC32   @1  = 0x0000000e      (call rel32)
  __scratch_base R_ABS32  @21 = 0x004001a0      (基址立即数)
```

`main.o` 里是真正的 `call rel32`；`compute.o` 是流水线产物，但基址立即数被标记为 `R_ABS32`，
链接后由链接器回填到合并段的 scratch 起点。5 个程序 × 6 组输入验证与单模块一致；未定义符号会被拒绝。

---

## 4. 语言能力补齐（`lang7.py`）

新原语（只在正规流水线启用，旧的 CTFE/静态封装路径不受影响）：

| 符号 | 含义 | 发射 |
|---|---|---|
| `𝔽` | int → IEEE754 double（位模式） | `cvtsi2sd` + `movq` |
| `⨁` `⨂` | 双精度加 / 乘 | `movq xmm` + `addsd` / `mulsd` |
| `⁊` | 输出 64 位**十六进制位模式** | 内联 `rol`+nibble→ASCII + write |
| `『text』‼` | 输出静态字符串 | 静态**数据段** + `lea rip-relative` + write |
| `『N』⍮` | bump 分配 N 字节，返回相对基址指针 | 堆指针槽 + `add` |
| `⍿` `⍾` | 堆读 / 堆写 | `r10 = r15+ptr; mov` |

```
float_runtime   ⟐𝔽『3』𝔽⨁⁊        N=7 → 4024000000000000  (= 10.0 的 IEEE754 位模式)
float_mul       ⟐𝔽『2』𝔽⨂⁊        N=7 → 402C000000000000
string_io       『Hello, Hence7!』‼  → Hello, Hence7!   (数据段 14 B)
heap_runtime    『8』⍮∘⟐⍾⍿!       alloc→存→取→十进制输出
mixed_io        『n=』‼⟐!           字符串 + 十进制混合
float_loop      运行时累加后转 double → 位模式
```

6 个程序 × 4 组输入全对；浮点结果用 Python `struct.pack('<d')` 逐位比对。

---

## 4b. SSA 形式 IR（`ssa6.py`，本轮继续升级）

补的是上一版 README §5 第 5 条「线性块级 CFG，非 SSA」。插入点：

```
HIR → [SSA 构造] → SSA 上 SCCP → [φ 消除] → HIR → ISEL / RA / EMIT
```

| 步骤 | 做法 | sum_runtime 实测 |
|---|---|---|
| CFG / 支配 | 迭代支配数据流到不动点、idom 树、支配边界 | 3 块，2 轮收敛，支配边界规模 1 |
| φ 插入 | Cytron 式：变量 def 块集合 + 支配边界 worklist | **5 个 φ**，含循环回边参数 |
| 重命名 | 支配树 DFS + 变量版本栈，使用/定义改 SSA 名 | 11 个版本 |
| SCCP | SSA 上稀疏常量传播（常量格迭代）+ DCE | 2 轮，4 个常量，删 3 条纯定义 |
| φ 消除 | φ 参数降级为前驱块末尾 copy，SSA 名降级为普通 vreg | 4 条 copy |

```
h6.py ssa examples/sum_runtime.h1
  CFG 3 块 | 支配数据流 2 轮收敛 | φ 5 个 | 版本 11 个
  SCCP: 2 轮 | 常量 4 | DCE 删 3 | φ消除插入 4 条 copy
  --- SSA 链路实跑 ---  N=7 → 28, N=10 → 55, N=100 → 5050
```

SSA 链路产物对 5 个程序 × 6 组未知输入与原流水线一致。诚实说明：SSA 带来的是**优化能力**
（SCCP 在 SSA 上做稀疏传播，不必全程序反复扫描），不是让代码变小——φ 消除会插回 copy，
产物 245 B 略大于经典路径 226 B。

---

## 5. CLI

```bash
./demo.sh                                     # 20 段一键演示
python3 h6.py ssa <file>                      # SSA 构造/SCCP/φ消除/实跑验证
python3 h6.py build <file> --ssa --runtime-check -o <elf>
python3 h6.py advanced <file> [--target rv64pipe] [--reg-count K]
python3 h6.py multibackend <file>              # x64 / RV64 模拟器双后端差分
python3 h6.py obj <file> --export NAME -o <x.o>
python3 h6.py linkobj <objs...> -o <elf> --run [--input N]
python3 h6.py lang <file> [--reg-count K]      # 扩展语言
python3 h6.py isa <elf> [--input N]            # RV64IM 模拟器实跑
python3 h6.py build <file> --advanced --runtime-check --input 100
# 含扩展符号的源码会自动走 lang7 流水线；含 ⟐ 的走 ∴⁶ 流水线
python3 h6.py compare / runtimecheck / pipeline / fuzzruntime / selftest / fuzz
# ∴⁵/∴⁶ 的 targets / bootstrap / selfcompile / sea / tdesc / capability /
# zerocall / hostapi / link / certify / map / jit / reproduce / tile / show / verify / dis 全部保留
```

`h1.py` … `h6.py` 均为兼容入口，转发到 `h6.py`。

---

## 6. 实测汇总

```
自检 131/131 | 回归 296/296 | fuzz 1000/1000 | fuzzruntime 400/400 | h6c 差分 300/300
5 程序 × 2 后端 × 2 种 K × 6 组未知输入：全对
双后端 × 3 种 K × 5 组输入：全一致（RV64 为模拟器实跑）
6 扩展语言程序 × 4 组输入：全对
链接器 5 程序 × 6 组输入：与单模块一致

∴⁶ ELF 0.507 ms | C gcc -O2 1.606 ms | Python 3 17.40 ms (N=200000，真的循环)
三方输出一致 True | ∴⁶ 比 C 快约 3.2x，比 Python 快约 34x
```

---

## 7. 仍缺什么（不粉饰）

1. **完全自托管仍缺**：`h6c` 运行时已脱离 Python（见 §8），但 stage0 引导器仍是 Python；
   HIR/优化/ISEL/RA/两套 EMIT 的工具链主体也仍是 Python。
   现在已有**一份用 ∴ 机器源码写的编译器**（`h6c_stage1.h6`，由 `h6c` 编译），
   但 `h6c(编译器源码) == h6c` 这个最终自举测试仍未成立：stage1 只编译 `0 1 + !` 子集，
   源码里没有 `/ : @ W A` 等原语的规则，所以**它不能编译自己**。没包装成成功。
2. **14 个后端里只有 x64 与 RV64 有正规流水线**；其余 12 个仍是静态输出封装或 `.td` 描述驱动模板。
3. **函数栈帧、结构体、独立 ABI** 仍缺；组合子仍靠编译期内联，堆是 bump 分配（无 free）。
4. BURS 是**块内滑动窗口最小代价覆盖**，不是完整 BURS 自动机 / SSA 上的全局树 DP；CFG 本身仍是线性块级，SSA 是可选上层（§4b）。
5. 指令调度是块内列表调度，无软件流水、无寄存器轮换、无显式 coalescing 后的二次着色迭代；
   SSA 只到 φ 消除，没有 SSA 上的全局值编号 / GVN-PRE / 循环不变量外提。
6. 浮点只支持双精度的 `fadd/fmul` 与 int→double 转换；输出是位模式十六进制，没有十进制浮点格式化。
7. 目标文件是自定义 `H6OBJ`，不是 ELF 可重定位对象；无弱符号/COMMON/归档库/动态链接。
8. IA32 / ARM64 / MIPS32 / PPC64 / S390X 仍无 qemu 实跑（沙箱 seccomp 拦 `int 0x80`）；Rust/LLVM 无 rustc/llc。
9. 继承限制：单 `PT_LOAD` 为 RWE、1 MiB scratch、`pmulld` 需 SSE4.1、CTFE 步数上限 6000 万。


---

## 8. 真正：把编译器从 Python 里搬出来（`h6c`）

之前所有"编译器"都是 Python 模块：前端、优化、寄存器分配、发射器全在 Python 里，
产物要生成，必须先有 Python 解释器。那不算一个**编译器本体**，算一套用 Python 写的工具链。

这一轮做了 `h6c`：**一个 4990 B 的原生 x86-64 ELF 编译器**，运行时
不调用 Python、不调用 gcc/as/ld/libc，不动态链接（`ldd` 报 `not a dynamic executable`），
单 `PT_LOAD`，只有 read / write / exit 三类 syscall。

它的内部是真正的编译流程，不是打印常量：

```
read(stdin) → 逐字节词法 → 256 项规则表查表（指令选择）
→ 栈效应检查（深度为负即拒绝，rc=2）→ 发射 x86-64 字节串
→ 回填 ELF64 头的 entry / filesz / memsz → write(stdout) → exit
```

规则表（4096 B）与发射字节（209 B）**就嵌在它自己的 ELF 里**；从 `h6c` 二进制中提取出来，
与 `h6c_bootstrap.py` 重建的池逐字节一致，且重建出的 ELF 与 `h6c` sha256 相同——自描述、确定性。

**证据（不是演示，是差分验证）**
- `python3 h6c_verify.py 200`：200 个**随机生成、从未见过**的 ∴ 机器源码，
  全部编译成功；产物实跑输出与独立 Python 参考解释器 **200/200 一致**；两次编译哈希 **200/200 相同**
- 60 个同源码与 `∴⁶` 正规流水线（`pipeline.py`）产物逐组输入比对：**60/60 一致**
- 栈下溢 `+!`、`!` 被静态检查拒绝，rc=2
- 规则表字节级自描述、引导器重建一致

```bash
printf '11+!' | ./h6c > p.elf && chmod +x p.elf && ./p.elf       # 2
printf '?1+!' | ./h6c > p.elf && chmod +x p.elf && echo 7 | ./p.elf # 8
python3 h6c_verify.py 200
python3 h6c_bootstrap.py h6c_new      # 重新引导，sha 应与 h6c 相同
```

机器源码是 ∴ 符号的单字节 ASCII 编码（人类侧仍需倒序书写）：
`0=⊥ 1=⊤ +=↦ -=↤ *=⊗ D=∘ S=↷ X=∖ ?=⟐ !=输出`。

**还差什么才叫完全自托管**：`h6c` 的 stage0 引导器仍是 Python（只跑一次，运行时不再需要）；
虽然已经能"用 ∴ 写编译器、由 h6c 编译"（§8c），但那份编译器还不能编译自己。
§7 第 1 条照实留着。

---

## 8b. 慢磨一轮：给 `h6c` 补结构化循环

上一轮明确留的缺口是「`h6c` 的源码子集没有循环」。这一轮只补这一块，顺手把静态检查磨准。

**做法**：规则表每条 16 B 的第 4 字段从 padding 改成 `meta = kind | need<<8`。
- `kind=1`（`[`）：只把当前输出偏移压进编译器自己的标签栈（scratch 0x400 起），**不发射字节**
- `kind=2`（`]`）：弹标签，发射 `pop rax; test rax,rax; jnz rel32`，并在运行时**自己计算并回填
  rel32**（`rel = start - (OLEN+10)`，代码段 vaddr 偏移与文件偏移一致，可直接算）
- `need`：规则声明所需最小栈深，主循环 `cmp depth,need; jb ERR`，操作数不足直接拒绝
- 收尾检查标签栈非空即拒绝（未闭合 `[`）

新原语：`<` `=` `&` `|` `^` `~`（比较用 `setl`/`sete`，有符号口径与 ∴⁶ 主体的 `CC` 一致），
规则数 10 → 16，规则数据段 209 → 260 B，`h6c` 5297 → 5313 B。

**证据**：
- `python3 h6c_verify.py 300`：300 个随机新源码（35% 含可终止结构化循环），
  编译成功 300、实跑输出与独立参考解释器 **300/300 一致**、两次编译哈希 300/300 相同
- `11+1+[D!1-D]X` → `3 / 2 / 1`，反汇编产物里有真 `jne` 回跳，迭代次数可观测
- 静态拒绝 `+!` `!` `1<` `未闭合[` 全部 rc=2
- 60 个共享子集同源码与 ∴⁶ 正规流水线产物 60/60 一致
- 规则池逐字节自描述、`h6c_bootstrap.py 重建` sha256 一致

磨的过程里差分验证抓到两个真问题：新规则没进规则数据段（被静默忽略），
以及有符号 `setl` 与参考解释器的无符号 `<` 口径不一致。都已修，没盖过去。


---

## 8c. 再慢磨一轮：把编译器源码搬进 ∴

用户要的是"整个源码几乎不依赖 Python，不想用别的语言"。这一轮只做这一块：不换语言，
把编译器**源码本身**写成 ∴ 机器源码，让编译链只剩原生 ELF。

**先补齐 `h6c` 源码语言**（不新增任何语言/运行时依赖）：
- 规则表从 24 项**填满 256 项**：所有未被占用的字节都变成「字节字面量 `push imm8(ord(c))`」，
  ∴ 源码从此能写任意常量字节
- 新原语 `,` 读全部输入、`.` 输出单字节、`@` 读字节内存、`:` 写字节内存、
  `W` 读 32 位内存、`H` 左移 4、`B` 右移 8、`A` 一次写出缓冲
- `{` `}` 条件块（编译期回填 `jz rel32`），配合已有的 `[` `]` 循环，
  规则表第 4 字段从 padding 改成 `meta = kind | need<<8`，栈效应检查精确到"操作数需求"
- 修了一个真实布局冲突：源码缓冲 `[r15+0x100, +65536]` 覆盖了 0x400/0x600 处的标签栈，
  长源码会段错误；标签栈挪到 0x12000/0x13000

`h6c` 6142 B，`python3 h6c_verify.py 300` 300/300 与独立参考解释器一致、确定性 300/300，
静态拒绝 4/4。

**然后写 `h6c_stage1.h6`**（5965 B 纯 ∴ 机器源码，`gen_stage1.py` 一次性生成，
生成完就不需要 Python）：

```
./h6c < h6c_stage1.h6 > h6c_stage1     # 原生 ELF 编译 ∴ 源码写的编译器
echo -n '11+!' | ./h6c_stage1 > p.elf && ./p.elf    # → 2
```

它内部是真编译器：`,` 读源码 → 构造 120 B ELF 头 → `[ ]` 遍历每个字节 →
`{ }` 比较链查 4 条规则 → `:`/`@`/`W`/`B` 在内存里发射 x86-64 字节 →
回填 `p_filesz`/`p_memsz` → `A` 一次 write 出 ELF。没有查 Python、没有 libc。

证据：
- `11+!` `110*!`（`*` 静默忽略，符合子集）`1D+!`（`D` 静默忽略）等产物实跑正确
- 与 `h6c` 在 `{0,1,+,!}` 子集上**产物逐字节一致** 16/16（同口径静态检查）
- `h6c_verify.py` 直接比对 `h6c` 与 `h6c_stage1` 的编译结果

**这轮的"想办法"**：`[ ]` 原本是 do-while（`]` 会吃掉栈顶 flag），
要维持循环计数得在末尾 `1-D` 递减再复制、让 `]` 吃副本；
`{` 与 `[` 必须用两个独立标签栈，否则回填串位。
这两处都是差分验证抓出来再改的，没盖过去。

**离"整个源码不依赖 Python"还差**：`h6c_bootstrap.py` 与 `gen_stage1.py` 是一次性
stage0 生成器（只跑一次，运行时链里没有它们）；`h6c_stage1.h6` 只编译 4 个原语的子集，
不能编译自己。做得到哪一步、做不到哪一步，就写到这里。
