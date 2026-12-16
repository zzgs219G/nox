# so 防护架构 — 段布局 / VMP / 密钥链

> **最后更新：2026-11-13**
>
> **这不是"计划"文档。** 原名《混淆计划》，因为最初是待办清单；
> 现在它是本仓库 so 防护的**架构文档 + 实测记录**。待办事项已基本完成，
> 剩下的是持续维护。
>
> ## 该读哪几节
>
> | 你要做什么 | 读这里 |
> |---|---|
> | **第一次接触本仓库** | **§0 现状速查**（10 分钟，两套 VMP + 段的归属） |
> | **改段布局 / 加段 / 排查段相关崩溃** | **§15 段架构最终版**（唯一真相源） |
> | 查某个功能的改动历史 | 用 grep 搜本文，或看 `版本记录.md`（原 `变更历史.md` 已并入） |
> | 验证产物当前状态 | 读产物的自检报告（**§0.5**），比读文档可靠 |
>
> ## ⚠️ 正文里有大量过时表述
>
> 本文档长期演进，§1–§13 是历史记录，其中：
> - 「VMP 已关闭」—— 2026-11-12 的临时状态，**后来已恢复**
> - 「数据段分离」—— 旧方案，**已被 §15 取代**
>
> **当前状态只以 §0 和 §15 为准。**

---

## 0. 现状速查（2026-11-13，以此为准）

> **⚠️ 本文档多次出现「VMP 已关闭」的旧表述。那是 2026-11-12 的临时状态，
> 后来恢复了。当前实际状态看下面这张表，不要看正文里的历史段落。**

### 0.1 有两套 VMP，不要混

| | 第一套 | 第二套 |
|---|---|---|
| 谁编译 | 本仓库（`make-zip-lib.sh`，预编译进 `libnox.a`） | 消费方（`artifact-pipeline` 的 `protect.sh`） |
| 保护什么 | 解密链（`nc_guard_crypto.c` 里的派生/解密函数） | 签名校验（`sig_check.c` 里带 `+vm_virtualize` 的函数） |
| 解释器 | `.ncr`（明文） | `.nct`（明文） |
| 字节码 | `.ncq`（明文） | `.ncv`（明文） |
| 数据表 | `.ncs`（明文） | `.ncw`（明文） |
| 现状 | **开启**（`_vmp=1`） | **开启**（`AMICE_VM_VIRTUALIZE=true`） |

> **不写具体大小和函数数**：它们随 amice profile、模块组合、VMP 覆盖率变化。
> 要查当前值，看产物 `readelf -SW` + 构建日志的 `skip function` 清单。

### 0.1b VMP 覆盖率现状（2026-12-07 实测）

> **这一条推翻了此前多处文档的表述，读到旧说法以此为准。**
> 详细清单与逐函数结果见 `docs/VMP覆盖清单.md`。

| 文件 | 目标函数 | VM 化 | 说明 |
|---|---|---|---|
| `nc_guard_crypto.c` | 12 | **12** | 密钥派生核心，全部成功 |
| `nc_guard_key.c` | 20 | **18** | HKDF 最后一步全在里面 |
| `nc_guard_xor.c` | 1 | **1** | XOR_KEY 重组 |
| `nc_guard_boot.c` | 9 | **0** | 解锁流程（技术上限，见下） |

**一句话：密钥配方全部虚拟化，解锁流程仍是明文。**

`master` → `boot_key` → `k_so` 这条链上，攻击者能读到的只有公开算法
（RC4、SHA-256、ELF 解析），拿不到任何秘密参数。

#### `nc_guard_boot.c` 那 9 个为什么改不动

Amice 的 VM 只有 `x0..x31` 共 32 个通用寄存器。这些函数要么局部变量
太多（RC4 的 256 字节 S 盒、ELF 段表解析），要么 IR 里有 `undef`/`poison`
值（VM 语义无法表达"未定义"）：

```
skip function "ncg_head_unlock": VM x-register budget exceeded (values=25)
skip function "ncg_derive_kso_bound": undef/poison values must be frozen
```

**别为它们重构** —— 它们不含秘密，只是流程。理由见 `VMP覆盖清单.md` §3。

#### 怎么确认（不要靠猜）

```bash
# ① 构建日志：被跳过的函数与原因（RUST_LOG=amice=debug 已默认开）
gh run view <run-id> --log | grep 'skip function'
# ② 产物：VM 化后函数缩成 80~130 B 的壳（movk #48 拼 token + bl 解释器）
#    ⚠️ 用 nm 统计时排除 .rela.* 段（与函数同名，尺寸也 96 B，会误判）
llvm-nm -S --defined-only libnox.a | grep -E 'ncg_(boot_key|derive_k_so)$'
```

> ⚠️ **别再根据「`.xv3n` 大小没变」推断"VMP 把逻辑抽走了"** ——
> 版本记录 v0.9.65 里这条推断是错的。`.xv3n`（原名 `.ncxh`）不变恰恰
> 是因为**没虚拟化**：VMP 的目标函数在 `nc_guard_crypto.c`/`nc_guard_key.c`，
> 解锁流程那 9 个函数（`nc_guard_boot.c`）覆盖率仍是 0/9。

### 0.2 `.ncx` 不是 VMP 段

新手最容易搞错的一点：

```
.nc x  业务代码的加密段（加密）
       里面装的是：VMP 壳（wrapper，只有 "bl 解释器"）
                 + stringenc 的算法函数（nc_strdec_*）
       【逻辑】已被抽到 .ncv 字节码里，壳本身没有智力
       ⚠️ dex2c 转译产物默认【不在】这里（见 §15.11）
```

**所以：「VMP 保护的东西在 .ncx 里」是错的。**
`.ncx` 里只有壳，逻辑在 `.ncv`（第二套）或 `.ncq`（第一套）。

### 0.3 完整段表与执行链

见 **§15**（段架构最终版）。那里有对照表、执行链、加密取舍的完整数据。

### 0.4 历史段落怎么读

- **§1–§13**：2026-11-06 ~ 11-11 的历史，记录当时的判断与实测。
  其中关于「VMP 是否开启」的表述**已过时**（后来恢复过）。
- **§14**：2026-11-12 关闭第一套 VMP 的记录。**它的结论仍成立**
  （"要结果 → VMP 无效；要逻辑 → VMP 有效"），但"已关闭"这个状态**已过时**。
- **§15**：**当前状态的唯一真相源**。

### 0.5 怎么验证现状（不用反汇编）

⚠️ **2026-11-24 已反转 —— 本节旧版（说报告是编译期开关）已作废。**
**自检报告无条件进生产包**（`-DNCGUARD_DEBUG_REPORT` 编译期开关已拆除）。
理由（用户决策）：开源阶段**可维护性优先** —— 闪退时零日志连自己人都查不到，
而「重打一个 DEBUG_REPORT=1 的包」对线上问题没用。

**唯一开关是运行期哨兵**（`touch` 一下下次启动写报告）：

```bash
adb shell 'touch /storage/emulated/0/xixin_debug'
# 报告 → /storage/emulated/0/Android/data/<包名>/files/ncguard_log.md
```

哨兵名 / 环境变量名 / 日志路径都走**密文表**（`nc_guard_paths.c`）→
`strings libnc.so | grep -i xixin` 仍然零命中（**密文化的结果，不是代码不存在**）。
`DEBUG_REPORT=1` 参数保留兼容但已无作用。
详见 `AGENTS.md` §0.5 与 `docs/踩坑记录.md` K-12。

它会直接告诉你：解锁成功没、几套 VMP、每段多大、有没有解密、
解释器可不可执行。**比读本文档可靠。**

## 1. 优先级排序（按 ROI）

**P0 / P1 / P2 已于 2026-11-06 完成**（见 §0）。剩余：

| 优先级 | 任务 | 收益 | 风险 | 预估 |
|---|---|---|---|---|
| **瘦身** | 回退 `scope=module` | 体积 406 KB → 约 200 KB | 低 | 半小时 |
| P3 | `flatten_mode=dominator` | 状态码可能加密 | 低（一行） | 2 小时 |
| P4 | BCF 评估 | 强度提升 | 中（体积翻倍） | 1 天 |
| **真机验证** | `selftest==59` | v0.9.10 是覆盖最全的一版，风险最高 | — | 需真机 |

### 关于瘦身（用户口径：先防御后瘦身，现在防御做完了）

`scope=func` 让 14 个函数各有一套 VM 运行时，体积 245 KB → 406 KB。
但**它们共用同一份 `isa.vm`**（2246 行），攻击者逆出一套 VM 语义后，
其他几套只是"换个 opcode 编码表"，边际成本远低于 ×11。

回退办法：

```bash
AMICE_VMP_PROFILE=simple ./scripts/make-zip-lib.sh <ver>-obf
# 用内置 amice-simple-vmp（module 共享），省约一半体积
```

⚠️ 回退前先确认真机验证通过了 `scope=func` 版本 —— 否则分不清
"体积变小"和"强度变化"哪个是原因。

---

## 2. P0：藏三个泄露锚点（已完成 2026-11-06）

**已完成**，实现见 `nc_guard_key.c` 的 `ncg_label_enc_*` 四张 XOR 0x5A
表 + `ncg_label_decode()` / `ncg_label_boot()`。四个 label 明文已从产物
消除，派生结果逐字节不变（历史产物兼容）。`test.sh` V10 钉住这一点。

⚠️ 当时的实测发现（写下来防复发）：**"拆成两段运行期拼"这个方案无效**
—— LLVM 会把相邻字面量合并回完整字符串
（`.rodata.str1.1: nc-boot-v1.nc-bo.ot-v1`）。必须用整数表 + 运行期还原。

---

## 2.1 旧 P0 记录（保留作参考）


现状是**"读懂"贵了但"认出"没贵**。三个锚点：

### 2.1 HKDF label 明文（`nc-boot-v1` / `nc-so-v1` / `nc-so-mac-v1`）

```
位置：.rodata，strings 直接可见
作用：xref 一下就定位到 ncg_boot_key
```

**难点**：`NC_BOOT_INFO` 在 `nc_guard_layout.h`（冻结契约），且
`so-section-lock.py` 用正则从这个 `#define` 抽取（C 与 Python 必须同源）。

**做法**（三选一，按侵入性递增）：
```
① 把 label 拆成两段，运行期拼接
     #define NC_BOOT_INFO_A "nc-bo"
     #define NC_BOOT_INFO_B "ot-v1"
     → Python 侧也要改成拼接，且保证结果逐字节一致
② 运行期从 slot 里读（利用已有的 XOR_KEY）
     → 但 slot 在解锁前是密文，会引入循环依赖 ← 不可行
③ 接受现状，只做下面两条
```

⚠️ **改 `nc_guard_layout.h` = 破坏所有历史产物**。改之前先跑
`test-so-lock.sh` 的 T20/T22，并确认消费方会跟上换版。

### 2.2 HKDF 参数明文（`mov w1,#0x24` / `mov w3,#0x10` / `mov w5,#0xa`）

```
位置：ncg_boot_key 函数体
原因：函数调用参数走 ABI，混淆器改不了
```

**做法**：让长度在运行期算出来，编译器不知道是常量。

```c
/* 现在 */
khkdf_sha256(ikm, 36, salt, 16, (const uint8_t*)NC_BOOT_INFO, 10, out, 16);

/* 改成 */
volatile size_t ikm_len = sizeof(ikm);              /* sizeof 会被折叠，加 volatile 打断 */
size_t info_len = strlen(NC_BOOT_INFO);             /* 运行期算 */
khkdf_sha256(ikm, ikm_len, salt, sizeof(salt), ...);
```

⚠️ **必须验证**：`-Oz` 下 `volatile` 能否真的阻止常量折叠。改完反汇编
确认 `mov w1, #0x24` 消失（变成 `ldr` 或运行期计算）。

### 2.3 FLA 状态码明文（`mov w8,#0x8937`）

```
位置：被混淆函数开头，集中列出
原因：flatten_mode=basic 不清洗状态码
```

**做法**：先试 P3（换 `dominator` 模式），一行改动。

---

## 3. ~~P1：`ncg_boot_key` 拆文件 + VMP~~ ✅ 已完成（2026-11-06）

> **2026-11-08 校正：本节是历史方案记录，任务已做完。**
> 实测 `nc_guard_crypto.o` 里 `ncg_boot_key` 21 条指令 + VM 子段，
> 见 `check-obf.sh` 输出与 `交接文档.md` §4.1。
> 本节保留是因为"怎么搬、卡在哪、怎么验证"的记录仍有参考价值 ——
> 下次要搬别的函数时照抄这套流程。

### 3.1 要搬的依赖

```
ncg_boot_key 依赖：
  ncg_boot_crc32      (8 行)   ← 一起搬
  ncg_elf_hdr         (34 行)  ← 一起搬
  ncg_elf_shdr        (23 行)  ← 一起搬
  ncg_stub_find_text  (39 行)  ← 一起搬
  ncg_slot_read       (50 行)  ← 一起搬（它只依赖 ncg_boot_key + ncg_stub_slot + ncg_magic_ok）
  ncg_wipe            (35 处引用) ← 不能搬，保留在 boot.c 改外部符号
  khkdf_sha256        (nc_guard_key.c) ← 已是外部
```

### 3.2 关键阻塞点（必须先验证）

`ncg_slot_read` 靠 `&ncg_stub_slot` 的 PC 相对地址反推镜像基址：

```c
uintptr_t img_base = (uintptr_t)&ncg_stub_slot - stub_sh_addr;
```

`ncg_stub_slot` 现在是：

```c
__attribute__((section(NC_SEC_STUBSLOT), used, aligned(1), retain))
static const volatile unsigned char ncg_stub_slot[NC_STUB_SIZE] = {0};
```

**从 `static` 改成外部符号后，跨 TU 引用可能变成 GOT 间接寻址**，
`&ncg_stub_slot` 拿到的值会不同 → 基址反推错 → 解锁链全崩。

#### 验证步骤（做 P1 之前必须走完）

```bash
# ① 只把 ncg_stub_slot 改外部，其他一律不动
#    boot.c:  static const volatile ... → const volatile ...（去 static）
#    boot.c:  加 extern 声明（供新文件用）

# ② 编译 + 检查段属性是否保住
readelf -SW libnc.so | grep ncks
#   期望：size = 0x70 (112)，flags 含 A/R

# ③ 检查符号是否泄漏到 .dynsym
readelf --dyn-syms libnc.so | grep -c ncg_stub_slot
#   期望：0（-fvisibility=hidden 应拦住）

# ④ 锁箱三步，检查 .ncks 段还在
python3 so-section-lock.py ... --section .ncx --from-apk <apk>
python3 so-section-lock.py ... --lock-head
readelf -SW libnc.so | grep -E 'ncks|nck|xv3n'
#   期望：三个都在，且 .ncks size 仍 0x70

# ⑤ 真机 selftest==59
#   这一步不能省 —— 基址反推错的表现就是 selftest != 59 或崩溃
```

**如果 ④/⑤ 失败** → 说明 GOT 间接寻址破坏了基址反推。退路：

```
退路 A：让 ncg_slot_read 留在 boot.c，只搬 ncg_boot_key
        （但 ncg_slot_read 调用 ncg_boot_key，会变成反向依赖 → 需重新设计）
退路 B：放弃 ncg_boot_key 的 VMP，只保留 MBA+FLA
```

### 3.3 拆完的验证

```bash
cd /tmp && ar x <nox>/so-guard/lib/arm64-v8a/libnox.a && ar t libnox.a   # 先确认目标文件名

# 判据用【VM 子段数】，不用指令数（2026-11-06 实测：指令数不可靠，
# VMP 的 31 比 MBA+FLA 的 210 还小，见流程文档 4.3.5）
readelf -SW nc_guard_crypto.o | grep -c 'L\.L__'
#   拆完 VMP → 14 行 VM 子段（解释器 + 字节码 + 常量池…）
#   0 行     → 没 VMP，查 RUST_LOG=amice=debug 的 skip function

# 辅助判据：体积
stat -c%s nc_guard_crypto.o    # VMP 版应该是无混淆版的 ~10-20 倍

# ⚠️ 目标文件名随拆出的 .c 而定，用 `ar t libnox.a` 先确认，别照抄。
# ⚠️ 不要在 libnc.so 上 grep sub sp,#0xc0 / movk lsl #48 —— 链接后
#    nc_guard_key.c 的证书解析会贡献同样的指令，实测全是噪声。
```

---

## 4. ~~P2：`ncg_stub_recover` 拆文件 + VMP（风险最高）~~ ✅ 已完成（2026-11-06）

> **2026-11-08 校正：本节是历史方案记录，任务已做完。**
> 实测 `ncguard_stub_recover` 20 条指令 + VM 子段。
> 实际拆了**四次**才过 VM 寄存器预算（`ncguard_derive_kstub` /
> `ncguard_head_mac_ok` / `ncguard_head_decrypt` / `ncguard_headro_unlock`），
> 所有拆出的函数必须 `noinline`，否则 `-Oz` 内联回去、拆分失效。

### 4.1 为什么风险高

```
· 138 行（最大的一个）
· 依赖 7 个函数 + dladdr + mprotect + khmac_sha256
· 在 constructor(50) 关键路径上，是解锁链第一环
· 有时序约束：先验 MAC 再 mprotect 再解密；用后即毁
```

VMP 引入的额外栈操作（`sub sp, sp, #0xc0`）和函数调用可能影响它
假设的栈布局。但**时序逻辑本身（先验后解）不受影响** —— 已确认过。

### 4.2 前置条件

**必须先完成 P1 并真机验证通过。** 理由：`ncg_stub_recover` 依赖
`ncg_slot_read`，而 `ncg_slot_read` 的搬迁风险在 P1 里已经验过。
P1 不通，P2 一定不通。

### 4.3 拆法

```
新建 nc_guard_crypto.c：
  ncg_stub_recover
  ncg_ctr_xor        (17 行)
  + P1 搬过来的那些
```

文件级 `AMICE_VM_VIRTUALIZE=true`（与 `nc_guard_xor.c` 同样的手法）。

⚠️ 注意：**不能给整个文件开 VMP 后还保留 annotate**（互斥，见
`流程文档.md` 4.3.4）。所以 P1/P2 搬进 `nc_guard_crypto.c` 的函数
要全部去掉 `NC_OBF`。

### 4.4 崩了怎么排查

VMP 后的崩溃极难查（pc 落在解释器里，看不出是哪个函数）。排查顺序：

```
① 先确认是 VMP 的问题还是别的：把 AMICE_VM_VIRTUALIZE 去掉重编
   → 若是 VMP 的问题，不虚拟化就正常
② 缩小范围：只虚拟化 ncg_ctr_xor（最小的），确认 VM 机制本身没问题
③ 查 VM 帧：ncg_stub_recover 里有大栈数组吗？（mprotect 段计算用）
   VMP 解释器自己也要栈，加起来可能超默认线程栈
④ 实在不行：降级成 MBA+FLA（P1 的 NC_OBF 组合）
```

---

## 5. P3：`flatten_mode=dominator`（一行改动，先试）

```
现在：annotate("+flatten")              → 默认 basic 模式，状态码明文
改成：annotate("+flatten,flatten_mode=dominator")
```

Amice 文档称 dominator 是"支配树加强版，可配合总是内联策略强化混淆"。

**判据**：改完反汇编看状态码是否还是明文常量集中出现。

```bash
llvm-objdump -d --disassemble-symbols=ncg_boot_key nc_guard_boot.o \
  | grep -E 'mov\s+w[0-9]+, #0x[0-9a-f]{4}' | head
#   basic 模式：函数开头一堆 mov wN,#0x????（状态码）
#   dominator：若被加密，这些常量应消失或变化
```

⚠️ 体积会涨，且可能在 `constructor(50)` 上引入新的边界风险。
改完必须真机验 `selftest==59`。

---

## 6. P4：BCF 评估（可选）

```
+ bogus_control_flow（bcf_prob=80, bcf_max_regions=2）
```

**只在 P0~P3 都做完、且体积还能接受时考虑。** 它让体积翻几倍。

---

## 7. 不建议做的事（及理由）

| 不做 | 理由 |
|---|---|
| **对 `.ncx` 里的业务代码上混淆** | 那是破壳后才可见的代码。混淆它不影响"破壳"这一步，白增体积（实测过：全局开混淆让 `.text` 涨 92%，全来自 dex2c 产物） |
| **VMP 整个文件** | `AMICE_VM_VIRTUALIZE` 是文件级开关。对整个 `nc_guard_boot.c` 开会虚拟化 25+ 个函数，体积 +300~500% |
| **自编译 OLLVM** | stock NDK clang 不认识 `-mllvm -fla`，要自建整套工具链。Amice 是插件，零成本达到同样目的 |
| **换 RC4** | 已论证：软件 AES 比软件 RC4 慢 2.6×，v7a 无硬件 AES；RC4 在本场景（一次性加密、高熵明文、无密钥复用）不满足任何已知攻击前提 |
| **改 6 个段名** | 要动契约头 + 26 处字面量 + 全部测试，收益只是"降低可发现性"；熵值扫描照样能定位 |

---

## 8. 每次改完的验收清单

```
□ ./test.sh 全绿（判据 0 失败，不写死数字）
□ 混淆/VMP 是否真生效 → 看 **VM 子段数**（`readelf -SW <obj>.o | grep -c 'L\.L__'`
  → 14 = VMP 生效 / 0 = 没生效），**不看指令数**（见流程文档 4.3.5）
□ 锁箱三步（--section / --lock-head / --strip-meta，不能合并传参）
□ 六个加密段都在（.ncx/.ncxr/.xv3n/.ncxhr/.nck/.ncks）
□ .dynsym 只有 JNI_OnLoad（无业务函数名）
□ .ncx 熵值 > 上限-0.8（真密文）
□ CRC 自绑定前提（.text 内零重定位）
□ **真机 selftest==59**（唯一能验执行类的判据）
□ 拆了 .c → grep 四处清单（含消费方 protect.sh）
```

⚠️ **不要在 `libnc.so` 上 grep VMP 特征**（`sub sp,#0xc0` / `movk lsl #48`）。
2026-11-06 实测：一个确认 VMP 的产物上，这两条 grep 分别命中 9 处和 56 处，
**全部来自无关代码** —— `movk` 那 56 处的第一处就是 APK 签名块 magic
常量 `"APK Sig "`/`"Block 42"`（来自 `nc_guard_key.c`），`sub sp,#0xc0`
是 1.6 KB 证书缓冲的普通栈帧。详见流程文档 4.3.5。

---

## 9. 当前验证过 / 没验证过的

**已验证（真机，截至 v0.9.0-xorvmp）**
```
✅ selftest==59
✅ 无闪退，启动 251ms
✅ 六个加密段完好
✅ .dynsym 只有 JNI_OnLoad
```

**已验证（CI 静态，v0.9.10-obf）**
```
✅ check-obf.sh：nc_guard_crypto.o 235 VM 子段 / 406 KB
✅ 无 skip function 日志（vmp-diag 实测）
✅ 四个 HKDF label 明文零命中（test.sh V10）
✅ test.sh 23 通过 0 失败
```

**未验证（⚠️ 最重要的缺口）**
```
❌ **v0.9.5 ~ v0.9.10 全部没有真机数据**
   这 6 个版本累积改了：3/3 VMP、label 隐藏、升档、14 函数全覆盖。
   VMP 的 VM 帧/寄存器映射只有真机能验，CI 全绿说明不了什么。
❌ flatten_mode=dominator 未试
❌ 混淆后的"实际可读性"没有量化测试
```

---

## 9.1 ⚠️ 同进程多份实例重复解锁（2026-12-10 发现，2026-12-11 实测定性）

> **实测数据（2026-12-11，探针 U17/U18/U19 进产物后取得）**
>
> | 观测 | 值 | 含义 |
> |---|---|---|
> | APK 内业务 so | 38 个，`DT_NEEDED` **38/38 全注入** | 覆盖率满 |
> | 一次运行加载的带 `DT_NEEDED` 的 so | **13 个** | — |
> | `nc0 rc=0` 次数 | **1 次** | 13 个 so 同 namespace → 复用同一实例 |
> | 另一次运行 | **2 次** | 探针显示两组不同基址 |
> | 映射基址 | `0x70db2aa000` / `0x7478c4f000` | 两套独立虚拟映射 |
> | inode 数 | **1**（同一个 `3525845`） | **同一文件，不是副本** |
>
> **规律（源码依据）**：linker 按 **namespace** 判断复用，不按 so 个数。
> ```
> 同一 namespace（clns-10）+ 不同 caller dex（classes7/11/15.dex）→ 复用 → 解锁 1 次
> 不同 ClassLoader → 不同 namespace → 新建 soinfo → .bss 归零 → 再解锁 1 次
> ```
> → **实例数 = 加载它的 namespace 数（本包 1~2），不是 so 个数（38）。**
> 先前「挂 38 个 = 38 次解锁」的判断是错的（据 logcat 计数猜的，未实测）。
>
> **⚠️ 但实例数没有源码级上界**：源码里 `flock`/`shm_open`/`MAP_SHARED`/`pthread_mutex`
> 出现次数**全为 0** —— 没有任何跨 soinfo 协调机制。所以插件化 / 多 ClassLoader /
> 从 jar 内加载的 App 会产生更多实例，静态无法确定上限。



**背景**：消费方把 `DT_NEEDED libnc.so` 挂到 38 个业务 so 上（覆盖率是那层的意义）。
Android 8.0+ 的 namespace 隔离让**同一个 `.so` 在不同 namespace 里成为不同实例，
各有自己的 `.bss`**。所以 `ncguard_unlock` 的 `static int done` 天然不共享 ——
每份实例都要完整解锁一遍。

真机实测（囧次元 1.0.17）：一次启动出现 **2 次 `nc0 rc=0`**，时间差 12 秒
（第二次由快手 SDK 从 `dexJar.jar` 里 `loadLibrary` 触发）。

**源码级稳定性核实（2026-12-11，逐项 grep，不是推断）**

| 检查项 | 结果 | 结论 |
|---|---|---|
| 解锁链写文件（`pwrite`/`O_CREAT`/`O_WRONLY`） | **0 处** | 两实例不会互相写坏文件 |
| `signal` / `sigaction` / `atexit` / `setenv` / `chdir` | **全部 0** | 不会互相覆盖进程级状态 |
| `flock` / `shm_open` / `MAP_SHARED` / `pthread_mutex` | **全部 0** | **无任何跨实例协调机制**（这正是问题根源） |
| 跨实例共享的可变全局变量 | **1 个**：`ncg_self_crc` | 两实例算出的值必然相同（同文件同字节）→ 互相覆盖无害 |
| `pthread_create` | 1 处（watchdog） | 每实例一个，`static started` 只在本实例内生效 |
| 解密是否 malloc | **就地解密，零 malloc** | 不累积堆 |
| 证书读取缓冲 | `malloc(65537)`+`malloc(65536)`，**用完即 free** | 不累积 |

**资源账（若真的出现 N 份实例）**

| 资源 | 每实例 | N=10 |
|---|---|---|
| watchdog 线程 | 1 个（~8 KB 栈） | 10 个 |
| 解密后段（COW 私有页） | `.ncx` 11 KB + `.ncxr` 96 B | ~110 KB |
| 证书缓冲 | 128 KB 但**用完即 free** | 0（不累积） |
| 耗时 | ~5 ms（读 APK 3 ms + 派生/MAC/解密 2 ms） | ~50 ms |

→ **不会崩，但线程数无上界、启动时间线性增长。**

**VMP 在多实例下是安全的**（原以为是风险，已推翻）：
`.ncs`（3376 B，descriptor 表）运行期确实被写（熵 6.15→7.13），但它有 **147 条重定位**
→ loader 必须给 COW 私有页 → 两实例各写各的副本，物理隔离。

**为什么是风险，不只是开销**

| 风险 | 机制 | 已知程度 |
|---|---|---|
| **页权限竞态** | 解锁链对每段 `mprotect(RW+X)` → RC4 解密 → `mprotect(RX)`。`mprotect` 是**进程级、页粒度**的 | 两份实例若落在同一页（同文件不同 ns 可能映射到相邻地址），一份正在 `mprotect(RW)` 时另一份在那页取指 → SIGSEGV/SIGILL。**与页大小/ASLR 布局相关 → 机型相关** |
| **时机不可控** | 第三方 SDK 的加载时机由它自己决定（实测启动后 12 秒） | 解锁可能落在主线程跑 UI 时，CPU 争抢 + 页抖动都在最不该发生的时候 |
| **VMP 解释器状态** | `.ncr`/`.ncq` 那套字节码若含**可写解释器状态**（栈、寄存器溢出区），多实例并行解释可能互相踩 | ⚠️ **本仓库未核实**。`ncg_boot_crc32` 这类纯计算函数无状态，但 VM 帧是否有静态区没查过 |

**为什么不能「解锁一次、后续复用」**

每份实例的 `.ncx` 是**独立的加密副本**（COW 私有页），虚拟地址不同，
第一份的解密结果**无法直接给第二份用**。所以只能：

1. **检测到本进程已有解锁过的实例 → 后续实例走「最小可用」**：跳过 VMP 自检、
   代码段 CRC 看门狗、报告，只做「解密 `.ncx` + 验 MAC」；
2. **或降低 `DT_NEEDED` 挂载数量**（覆盖率降到最低，风险归零）。

方案 1 需要一个**进程级、跨 namespace 共享**的标记。可用的载体：文件锁
（`flock` 一个 app 私有文件）、匿名 `mmap(MAP_SHARED)` 命名共享内存、
或 `mprotect` 后在某页写 magic（脆弱，不推荐）。**本条未实现。**

**当前状态**：功能正确（真机 75 秒+ 无崩溃），但**只在一台 arm64 机型验证过**
（Redmi 2602BRT18C / Android 17），armv7 无设备。多机型稳定性未知。

---

## 10. ⚠️ 强度真相：VMP 保护的和攻击者用的是两条路

**这一节是 2026-11-06 用 `docs/so逆向文档/` 的零信息逆向报告 + 自己动手
静态解一遍之后写的。它推翻了本文档之前对 VMP 收益的乐观描述。**

### 10.1 实测：不用动态调试就能解出 k_stub

用 Python 照着 `so-section-lock.py` 重写一遍，全程没运行目标 so：

```
① CRC32(.text)           → 0x9ed7ac3b      ✅ 纯静态
② boot_key = HKDF(...)   → 91fae456...     ✅ 纯静态
③ 解 .ncks → XOR_KEY     → e3df1cc6827932c5  ✅ 纯静态
④ k_stub                 → e81b9d92a35d11a6...  ✅ 纯静态
```

**这四步的输入全部来自**：`.text` 字节（明文）、`.ncks` 密文（文件里）、
`NC_XOR_FRAG_INIT` / `NC_BOOT_SALT_INIT` / `NC_BOOT_INFO`（**源码里公开**）。

### 10.2 VMP 保护的 vs 攻击者用的

```
VMP 保护的（那 14 个函数的【实现】）      攻击者实际走的
  ncg_boot_key 的 VMP 字节码                →   _derive_boot_key()（40 行 Python）
  ncg_xor_key 的 VMP 字节码                 →   NC_XOR_FRAG_INIT 常量
  ncguard_derive_kstub                      →   3 行 XOR
  ncguard_head_decrypt                      →   ctr_xor()
```

**两列算的是同一件事。左边焊死了，右边大敞着。**

### 10.3 结论（如实）

**VMP 抬高了「读懂实现」的成本，抬不高「复现算法」的成本。**

它只在一种场景下有价值：攻击者**只有 `libnc.so`**，既没有 APK、
也没有源码仓库。那时他没别的路，只能逆那 14 个函数。

⚠️ 仓库若公开（`so-section-lock.py` 可下载），VMP 在"解 .ncx"这条
路径上的贡献是 **0** —— 攻击者读 Python 就够了，一次都不用碰 VMP。

### 10.4 真正该做什么（按有效性）

| 方向 | 效果 | 代价 |
|---|---|---|
| **让仓库私有** | VMP 立刻有意义 | 零 |
| **让常量每次构建随机**（salt/label/碎片） | 读了 Python 也复现不了 | 中，要改锁箱器 |
| **服务化**（上传 so，服务器加密返回） | 算法不进客户端 | 大，要改架构 |
| 继续加 VMP 覆盖 | 边际收益低（14 个函数已到顶） | 已到极限 |

**别再往 VMP 上加东西了。** 到 14 个函数已经把"容易的"做完，剩下的
收益在别处（仓库可见性、常量随机化）。

---

## 11. 方法论缺口（一直没补）

```
❌ 从没做过盲测：把反汇编交给不了解上下文的人，计时多久能说出
   "这是 XOR 重组"。
   一直用结构指标（指令数、体积、派发器存在性）判断强度，
   而实测证明：结构指标好 ≠ 实际读不懂（我自己 20 分钟就解出来了）。
```

---

## 12. `vmp-profile-func/runtime.vm` 的改动史（2026-11-11）

这一节只记 **我们改过的 profile 字段**，因为每次改动都对应一次真机事故。

| 字段 | 值变化 | 时间 | 原因 |
|---|---|---|---|
| `runtime.scope` | `module` → **`func`** | 2026-11-06 | 函数级隔离：每函数独立 dispatcher/opcode/handler，逆一套只能读一个 |
| `runtime.entry` | `call` → `inline`（2026-11-10）→ **回退 `call`**（2026-11-11） | 见右 | 见 §12.1 |
| `polymorph.scope` | `module` → **`func`** | 2026-11-06 | 同 `runtime.scope` |

### 12.1 为什么 `runtime.entry` 回退到 `call`

`inline` 是 2026-11-10 加上的，目的是消除 `bl <dispatcher>` 这个明文路标。
但它把整个解释器内联进每个被保护函数，**栈帧叠加**。

真机实测（消费方：artifact-pipeline + nox 锁箱 + Amice VMP）：

```
signal 11 (SIGSEGV), code 2 (SEGV_ACCERR), fault addr 0x...ff8
tid DefaultDispatch

xCrash maps:
  0x74252d0000-0x74252d1000  ---           [anon:stack_and_tls]  ← guard page
  0x74252d1000-0x74253d2670  rw-  0x107000  (栈本体 ≈1.03MB)
sp    = 0x74252d1000   ← 正好在 guard 上边界
fault = 0x74252d0ff0   = sp - 0x10
失败指令: stp xzr, xzr, [sp, -0x10]!
```

`DefaultDispatch` 是 ART 线程池线程，栈只有约 **1MB**（主线程 8MB）。
`inline` 之后 5 个被保护函数各自的解释器帧叠加 → 撑爆。

回退到 `call`：解释器独立成一个函数，被保护函数只留小而固定的栈帧。
代价是 `bl <dispatcher>` 路标回来了 —— 用可运行性换可发现性，这个取舍是对的。

> ⚠️ 若将来想再用 `inline`，**必须先在 1MB 栈的线程上验证**，
> 不能只看主线程跑得通。

### 12.2 一个反直觉的观测

改 `runtime.entry` 之前，`.ncx` 是 82,280 字节；改回 `call` 后降到 40,236。

看起来像"VMP 失效了"，实际不是 —— 之前 `.ncx` 涨的那部分是 **dex2c 产物的业务方法**
（`jni.k` 22KB 等）被段标记收进来的，与 VMP 无关。

**判断 VMP 是否生效不要看 `.ncx` 大小**，要看：
- `RUST_LOG=amice=debug` 里有没有 `skip function "xxx"`
- 目标常量是否从 so 里消失（如 splitmix64 的 `0xBF58476D1CE4E5B9`）
- `.text` 里有没有 `sub sp, #0x560` 级的 spill frame



---

## 13. 段权限硬约束的补充（2026-11-11，消费方实测反哺）

§12 记的是 profile 改动。这一节记 **`.ncx` / `.ncxr` 的用法约束**，
因为消费方（artifact-pipeline）在接 VMP 时踩了一个本仓库文档早就写过、
但只写给"改 nox 的人"看的坑。

### 13.1 `AGENTS.md` §2.2 的规则要再强调一遍

> **数据段不能用 `.ncx`** —— clang 拒绝让 `const` 数据进 AXR 段。

消费方的实际踩法（比 clang 报错更隐蔽）：

```c
/* 为了防 -Oz 常量传播，去掉了 const → 变成可写数据 */
static uint8_t key[8] __attribute__((section(".ncx"))) = {...};
```

**clang 不报错了**（不是 const 了），但**链接器把整个 LOAD 段标成 RWE**：

```
LOAD R-X  va=0x0      size=0x7b160
LOAD RWE  va=0x7f160  size=0xad98    ← .ncx 区域变成 RWX
```

Android 14+ 直接拒绝加载：

```
UnsatisfiedLinkError: dlopen failed: "libnc.so" has load segments
that are both writable and executable
```

**所以 §2.2 的规则不只是"clang 会报错"，更是"运行时会拒载"。**

### 13.2 段选择速查

| 内容 | 段 | 段权限 | 锁箱是否加密 |
|---|---|---|---|
| 函数（代码） | `.ncx` | AXR = `R-X` | ✅ |
| 常量 / 密钥 / 表 | `.ncxr` | AWR = `RW-` | ✅（`--section .ncx,.ncxr`） |
| **混放** | `.ncx` 里放数据 | **RWE** | ❌ Android 拒绝加载 |

⚠️ `.ncxr` 解锁后是 **可写** 的（RW-）。MAC 保护能挡住篡改，
但挡不住**读取** —— 密钥在运行时内存是明文，这是锁箱的本质限制。

### 13.3 给上游 amice 的三个补丁（本仓库无关，仅记录）

消费方为了让 VMP 能作用在自定义段里的函数，在自己的 amice fork 上加了：

| 补丁 | 解决的问题 |
|---|---|
| wrapper 继承 section | 否则函数被 VMP 后落到 `.text`，锁箱白做 |
| 跳过 `JNI_OnLoad` | 全局开关把它也 VMP 了 → 启动即 SIGSEGV |
| 豁免 `@llvm.used` | 否则想用 VMP 就得删 `used` → 函数被 gc → 加密段留死代码 |

**第三条与本仓库的 `NC_OBF` 宏有交互**：`nc_guard_boot.c` 的 `NC_OBF`
用 `noinline + annotate(...)`，不含 `used`，所以不受影响。
但如果将来给解密链函数加 `used/retain`，需要 amice 已豁免 `@llvm.used`
（即 bundle 版本 ≥ `v0.1.6-nox4`）。

完整记录见消费方 `artifact-pipeline/docs/so层防御/amice-fork改造记录.md`。

---

## 14. 关闭解密链 VMP（2026-11-12 的临时决定，**后来已恢复**）

> ⚠️⚠️ **状态提示：这一节记录的「关闭」是 2026-11-12 的临时状态。**
> **2026-11-13 已恢复**（`make-zip-lib.sh` 里 `nc_guard_xor|nc_guard_crypto`
> 分支重新启用 `_vmp=1`，且段布局改为 §15 所述）。
>
> **但 §14 的核心结论仍然成立**，而且很重要：
>
>   > VMP 保护「过程」无效（攻击者执行绕过），保护「逻辑」才有效。
>   > 判据：问一句「攻击者要的是结果还是逻辑」。
>
> 这就是为什么第一套 VMP 现在的定位是「提高理解成本」而非「防住绕过」，
> 也是为什么 2026-11-13 决定不加密 `.ncr`/`.nct`（见 §15.5）。

### 14.1 触发事件

一次**零信息逆向**（分析者未读本仓库任何源码）用 unicorn 模拟执行：

```
unicorn 加载 libnc.so
  → 从 .init_array 拿 constructor 地址（readelf -d，1 秒）
  → 让代码自己跑
  → 在 RC4 入口下钩子
  → 17 分钟拿到 boot_key 与 .xv3n 明文
```

**那 14 个 VMP 保护的函数，它一个都没读懂，但全部拿到了输出。**

### 14.2 为什么 VMP 挡不住

```
VMP 做的事：把函数体从「明文 ARM64」换成「字节码 + bl 解释器」
攻击者做的事：不读字节码，让解释器自己跑，在出口取结果
```

**VMP 保护的是「这段代码怎么写的」，不是「这段代码做什么」。**

而"解 `.ncx` / 拿 key"这类目标**根本不需要阅读**——跑一遍就有。

### 14.3 数据

| | arm64-v8a | armeabi-v7a |
|---|---|---|
| 旧（带 VMP） | 449,356 B | 481,016 B |
| 新（无 VMP） | **60,532 B** | **44,388 B** |
| 减少 | **-86.5%** | **-90.8%** |

| 目标文件 | 旧 | 新 |
|---|---|---|
| `nc_guard_crypto.o` | 376,448 B | **10,456 B** |
| `nc_guard_xor.o` | 24,064 B | **1,232 B** |
| VM 子段数 | 235 | **0** |

14 个函数原始指令合计约 180 条 ≈ 720 B → **VMP 膨胀 520 倍**。

成品 `libnc.so`：856,152 B → **642,664 B**（-25%）。

### 14.4 关键区分：两种 VMP，价值完全不同

| | 第一套（本仓库，已关） | 第二套（消费方 sig_check，保留） |
|---|---|---|
| 保护对象 | 解密链：`ncg_boot_key` / `ncguard_stub_recover` 等 | 签名校验逻辑：`derive_expected` / `sig_verify` 等 |
| 攻击者要什么 | **结果**（k_stub、master） | **理解逻辑**（才能改校验） |
| VMP 有效吗 | ❌ **无效**（执行一遍就有结果） | ✅ **有效**（必须逆 VM 才能改） |

**判据：问一句「攻击者要的是结果还是逻辑」。**
- 要结果 → VMP 无效
- 要逻辑 → VMP 有效

### 14.5 关掉之后仍然有效的防护（不要一起关）

| 防护 | 机制 | 与 VMP 的关系 |
|---|---|---|
| 六段锁箱 | `.ncx`/`.ncxr`/`.xv3n`/`.ncxhr`/`.nck`/`.ncks` | 无关 |
| **`.text` CRC 自绑定** | `k_stub ^ fold(crc32(.text))`，改一位全链崩 | 无关 |
| `NC_OBF` 宏 | `nc_guard_boot.c` 的 3 个函数（flatten/mba/shuffle 等 5 项） | **无关**，走 annotate 路径 |
| HKDF label 密文化 | `ncg_label_*` 四张表 | 无关 |
| 元数据清理 | `--strip-meta` | 无关 |

**特别说明**：`NC_OBF` 走的是 `annotate("+flatten")` 等，
与本文件的 `AMICE_VM_VIRTUALIZE`（文件级）是两套机制，**关闭 VMP 不影响它**。

### 14.6 怎么恢复

把 `make-zip-lib.sh:136-139` 的 case 分支换回来：

```bash
case "$f" in
    nc_guard_xor|nc_guard_crypto) _vmp=1 ;;
    *) _vmp=0 ;;
esac
```

恢复后必须验两件事：
```bash
./scripts/check-obf.sh <产物>    # VM 子段数 > 0
# 真机 selftest
```

**为什么保留 case 结构而不是删掉**：VMP 开关逻辑（profile 选择、
bundle NDK 校验）在下面的 `if` 里，删了分支将来恢复时会漏掉 profile 检查
→ 静默退回 module 级共享。

---

## 15. 段架构最终版（2026-11-13，实测为准）

> **本节是段布局的唯一真相源。** 之前的 §15 草案（数据段分离）已被推翻，
> 内容全部重写。若与其他文档冲突，以本节 + 产物实测为准。

### 15.1 一句话架构

**两套 VMP，各有「解释器 + 字节码 + 数据表」三件套，放在六个段里。**
`.ncx` 不是 VMP 段，是业务代码的加密段 —— 里面有 VMP 壳，但逻辑已被抽走。

### 15.2 段对照表

> **⚠️ 大小是产物相关的，不要当常量记。**
> 本节只保证【段名 / 权限 / 是否加密 / 语义】四项与源码一致；
> 大小随样本、模块组合、VMP 覆盖度变化（同一配置重跑也可能不同）。
> **要查当前产物的大小，用 `readelf -SW`，不要抄这里的数字。**

| 段 | 权限（源码 `_Static_assert`/段属性决定）| 加密 | 是什么 | 属于 |
|---|---|---|---|---|
| `.ncx` | `r-x`（AXR）| ✅ | **代码**：业务函数 + VMP 壳（wrapper） | 消费方 |
| `.ncxr` | `r--`（AWR）| ✅ | 数据：签名表 `SIG_SALT`(16B) + `SIG_HASH_STORED`(32B) **×2 份** | 消费方 |
| `.xv3n` | `r-x`（AXR）| ✅ | **代码**：解锁器本体 —— ⚠️ **2026-12-07 由 `.ncxh` 改名** | nox |
| `.ncxhr` | `rw-`（AWR）| ✅ | 数据：master（32 B）| nox |
| `.nck` | `r--`（AR）| ✅（T4 二次加密）| 一级密钥槽（96 B）| nox |
| `.ncks` | `r--`（AR）| ✅（T4 二次加密）| 二级 stub 密钥槽（112 B）| nox |
| `.ncxs` | `r--`（AR）| ✅（整段 SHA-256-CTR）| 数据：**只放显式标记的敏感字符串**；没人标记时不产生该段 | 消费方 |
| 诱饵组 ×N | 同真段 | ✅（同算法）| 与真段（`.ncx`/`.xv3n`/`.ncks`/`.ncxhr`）逐项同构的假组，段名随机 | nox（`NCG_BAIT_N`，默认 2）|
| `.ncr` | `r-x` | ❌ | **代码**：第一套**解释器** | 第一套 |
| `.ncq` | `r--` | ❌ | 数据：第一套**字节码** | 第一套 |
| `.ncs` | `rw-` | ❌ | 数据：第一套 descriptor / native 表 | 第一套 |
| `.nct` | `r-x` | ❌ | **代码**：第二套**解释器**（dispatcher）| 第二套 |
| `.ncv` | `r--` | ❌ | 数据：第二套**字节码** + 常量池 | 第二套 |
| `.ncw` | `rw-` | ❌ | 数据：第二套 descriptor / native 表 | 第二套 |

**`.ncxr` 的尺寸 = 签名表 × TU 数**（源码依据，不是 bug）：
`sig_hash.h` 被 `sig_check.c` 和 `nc_link.c` **各自 include**，
表是 `static const` + 段属性 `SIG_HASH_SECTION` → **每个 TU 生成一份**
（`SIG_SALT` 16 B + `SIG_HASH_STORED` 32 B = 48 B/份）。
存两份功能上无影响（读哪份都一样）；要瘦身可让 `nc_link.c` 改成
`extern` 引用 `sig_check.c` 那份，而非各自 include。

**判断「代码还是数据」的可靠方法**：`readelf -SW` 看权限列，
带 `x` 的是代码，不带的是数据。**不要靠段名猜。**

**记忆锚点**：
```
.nc r  + .nc q  + .nc s   = 第一套（解释器 + 字节码 + 表）
.nc t  + .nc v  + .nc w   = 第二套（解释器 + 字节码 + 表）
.nc x  + .nc xr  = 业务代码 + 签名表（不是 VMP 段）
.xv3n + .nc xhr  = 解锁器 + master      ← 2026-12-07 前叫 .ncxh
.nc xs            = 敏感字符串段（可缺省）
+ N 组随机名段     = 诱饵（与真段同构，默认 2 组）
```

**产物里实际有多少段**：`9 段基础 + 2 组诱饵 ×4 = 17 段`（默认配置）。
诱饵每组占 4 段（`.ncxN`/`.ncxhN`/`.ncksN`/`.ncxhrN`），锁箱后名字全部
随机化。**看到 3 个同尺寸的 `.ncx` 级段是正常的，不是 bug**，详见
`诱饵机制.md`。

**段数不是常量**：`.ncxs` 无人标记时不存在、`.ncxr` 无签名表时不存在、
`.nct`/`.ncv` 第二套 VMP 没开时不存在。**查产物用 `readelf -SW`，
别按本文档数段。**

### 15.3 两套 VMP 分别是什么

| | 第一套 | 第二套 |
|---|---|---|
| 保护对象 | 本仓库的解密链（`ncg_boot_key` / `ncg_stub_recover` 等） | 消费方签名校验（`sig_check.c` 的 11 个函数） |
| 编译方 | nox（`make-zip-lib.sh`，预编译进 `libnox.a`） | 消费方（`protect.sh`） |
| 解释器 | `.ncr` | `.nct` |
| 字节码 | `.ncq` | `.ncv` |
| 数据表 | `.ncs` | `.ncw` |
| 段名从哪来 | `AMICE_VM_INSN_SECTION=".ncr"` / `AMICE_VM_DATA_SECTION=".ncq,.ncs"` | `AMICE_VM_INSN_SECTION=".nct"` / `AMICE_VM_DATA_SECTION=".ncv,.ncw"` |

**⚠️ 两套段名必须不同**：链接进同一个 so。同名会混淆 →
第一套解释器按 `adr` 偏移找表却找到第二套的 → VM 寄存器读垃圾 → SIGSEGV
（2026-11-13 实测，pc 落在 `.ncr+0x5bc8`，`x20=0x48416df089015220` 全是垃圾）。

### 15.4 执行链

```
.nc x  壳（wrapper）
   │  sub sp,#0xd0 ; 4×movk 拼 token ; bl <解释器>
   ↓
.nc t / .nc r  解释器
   │  token → 4 步运算 → fn_index
   │  fn_index → 查 .ncw/.ncs 第 fn_index*8 行
   │            → code_offset / code_len / bytecode.key
   ↓
.nc v / .nc q  字节码（逐条 opcode 执行）
   │  每个 opcode → 查 .ncw/.ncs 的 handler 指针 → 跳到 .text 里执行
   ↓
.text  151 个 handler 的实现（16~20 字节的小桩，全是明文）
```

**关键：handler 的「语义」在 `.text`（明文），「指向」在 `.ncs`/`.ncw`（明文）。**

### 15.5 为什么只有 `.ncx`/`.ncxr`/`.xv3n`/`.ncxs` 加密

**实测收益/代价：**

```
段        大小      加密后 APK 压后    不加密 APK 压后    差额
.nc v   128,533        128 KB            37 KB          +91 KB
.nc t   104,200        104 KB            45 KB          +59 KB
.nc x    39,116         39 KB            17 KB          +22 KB
```

加密段熵 8.0，**zlib 完全压不动**（100.0%）。这是硬开销。

**保留加密的判断依据：**

| 段 | 加密 | 理由 |
|---|---|---|
| `.ncx` | ✅ | 装两类东西：**（a）VMP 壳**（wrapper，只有 `bl 解释器`，逻辑在 `.nct`/`.ncv`）+ **（b）stringenc 的算法函数**（`nc_strdec_*`，解密全部加密字符串的种子）。**dex2c 转译产物默认【不在】这里** —— 2026-11-18 起它们留 `.text` 明文 + `annotate("+no_obf")`（见 §15.11）|
| `.ncxr` | ✅ | 签名基准值 `SIG_SALT`(16B)+`SIG_HASH_STORED`(32B)，**×2 份**（`sig_check.c` 与 `nc_link.c` 各 include 一次 `sig_hash.h`，`static const` 各自生成）—— 解开它等于拿到「正确答案」 |
| `.xv3n` | ✅ | 解锁器本体，静态读它等于拿到算法（原名 `.ncxh`，2026-12-07 改名）|
| `.ncxs` | ✅ | 只放**显式标记**的敏感字符串。实测云端 `.rodata` 134 KB 全加密会让 zlib 从 39 KB 涨到 134 KB（+242%），而真正敏感的串只有 4.7 KB —— 只加密它们 APK 仅 +1.7 KB |
| `.nct`/`.ncv` | ❌ | 解释器是公开 VM 规则（Amice 开源可抄）；字节码的强度来自 VMP 本身 |
| `.ncr`/`.ncq` | ❌ | **结构性约束**：解 `.ncx` 的钥匙要执行第一套解释器，加密即自锁 |
| `.ncs`/`.ncw` | ❌ | **结构性约束**：`R_AARCH64_RELATIVE` 重定位槽，加密会覆盖链接器填的指针 → SIGILL |

**⚠️ `.nct`/`.ncv` 其实可以加密（文档此前误判为"结构性约束"）**

代码注释（`nc_guard_crypto.c`）自己写了：

> 那些函数在 `constructor(65535)` 才第一次执行，**远在解锁
> （`constructor(50)`）之后，那时解释器已可解密，无循环依赖。**

也就是说**第二套 VMP 不参与解锁链**，它的加密不会自锁。
保留明文的真实理由是**体积**（`.ncv` 加密让 APK 压后 +91 KB、`.nct` +59 KB，
熵 8.0 压不动），而不是"不能"。

**这个取舍可以随时翻**：若某天判断"保护强度 > 体积"，把 `.nct`/`.ncv`
加回 `protect.sh` 的锁箱段列表即可（`_KEY_BY_NAME` 里已有 `k_nct`/`k_bc2`）。

### 15.6 攻防成本模型（2026-11-13 修正）

**早期判断错了：假设攻击者会直奔最贵的路（逆 VM）。实际不会 ——
合格的逆向者按性价比排序。**

```
成本从低到高：
① strings / objdump 扫明文                     秒级
② 破锁箱解 .ncx                                分钟~小时
③ frida hook 解释器看执行流                    分钟（不需要懂 VM）
④ 逆向 VM 语义（读 .nct/.ncr + 逆 handler）    天~周
```

**所以 `.ncx` 加密的真实价值：**

> 把攻击者从 ① 逼到 ③ 或 ④。这两条都比静态读贵一个量级，
> 而 ③ 还要过 `env_check.c` 的反调试。

**而 `.nct`/`.ncv` 明文不等于「门开着」** —— 它只是让最贵的第 ④ 步
少了一个前置开销。真正的前置防线（`.ncx` 加密）还在。

### 15.7 当前架构的三个真问题（如实）

**① `boot_key` 的输入全是静态数据**

```c
ikm = CRC32(.text[0:16384]) || .text[0:16] || .text[16368:16384]
boot_key = HKDF(ikm, SALT, "nc-boot-v1")
```

`.text` 就在 APK 里 → **这不是密钥派生，是可复现的哈希。**

2026-11-13 实测：纯静态（不运行一行代码）从 APK 算出 `boot_key` →
解 `.ncks` → 拿 `k_stub` → 解 `.ncxhr` → 拿 `master` → 解 `.ncx`/`.ncv`。
全程约 40 分钟。

**② 加密的量和收益不成比例**

加密的只有 `.ncx` / `.ncxr` / `.xv3n` 三个段，而两套 VMP 的
**解释器 + 字节码（`.ncr`/`.ncq`/`.nct`/`.ncv`）全部明文**，
体积上明文远大于密文。

（具体比例随样本变。查当前值：`readelf -SW` 看段大小。）

**③ 最强防护（VMP）依赖明文解释器**

攻击者读一遍 `.ncr`/`.nct`（明文）就懂 VM 规则，然后按规则解 `.ncq`/`.ncv`。

> **VMP 数据的体量再大，安全性也只等于「最薄弱的那个明文解释器」。**

### 15.8 若要提升强度，按性价比排序

| 优先级 | 改什么 | 收益 | 代价 |
|---|---|---|---|
| P0 | `boot_key` 引入运行期秘密（设备指纹等） | 断掉整条链的静态起点 | **部分机型闪退风险** |
| P1 | 解释器搬进加密段 + 私有映射执行 | 解释器不落盘明文 | 要改 Amice，工程量大 |
| ~~P2~~ | ~~加强反调试（frida/xposed 检测）~~ | **❌ 实测无效，不要做** | — |

**⚠️ P0 的边界**：运行期秘密必然在内存，有 frida 就能拿。它把
「静态 40 分钟」变成「动态 40 分钟 + 需要真机」—— 对批量工具是实质障碍，
对有心人不是。不要高估。

### 15.8.1 为什么"加强反调试"是无效方向（2026-11-18 实测）

外部 0 信息逆向用 **Unicorn 仿真执行** + hook 系统调用，把下面这些
全部一句话绕过：

| 我们的检查 | 它怎么绕 |
|---|---|
| `getauxval(AT_HWCAP)` + `ro.arch` 判定 | 让 `getauxval` 返回 `0x100`、`ro.arch` 返回 `"exynos9810"` |
| `/proc/self/maps` 校验 `base.apk` | **喂一份伪造的 maps 文本** |
| `dli_fbase != 0` 检查 | 仿真基址给非零即可 |
| `ptrace` / `TracerPid` | 仿真里这些系统调用不存在，hook 返回"干净"值 |
| frida / xposed 检测 | 仿真环境本来就没有 |

**根因**：所有"检查环境是否正常"的代码，都在**攻击者完全控制的环境**里
执行。他能让任何检查返回任何值。

**有效的只有两类**：

1. **加密** —— 数学保证，与运行环境无关
2. **VMP** —— 逻辑被编码，要读懂必须逆 VM

**判据**：一个防护如果最终是一个 `if`，那它就能被 patch；
只有当"输入错了密钥就不对"时，才真正不可绕过。

### 15.9 怎么验证（不需要反汇编）

产物里有自检报告（`nc_guard_report.c`）—— **无条件进生产包**（2026-11-24 起；
旧的 `-DNCGUARD_DEBUG_REPORT` 编译期开关已拆除，见 §0.5）。运行期开关是
`/storage/emulated/0/xixin_debug`：

```
/storage/emulated/0/Android/data/<包名>/files/ncguard_log.md
```

**两条通道**（2026-12-16 起）：
1. 文件 `ncguard_log.md`（需要哨兵 / 目录可写）
2. **logcat**（`[NCG-TRACE] …`，构造早期 FUSE 没就绪时唯一能拿到的）
   ⚠️ 走 logcat 要求链上 **`-llog`**（`__android_log_print` 是 weak 未定义 →
   解析不到就静默跳过那一路）。消费方 `lib-ndk.sh` 有 `LOCAL_LDLIBS := -llog`；
   用 `nox protect` 自建时要自己 `--link '-llog'`，否则 logcat 那路没有。

报告内容（v3）：

```
符号: OK=通过  XX=有问题  !=无法判断(样本不足)  -=段不存在
解锁  OK   1 段全部解密

段名       大小  权限     熵  用途               判定
--------  -------  ----  ------  -----------------  --------------
.ncx        39116  r-x   5.651  业务代码+壳        OK 已解密
.nct       104200  r-x   6.544  第二套解释器       OK 已解密
.nc v      128533  r--   2.924  第二套字节码       OK 明文数据
.nc r      142532  r-x   6.533  第一套解释器       明文
...
VMP
  套数  2
  1. nox解密链  解释器 .ncr 142532B OK 可执行
     字节码 .ncq OK   数据表 .ncs OK
  2. 消费方     解释器 .nct 104200B OK 可执行
     字节码 .ncv OK   数据表 .ncw OK

结论
  OK 全部正常
```

**字段来源**（无硬编码）：段名/大小/权限读 ELF 段表；熵读段内存现场算
Shannon；VMP 套数检查段是否存在；体积逐段累加。

### 15.10 改这块代码前必须知道的五条

1. **段名是格式契约**，改名 = 所有历史产物解不开。要加段就在
   `nc_guard_layout.h` 登记并同步 `so-section-lock.py`。
2. **`set_section` 会移动 global 的落点**。动之前确认那批数据有没有重定位
   （`readelf -r` 看 `r_offset` 是否落在该段）。
3. **同名的段被处理两次 = RC4 两次 = 还原成明文**，且 MAC 会拼两遍。
   2026-11-13 因此 SIGILL，症状完全不指向段列表。
   段列表必须用数组 + 去重断言（`protect.sh` 已改）。
4. **新增全局变量会改 `.bss` 布局** → `.ncxhr`/`.bss` 的页面归属变化 →
   `ncg_page_has_writable_neighbor` 判定变 → SIGILL。报告缓冲因此放【栈上】。
5. **新增 `.c` 文件要同步四处清单**（`test.sh` 通配符已自动、
   `make-zip-lib.sh` 的 `LIB_SRCS`、`nox` CLI 的 `_guard_sources()`、
   `protect.sh` 的拷贝）。V14 断言会检查。

---

### 15.11 dex2c 产物不进 `.ncx`（2026-11-18 决策）

**这一节解释一件容易搞错的事**：`.ncx` 里现在**没有** dex2c 转译产物。

#### 为什么撤掉

dex2c 把 Java 方法翻成 C 再编译，产物是**明文可还原**的：

```
解开 .ncx 后，反汇编里直接读出：
  adrp/add → "java/lang/Object"
  adrp/add → "getClass"
  adrp/add → "()Ljava/lang/Class;"
```

类名、方法名、签名全是 `.rodata` 里的明文常量。攻击者把 `blr` 序列
翻译回 Java 调用，成本 ≈ 读 jadx 输出。

**所以加密它能挡的只是"多一道解锁手续"，而代价是实打实的体积**
（`.ncx` 是密文，熵 8.0，zlib 完全压不动，涨多少 APK 就涨多少）。

实测这 4 个方法的转译产物约 31 KB —— 加密它 = APK 大 31 KB，
换来的只是"攻击者多解一次锁"。

#### 现在的做法

| 项 | 做法 |
|---|---|
| 段属性 | **不打** section（留在 `.text`） |
| 混淆 | 打 `annotate("+no_obf")`，amice 侧 `obf_skip::should_skip` 跳过 |
| 为什么不用专属段名 | **段名本身就是情报** —— `readelf -S` 一眼看到额外段就知道"这里有东西" |
| 体积 | `.text` 明文，能正常压缩（31 KB 压到约 10 KB） |

#### 反悔成本

想改回加密：`protect.sh` 里把 `so_section_mark.py` 的 `--section .text`
改回不给 `--section`（默认 `.ncx`），并去掉 `--annotate "+no_obf"`。

⚠️ 但要注意 `protect.sh` 的守卫会 fail-fast（它断言"dex2c 产物不得进 `.ncx`"）。
改回时守卫也要一起改，否则构建红。

#### 这条决策的边界（如实）

这**降低了** dex2c 产物的保护等级。判断依据是：
「明文可还原 → 加密收益仅为多一道手续 → 不抵 31 KB 不可压缩体积」。

如果你的判断不同（比如觉得"多一道解锁"也值），改回去即可 —— 
代码路径都在，只是配置。
