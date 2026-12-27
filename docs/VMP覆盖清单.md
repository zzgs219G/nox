# VMP 覆盖清单（2026-12-07 实测基线）

> **本文只回答一个问题：哪些函数真的被虚拟化了，哪些没有、为什么。**
> 段架构见 `so防护架构.md` §15；本文不重复。
>
> ⚠️ **所有结论来自云端真实构建**，不是本地推断。本地没有 Amice bundle，
> 编不出带 VMP 的产物 —— 任何"本地看着没问题"的说法在这里无效。
>
> 基线构建：run 47714756156（`v0.9.78-hkdf3-obf`，amice `v0.1.6-nox16`）
> 覆盖数据此后未变；amice 已升到 `v0.1.14-dssalt`，只影响**编码/还原方式**，
> 不影响「哪些函数被虚拟化」。

---

## 0. 2026-12-07 的强度加固（与覆盖率无关，但同属 VMP）

覆盖率（本文 §1-§2）回答"哪些函数被虚拟化"。
**强度**回答"虚拟化之后多难还原"——那是另一条线，改动如下：

| 变量/参数 | 作用层 | 效果 | 体积代价 |
|---|---|---|---|
| `AMICE_VM_BUILD_SALT` | `function_key` → 字节码**怎么编码** | 破差分攻击（版本对比）与离线复现 | **0** |
| **`AMICE_VM_DESCRIPTOR_SALT`** | **`descriptor seed` → 解释器怎么还原** | **破 token 反算 / descriptor 表解密 / 解码 key 流推导** | **0** |
| `decoder.vm` 4 步 → 8 步 | 解码链 | 逆运算链翻倍 | `.ncr` +10 KB |

**为什么第二个最关键**：`descriptor_table_seed` 原来的输入全可预测
（固定常量 + profile 名 `nox-vmp-func` + scope 枚举 + 函数名），
攻击者能离线算出，进而解开 descriptor 表 —— 那是还原字节码的必经环节。
加盐后算不出。

### 已评估但【不做】的（花大体积换零防御）

| 改动 | 体积 | 为什么不做 |
|---|---|---|
| 槽尾填充 0→派生字节（熵 2.73→6.68） | so 压缩后 **+149 KB（+50%）** | 定位 `.ncq` 靠段名+大小+`.text` 引用，不靠熵 |
| `fake_instruction` 1→2 | +38 KB | 假指令**全是 `HandlerSemantic::Nop`**，攻击者按"找 Nop"一次过滤掉，加更多只重复同一模式 |
| 段名去语义化（`.ncr`→随机） | 0 | 4 个 VMP 段是最大的段（341/277/67/45 KB），大小特征抹不掉，改名只多挡 30 秒 |

### 真正的剩余短板

| 短板 | 现状 | 可行的补救 |
|---|---|---|
| handler 有 24% 重复块 | `.ncr` 压缩率 85% | 实现 `handler_clone` 差异化（要改 amice，估 +50~100 KB） |
| `boot_key` 的输入是 `.text` 哈希 | 静态可算 | 引入运行期秘密（设备指纹/服务器 token）—— **架构级改动** |
| 真机 dump 可绕开 VM | 靠反调试 | 强化反调试（那份 0 信息报告提的"方向 B"） |

---

## 1. 一句话结论

| 文件 | 目标函数 | VM 化 | 明文 |
|---|---|---|---|
| `nc_guard_crypto.c` | 12 | **12** | 0 |
| `nc_guard_key.c` | 20 | **18** | 2（见 §2.3） |
| `nc_guard_xor.c` | 1 | **1** | 0 |
| `nc_guard_boot.c` | 9 | **0** | 9（见 §2.2） |

**一句话：所有"密钥配方"函数都已虚拟化。**

`master` → `boot_key` → `k_so` 这条链上，攻击者能读到的只有公开算法
（RC4、SHA-256、ELF 解析），**拿不到任何秘密参数**。

第二套 VMP（消费方 `sig_check.c` / `nc_link.c` 的判定点）另有一份清单，
见 `artifact-pipeline/docs/VMP覆盖清单.md`。

---

## 2. 逐个函数的实际结果

### 2.1 `nc_guard_crypto.c`：12/12 全部成功

| 函数 | VM 壳 | 说明 |
|---|---|---|
| `ncg_boot_key` | 84 B | **核心**：`.text` 哈希 → boot_key |
| `ncguard_stub_recover` | 80 B | 解出 k_stub |
| `ncguard_headro_unlock` | 84 B | 解出 master |
| `ncguard_head_decrypt` | 108 B | 解 .xv3n（原名 .ncxh）|
| `ncguard_head_mac_ok` | 116 B | 验 head MAC |
| `ncguard_derive_kstub` | 80 B | 派生 k_stub |
| `ncg_ctr_xor` | 128 B | SHA-256-CTR 密钥流 |
| `ncg_magic_ok` | 80 B | magic 比较 |
| `ncg_self_pkg` | 80 B | 取包名 |
| `ncg_pkg_fault` | 84 B | 包名污染 k_so |
| `ncg_find_apk_path` | 84 B | 定位 APK |
| `ncg_rd32` | 100 B | 小工具 |

### 2.2.0 体积实测（2026-12-11，v0.9.85 产物 arm64）

按段拆解 `libnc.so`（1151 KB）：

| 段 | 大小 | 占比 | 是什么 |
|---|---|---|---|
| `.ncr` | 344380 B | **29.2%** | VMP 解释器（代码） |
| `.ncq` | 278469 B | **23.6%** | VMP 字节码 |
| `.rodata` | 190596 B | 16.2% | 只读数据（含 descriptor 表） |
| `.text` | 49828 B | 4.2% | 普通代码 |
| `.ncx` | 11896 B | 1.0% | 加密业务段 |
| `.ncs` | 3376 B | 0.3% | VMP descriptor/native 表 |

**VMP 三段合计 626225 B = 611 KB = 53.1%。去掉 VMP → 540 KB（降 53%）。**

膨胀倍数的直观对照（云端构建日志）：
```
nc_guard_key.c    53 KB 源码 → nc_guard_key.o    675848 B  (12x)
nc_guard_crypto.c           → nc_guard_crypto.o  439440 B
```

⚠️ **讽刺之处**：体积的 53% 花在 VMP 上，而**解锁主流程一个都没被虚拟化**
（见 2.2 的 skip 清单）。那 611 KB 实际保护的是**密钥派生配方**
（`nc_guard_key.c` 18/20 + `nc_guard_crypto.c` 12/12），不是解锁流程本身。

### 2.2 `nc_guard_boot.c`：0/9（技术上限，改不动）

**⚠️ 这一组是"解锁流程"，不是"密钥配方"。** 攻击者读它们只能看懂
流程（查哪个段、怎么验 MAC），拿不到 `master` / `k_so`。

| 函数 | 原体 | 原因 |
|---|---|---|
| `ncg_head_unlock` | 1524 B | `values=25` 寄存器超预算 |
| `ncg_find_section` | 392 B | `values=24` |
| `ncg_rc4` | 232 B | `values=23` |
| `ncg_decrypt_segments` | 276 B | `values=24` |
| `ncg_resolve_self` | 136 B | `temps=22` |
| `ncg_apk_path_fault` | 124 B | 寄存器超预算 |
| `ncg_derive_kso_bound` | 336 B | `undef/poison values` |
| `ncg_verify_seg_mac` | 128 B | 同上 |
| `ncg_decrypt_one_seg` | 120 B | 同上 |

**为什么改不动**：Amice 的 VM 只有 `x0..x31` 共 32 个通用寄存器。
这些函数要么局部变量太多（RC4 的 S 盒、ELF 段表），要么 IR 里有
`undef`/`poison` 值（VM 语义无法表达"未定义"）。

**别为它们做重构。** 理由见 §3。

> 📌 **旧诊断脚本 `scripts/so-guard/check-vmp.py` 已于 2026-12-27 删除**：
> 它是 12-05 早期 V18 的配套脚本（数 `br/blr` 阈值 + 硬编码旧段名 `.ncxh`），
> 12-06 已被正式 V21（符号尺寸判据 + V21c 配置自洽检查）取代，从未再更新。
> 它的 `br/blr` 判据在 提交 `a205824` 里已被实测否定（VM 壳是 `bl + movk`，两个方向
> `br/blr` 都是 0），且 `.ncxh` 在 12-07 改名为 `NC_SEC_HEAD`（`.xv3n`）后只会
> 走 `SKIP` 退出 0。删除前全仓检索确认：`test.sh`、CI、打包脚本均未引用它。
> CNB issue #3 评论里曾把它当成「仍在跑的失效断言」，实际早就是未挂载的死文件。


### 2.3 `nc_guard_key.c`：18/20

**成功（18 个）**：

| 函数 | VM 壳 |
|---|---|
| `ncg_label_decode` / `_key` / `_boot` | 100 / 108 / 96 B |
| `ncg_derive_k_{so,mac,so_r,nct,bc,bc2}` ×6 | 84 B |
| `ncg_derive_k_*_from_der` ×6 | 84 B |
| `ncg_derive_k_str_from_cert` | 84 B |
| `khkdf_extract` | 84 B |
| `khkdf_expand_block` | 120 B |

**明文（2 个）**：

| 函数 | 原体 | 为什么 |
|---|---|---|
| `khkdf_expand` | 184 B | `values=8 temps=21` 仍超预算 |
| `khkdf_sha256` | 88 B | 只做两行转调（调 extract + expand），无秘密 |

**`khkdf_expand` 的三轮拆分实验（别重试）**：

| 轮次 | 对象 | values | temps | 结果 |
|---|---|---|---|---|
| 原始 | `khkdf_sha256` | 16 | 14 | ❌ |
| 一轮 | `khkdf_expand` | 12 | 17 | ❌ |
| 二轮 | `khkdf_expand` | **8** | **21** | ❌ |

**规律**：`values + temps` 恒在 29~30，贴着 `vregs=32` 的天花板。
拆函数只是让数字在两者间搬家，**总量不减**（`temps` 是 Amice VM 自己的
token 拼装开销，不随源码拆分减少）。

**但这 2 个明文不含秘密**：
- `khkdf_expand` 只剩循环调度（`t/done/counter/take` 4 个变量），
  拼接逻辑在 VM 里的 `khkdf_expand_block`
- `khkdf_sha256` 只是 `khkdf_extract(...)` + `khkdf_expand(...)` 两行
- `info`（label）由 VM 化的 `ncg_label_key` 生成
- `ikm`（master）在密文段 + crypto.c 的 VM 里

---

## 3. 要不要继续提升覆盖率

**不要。** 三条理由：

1. **秘密已全部受保护**。攻击者缺的是 `master` 和 `label`，两者都在 VM 里。
   剩下明文的是公开算法（RC4、SHA-256、HKDF 循环）——这些 RFC/文档里就有。

2. **对 Unicorn 本就无效**（见 §4）。VMP 只是提高仿真成本，不是防御。

3. **成本实打实**。key.c 这 18 个函数带来 +44 万字节（`.ncr` 168 KB +
   `.ncq` 112 KB）。再救 1 个 `khkdf_expand` 要 +1 份 runtime（约 10 KB），
   收益为零。

---

## 4. 关于 Unicorn（如实，别抱错期望）

**VMP 挡不住 Unicorn，只是提高门槛。**

实测依据：
- Unicorn 官方 FAQ：syscall/SVC "is due to no handler registered"，
  注册 hook 即可（还推荐 qiling 做完整用户态仿真）
- 本地实测 `MRS CNTVCT_EL0` / `MRS MIDR_EL1` / `UDF` / `SVC` 四类指令：
  裸 Unicorn 全挡，**加一个 `UC_HOOK_INTR` 全过**
- `PACIA1716` 反而直接放行；PAC 可用 3 个 `uc_reg_write` 手动开启
- 上游 amice 18 个 pass 里**没有任何反仿真手段**
- 同类项目 CyberArmor 的 `--emulator-detection` 靠**环境指纹**
  （`ro.kernel.qemu` 等），hook 一次即可伪造

**真实收益**：把攻击者从"读代码复刻"推到"必须让 146 KB 的 `.ncr`
解释器 + 30+ 个 VM 包装器在仿真器里正确跑通，并 hook 掉全部 19 个 syscall"。
成本对比：静态读 ≈ 分钟~小时；搭通仿真器 ≈ 天。

**真正能"数学上挡住"的只有两条**（本项目都还没做）：
1. **硬件绑定**（Android Keystore / TEE）—— Unicorn 里没有 TEE
2. **服务器校验**（启动时取 token 参与密钥派生）—— Unicorn 没有真网络

---

## 5. 断言怎么判（别再用 br/blr 计数）

`test.sh` 的 V21 走过的弯路，记下来免得重犯：

| 判据 | 问题 |
|---|---|
| 数 `br`/`blr` | ❌ VM 壳里**没有** br/blr（是 `bl` + movk 拼 token）；未 VM 化的普通函数 br/blr 也常为 0 → 两边都是 0，判不了 |
| `check-vmp-eligibility.py` 源码级 | ❌ 按上游规则判 `@llvm.used`，不认识本 fork 的豁免补丁 → 恒报红，而那正是正确写法 |
| **符号尺寸 + `movk #48` 计数** | ✅ 现用。VM 化 → 缩成 80~130 B 且 movk48 ≥ 3 |

⚠️ **统计时务必排除 `.rela.*` 段**。它们和函数同名（`.rela.text.ncg_derive_k_so`），
尺寸也是 96 B，会污染判断 —— 2026-12-07 实测踩过，导致误判"18 个全变成明文"。

V21 现在的分级：
- 有 VMP 段 + 有函数缩小 → ✓ 通过
- 有 VMP 段 + 目标函数没缩小 → ⚠ 打印真实原因，**不判失败**
- 无 VMP 段 → skip（本地/CI 的正常情况）

**为什么不判失败**：改不动的技术上限不该设成门禁。设了之后
`release-nox.sh` 第②步永远卡住，最后所有人学会无视红色 —— 那是
`AGENTS.md` 反复警告的"假红"，比没有断言更糟。

---

## 6. 复核方法

```bash
# 1. 触发一次带混淆的云端构建
cd nox && gh workflow run release.yml \
    -f version=vX.Y.Z-obf -f publish=false -f obfuscate=true

# 2. 等完成，看被跳过的函数与原因
gh run view <run-id> --log | grep 'skip function'

# 3. 下载产物，验符号尺寸
gh run download <run-id>
unzip -o -q nox-*.zip 'nox/so-guard/lib/arm64-v8a/libnox.a' -d /tmp/x
llvm-size -A /tmp/x/nox/so-guard/lib/arm64-v8a/libnox.a | grep -E '^\.nc[qrs]'
# ⚠️ 用 nm 看尺寸时排除 .rela.*（同名，会误判）
llvm-nm -S --defined-only /tmp/x/nox/so-guard/lib/arm64-v8a/libnox.a \
  | grep -E 'ncg_(boot_key|head_unlock|derive_k_so)$'
```

判读：
- `.ncq` / `.ncr` 有内容 → VMP pass 跑了
- 目标函数 < 130 B → 虚拟化了（原体 120~1524 B 会缩成 80~130 B 的壳）
- 尺寸不变 + 日志有 `skip function` → 被跳过，看原因分类

---

## 7. 体积代价（实测）

| 版本 | `libnox.a` | key.o `.ncq` | 说明 |
|---|---|---|---|
| v0.9.72 | 911,392 B | — | key.c 全明文 |
| v0.9.75 | 1,398,240 B | 106,420 B | 16/17 |
| v0.9.78 | 1,428,xxx B | 111,946 B | 18/20 |

**APK 分发体积影响远小于这个数**：`.ncq` 熵只有 2.7（70.9% 是零填充），
zlib 能压掉 75%。实测 `libnc.so` 1,503,056 B → APK 内 379,510 B。
所以 +44 万字节的 `.a` 增长，在 APK 里只增加约 190 KB。

⚠️ **不要为"提高熵"往这些段里塞随机数据**：随机数据不可压缩，
会让分发体积从 190 KB 涨到 1.3 MB，而攻击者定位这些段靠的是
段名和交叉引用，不是熵值。

---

## 附录 A：维护与升级（原 `docs/VMP后续维护建议.md`，2026-12-16 并入）

> 原文件与本文有**逐字重复**（「已评估但不做」三项：槽尾填充 / fake_instruction /
> 段名去语义化 —— 两张表几乎一模一样，那是本文 §0 的）。
> 2026-12-16 用户要求合并 → **重复的那段删掉（留在 §0）**，独有内容搬到这里，
> 原文件删除。

### A.1 评估体积代价的口径（我算错过）

**比 VMP 改动的体积代价，看 `so 压缩后体积`**：

- ❌ 不看 APK 总大小（会混入 dex/资源/签名波动）
- ❌ 不看 so 本体（`.ncq` 同长度换内容时恒等，看不出影响）
- ✅ **看 so 在 APK 里的 `compress_size`**

实测基线（`样本_signed_18_38_43.apk`，加盐+解码链 8 步）：
```
so 本体    1,377,072 B
so 压缩后    约 306,000 B（78% 压缩率）
```

---

### A.2 下一步真正值得做的三件事（按性价比）

> ⚠️ **2026-12-16 重排（CNB issue #1 第 1 条）**：
> 原顺序是 ① handler 差异化 → ② boot_key 断根 → ③ 反调试。
> **这个顺序是错的** —— ① 是在一条已经被算通的链路上做装饰。
>
> 判据（issue 原话）：
>   同一条链有两个断点：**上游** `boot_key` 静态可算 → 整链可离线解；
>   **下游** `ncg_boot_key` 被 12/12 VMP 化 → 保护"怎么算"。
>   攻击者选**上游**。所以「VMP 覆盖率 12/12」「handler 差异化 +50~100KB」
>   这些投入，在这条链被算通之后**边际收益极低**。
>
> **→ 现顺序：② boot_key 断根 最优先。写死判据：**
>   **在 boot_key 的输入里出现"APK 里拿不到的量"之前，
>     不要再为 VMP 强度加体积（不加 handler 差异化、不加诱饵组数、不改段名）。**
>
> 更狠的一层：现在 HKDF 的 salt 是 `SHA256(certDER)` —— 证书在 APK 里可读。
> 「证书绑定」挡的是「换 key 重签」，挡不住「离线解」。
> 「公开算法 + 公开输入」不是密钥派生，是可复现的哈希。

#### ① ~~实现 `handler_clone` 差异化~~ ← † 2026-12-16 降级：见上，先断根

> ⚠️ 本节**不是**下一步该做的 —— 见上方重排说明（boot_key 断根之前不做）。

**现状**：`.ncr` 里 34 个函数的 handler 副本有 **24% 是逐字节重复的**
（最长重复块出现 29 次），`.ncr` 压缩率高达 85% 就是证据。

**为什么这是问题**：攻击者认出一份 handler，就能在其它 33 个函数里直接
匹配到相同片段，快速建立"这个指令在干什么"的认识。

**怎么做**：
- amice 的 `HandlerClonePolicy::PerFunction` 已定义但**是空操作**
  （只被 `verify.rs` 放行，发射器完全不读）
- 需要在 `aotu/vm_virtualize/runtime.rs` 的 handler 发射处，按
  `handler_salt`（已有这个参数，当前只用于符号命名）做实际差异化

**预估代价**：so 压缩后 **+50~100 KB**（差异化后重复减少，压缩率下降）

**先做这一步验证**：改完先 `cargo test -p amice-vm`，再用
`docs/VMP覆盖清单.md` §6 的方法核对产物里重复块占比是否下降。

#### ② ~~`boot_key` 引入运行期秘密~~ → **唯一能断根的事（最优先，2026-12-16 提到第一）**

**现状**（这是整个防护的最大结构性弱点）：

```c
ikm = CRC32(.text[0:span]) || .text[0:16] || .text[span-16:span]
boot_key = HKDF(ikm, SALT, "nc-boot-v1")
```

**`.text` 在 APK 里，源码也公开** → 攻击者**理论上能算出 boot_key**，
VM 只是挡住了"算子长什么样"。

**两条可行路**：

| 方案 | 效果 | 代价 |
|---|---|---|
| **服务器 token 参与派生** | 断根（Unicorn 没有真网络） | 需要服务端；离线场景要考虑缓存 |
| **设备指纹参与派生** | 断根（换机失效） | 部分机型兼容风险；清数据失效 |

**我的判断**：如果 app 本来就需要联网，走服务器方案成本最低、效果最彻底。

#### ③ 强化反调试（防真机 dump）

**为什么**：那份 0 信息逆向报告的「方向 B」是
> 在真机上于 `0xc37fc`（RC4）返回后下断点，直接 dump `.ncx` 内存

**这完全绕开 VM**。所以反调试是这条路的唯一防线。

**现状**：`env_check.c` 有 frida/xposed/ptrace 检测，但没针对
「attach 后下断点读内存」这一具体行为。

**注意**：`so防护架构.md` §15.8.1 明确记过——**"加强反调试"对 Unicorn
是无效方向**（所有检查都在攻击者控制的环境里跑）。但对**真机 dump**
仍然有效，两者要分开看。

---

### A.3 日常维护清单

#### A.3.1 每次出包后必须核对

```bash
# ① 盐真的传进去了（两个都要）
gh run view <run-id> --log | grep -E "构建盐|descriptor 种子盐"
# 期望看到两行，且值是随机的十六进制

# ② 产物结构正常
unzip -o -q nox-*.zip 'nox/so-guard/lib/arm64-v8a/libnox.a' -d /tmp/x
llvm-size -A /tmp/x/nox/so-guard/lib/arm64-v8a/libnox.a | grep -E '^\.nc[qrs]'

# ③ 真机解锁成功
adb logcat | grep "nc0 rc="      # 期望 rc=0
```

#### A.3.2 换 amice bundle 时必须同步三处

| 位置 | 内容 |
|---|---|
| `nox/.github/workflows/release.yml` | cache key + 下载 URL（各 2 处） |
| `artifact-pipeline/.github/workflows/protect-modules.yml` | cache key + URL（3 组，共 6 处） |
| `artifact-pipeline/docs/上游仓库-nox.md` | §8.5 版本演进表 |

**⚠️ 两边版本必须一致**，否则同一次出包里两套 VMP（nox 层 / 消费方层）
用的是不同 bundle，强度不一致且难排查。

#### A.3.3 改 profile（`vmp-profile-func/*.vm`）后

**必须跑**：
```bash
cd ../amice && cargo test -p amice-vm --test nox_profile
```
它用 amice 的真实校验器验证 profile，能在本地就抓到非法配置
（比如 `rotate amount` 超出 1..=7）。不加这一关，错误要等云端编译才暴露。

**⚠️ `decoder.vm` 的硬约束**：
- `varint_decode` 和 `bit_unpack` 必须各恰好一次，且 varint 在前
- `xor_stream` / `add_stream` 必须在 `varint_decode` 之前
- `rotate amount` 必须在 `1..=7`
- `varint_decode` 之后只允许 `bit_unpack`

#### A.3.4 断言体系（别删，别改判据）

| 断言 | 位置 | 抓什么 |
|---|---|---|
| `V21b` | nox `test.sh` | `.ncx` 有没有被 VM 化（产物级，需 Amice） |
| **`V21c`** | nox `test.sh` | `make-zip-lib.sh` 的 VMP 清单/模式配对（本地唯一防线） |
| `V21d` | nox `test.sh` | `runtime.scope`/`polymorph.scope` 必须为 `func` |
| `descriptor_salt_changes...` | amice `--lib` | 盐真的改变 seed（含反向验证） |
| `nox_profile_parses_and_verifies` | amice `--test nox_profile` | profile 合法 |
| `build_salt_changes...` | amice `--lib` | `function_key` 盐真的生效 |

**纪律**：改这些断言时必须做**反向验证**（故意改坏 → 确认变红 → 恢复）。
本项目已经踩过多次"断言恒真"的坑。

---

### A.4 已知未做的事（如实，别当已解决）

| 项 | 状态 | 风险 |
|---|---|---|
| `nc_guard_boot.c` 那 9 个解锁流程函数 | VMP 0/9，纯明文 | 低——它们不含秘密（只是流程），`boot_key` 在 crypto.c 里已 VM 化 |
| `khkdf_expand` / `khkdf_sha256` | 明文（其余 18 个已 VM 化） | 低——只含公开的 RFC 5869 逻辑，秘密参数在 VM 里 |
| `.ncv`（消费方字节码） | 熵 2.71，仍是旧形态 | 中——攻击者能靠熵识别它，但它只保护签名校验判定点 |
| handler 24% 重复 | 见 §2① | 中 |
| **`boot_key` 输入可算** | 见 §2② | **高——这是最大的结构性弱点** |
| 真机 dump 绕开 VM | 见 §2③ | **高——VM 唯一挡不住的路** |

---

### A.5 一句话交接

> **VMP 的强度 = 攻击者还原字节码要花多少时间。**
> 不要优化「看起来像不像」（熵/段名/重复率），
> 只优化「理解它要做多少工作」（token 映射可不可算、descriptor 表能不能解、
> 解码链多长）。
>
> 三处已做的加盐/加倍，全部集中在后者，且体积代价接近零。
> 下一步该做的是 **handler 差异化**（+50~100 KB，收益明确）
> 和 **`boot_key` 引入运行期秘密**（架构级，断根）。
