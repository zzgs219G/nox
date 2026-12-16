# VMP 后续维护与升级建议（2026-12-07 交接）

> 给下一个接手的人。**先读这份，再动手。**
> 本文只讲「接下来该做什么、不该做什么、怎么验证」，
> 不重复机制细节（那些见 `VMP覆盖清单.md` / `so防护架构.md`）。

---

## 0. 三十秒定位现状

| 项 | 值 |
|---|---|
| 当前版本 | nox `v0.9.83-dssalt-obf` · 消费方 `tools-nox-v0.9.83-dssalt-obf` |
| amice bundle | `v0.1.14-dssalt` |
| VMP 覆盖率 | crypto 12/12 · key 18/20 · xor 1/1 · boot 0/9 |
| 强度加固 | 两处构建期盐 + 解码链 8 步（全部零~小体积代价） |
| 综合强度自评 | **约 7.5 / 10**（起点 4.5） |
| 真机状态 | ✅ 已装机正常启动、解锁 4 段 |

---

## 1. 首先：不要碰的东西

### 1.1 三个「看起来像问题、实际不值得改」的点

以下三项我都实测过，**数据在此，不要重试**：

| 改动 | 实测结果 | 结论 |
|---|---|---|
| **字节码槽尾填充 0 → 派生字节** | 熵 2.73→6.68 ✅ 但 so 压缩后 **+149 KB（+50%）**，而防御提升 ≈ 0 | ❌ 已回退。定位 `.ncq` 靠段名+大小+`.text` 引用，**不靠熵** |
| **`fake_instruction` 1→2** | +38 KB，但假指令**全是 `HandlerSemantic::Nop`** | ❌ 攻击者按"找 Nop"一次过滤，加更多只重复同一模式 |
| **段名去语义化**（`.ncr`→随机） | 0 体积，但 4 个 VMP 段是最大的段 | ❌ 341/277/67/45 KB 的大小特征抹不掉，改名只多挡 30 秒 |

**判据（记住这句）**：一个改动如果只改变「看起来像什么」、不改变「理解它要做多少工作」，都是白花体积。

### 1.2 评估体积代价的口径（我算错过）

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

## 2. 下一步真正值得做的三件事（按性价比）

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

### ① ~~实现 `handler_clone` 差异化~~ ← † 2026-12-16 降级：见上，先断根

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

### ② ~~`boot_key` 引入运行期秘密~~ → **唯一能断根的事（最优先，2026-12-16 提到第一）**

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

### ③ 强化反调试（防真机 dump）

**为什么**：那份 0 信息逆向报告的「方向 B」是
> 在真机上于 `0xc37fc`（RC4）返回后下断点，直接 dump `.ncx` 内存

**这完全绕开 VM**。所以反调试是这条路的唯一防线。

**现状**：`env_check.c` 有 frida/xposed/ptrace 检测，但没针对
「attach 后下断点读内存」这一具体行为。

**注意**：`so防护架构.md` §15.8.1 明确记过——**"加强反调试"对 Unicorn
是无效方向**（所有检查都在攻击者控制的环境里跑）。但对**真机 dump**
仍然有效，两者要分开看。

---

## 3. 日常维护清单

### 3.1 每次出包后必须核对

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

### 3.2 换 amice bundle 时必须同步三处

| 位置 | 内容 |
|---|---|
| `nox/.github/workflows/release.yml` | cache key + 下载 URL（各 2 处） |
| `artifact-pipeline/.github/workflows/protect-modules.yml` | cache key + URL（3 组，共 6 处） |
| `artifact-pipeline/docs/上游仓库-nox.md` | §8.5 版本演进表 |

**⚠️ 两边版本必须一致**，否则同一次出包里两套 VMP（nox 层 / 消费方层）
用的是不同 bundle，强度不一致且难排查。

### 3.3 改 profile（`vmp-profile-func/*.vm`）后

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

### 3.4 断言体系（别删，别改判据）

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

## 4. 已知未做的事（如实，别当已解决）

| 项 | 状态 | 风险 |
|---|---|---|
| `nc_guard_boot.c` 那 9 个解锁流程函数 | VMP 0/9，纯明文 | 低——它们不含秘密（只是流程），`boot_key` 在 crypto.c 里已 VM 化 |
| `khkdf_expand` / `khkdf_sha256` | 明文（其余 18 个已 VM 化） | 低——只含公开的 RFC 5869 逻辑，秘密参数在 VM 里 |
| `.ncv`（消费方字节码） | 熵 2.71，仍是旧形态 | 中——攻击者能靠熵识别它，但它只保护签名校验判定点 |
| handler 24% 重复 | 见 §2① | 中 |
| **`boot_key` 输入可算** | 见 §2② | **高——这是最大的结构性弱点** |
| 真机 dump 绕开 VM | 见 §2③ | **高——VM 唯一挡不住的路** |

---

## 5. 一句话交接

> **VMP 的强度 = 攻击者还原字节码要花多少时间。**
> 不要优化「看起来像不像」（熵/段名/重复率），
> 只优化「理解它要做多少工作」（token 映射可不可算、descriptor 表能不能解、
> 解码链多长）。
>
> 三处已做的加盐/加倍，全部集中在后者，且体积代价接近零。
> 下一步该做的是 **handler 差异化**（+50~100 KB，收益明确）
> 和 **`boot_key` 引入运行期秘密**（架构级，断根）。
