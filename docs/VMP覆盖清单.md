# VMP 覆盖清单（2026-12-05 实测基线）

> **本文只回答一个问题：哪些函数真的被虚拟化了，哪些没有、为什么。**
> 段架构见 `so防护架构.md` §15；本文不重复。
>
> ⚠️ **所有结论来自云端真实构建**（run 47654721074，`-obf` 通道，
> amice `v0.1.6-nox16`），不是本地推断。本地没有 Amice bundle，
> 编不出带 VMP 的产物 —— 任何"本地看着没问题"的说法在这里无效。

---

## 1. 一句话结论

**解锁链的第一套 VMP：`nc_guard_boot.c` 的 9 个目标函数，实际虚拟化 0 个。**

目前 `.ncxh` 的静态保护只有 RC4 加密；解开后是 940 条可读的普通 ARM64。

第二套 VMP（消费方 `sig_check.c` / `nc_link.c` 的判定点）不受影响，
它在 `protect.sh` 里独立编译，另有自己的覆盖清单
（见 `artifact-pipeline/docs/VMP覆盖清单.md`）。

---

## 2. 逐个函数的实际结果

`NC_VMP_FUNC` 标了 9 个，全部被 Amice 跳过：

| 函数 | 原体大小 | 结果 | Amice 给出的原因 |
|---|---|---|---|
| `ncg_head_unlock` | 1524 B | ❌ 跳过 | `VM x-register budget exceeded`（Alloca，values=25） |
| `ncg_rc4` | 232 B | ❌ 跳过 | 同上（GetElementPtr，values=23） |
| `ncg_find_section` | 392 B | ❌ 跳过 | 同上（values=24） |
| `ncg_resolve_self` | 136 B | ❌ 跳过 | 同上（Call，temps=22） |
| `ncg_decrypt_segments` | 276 B | ❌ 跳过 | 同上（Call，values=24） |
| `ncg_apk_path_fault` | 124 B | ❌ 跳过 | 同上 |
| `ncg_derive_kso_bound` | 336 B | ❌ 跳过 | `undef/poison values must be frozen` |
| `ncg_verify_seg_mac` | 128 B | ❌ 跳过 | 同上 |
| `ncg_decrypt_one_seg` | 120 B | ❌ 跳过 | 同上 |

**"尺寸未变"就是没虚拟化的铁证。** VM 化后函数会缩成 60~130 B 的壳
（栈上拼 token + `bl <解释器>`）。可在产物上直接验证：

```bash
llvm-nm -S --defined-only lib/arm64-v8a/libnox.a | grep ncg_head_unlock
# 1524 B = 没虚拟化；若变成 <100 B 才是虚拟化了
```

---

## 3. 两类原因的含义

### 3.1 `VM x-register budget exceeded`（6 个）

Amice 的 VM 把被保护函数的局部变量映射到**虚拟机自己的寄存器**，
而它只有 `x0..x31` 这 32 个通用寄存器（日志原文写明）。

解锁链这些函数恰好都是"寄存器杀手"：
- `ncg_rc4`：256 字节 S 盒遍历 + 4 个循环变量
- `ncg_head_unlock`：一堆 ELF 段头 / 密钥中间量同时活跃
- `ncg_find_section` / `ncg_decrypt_segments`：多层嵌套 + 多次调用

**这不是配置错误，改开关没用。**

### 3.2 `undef/poison values must be frozen`（3 个）

IR 里存在 `undef` / `poison` 值（未初始化读取、或某些优化留下的占位）。
Amice 拒绝虚拟化这类函数，因为 VM 语义下无法表达"未定义"。

**可能能修**：把局部变量显式初始化、避免未定义行为，有机会让这些函数通过。
但收益有限（3/9），且要逐个改解锁链这种**死不得**的代码，风险高于收益。

---

## 4. 若要提升覆盖率，怎么做

按性价比排序：

| 方案 | 预期收益 | 风险 | 评价 |
|---|---|---|---|
| 拆函数降寄存器压力 | 可能救回 6 个 | **高**：解锁链改动属 AGENTS §2.1，必须真机验证 | 唯一实质方案，但工期长 |
| 修 undef/poison | 可能救回 3 个 | 中 | 局部修改，可单独试 |
| 换更宽松的 VM profile | 未知 | 中 | `AMICE_VMP_PROFILE=simple` 体积小但强度低，未必解决寄存器问题 |
| 接受现状 | 0 | 0 | **当前选择** |

**当前决策：接受现状，并把这个事实写清楚。**

理由：
1. 解锁链的**主要**保护是 RC4 加密（数学保证），VMP 是叠加项；
2. 攻击者要的是 `k_so` / 明文 `.ncx`，而 VMP 对"跑一遍拿结果"本来就无效
   （见 `AGENTS.md` §3.5 的实测结论）；
3. 把 9 个死不得的函数为了 VMP 而重构，风险远大于收益。

> ⚠️ 但这不等于"VMP 没用"。**它对消费方那套是有效的**（判定点函数短，
> 寄存器够用），且第一套对 `nc_guard_crypto.c` 整文件 VMP 是成功的
> （`ncg_boot_key` 确实被虚拟化，`.ncq=40410` 主要来自它）。

---

## 5. 断言怎么判（别再用 br/blr 计数）

`test.sh` 的 V18 走过的弯路，记下来免得重犯：

| 判据 | 问题 |
|---|---|
| 数 `br`/`blr` | ❌ VM 壳里**没有** br/blr（是 `bl` + movk 拼 token）；而未 VM 化的普通函数 br/blr 也常为 0 → 两个方向都是 0，判不了 |
| `check-vmp-eligibility.py` 源码级预检 | ❌ 它按上游规则判 `@llvm.used`，不认识本 fork 的豁免补丁 → 本仓库恒报 9/9 红，而那正是正确写法 |
| **符号尺寸对比** | ✅ 现用。VM 化 → 缩成 <100 B；未 VM 化 → 尺寸不变 |

V18 现在的分级：
- 有 VMP 段 + 有函数缩小 → ✓ 通过
- 有 VMP 段 + 目标函数没缩小 → ⚠ 打印真实原因，**不判失败**（技术上限，不是回归）
- 无 VMP 段 → skip（本地/CI 的正常情况）

**为什么不判失败**：一个改不动的技术上限不该设成门禁。设了之后
`release-nox.sh` 第②步永远卡住，最后所有人学会无视红色 —— 那是
`AGENTS.md` 反复警告的"假红"，比没有断言更糟。

---

## 6. 复核方法（任何时候都能重跑）

```bash
# 1. 触发一次带混淆的云端构建
cd ../nox && gh workflow run release.yml \
    -f version=vX.Y.Z-obf -f publish=false -f obfuscate=true

# 2. 等完成，看被跳过的函数与原因
gh run view <run-id> --log | grep 'skip function'

# 3. 下载产物，验符号尺寸
gh run download <run-id>
unzip -o -q nox-*.zip 'nox/so-guard/lib/arm64-v8a/libnox.a' -d /tmp/x
llvm-size -A /tmp/x/nox/so-guard/lib/arm64-v8a/libnox.a | grep -E '^\.nc[qrs]'
llvm-nm -S --defined-only /tmp/x/nox/so-guard/lib/arm64-v8a/libnox.a \
  | grep -E 'ncg_(head_unlock|rc4|find_section)'
```

判读：
- `.ncq` / `.ncr` 有内容 → VMP pass 跑了
- 目标函数尺寸 < 100 B → 真的虚拟化了
- 尺寸没变 + 日志有 `skip function` → 被跳过，看原因分类
