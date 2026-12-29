# AGENTS.md — AI 改动本仓库前的必读契约

> 给 AI（以及人类）的硬约束。**改任何代码前先读完本文。**
> 违反下列任何一条，改动视为无效，必须回滚。

本仓库是 `apk-protect-action` 项目里 so 段加密设施的**独立分发版**。
能力、契约、边界与源头一致，但**去掉了一切外部依赖**（不再需要主项目的
任何文件即可编译）。

---

## 0. 三十秒了解这是什么

把 C 代码里标记过的函数加密进单独的段，运行时由 so 自己解开。

```c
__attribute__((section(".ncx"), used, retain))
int my_func(void) { ... }        /* 这个函数会被加密 */
```

构建期锁箱 → 磁盘上是密文 → 运行时自解谜 → 才可执行。

**它不能加密已编好的成品 so**（没有 `.ncx` 段就没有可加密的单元）。
**它必须配合已签名 APK 使用**（密钥由 APK 证书派生，读不到就 fail-closed）。

---

## 0.5 字符串纪律：任何"开关"都不要用运行期字符串

**这是本项目被外部 0 信息逆向打穿的第一入口。**

外部逆向用 Unicorn 仿真执行 `init_array`、hook `getenv`/`access`，
**5 秒**就发现：

```
[imp] getenv   'NCG_REPORT_PATH'
[imp] access   '/storage/emulated/0/xixin_debug' → -1
```

原因：这两个字符串在 `.rodata` 是**明文**，`strings libnc.so | grep -i xixin`
一条命令可见，**不需要任何逆向技能**。看到之后 `touch` 一下，
壳就把 12 步解密流水线写成中文报告 —— 等于把「逆向 12 个未知函数」
降级成「读一份自述文档」。

### 为什么段加密救不了

`.rodata` **不在锁箱范围**（只加密 `.ncx/.ncxr/.xv3n`）。
而 **C 的字符串字面量永远进 `.rodata`，不会跟着函数进自定义段** ——
这条在 2026-10-19 就实测确认过，但没推广到"开关"这类新代码。

### 硬约束

| 不要做 | 要做什么 |
|---|---|
| ❌ `getenv("XXX_DEBUG")` + 明文字面量 | ✅ **走密文表**（`nc_guard_paths.c`，`gen-paths.py` 生成）或编译期 `#ifdef` |
| ❌ `access("/sdcard/xxx_debug")` 明文 | ✅ 同上；**哨兵名走密文表**，见下方 2026-11-24 的转向 |
| ❌ 给开关**改名**（"名字不显眼"）| ❌ 没用 —— `strings` 看到的是一串 ASCII，改名只改变内容不改变可见性 |
| ❌ 用 Android 的 `debuggable` | ❌ 那是安全要求（`protect.sh` 强制 false），不能为调试改回去 |

**判据**：如果你在代码里写下了一个字符串，就要问一句
「`strings` 能不能搜到它？搜到之后攻击者能做什么？」

### ⚠️ 2026-11-24 转向：报告**不再**靠编译期开关删掉

**本节上方早期版本的写法（"✅ 编译期 `#ifdef`，release 里代码不存在"）
只对一般开关成立，对自检报告已经不成立了。** 别按它做：

```
当前实现（nc_guard_report.c: ncg_debug_log_path）：
  · 哨兵 / env 名 / 日志路径 → 全部走 nc_guard_paths.c 的密文表
    （.rodata 零明文，strings 扫不到 —— test.sh 的 V4 钉住）
  · NCGUARD_DEBUG_REPORT 编译期开关【已拆除】，报告无条件进生产包
  · DEBUG_REPORT=1 / trigger_build.py --debug-report 保留参数兼容，
    传不传结果一样
```

**为什么反转**：闪退时零日志，"连自己人都查不到"，用户明确要求可维护性
优先（开源阶段）。代价是承认「密文化 ≠ 不可发现」—— 会仿真的人照样能
定位，但省掉了"每次排障都得重打包"这个真实痛点。

**这条与"字符串纪律"不冲突**：纪律是**不要明文**，不是**不许有开关**。
两种合规写法：① 走密文表（当前选择）② 编译期删（一般开关仍推荐）。
❌ 不合规的只有一种：明文 `getenv`/`access` + 明文字面量。

**排障怎么做**：不再需要出调试包 —— 直接 `touch /storage/emulated/0/xixin_debug`
（或 `NCG_REPORT_PATH`），生产包就会写 `ncguard_log.md`。前提是哨兵字符
写对了：它现在是**密文表**里的（`nc_guard_paths.c`，`gen-paths.py` 生成），
源码里搜不到明文，改路径要去那里改。

---

## 1. 冻结模块清单（⛔ 禁止修改，除非用户在当次对话中明确点名）

下列文件的改动会破坏**所有历史产物**的兼容性。它们不是"代码"，是**格式契约**。

### 1.1 `so-guard/nc_guard_layout.h` — 契约唯一真相源

含 8 个段名、2 个 slot 尺寸（96/112）、8 个偏移、2 个 magic seed、
1 张 XOR 碎片表，带 `_Static_assert` 挡偏移重叠。

**改任一常量 = 破坏所有已发布的包。** 必须同时做到：

1. 同步 `so-guard/so-section-lock.py`（它从本头文件抽取常量的正则）
2. 同步 `so-guard/nc_guard_boot.c`（消费这些常量的 C 侧）
3. 跑 `./test.sh` 全绿（判据 0 失败，见 §4）
4. **若改的是段名**，还要同步消费方（`protect.sh` 的 26 处字面量有 sed
   抽取会自动跟，但 `test.sh` 的 V9/V12b/V18/V21 要人工核）
5. 若是静态库形态发版，**重打 `.a`**（见 §3.1）

⚠️ **"禁止修改"不等于"永远不能改"**。2026-12-07 就把 `NC_SEC_HEAD`
从 `.ncxh` 改成了 `.xv3n`（理由：`.ncxh` 的 `nc` 前缀在随机化诱饵段名中间
等于给真段挂路标）。改名的真实代价是**历史产物无法解锁** —— 而产物本来
就是一次性的，换版本必然重打。**该改就改，但必须走完上面 5 步。**

⚠️ 本文件零 include、零逻辑 —— 这是刻意的，任何工具链都能编。
不要把逻辑塞进来。

### 1.2 段名（改名等于换格式）

**锁箱自己的 6 个段：**

```
.ncx    加密代码段（AXR 可执行）
.ncxr   加密常量表（AWR 不可执行）
.xv3n   unlock 本体（二级锁箱对象）   ← 2026-12-07 由 .ncxh 改名
.ncxhr  master 数据段（AWR 32B）
.nck    一级密钥槽（96B）
.ncks   二级 stub 密钥槽（112B）
.ncxs   字符串段（只放显式标记的敏感串，构建期整段加密；可缺省）
```

⚠️ **`.xv3n` 为什么叫这个名字**：原名 `.ncxh` 自带 `nc` 前缀，而诱饵段名
是随机化的（`.khk7`/`.uo35`…），等于在随机段表里给真段挂了个路标。
改名后长度 5 字符（与其他真段同风格）、无 `nc` 前缀。
**改这个宏的波及面**见 `nc_guard_layout.h` 的注释（26 处字面量 + 测试）。

**⚠️⚠️ 但产物里不止这 6 个。VMP 会额外生成 6 个段，且是两套：**

```
.nc t  代码  第二套【解释器】      .nc r  代码  第一套【解释器】
.nc v  数据  第二套【字节码】      .nc q  数据  第一套【字节码】
.nc w  数据  第二套 descriptor 表  .nc s  数据  第一套 descriptor 表
```

**判断代码还是数据：`readelf -SW` 权限列带 `x` = 代码。不要靠段名猜。**

**最容易搞错的一点：`.ncx` 不是 VMP 段。**
它装的是「业务函数 + VMP 壳（wrapper）」，逻辑已被抽到 `.ncv`/`.ncq`。
说「VMP 保护的东西在 `.ncx` 里」是错的。

完整段架构、执行链、加密取舍：**`docs/so防护架构.md` §15**（唯一真相源）。
踩过的坑（K-01~K-11，按症状/文件可查）：**`docs/踩坑记录.md`**。

**动 VMP 相关代码前先读 `docs/VMP覆盖清单.md`**（2026-12-16 起两份并一份）：
- 正文 —— 哪些函数真被虚拟化了 + **已评估但决定不做的三项**
  （熵/假指令/段名，都实测过：花大体积换零防御）
- **附录 A** —— 现状、维护清单、下一步该做与不该做
  （原 `docs/VMP后续维护建议.md` 并入 —— 两份有逐字重复，「三项不做」表
  被内容一样，2026-12-16 用户要求合并）

**改段名 = 所有历史产物的锁箱/开箱契约失效。** 不要为了"更好看"改。

⚠️ **已知泄露（2026-11-02 审计；2026-12-07 只改了其中 1 个，其余仍决定不修）**：
这 6 个名字是自解释的，`readelf -S` 一眼看出「6 层加密结构 + 96/112 两个
密钥槽」。

2026-12-07 只改了 `.ncxh` → `.xv3n` 这一个，理由是它和**随机化的诱饵段名**
并排出现时，`nc` 前缀成了唯一的路标 —— 收益具体、代价可控（4 处 +
测试已同步）。**其余 5 个（`.ncx`/`.ncxr`/`.ncxhr`/`.nck`/`.ncks`）不改**：

- `.ncx`/`.ncks` 等**被运行期 `ncg_find_section` 按名字查**，改就得连带改
  解锁链核心流程，崩溃症状是 SIGILL 且不指向改名处；
- 收益只是「降低可发现性」——`.ncx`/`.ncxr` 的大小特征（几十 KB / 48B）
  和 `.ncxhr` 恒 32B 在段表里照样区分得出来。

`so加固第二阶段计划-2026-10-28.md` §4.4 已给过结论：**`★☆☆☆☆`，
风险收益不成比例**。真正的解法是改按段索引定位（A 任务），不是改名字。

### 1.3 `so-guard/so-section-lock.py` 的密钥派生

```
k_so    = HKDF(master, SHA256(certDER), "nc-so-v1"+pkg, 16)
k_so_r  = HKDF(master, SHA256(certDER), "nc-so-r-v1"+pkg, 16)
k_mac   = HKDF(master, SHA256(certDER), "nc-so-mac-v1"+pkg, 16)
```

三个 label **必须互不相同**。复用同一把钥匙 = 知道 RC4 密钥就能伪造 MAC，
完整性校验形同虚设。改 label 必须同步 `nc_guard_key.c` 的
`ncg_derive_k_so/k_mac/k_so_r`。

### 1.4 `so-guard/nox-lock/` — 锁箱器的 Rust 核心（2026-12-19）

`so-section-lock.py` 里「按字节解析 ELF 段表」+「加密原语」现在有 Rust 版
（`nox-lock/`，ctypes 调 C ABI，包装在 `noxlock.py`）。

⚠️ **目录名 `nox-lock`（带连字符）vs 其余全叫 `noxlock`（不带）** ——
刻意的不一致，不要「顺手统一」：

| 名字 | 是什么 | 为什么 |
|---|---|---|
| `nox-lock/` | **目录** | 仓库里多词目录一律用连字符（`so-guard`/`string-enc`/`anti-diff`）；「rust-lock」被否 —— 那是实现语言不是用途 |
| `noxlock.py` | ctypes 包装模块 | `import noxlock` 用它 |
| `libnoxlock.so` | 编译产物 | 从 Cargo `[lib] name = "noxlock"` 来；**不能**叫 `noxlock.so`（与 `.py` 同名 → import 先中 .so → 报「不是 Python 扩展模块」） |
| `build-noxlock.sh` | 编译脚本 | |
| `noxlock_*` | C ABI 符号 | `noxlock.py` 逐个 `argtypes` 绑定（V23c 扫 `fn noxlock_*`） |

**为什么**：Python 的切片越界是**静默短读**（`struct.unpack_from` 抛
`struct.error`，但 `elf.data[a:b]` 只是变短）→ 偏移错一格就把垃圾算进密文
→ 真机 SIGILL。Rust 侧：

- 越界是 `Option`/`Result`，**编译期必须处理**（`Elf::read` / `Elf::write`）
- `FileOff` / `VirtAddr` / `ByteLen` 是三个互不可赋的 newtype
  （2026-12-16 踩过「`$4` 是 Off 却叫它 addr」）
- 每个函数与 Python 版**逐字节一致**（`test.sh` 的 V23a 双向对拍）

| 什么 | 在哪 |
|---|---|
| Rust 实现 | `scripts/so-guard/nox-lock/src/lib.rs` |
| ctypes 包装 | `scripts/so-guard/noxlock.py`（`BACKEND` = `rust`/`python`，`ENABLED`） |
| 编译 | `bash scripts/build-noxlock.sh` → `scripts/so-guard/libnoxlock.so` |
| 单测 | `cd scripts/so-guard/nox-lock && cargo test`（6 个：RFC 向量 + 偏移一致性） |
| 断言 | `test.sh` V23a（逐字节一致）+ V23b（ELF 解析有界）+ V23c（`argtypes` 全覆盖） |

⚠️ **没有 `libnoxlock.so` ≠ 失败**：`noxlock.py` 会打一行 ⚠️ 并回落纯 Python
（两边同结果，只少了 Rust 的类型保护），V23 走 `skip` 并**明示原因** ——
这是 AGENTS §3.3「不许静默降级」的反向用法：**降级允许，但必须说出来**。

⚠️ **V23c 为什么存在**（2026-12-19 CI 踩过）：ctypes 不设 `argtypes` 时
Python int 按 `c_int`(4B) 传；x86_64 SysV ABI 只有前 6 个参数走寄存器，
第 7 个起走 8 字节栈槽 → 高的 4 字节是垃圾。`derive_boot_key` 有 9 个参数
（`info`/`infolen`/`out` 走栈）→ `infolen` 读成巨大值 → 返回 -1。
**aarch64（本机）前 8 个走寄存器 → 本地一路绿，只在 CI 上炸**。
判据（V23c）是**运行时**的 `fn.argtypes is not None` —— 不能 grep 源码文本
（第一版那样写，反向验证时发现注释掉那行它照样绿）。

⚠️ **zip 体积 +203 KB、APK 不变**（2026-12-19 实测，回答「出包会不会变大」）：
  · **APK 不变** —— APK 里链接的只有 `libnox.a`（C）；noxlock 不进 APK。
    `protect.sh` 里 grep `noxlock` = 0 处。实测新旧包 `libnox.a` 还小了点
    （arm64 1,499,522 → 1,497,730 B；v7a 1,760,046 → 1,744,502 B）——
    那来自同批的 `env_probes.c` 改动。
  · 变大的是**构建期**分发包：`nox-v0.9.97-logcat-obf.zip` 846,760 B →
    `v0.9.98-noxlock-obf.zip` 1,050,166 B（**+203,406 B / +24%**），
    93% 是 `libnoxlock.so`（370,144 B → 压缩后 190,227 B）。
  · 嫌大 → `make-zip-lib.sh` 可以**不发 `.so`**（`noxlock.py` 自动回落
    纯 Python，结果一样）。当前选择是发 —— 因为 CI/开发机是 x86_64 linux，
    用得上 Rust 的类型保护。

⚠️ 产物名必须是 `libnoxlock.so`：`noxlock.so` 与 `noxlock.py` 同名，Python
的 import 解析会把 `.so` 排在 `.py` 前面 → `import noxlock` 报
「不是 Python 扩展模块」。

⚠️ **`nox-lock/target/` 是 cargo 中间产物（220 MB），没用、可删、不进 git**
（`.gitignore` 有 `scripts/so-guard/nox-lock/target/`；`git ls-files` 里只有
`Cargo.toml`/`Cargo.lock`/`src/lib.rs` 三个文件）。删了不影响任何东西 ——
下次 `build-noxlock.sh` 重编（几十秒）。
```bash
rm -rf scripts/so-guard/nox-lock/target/     # 或 cargo clean --manifest-path …
```
`libnoxlock.so` 也**不进 git**（`.gitignore` 的 `*.so`），但它是**打包产物**：
`make-zip-lib.sh` / `make-zip-src.sh` 把它带进 `tools/nox.zip`，所以位置固定在
`scripts/so-guard/`（不是 `target/release/`，那里随时会被清）。

⚠️ **CI 上 noxlock 的 cargo 缓存（2026-12-19 加，`.github/workflows/release.yml`
的 verify + build 两个 job 各一处）**：
· 缓存 `scripts/so-guard/nox-lock/target` **+ `~/.cargo/registry`**；
· key 带 `Cargo.lock` 的 hash，`restore-keys` 兜底同 OS 的旧缓存。
· 实测（v0.9.102 试跑）：冷编 16.36 s → 命中后 **verify 0.69 s**。
· ⚠️ **只缓存 target 时命中反而更慢**（7.76 s vs 未命中 2.49 s）——
  因为 cargo 还要 `Downloaded sha2/hmac/digest/typenum` 再取包（~5 s）。
  **registry 必须一起缓存**。
· ⚠️ build job 那次仍 14.91 s（同 key、也命中）—— 疑因 build 先装了 NDK
  （`ANDROID_NDK_HOME` 改了）→ fingerprint 变 → noxlock 自己重编一层。
  **未查实**（如实记）。

⚠️ **`libnoxlock.so` 是「宿主机架构」的 cdylib，不是双 ABI**（与 `libnox.a` 不同）：
它只被**构建机上的 Python**（ctypes）加载，从不上手机、不进 APK。
所以本机（aarch64 Termux）编出来是 `ARM aarch64`，CI（ubuntu-latest）编出来是
`x86-64` —— 两份**不通用**，`noxlock.py` 有两条候选路径（同目录 / `target/release`），
谁是本机架构的谁生效，架构不对时 `ctypes.CDLL` 抛 `OSError` → 回落纯 Python。
对比：`lib/<abi>/libnox.a` 才是**双 ABI 静态库**，被 NDK 链接进 `libnc.so` → 进 APK。

⚠️ 这是**构建期**工具库，不进 so 产物 —— 与运行期约束（段布局 / 零重定位 /
内联 svc）无关，改它不影响 `nc_guard_*.c` 的任何契约。

---

## 2. 三条不能违反的加密纪律

违反任一条都会导致**静默失效**（构建全绿、功能为零），比报错危险得多。

### 2.1 stub 只能调 `.text` 里的函数

`ncg_stub_recover` 在明文 `.text`，它在 `.xv3n` 尚未解开时就要工作。
调 `.xv3n` 里的函数（如 `ncg_rc4`）= 执行密文 = SIGILL。

本项目已踩过**两次**同一个坑（head 段锁箱、master 解密的 RC4）。

### 2.2 数据段不能用 `.ncx`

clang 拒绝让 `const` 数据进 AXR 段：
```
causes a section type conflict
```
常量表必须用 `.ncxr`（AWR）。**已踩过三次。**

### 2.3 mprotect 粒度是页，同页有可写段时必须保持 RW

`.ncxr`（17B）与 `.bss`（9968B）同页时，给它设 `PROT_READ` 会把整页
（含 `.bss`）变只读 → 之后任何 `.bss` 写入即 SIGSEGV。

2026-10-30 实测崩过，修法见 `ncg_page_has_writable_neighbor()`。
**判据是"同页有没有 SHF_WRITE 的段"，不是"这段是不是数据"。**

---

## 3. 允许的改动方式

### 3.1 分发形态：**发版默认是静态库（`.a`），不是源码**

⚠️ **这一条 2026-12-07 复核时发现原文写反了**，先纠正：

```
发版（CI / release.yml）→ scripts/make-zip-lib.sh → 包内只有
    *.h + *.py + lib/<abi>/libnox.a      ← C 实现不外泄
本地自测 / 给审查者        → scripts/make-zip-src.sh → 含 so-guard/*.c
```

证据：`.github/workflows/release.yml:236` 调的就是 `make-zip-lib.sh`；
最新 release（`v0.9.83-dssalt-obf`）包内只有 `*.h`/`*.py`/`lib/*.so|.a`，
**没有 `so-guard/*.c`**（CI 有反向断言，见 §5.1）。

两种情况下的改动生效方式不同：

| 形态 | 改 `.c` 之后 |
|---|---|
| 静态库（发版默认） | **必须重打 `.a`**，否则用户的包里还是旧机器码 |
| 源码（`make-zip-src.sh`） | 直接生效，不需要重打二进制 |

`.a` 的代价（如实，别指望"藏住"）：它只挡得住"下载 zip 的人"，
**挡不住"看仓库的人"**（前提仓库公开）。`so-section-lock.py` 仍是明文
Python，所以**锁箱格式始终公开** —— `.a` 藏的是 C 实现，不是协议。

⚠️ 若将来确需真保密，正确做法是服务化（对方上传 so、服务器加密后返回），
不是发 `.a`。2026-10 那轮改 `.a` 踩的 5 个坑见 §6。

### 3.2 改测试 → 必须做反向验证

`test.sh` 现有 **26 组**断言（编号 V0–V26，中间有跳号：没有 V16、V20；另有子项 V19d/V22c/V23a-c 等）。
**不要写死总数**：`.ncxr` 缺失、`.a` 形态都会让某些项走 skip，数字随环境
漂移；判据是 0 失败。
**新增"篡改/拒绝/失败"类断言时，必须验证它失败时真的会红**，
否则就是恒真断言。

⚠️ 2026-11-06 新增 V9 时按本条纪律做了反向验证：把 `nox` 里
`--strip-meta` 那一步改成直接 `copy2`（等价于改动前的行为），
`test.sh` 立刻 `18 通过 1 失败`，报错直指「CLI 又漏了 --strip-meta？」；
改回后 21 通过。**这就是反向验证该有的样子**：不是"我认为它会红"，
而是"我真的让它红了一次"。

本项目踩过的三种假绿（同一个 V5 断言上叠加）：
- 判据用 `dlsym` 而非真调用 → 符号在 `.dynsym` 里，与段是否解密无关
- 测试壳被 `-Oz` 内联成明文副本 → 必须拆到独立编译单元（extern 声明）
- 篡改段首字节而段首是别的函数 → 改段中点

### 3.3 不许静默降级

任何"取不到数据就当通过"的写法都是红线。历史教训：
- `lock_head` 段缺失时 `return 0`（成功）→ 自解谜没发生但流水线全绿
- 证书读不到时降级用固定密钥 → 证书绑定完全失效
- **`.comment` 移除失败时打印 `⚠️ ... 继续但不阻塞`** → 该防护
  **连续三个月零生效**（2026-10-21 → 2026-11-02），因为 CI 上没有
  GNU `objcopy`，每次都走 else 分支。**日志里有输出 ≠ 防护生效。**

正确做法一律 **fail-closed**：拿不到就拒绝，并给出人话报错。

**推论（2026-11-02 补充）**：如果某步确实不能阻塞出包（如可选优化），
那它**必须在产物侧有断言**（`test.sh` 里验产物），不能只靠日志。

### 3.4 加密了内容 ≠ 隐藏了结构

六段加密把**字节**变成了密文，但以下段会让结构原样可读：

| 段 | 泄露 |
|---|---|
| `.eh_frame` / `.eh_frame_hdr` | 每个函数的精确起止地址（709 个 FDE） |
| `.gcc_except_table` | 异常处理块边界 |
| `.symtab`（若未 strip） | 函数名 |
| 段名 / 段尺寸 | 有多少个加密段、密钥槽多大 |

**评估加密效果时必须问一句「还有什么没加密但能推出结构」**，而不是
只看「加密了几段」。见 §5.4 的 `--strip-meta`。

---

### 3.5 混淆对「仿真执行」无效（2026-11-18 外部实测）

**别再加混淆 pass 了，它们挡不住真正的攻击者。**

外部 0 信息逆向的策略是「放弃静态、转 Unicorn 仿真」，
把我们的全部混淆手段一句话绕过：

| 我们的手段 | 它的判断 |
|---|---|
| `vm_flatten`（状态机）| 归为「**垃圾常数填充**」，然后「Unicorn 跑一遍，直接看实际执行的指令流」 |
| `mba`（浮点重写）| 同上一并归类，没单独识别 |
| `bcf`（永假分支）| **完全没提** |
| 指令拆分（thunk）| 「放弃静态还原，转 Unicorn 仿真」 |

**根因**：混淆对抗的是「**读**」，仿真对抗的是「**跑**」。
攻击者不需要读懂代码，只要 hook 系统调用看「调用了什么」。

**有效的只有两类**：

1. **加密**（数学保证，与运行环境无关）—— 它试了 6 种 key 全失败，卡在 `.ncx`
2. **VMP**（逻辑被编码，要理解必须逆 VM 语义，天~周级）

**判据**：一个防护如果最终是一个 `if`，它就能被 patch；
只有当「输入错了密钥就不对」时，才真正不可绕过。

**推论**：评估任何新防护时先问「攻击者能不能不读懂它就跑起来？」
能 → 它只是提高阅读成本，别指望它挡住人。

## 4. 改动后的必做动作（不论大小）

```bash
./test.sh          # 必须 0 失败（通过数会随环境变，别抄；判据是 0 失败）
```

⚠️ 别把"全绿"理解成"某个固定数字"。`test.sh` 的项数随分支变化：
`.ncxr` 缺失 → skip、`.a` 形态 → V5/V6/V7/V9 skip。历史上这里写死过
"14 项"和"18 项"两个数，都随代码演进过期，反而误导人。

外加按改动类型：

| 改了什么 | 还要做什么 |
|---|---|
| `.c` 实现 | **双 ABI 编译**（arm64 + v7a）；改动涉及 ELF 解析时两 ABI 都要验段表 |
| `test.sh` 断言 | 反向验证：故意改坏 → 确认转红 → 恢复 |
| `scripts/make-zip-*.sh` / `nox` | 打 zip → **解压到干净目录** → 跑 `./test.sh` |
| `so-section-lock.py` | 用**真机产物**跑一遍 `--strip-meta`，确认 `.eh_frame`/`.comment` 归零且段地址未变 |
| `nox-lock/`（Rust 核心） | `cargo test` 6/6 + `bash scripts/build-noxlock.sh` + `./test.sh` 的 V23 必须绿 |
| CI workflow | 本地 `python3 -c "import yaml;yaml.safe_load(...)"` + 手动触发一次 |
| `#ifdef` 包起来的代码 | **两种形态都要编译**：定义宏 + 不定义宏，各编一遍（`clang -c -O2` 就够）。只测一种等于没测 |
| 新增 `#ifdef` 分支 | 跑 `test.sh` —— 有些断言依赖被关掉的功能（如 V12 靠 `NCG_REPORT_PATH` 触发报告），关掉后 V12a 会红，需在测试里同步加宏 |

⚠️ **"本地跑通"不等于"发出去的包能用"。** 本项目因此连续踩了 5 个坑：

1. shebang 写死 Termux 绝对路径 → Ubuntu 上 `bad interpreter`（exit 126）
2. `Dl_info`/`dladdr` 在 glibc 下需 `_GNU_SOURCE` → 编译失败
3. 只发 x86-64 的 `.a` → aarch64 链接报 `incompatible`
4. 交叉编译用了宿主 `strip` → `Unable to recognise the architecture`
5. 包里留 x86 兜底库 → 用户命中它、架构不对、回落源码、报无关错误

**验证分发的唯一方式：下载自己发的 release，在目标架构上跑一遍。**

---

## 5. 分发形态契约

### 5.1 两套打包脚本，产物形态不同

都在 `scripts/`：

| 脚本 | 产物 | 用途 |
|---|---|---|
| `make-zip-src.sh` | 含 `so-guard/*.c` 源码 | 给要改代码/审查的人 |
| `make-zip-lib.sh` | 只含 `*.h` + `*.py` + `lib/<abi>/libnox.a` | **C 实现不外泄**（当前发版默认） |

两者包内顶层都是 `nox/`，且都能通过 `./test.sh`（判据 0 失败）。
⚠️ 静态库形态运行 `test.sh` 需要 `ANDROID_NDK_HOME`（`HAS_SRC=0` 时
用 NDK 交叉编译器 + `--whole-archive` 链接 `.a`）；找不到会 fail-fast
报路径，不会回落。纯源码形态只需要 clang。

**发版（CI）用 `make-zip-lib.sh`**，需要 `ANDROID_NDK_HOME`（交叉编译双 ABI）。
CI 有两条反向断言：
- 包内**不得**出现 `so-guard/*.c`（静态库形态的核心契约）
- `.a` 必须是真 ARM 机器码（`arm64-v8a` → AArch64，`armeabi-v7a` → ARM）

### 5.2 静态库形态的两条硬约束

**① 链接必须加 `-Wl,--whole-archive`**

`ncguard_unlock` 是 `constructor`，无人显式引用 → 链接器按需拉取时整个丢弃
→ `.xv3n/.ncxhr/.nck/.ncks` 四段被 `--gc-sections` 回收。
实测：不加该参数时 **5 个加密段塌成 1 个，连 unlock 都不见了**。
必须用 `--no-whole-archive` 收尾，否则 libc 等也会被全量拉入。

`nox` CLI 已自动处理；手工链接时要自己加。

**② `.a` 与架构/NDK 版本绑定**

`make-zip-lib.sh` 按 `Application.mk` 的 `APP_ABI` 编双 ABI，
`nox` 在包内多 ABI 时默认选 `arm64-v8a`，可用 `--abi` 覆盖。
用 clang-XX 编的 `.o` 不能和 clang-YY 混链。

### 5.3 已知无法隐藏的部分（如实，不要试图"修好"）

```
C 实现        ❌ 公开（源码分发）
头文件契约    ❌ 公开（编译需要：段名、slot 布局）
Python 工具   ❌ 公开（无编译形态，.pyc 可反编译）

也就是说：**这个包目前完全没有隐藏实现**。它就是一套开源工具，
靠"抬高逆向成本"提供价值，不靠"藏住算法"。
```

**读 `so-section-lock.py` 就能知道锁箱格式。** 这是 Python 的固有限制，
不是实现缺陷。要真正保密只能服务化（对方上传 so，服务器加密后返回）。

---

### 5.4 产物元数据清理（`--strip-meta`，2026-11-02）

**三道锁箱之后必须再跑一次元数据清理**，否则前面的加密收益被大幅抵消。

```bash
# 顺序不可颠倒：先 lock → 再 lock-head → 最后 strip-meta
python3 so-section-lock.py in.so out.so --section .ncx,.ncxr --from-apk app.apk
python3 so-section-lock.py out.so out.so --lock-head
python3 so-section-lock.py out.so out.so --strip-meta      # ← 新增
```

### 为什么必须放在【最后】

`objcopy` 会重写 ELF 文件。`lock`/`lock-head` 已经把**链接期 `sh_addr`**
写进了 `.nck`/`.ncks` 槽，任何挪动都会让运行期基址计算全错，
且崩溃点是 `.xv3n` 里的 SIGILL —— 症状完全不指向 objcopy。

实测 `--remove-section` 对本产物**不改任何 `sh_addr`**（锁箱契约就是它）。
⚠️ 2026-12-17 更正：`sh_offset` **会被 GNU objcopy 2.40 挪**（`.ncxhr` 实测
off 0x483e0→0x463e0，addr 一字未动）—— 所以 `strip_meta` 的校验只比
**sh_addr**，不比自己会变的 sh_offset（比了就是「清理永远失败」）。
**但不要把顺序建立在这个实测结论上**，把顺序本身做对。

### 删什么 / 为什么

| 段 | 泄露什么 | 实测数据 |
|---|---|---|
| `.eh_frame` + `.eh_frame_hdr` | **每个函数的精确起止地址** | 709 个 FDE；`.ncx` 内 15 个函数（4/200/1500/820/…B），`.xv3n` 内 8 个（208/480/372/…B） |
| `.comment` | 完整工具链指纹 | `Android (13691557, +pgo, +bolt, +lto, +mlgo) clang version 18.0.4` + LLVM commit hash |
| `.debug_*` | libc++ 源码路径 | `out/llvm-project/libcxxabi/src/...`（`--strip-all` 删不掉，属 `.debug_line`） |

**`.eh_frame` 是最反直觉的一项**：六段都加密了，但异常表把
「有几个函数、每个多大」原样公布。加密了内容 ≠ 隐藏了结构。

### 代价（如实）

失去 C++ 异常栈回溯，崩溃时 tombstone 的 backtrace 会残缺。
`nc_guard`/`sig_check` 全是 C；dex2c 产物用 `EX_LandingPad` + 显式
`goto` 分发，不依赖 `.eh_frame`。**排障时用未清理的中间产物。**

### 删不掉的部分（如实，别试图"修好"）

libc++ 的 5 条源码路径（`out/llvm-project/libcxxabi/src/demangle/*.h` 等）
落在 **`.rodata`**，是 `__cxa_demangle` 的断言消息与文件路径常量。
删了 demangle 会崩。它们只泄露 NDK 版本，**不泄露 `nc_*` 实现**。

> ⚠️ 曾有外部报告写「那是 `__cxa_demangle` 的调试信息，`--strip-all`
> 会一并去掉」—— **不准确**。`.rodata` 里的静态字符串 `--strip-all` 不碰。

### 断言在哪

**V8**（4 项）：验**手工**调 `--strip-meta` 的效果 —— 执行成功 /
三类元数据产物侧零命中 / 清理后段地址不变 / 幂等。

**V9**（3 项，2026-11-06 新增）：验**最常用的那条命令**有没有自动做 ——
`nox protect` 执行成功 / 产物元数据零命中 / 清理后六个加密段仍齐全。

必须验**产物**而不是看日志——`.comment` 曾因「失败但继续」的日志措辞
失效三个月无人发现。

⚠️ **为什么 V8 不够、必须有 V9**（2026-11-06 实测）：
V8 一直绿，但 `nox protect` 的 `do_protect()` 压根没调 `--strip-meta`，
产物里 `.eh_frame 2108 B / 70 个 FDE` + `.eh_frame_hdr 580 B` 完整保留。
也就是说本节这句"**必须**再跑一次元数据清理"：
- 手工三步锁箱（流程文档 §2.2）的人 → 有保护
- 跑一条命令的人 → **没有**，而这才是绝大多数用法

`nox` 现在在出口处还带一道 `_assert_meta_clean()`：解析产物段表，
`.eh_frame`/`.eh_frame_hdr`/`.comment`/`.debug_*` 任一存在即 `die`
并列出段名。这是 §3.3 那条推论的落地 —— 不能只靠退出码，必须在
产物上断言。

**改这一步时的反向验证方法**（照抄即可）：把 `nox` 里
`run([... '--strip-meta'])` 换成 `shutil.copy2(step2, step3)`，
`test.sh` 应变红（实测 `18 通过 1 失败`），改回变绿。如果两种状态
都绿，说明断言是恒真的，无效。

---

### 5.5 反多开路径白名单（`ncg_apk_path_fault`，2026-11-02）

**不是判定点，是数据依赖**。异常安装路径 → 污染 `k_so` → 解出乱码 →
MAC 失败 → fail-closed。调用方**没有 `if`**，攻击者无法「把某个判断
改成 `return 1`」绕过。

| | 路径 |
|---|---|
| 白名单 | `/data/app/`、`/mnt/expand/`、`/data/user_de/` |
| 黑名单 | `/data/user/`（双开）、`/data/data/`（虚拟空间）、`/data/local/tmp/` |

**与 Epic 的刻意差异**：Epic 用 `pause()` 硬拒。中国 ROM 的应用双开走
`/data/user/<uid>/`，硬拒会让**所有双开用户直接闪退** —— 那是产品事故
不是安全收益。

### 生产宏 `NCG_PATH_STRICT`

- 生产（`artifact-pipeline/scripts/lib/lib-ndk.sh` 的 `APP_CFLAGS`）**定义**
- **本仓库的两个构建入口也定义了**（2026-12-16 补 —— CNB issue #1 第 2 条：
  `nox` 的 `CFLAGS_BASE` + `scripts/make-zip-lib.sh` 的 `CFLAGS`）——
  独立分发版理应自包含，否则 nox 自测/独立构建的产物里本项是空的且静默
- 宿主测试（`test.sh`）**不定义** → 放行

理由：Termux 家目录就在 `/data/data/com.termux/` 下，与「虚拟空间」
前缀相同，光看前缀无法区分；测试用相对路径加载产物必然命中黑名单。

**断言**：`test.sh` 的 V22（两处构建入口的脚本文本）+ **V22b（产物侧：
带宏编出来 `ncg_apk_path_fault` 明显变大且 `kEnc`/`kRules` 两个 rodata
符号在位；不带宏则两符号消失）**。
⚠️ 别抄字节数 —— 它随 clang 版本变：clang 21 实测 220/28 B，
clang 14 实测 220/**18** B。断言用「>64 B + 两符号在位」这个判据。

**边界（如实）**：若有人用「不加该宏」的方式自建生产产物，本项失效。
但生产链路由 `lib-ndk.sh` 统一控制。

### 规则表用 XOR 0x5A 加密存储

直接写 `"/data/user/"` 会让 `strings -n 6 | grep /data/user` 一行扫出来，
等于告诉攻击者「我们在查双开」。加密后文件里只有 `0x75 0x3E 0x3B ...`。
**这是混淆不是加密**，别高估。

---

### 5.6 ELF32 支持（2026-11-02）

`APP_ABI := armeabi-v7a arm64-v8a`，**v7a 产物是 ELF32**
（`Class: ELF32 / Machine: ARM / shentsize 40`）。

此前 `nc_guard_boot.c` 三处 ELF 解析全硬编码 `Elf64_Ehdr`/`Elf64_Shdr`，
用 ELF64 结构读 ELF32 文件会得到 `e_shoff = 0x28000900200034`
（真实 `0x335a8`，把 `e_phoff` + `e_shoff` 两个 32 位字段拼成一个 64 位读）
→ `pread` 读回 0 字节 → `boot_key` 失败 → `.ncx` 不解密 → **32 位设备启动即 SIGILL**。

现统一走 `ncg_elf_hdr` / `ncg_elf_shdr` 两个 `.text` 内的轻量抽象，
按 `e_ident[EI_CLASS]` 分派，产出统一的 `ncg_shdr_t`。

**三条纪律**：
1. 抽象必须放 `.text`（明文）—— `ncg_boot_key` 要在 `.xv3n` 尚未解密时
   就算出来，而 `.xv3n` 里的 `ncg_find_section` 也消费同一套函数。
   两边都调它，它自己不能在任何加密段，否则「用密文解密文」。
2. 不要放进 `nc_guard_layout.h` —— 那是常量契约文件，**零 include 零逻辑**
   是刻意约束（会被拷进各种 NDK 工程）。
3. **任何 ELF 解析改动必须双 ABI 验证**，不能只测 arm64。

---

## 6. 分发形态的历史教训（不要走回头路）

2026-10 曾花大量精力把分发改成预编译 `.a`，想藏住 C 实现。结果是：

| 踩的坑 | 症状 |
|---|---|
| 只发 x86-64 的 .a | aarch64 链接报 `incompatible` |
| nox 按 ABI 选了，test.sh 没同步 | 自测用错架构 |
| test.sh 回落策略硬凑 | 用 AArch64 库编 x86 目标 |
| 交叉编译用宿主 strip | `Unable to recognise the architecture` |
| 包里留 x86 兜底库 | 用户命中它、报无关错误 |

**根因**：`.a` 是机器码，与架构绑死；而"选哪份"的决策天然散落在
nox / test.sh / 打包脚本 / CI 四处。

**2026-10-31 重新启用，但不是"走回头路"**——当年的坑已逐条堵住：

| 当年的坑 | 现在怎么解决 |
|---|---|
| 只发 x86-64 的 `.a` | `make-zip-lib.sh` 用 `Application.mk` 同款双 ABI 交叉编译 |
| nox 按 ABI 选了，test.sh 没同步 | `test.sh` 按 `uname -m` 选宿主原生 `.a`，同一套 `guard_compile()` 函数 |
| test.sh 回落策略硬凑 | 无回落：无源码就找 `.a`，找不到直接 fail-fast 报路径 |
| 交叉编译用宿主 strip | 打包不 strip；`nox` 用 NDK 的 `llvm-strip` |
| 包里留 x86 兜底库 | 只编 `arm64-v8a` + `armeabi-v7a`，无兜底 |
| CI 断言方向（曾断言"禁止 .a"） | 已反转为「禁止 `.c` + 校验 `.a` 架构」 |

**仍要记住的分发纪律**：
- 公开仓库发 `.a` 只能挡住"下载 zip 的人"，挡不住"看仓库的人"。
  **前提是仓库私有**，否则 `.a` 的收益只是形式上的。
- `so-section-lock.py` 仍是明文（Python 无法编译），
  所以锁箱格式始终公开——`.a` 藏的是 C 实现，不是协议。

## 7. 一句话交接

> 改了 `.c` 就打 `.a` 包；改了断言就反向验证；
> 打了包就在**别的架构**上解压跑一次；拿不准就 `fail-closed` 报错，
> 别静默放过。
