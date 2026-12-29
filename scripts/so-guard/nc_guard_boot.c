/* nc_guard_boot.c — 自解谜引导（明文 stub + 密文 unlock 本体）
 *
 * 三级结构（攻击面从外到内）：
 *   ① 明文 stub（.text）：攻击者唯一能直接读的部分。只做
 *      算 CRC → 读 slot → 验 magic → 恢复 k_stub → mprotect → XOR → 跳转。
 *      无 ELF 解析 / 无 HMAC / 无 RC4 S 盒。
 *      ⚠️ -O2 会把 ncg_stub_recover 内联进 ncguard_unlock（无独立符号），
 *         实测 225 行反汇编 —— 比预期大，但无智力。
 *   ② 密文 unlock 本体（.ncxh，构建期锁箱）：完整能力（ELF 段表解析、
 *      HMAC、RC4、页权限、证书派生）。
 *   ③ 密文业务段（.ncx / .ncxr，由 ② 解）：dex2c 产物 + env_check 探针。
 *
 * ⚠️ 三条调用纪律（违反即死锁/崩溃，均有真机实测依据）：
 *   ① stub 只能调【.text 里】的函数。调 .ncxh 里的（如 ncg_rc4）
 *      会执行密文 → SIGILL。
 *   ② ncg_head_unlock 及其私有函数绝不能标进 .ncx —— 开锁器锁进箱子。
 *   ③ ncVerify / heartbeat（nc_link.c）绝不能标段 —— 它们是 unlock 的
 *      调用方，标了即死锁。
 *
 * 未锁状态（锁箱器没跑过）也必须正常：magic 不匹配 → stub 直接返回，
 *   段是明文 → 本体照常执行 → 发现 .nck 无 magic → 返回 0。开发期可跑。
 */
/* ⚠️ 跨平台：Linux（glibc）下 Dl_info / dladdr 是 GNU 扩展，必须先定义
 *    _GNU_SOURCE 才可见；Android 的 bionic 默认暴露它们，所以本文件
 *    在 Termux / NDK 上一直编译通过，到 Ubuntu CI 才炸：
 *        error: use of undeclared identifier 'Dl_info'
 *    这是典型的"本地永远绿的"盲区，靠 CI 在别的环境跑一次才暴露。
 *    必须写在【任何头文件之前】——glibc 的 feature_test_macros 只认
 *    第一次 include 时的定义。 */
#ifndef _GNU_SOURCE
#  define _GNU_SOURCE 1
#endif

#include <elf.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>   /* snprintf（PROBE 的 payload 组装，2026-12-16）*/
#include <stdlib.h>
/* 自检报告开关（2026-11-13）。
 * 默认 1（生产开着 —— 排障价值远大于 1KB 体积）。
 * 设 0 可完全排除该路径用于二分定位。 */
#ifndef NCG_REPORT_ENABLE
#  define NCG_REPORT_ENABLE 1
#endif

/* 死亡/结果通告（2026-11-24）：解锁 rc 的 logcat 短报。
 *
 * 为什么需要：ncg_report_flush 写 sdcard 文件，而 ncguard_unlock 跑在
 * constructor(50) —— 进程最早的阶段，/storage 的 FUSE 经常未就绪 →
 * open 失败被"静默"纪律吞掉 → 锁箱失败的报告整个丢失（真机 2026-11-24
 * 实测：闪退场景 ncguard_log.md 不存在，而晚期的 siglog 能写 —— 同一次
 * 启动里"早期失败、晚期成功"的 FUSE 竞态）。
 * logcat 走 /dev/log socket，不依赖 FUSE，constructor 早期必然可用。
 * 对逆向者的暴露：只有 rc 码与防线标识，不含任何密钥/结构信息；
 * 读 logd 需要 adb/root —— 与读 tombstone 同级，不新增泄露面。 */
#if NCG_REPORT_ENABLE
/* ⚠️ 2026-12-11：本 #if 块内的 ncg_death_notice 要用 ncg_trace_i/s 与
 *    NCG_TR_U20_* 枚举，它们的声明/定义在 nc_guard_internal.h ——
 *    而那个头在本文件 176 行才 include（在 #if 块【之后】）。
 *    所以这里补一次 include（有 include guard，重复无害）。
 *    ⚠️ 不能用「把函数挪到 include 之后」的办法 —— 上次那样做切断了
 *       #if/#else/#endif 结构，编译直接失败。 */
#include "nc_guard_internal.h"

/* ⚠️ 用 weak symbol 而不是 #ifdef __ANDROID__：Termux 的 clang 同样定义
 * __ANDROID__，宿主测试 so 会引用 __android_log_print 且无 liblog 可链
 * → dlopen 失败（2026-11-24 实测 V6/V7/V12a 三连红）。weak 缺失时指针
 * 为 NULL，运行期判空跳过 —— 真机（链 -llog）打 logcat，宿主自动降级。 */
extern int __android_log_print(int prio, const char *tag, const char *fmt, ...)
    __attribute__((weak));
/* ⚠️⚠️ 2026-12-07：这里【只打错误码，不打中文原因】。
 *
 * 原来写的是 8 条中文（"MAC 校验失败(产物被篡改或段表不符)" /
 * "定位不到自身 APK(抽壳或改包结构?)" / "证书读不出(...换证书重签?)" /
 * "包名对不上(...双开/虚拟空间?)" …）—— 那等于把检查清单印在 .rodata 里：
 * 攻击者 strings 一下就知道"抽壳会被拦、重签会被拦、有双开检测、
 * 有完整性校验"，不用逆向一行代码。
 *
 * 为什么不能像其他文案那样加密（LSG / .ncxs）：
 *   本函数是【解锁失败时的唯一通道】。失败时 master 还没拿到 →
 *   .ncxs / 密文表都解不开 → 只能用硬编码明文。这是结构性约束。
 *
 * 所以改成只给错误码。对照表在 docs/报错速查.md「锁箱 rc 对照」一节，
 * 排障时查那张表（比读中文多加一步，但攻击者连"有几种失败模式"都猜不到）。
 *
 * ⚠️ 改这里的码值必须同步 docs/ 的对照表，否则出问题没人看得懂日志。 */
/* ── 加载来源判定（2026-12-11）────────────────────────────────────────
 *
 * 用户需求：「能区分是 so 层调用（DT_NEEDED）还是 Java 层调用」。
 *
 * ═══ 为什么不用「打标记」 ═══
 *
 * 直觉方案是每层进 nc 前写一个 System.setProperty 标记。但标记有时序漏洞：
 * DT_NEEDED 由 linker 在加载业务 so 时**同步**解析，可能早于任何 Java 标记；
 * 而且标记是「谁先写谁生效」，并发加载时会互相覆盖。
 *
 * ═══ 实测出来的可靠判据：返回地址间距 ═══
 *
 * 在 constructor 里取 __builtin_return_address(0) 和 (1)，
 * 两者**都落在 linker64**（因为都是 linker 调的），但**间距差 3 个数量级**：
 *
 *   场景             RA1 - RA0      原因
 *   直接 dlopen      0xbb88         RA1 在 do_dlopen，RA0 在 call_constructors
 *                                   —— 跨函数，距离远
 *   DT_NEEDED        0x188          RA1 和 RA0 **都在 call_constructors 内**
 *                                   —— 递归加载时它自己调自己
 *
 * 实测（本机 termux/aarch64，各跑 3 次，规律稳定）：
 *   直接:  0xbb88 / 0xbb88 / 0xbb88
 *   NEEDED: 0x188 / 0x188 / 0x188
 *
 * 判据取 0x1000（4 KB）：< 它 = NEEDED，>= 它 = 直接加载。
 * 这个阈值离两个实测值都有 10 倍以上余量，抗 linker 版本差异。
 *
 * ⚠️ 边界（如实）：若 linker 改版导致 call_constructors 的结构变化，
 *   判据可能失效 —— 那时日志会打出实际差值，能立刻看出。
 *   所以日志里**同时打原始差值**，不只打结论。
 *
 * 返回（⚠️ 2026-12-16 改：原来是返回字符串 "needed"/"direct" 的 const char*，
 *       那三个字面量会进 .rodata —— CNB issue #1 第 3 条指出它同样违反
 *       §0.5。改成返回状态码，调用点按状态选 NCG_TR_LOAD_ORIGIN_* 的密文 id）：
 *        1  = 由别的 so 的 DT_NEEDED 拉起（needed）
 *        0  = 直接加载（Java/其它）（direct）
 *       -1  = 取不到（优化掉/无帧）→ unknown */
/* ⚠️ 2026-12-17（CNB issue #1 复核）：原来这里是**两个**
 *    `__builtin_return_address(0/1)`。这条路会崩：
 *    · 本函数 static → clang -Oz 把它内联进 ncg_boot_init；
 *    · 内联后 RA(1) 映射成「读 *(rbp) 再解引用 *(that+8)」（见反汇编），
 *      而宿主 glibc 上 *(rbp) 是 2（帧链到 linker 就断了）
 *      → 读 0x2+8 = 0xa → **SIGSEGV**；
 *    · 宿主实测（clang 14，-Oz）：**dlopen 即崩**，V6/V7/V12a/V15/V17 全红
 *      （V8/V9 是副作用），而 -O0（不内联）正常。
 *    ⚠️ 光加 noinline、或光加「值是否像地址」的闸门都不够 ——
 *    编译器在生成代码里就已经把那个解引用做了（实测）。
 *    所以改成：**自己读 rbp 链**，链断（0x2 / 0x0）就如实 unknown(-1)，
 *    一个非法地址都不解引用。
 *    真机上 bionic 的 call_constructors 有合法帧，原判据（0x1000 阈值）不变。
 *
 * ⚠️⚠️ 2026-12-19（真机 tombstone 实锤）：上面那个 noinline 修法把判据**弄坏了**
 *    —— 它多了一层帧，于是 fa[1] 拿到的不再是 linker 里的返回地址：
 *
 *      fa     = 本函数（ncg_load_origin）自己的帧
 *      fa[1]  = ncg_boot_init 的返回地址 → 落在 **libnc.so 内**
 *      up[1]  = 再上一层的返回地址       → 落在 **linker64**
 *
 *    两个返回地址**跨模块** → d1-d0 = 两模块基址差（真机 0x373292cb8 /
 *    0x2e6d90b70 / 0x37030a918，本机复现 0x29315260c）→ 恒 > 0x1000
 *    → **永远判 direct**。实测：dex 里 nc 加载点 0 个、nativeloader 无
 *    「Load libnc.so」行、tombstone 显示 #01/#02 都是 call_constructors
 *    （差值 0x188 = needed），日志却打「Java 主动加载(direct)」。
 *
 *    修法两处（都必要，本机 bionic aarch64 实测 -O0/-O2/-Oz 一致）：
 *      ① **跳一层**：自己的帧不算，从 ncg_boot_init 的帧开始取 ra0/ra1；
 *      ② **只取低 32 位**：帧里的返回地址高位有垃圾位
 *         （本机实测 up[1] = 0x00133c7068516930，高 24 位不是地址），
 *         原来的 48 位 mask 挡不住 → 差值仍巨大。低 32 位恒为真值。
 *    真实值（三种优化级别实测，与文档一致）：直接 dlopen = 0xbb88，
 *    DT_NEEDED = 0x188。 */
__attribute__((noinline))
static int ncg_load_origin(uintptr_t *delta_out) {
    /* ① 跳一层：self_fa 是本函数自己的帧，fa 才是调用者（constructor）的帧。
     *    这一步是 2026-12-19 的修法 —— 没有它 fa[1] 落在 libnc.so 内。 */
    uintptr_t *self_fa = (uintptr_t *)__builtin_frame_address(0);
    uintptr_t *fa = (uintptr_t *)self_fa[0];
    if ((uintptr_t)fa < 0x10000 || ((uintptr_t)fa & 7) != 0) {
        if (delta_out) *delta_out = 0;
        return -1;                                   /* 帧链断 → 如实 unknown */
    }
    void *ra0 = (void *)fa[1];                       /* constructor 的返回地址 */
    uintptr_t *up = (uintptr_t *)fa[0];              /* 再上一层的帧 */
    void *ra1 = 0;
    if ((uintptr_t)up >= 0x10000 && ((uintptr_t)up & 7) == 0)
        ra1 = (void *)up[1];
    /* ② 只取低 32 位：帧里高位有垃圾（实测），48 位 mask 挡不住。 */
    uint32_t d0 = (uint32_t)(uintptr_t)ra0;
    uint32_t d1 = (uint32_t)(uintptr_t)ra1;
    if (d0 < 0x1000 || d1 < 0x1000 || d1 < d0) {
        if (delta_out) *delta_out = 0;
        return -1;
    }
    if (delta_out) *delta_out = (uintptr_t)(d1 - d0);
    return (d1 - d0) < 0x1000 ? 1 : 0;
}

/* ⚠️ 采样必须在【constructor 里】做，不能在 ncg_death_notice 里 ——
 *    后者被 ncguard_unlock 调用，栈上已经多了 ncg_boot_init / ncguard_unlock
 *    两层，__builtin_return_address(0/1) 拿到的是那两层，不是 linker。 */
static int ncg_origin_cached = -1;   /* -1 unknown / 0 direct / 1 needed */
static uintptr_t ncg_origin_delta = 0;

/* ⚠️ 2026-12-11 重写：原实现手拼字符串 + 直接 __android_log_print
 *    + 直接 ncg_report_flush，**绕过了本仓库的日志系统**。两条纪律都不符：
 *      ① 明文格式串进 .rodata（"nc0 rc=" 被 strings 直接命中）
 *      ② 绕过 gen-trace.py 的密文化，与其它 trace 不一致
 *
 *    现改为走 ncg_trace_i / ncg_trace_s（密文文案表 + 枚举 ID），
 *    与 U1~U19 同一套。日志长这样：
 *        [NCG-TRACE] 20:45:45.340  U20 nc 加载来源...=needed
 *        [NCG-TRACE] 20:45:45.340  U20 判据原始值...=392
 *
 * ⚠️ ncg_trace_* 声明在 nc_guard_internal.h（本文件 176 行才 include），
 *    而本函数在 132 行 —— 前向声明放在这里，不改动 #if/#endif 结构
 *    （上次把整块挪到 include 之后，切断了 __ANDROID__ 分支，编译失败）。 */
void ncg_trace_i(int id, long long v);
void ncg_trace_s(int id, const char *s);

static void ncg_death_notice(int rc) {
    /* rc 是失败码，排障关键，不能丢 —— 但仍走 logcat（与重写前一致）。
     * 来源信息走 ncg_trace（进 ncguard_log.md + logcat 双通道）。 */
    if (__android_log_print)
        __android_log_print(4 /* ANDROID_LOG_ERROR */, "nc", "rc=%d", rc);
    ncg_trace_i(NCG_TR_U20_LOAD_DELTA, (long long)ncg_origin_delta);
    ncg_trace(ncg_origin_cached == 1 ? NCG_TR_LOAD_ORIGIN_NEEDED
               : ncg_origin_cached == 0 ? NCG_TR_LOAD_ORIGIN_DIRECT
                                        : NCG_TR_LOAD_ORIGIN_UNKNOWN);
}
#else
static void ncg_death_notice(int rc) { (void)rc; }
#endif

#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
/* 提交二（2026-10-30）：自包含周期检测线程需要 pthread + nanosleep。
 * 本文件原先不依赖 pthread —— 新增这两个头是必要成本（见
 * ncg_code_watchdog_start 的注释：跨文件复用 env_check 的线程会让
 * 某些组合链接失败，故自带一份）。 */
#include <pthread.h>
#include <time.h>

#include "nc_guard_key.h"   /* khmac_sha256 */

/* 路径字面量走自带的密文表（2026-10-30 独立化）。
 *
 * 历史：此前复用 env_check.c 定义的 LSGS_PATH_CMDLINE / LSGS_PATH_MAPS
 *   宏，由主项目的 make-sig-log.py 统一生成 sig_log_data.h。那个做法省体积，
 *   但让本设施在编译期依赖 sigcheck 模块的产物 —— 单独拿设施编译会失败。
 *   现在改为 nc_guard_paths.c 自带两条路径的密文（只这两条，成本极低）。
 *
 * ⚠️ 为什么必须加密：这两个字面量所在函数虽标进 .ncxh，
 *    但 **C 的字符串字面量永远进 .rodata，不会跟着函数进自定义段**。
 *    实测确认：锁箱后 /proc/self/cmdline 仍在 .rodata 明文可搜。 */
#include "nc_guard_layout.h"  /* 契约常数单一真相源：段名/slot尺寸/偏移/magic seed */
#include "nc_guard_internal.h" /* 跨 .c 的内部声明（ncg_shdr_t 等，2026-11-06）*/
/* ⚠️ 2026-10-30 独立化：原先 include "sig_log_data.h"（主项目 sigcheck 模块
 *    生成的表），那让本设施脱离主项目就编译不过。现改为自带的路径密文表。
 *    只有两条路径需要隐藏（cmdline / maps），自包含成本极低。
 *    强度边界见 nc_guard_paths.h 的文件头（混淆，非加密）。 */
#include "nc_guard_paths.h"
#include "nc_guard_internal.h" /* 跨 .c 内部声明（ncg_shdr_t / ncg_boot_key 等，2026-11-06）*/

/* ncg_xor_key 已拆到 nc_guard_xor.c（2026-11-06）：VMP 与 annotate 互斥
 * —— annotate 会把函数地址写进 @llvm.global.annotations，VMP 因此判定
 * "has non-call address uses" 并跳过（实测 CI 42075245237 的 debug 日志）。
 * 拆到独立文件后可用文件级 AMICE_VM_VIRTUALIZE，不经 annotate。 */
/* 声明已移至 nc_guard_internal.h（2026-11-06），此处不再重复 */

/* ── Amice 混淆标注（可选，走 annotate 路径）
 *
 * 与 NC_VMP_FUNC 互斥：同一函数不能既 +flatten 又 +vm_virtualize
 * （实测叠加会让 vm_virtualize 跳过该函数）。
 * 不开时宏为空，保证不用 Amice 的构建路径行为不变。 */
#if defined(NC_AMICE_ANNOTATE)
#  define NC_OBF \
     __attribute__((noinline, \
       annotate("+flatten"), \
       annotate("+mba"), \
       annotate("+shuffle_blocks"), \
       annotate("+split_basic_block"), \
       annotate("+indirect_call")))
#else
#  define NC_OBF
#endif

/* ── NC_VMP_FUNC：给 .ncxh 里的解锁器逐函数上 VMP
 *
 * 不开整文件 VMP（本文件 25+ 个函数含重型 I/O，整文件体积暴涨），
 * 改为逐函数注解 + 编译期 `AMICE_VM_ONLY_ANNOTATED=1`
 * （见 scripts/make-zip-lib.sh 的 VMP 清单 —— 缺那个变量注解就是死代码）。
 *
 * .ncxh 里这 9 个是攻击者解开后直接读到的全部内容：
 *   ncg_head_unlock / ncg_rc4 / ncg_find_section / ncg_resolve_self /
 *   ncg_apk_path_fault / ncg_derive_kso_bound / ncg_verify_seg_mac /
 *   ncg_decrypt_one_seg / ncg_decrypt_segments
 *
 * ⚠️⚠️ 标了本宏的函数【必须保留 used + retain】，不要"为了 VMP 能过"删掉。
 *
 *    看上去删掉更合理（used/retain 让地址进 @llvm.used，上游 Amice 判
 *    non-call address uses 就跳过），但那是【上游】的行为。本项目用的
 *    amice fork 已在 040ce6c 豁免了 @llvm.used，不需要也不应该删。
 *
 *    删掉的后果（040ce6c 的 commit message 实测记录，不是推测）：
 *      函数被 --gc-sections 边缘化成死代码 → 加密段里留下的是
 *      【没人调用的副本】，真正执行的是 .text 里另一份 → 现象是
 *      "VMP 报成功、加密段毫无变化、so 白涨 92KB"。
 *    本仓库确实带 --gc-sections 链接（消费方 lib-ndk.sh），条件完全吻合。
 *
 *    → 排查顺序：先确认 bundle 含 040ce6c，再确认编译期真的开了
 *      AMICE_VM_VIRTUALIZE + AMICE_VM_ONLY_ANNOTATED。
 *      （2026-12-05 实测：真实根因是 make-zip-lib.sh 没把本文件放进
 *        _vmp 清单，一个 VMP pass 都没跑，与 used/retain 无关。）
 * ⚠️ 与 NC_OBF 互斥（同一函数不能既 +flatten 又 +vm_virtualize）。
 * ⚠️ 不开时宏为空，不用 Amice 的构建路径行为不变。 */
#if defined(NC_AMICE_ANNOTATE)
#  define NC_VMP_FUNC \
     __attribute__((noinline, annotate("+vm_virtualize")))
#else
#  define NC_VMP_FUNC
#endif

/* ── 契约常量：与 so-section-lock.py 共享，改一处必须同步另一侧 ── */
/* 常量表专用段（2026-10-19）：签名表的 salt/期望值放这里。
 * 为什么不能放 .ncx：那是 AXR（可执行）段，clang 拒绝让 const 数据
 * 进去（'causes a section type conflict'）。本段是 AWR，不可执行。
 * 与 .ncx 共用同一把 k_so 和同一个 MAC —— 逻辑上是同一份资产。 */
/* ⚠️ magic 不以明文字面量出现在 .rodata。
 *
 * 原实现是 `#define NCG_MAGIC_SLOT 0x5A3C91E7D4B826AF` 之类的常量，
 * `strings`/`od` 直接命中，等于告诉攻击者"这里是密钥槽"。
 *
 * 现在：magic 由 NC_SEED_SLOT_INIT 经运行时变换得出，且比较走 volatile
 * 逐字节读（防 -Oz 把常量传播折叠）。
 *
 * ⚠️ 必须用 volatile 逐字节读：实测 -Oz 下 `const volatile` + 初值 {0}
 *    会让 memcpy 被折成 memset(0)，同一块数据两条路径读出不同结果
 *    （表现为"magic 读成 0000"，极难排查）。 */
static const uint8_t NCG_MAGIC_SEED_SLOT[8] = NC_SEED_SLOT_INIT;
static const uint8_t NCG_MAGIC_SEED_STUB[8] = NC_SEED_STUB_INIT;
int ncg_magic_ok(const volatile unsigned char *got, const uint8_t seed[8]);

/* 不可优化的清零（实现在第二部分 .text）。前向声明：密钥清零调用点
 * 在 .ncxh 段的 ncg_head_unlock 里，而本函数在 .text —— 两侧都必须能
 * 相互引用，靠 PC 相对寻址天然正确。详见定义处的说明。 */
void ncg_wipe(void *p, size_t n);

/* 提交二（2026-10-30）：完整性基线采集。定义在第二部分 .text，
 * 调用点在 .ncxh 段的 ncg_head_unlock —— 同 ncg_wipe 的理由需前置声明。
 * NC_CODE_SEG_MAX 必须在此可见（ncg_head_unlock 里用它开栈数组），
 * 故与声明一并前置；定义处有同名 #define 会冲突，故只保留此处一份。 */
#define NC_CODE_SEG_MAX 4   /* 最多跟踪 4 段（当前用 2：.ncx + .ncxr）*/

__attribute__((noinline))
static void ncg_baseline_init(uint8_t *const *addrs, const uint32_t *sizes,
                              int nseg);

/* ── slot 布局与尺寸：唯一真相源在 nc_guard_layout.h
 *
 * 此前这些值在本文件、so-section-lock.py、gen-*.py 各写一份（4 种语言、
 * 7 个文件、24 处副本），半年迭代后互相矛盾。现全部消费 layout.h。
 * ⚠️ 改任何尺寸/偏移必须同时改 Python 侧，T20 会跨语言对拍。 */

/* 为什么 head 段也要算 MAC（P0-b，2026-10-18；安全设计理由，勿删）：
 *   在此之前 head 段只有简单 XOR。攻击者可以改 head 密文中对应"unlock 本体
 *   的 MAC 校验函数"的那几位 → 解密后 unlock 本体还在，但它对 .ncx 的校验
 *   被改成恒真 → .ncx 的 HMAC 保护被绕过。这是具体路径，不是理论风险。
 *   加 MAC 后：改任何一位 → HMAC 不符 → 不解密 → head 保持密文 →
 *   调用即 SIGILL（与 .ncx 的 -11 语义完全对等）。
 *   MAC 对【密文】算，与 .ncx 一致：解密前就能验，验不过就不装明文。
 *
 * （原此处还有一份 88 字节旧版布局图作"历史存档"，2026-10-20 删除——
 *  它构成了第二份布局描述，与 nc_guard_layout.h 形成双权威。） */


/* ── XOR_KEY 碎片化
 *
 * 8 字节密钥从不在 .rodata 连续出现：真碎片在 slot[104:112)（构建期随机），
 * 本文件的 ncg_frag_a/b/c/d 是诱饵（随机初值 + 假运算 + 防 gc）。
 * 查表 NCG_XOR_FRAG 在 .rodata 无妨 —— 没有真碎片，表只是排列规则。
 *
 * ⚠️ 两条实测证伪的旧方案：用 noinline static 藏碎片（LLVM 跨函数常量
 *    传播会折回 .rodata）、碎片放 .data 常量（objdump 5 分钟重组）。
 *    真碎片必须构建期随机。
 *
 * 存放约定：逻辑字节 i<4 取第 NCG_XOR_FRAG[i] 个 uint16 的低 8 位；
 *   i>=4 取高 8 位。
 *
 * 详见 踩坑记录 K-02 */

static volatile uint16_t ncg_frag_a = 0x51a3u;
static volatile uint16_t ncg_frag_b = 0xe27bu;
static volatile uint16_t ncg_frag_c = 0x9c47u;
static volatile uint16_t ncg_frag_d = 0x30d9u;

/* 诱饵消费点：让 ncg_frag_* 有"可观测的使用"（防 --gc-sections 回收，
 * 历史上真实踩过），结果丢弃。noinline 防 -O2 把假运算折叠成常量。 */
__attribute__((noinline, used))
static uint32_t ncg_decoy_sink(void) {
    uint32_t acc = (uint32_t)ncg_frag_a << 16 | ncg_frag_b;
    acc ^= (uint32_t)ncg_frag_c << 8;
    acc += ncg_frag_d;
    return acc;
}

/* 运行期从 slot 碎片区拼回 8 字节密钥。每次调用重算、不缓存
 * （缓存就是又把密钥写进内存某处）。调用方用完必须 memset 擦除。
 * 前向声明：ncg_stub_slot 定义在第二部分，与本函数同在 .text，
 * PC 相对引用不受定义顺序影响。 */
extern const volatile unsigned char ncg_stub_slot[NC_STUB_SIZE];

/* ── T4：解密后的槽副本（2026-10-28）──────────────────────────────
 * 为什么需要它：.ncks 段在文件里已是密文，运行期只读且与邻段同页，
 * 不能原地解密（详见 ncg_stub_recover 里的说明）。
 * 所以解密结果放在这里，所有字段读取一律走这个副本。
 *
 * ⚠️ 必须在 ncg_stub_recover() 解密后才有有效内容。
 * ⚠️ 未锁箱（开发期）时由 ncg_stub_recover 直接 memcpy 原段，
 *    所以本缓冲在两种状态下都有效。
 * ⚠️ 这是一份密钥材料的明文副本，用完不擦（ncguard_unlock 还要读）；
 *    全进程只存在一次，与既有 threat model 一致（原本明文就在段里）。 */
/* ── T4 安全审计与修正
 *
 * 起因：第三方逆向（未读源码，28 分钟）定位到 .ncks/.nck 是【明文段】——
 * readelf 拿偏移后 dd 读 8 字节即可拼出 XOR_KEY。
 *
 * 修法：boot_key 由 .text 的 CRC + 首尾字节派生，加密两个槽段。
 * 详见 踩坑记录 K-02 */

/* 解密 .ncks 到调用方提供的缓冲。返回 0 成功。
 *
 * 为什么不直接返回指针：返回指针必然指向某块长期存活的内存（要么全局
 * 要么堆），都违背"用完即毁"。强制调用方给栈缓冲，用完必须 ncg_wipe。
 *
 * ⚠️ 未锁箱（开发期）：直接把原段明文拷过来，行为与改动前一致。 */
/* ncg_boot_key 的前向声明已移到 nc_guard_internal.h（2026-11-06 拆文件）。
 * 定义现在 nc_guard_crypto.c —— ncg_slot_read 仍在本文件调用它。 */

__attribute__((noinline))
int ncg_slot_read(const char *so_path, uintptr_t base,
                         uint8_t out[NC_STUB_SIZE]) {
    /* 先看 magic（明文区）判断是否已锁。
     * ⚠️ 必须经 volatile 读：ncg_stub_slot 是 const 且初值 {0}，
     *    -Oz 会把普通读折叠成常量 0（实测踩过）。 */
    {
        const volatile unsigned char *src = ncg_stub_slot;
        for (int i = 0; i < NC_OFF_FRAGS_ENC; i++)
            out[i] = (uint8_t)src[i];
    }
    if (!ncg_magic_ok(ncg_stub_slot, NCG_MAGIC_SEED_STUB)) {
        /* 未锁：原段就是明文，直接拷（同样要避 const 传播） */
        const volatile unsigned char *src = ncg_stub_slot;
        for (int i = 0; i < NC_STUB_SIZE; i++)
            out[i] = (uint8_t)src[i];
        return 0;
    }
    if (!so_path || !base) return -1;

    uint8_t bk[16];
    if (ncg_boot_key(so_path, base, bk) != 0) return -1;

    /* ⚠️ RC4 就地内联，不调独立函数（见下条审计项）：
     *    独立的 ncg_boot_rc4 是可 hook 的单一切入点，
     *    hook 它的入参即可同时拿到 boot_key 与明文槽。 */
    {
        uint8_t S[256];
        const uint8_t *key = bk;
        int i, j;
        for (i = 0; i < 256; i++) S[i] = (uint8_t)i;
        for (i = 0, j = 0; i < 256; i++) {
            j = (j + S[i] + key[i % 16]) & 0xFF;
            uint8_t t = S[i]; S[i] = S[j]; S[j] = t;
        }
        i = j = 0;
        for (size_t n = 0; n < (NC_STUB_SIZE - NC_OFF_FRAGS_ENC); n++) {
            uint8_t c;
            i = (i + 1) & 0xFF;
            j = (j + S[i]) & 0xFF;
            uint8_t t = S[i]; S[i] = S[j]; S[j] = t;
            c = S[(S[i] + S[j]) & 0xFF];
            out[NC_OFF_FRAGS_ENC + n] =
                (uint8_t)(((const volatile unsigned char *)ncg_stub_slot)
                              [NC_OFF_FRAGS_ENC + n] ^ c);
        }
        ncg_wipe(S, sizeof(S));
    }
    ncg_wipe(bk, sizeof(bk));
    return 0;
}




/* ── boot_key 派生（T4）
 *
 * 作用：用 .text 内容派生钥匙，加密 .ncks/.nck 两个槽段。
 * 攻击者拿到 so 后，两个槽不再是"读 8 字节就有"的明文表。
 *
 * ⚠️ 关于"是否循环依赖"（曾误判）：boot_key 要算 CRC32(.text)，而 .text
 *    地址似乎存在 .ncks 里。但实测：段表【从来没有被加密】，
 *    ncg_find_section() 直接 open 自身读 ELF 头就能拿到 .text 的 addr/size
 *    → **无循环依赖**。
 * ⚠️ 前提：.text 区间内无重定位，否则锁箱期按文件算的 CRC ≠ 运行期按
 *    内存算的 CRC → 正常包也解不开（test-so-lock.sh T31 断言）。实测为 0。
 * ⚠️ 与 so-section-lock.py 的 _derive_boot_key() 必须逐字节同规则。 */

/* 前向声明：ncg_find_section 定义在第一部分（.ncxh 内），但 T4 的
 * ncg_boot_key 需要在 stub 阶段用它定位 .text —— 那时 .ncxh 尚未解开，
 * 所以不能调它！
 *
 * ⚠️⚠️ 这里必须用【独立的、不依赖 .ncxh 的实现】：
 *     ncg_find_section 在 .ncxh 段里，stub 调它会执行密文 → SIGILL。
 *     所以下面另写一个最小实现，只读 ELF 头 + 段表，与它逻辑相同但
 *     编译进 .text。这是"stub 只能调 .text 函数"纪律的直接后果。 */
/* ── ELF32/ELF64 统一抽象
 *
 * v7a 产物是 ELF32（Class: ELF32 / Machine: ARM / shentsize 40），而本文件
 * 原先所有解析硬编码 Elf64_Ehdr/Elf64_Shdr。用 ELF64 结构读 ELF32 会得到
 * e_shoff = 0x28000900200034（真实 0x335a8 —— 把 e_phoff + e_shoff 两个
 * 32 位字段拼成一个 64 位读）→ pread 读回 0 字节 → boot_key 失败 →
 * .ncx 不解密 → **32 位设备启动即 SIGILL**，症状完全不指向 ELF 解析。
 *
 * ⚠️ 必须放在 .text（明文）：ncg_boot_key 要在 .ncxh 尚未解密时就算出来，
 *    而 .ncxh 里的 ncg_find_section 也消费同一套读段函数 → 它自己不能
 *    在任何加密段，否则"用密文解密文"。
 * ⚠️ 不放进 nc_guard_layout.h（那是零 include 零逻辑的常量契约文件，
 *    会被拷进各种 NDK 工程）。
 * ⚠️ 2026-11-06：ncg_shdr_t 已上移到 nc_guard_internal.h（ncg_boot_key
 *    拆到 nc_guard_crypto.c 后两侧都要用），此处只保留说明。 */

int ncg_stub_find_text(const char *so_path, ncg_shdr_t *out);

/* CRC32（IEEE 802.3）—— 与第二部分 ncg_crc32 同算法，此处前置实现，
 * 因为 stub 阶段的调用顺序早于第二部分定义。
 * ⚠️ 2026-11-06 去掉 static：ncg_boot_key 已拆到 nc_guard_crypto.c，
 *    跨编译单元调用。符号面由 -fvisibility=hidden 收敛，不进 .dynsym。 */
uint32_t ncg_boot_crc32(const uint8_t *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1)));
    }
    return ~c;
}

/* 读 ELF 头，把差异抹平。返回 0 成功。 */
int ncg_elf_hdr(int fd, uint8_t *cls_out, uint64_t *shoff,
                       uint16_t *shnum, uint16_t *shstrndx,
                       uint16_t *shentsize) {
    unsigned char id[EI_NIDENT];
    if (ncg_apk_pread(fd, id, sizeof(id), 0) != (long)sizeof(id)) return -1;
    if (memcmp(id, ELFMAG, SELFMAG) != 0) return -1;
    /* EI_DATA=2 是大端，本设施只支持小端（Android 全 ABI 都是小端） */
    if (id[EI_DATA] != ELFDATA2LSB) return -1;

    if (id[EI_CLASS] == ELFCLASS64) {
        Elf64_Ehdr eh;
        if (ncg_apk_pread(fd, &eh, sizeof(eh), 0) != (long)sizeof(eh)) return -1;
        *cls_out = 64;
        *shoff = eh.e_shoff;
        *shnum = eh.e_shnum;
        *shstrndx = eh.e_shstrndx;
        *shentsize = eh.e_shentsize;
        if (*shentsize != sizeof(Elf64_Shdr)) return -1;
    } else if (id[EI_CLASS] == ELFCLASS32) {
        Elf32_Ehdr eh;
        if (ncg_apk_pread(fd, &eh, sizeof(eh), 0) != (long)sizeof(eh)) return -1;
        *cls_out = 32;
        *shoff = eh.e_shoff;
        *shnum = eh.e_shnum;
        *shstrndx = eh.e_shstrndx;
        *shentsize = eh.e_shentsize;
        if (*shentsize != sizeof(Elf32_Shdr)) return -1;
    } else {
        return -1;
    }
    if (*shoff == 0 || *shnum == 0 || *shstrndx >= *shnum) return -1;
    return 0;
}

/* 读第 i 个段头（统一成 ncg_shdr_t）。返回 0 成功。 */
int ncg_elf_shdr(int fd, uint8_t cls, uint64_t shoff,
                        uint16_t shentsize, int i, ncg_shdr_t *out) {
    off_t at = (off_t)shoff + (off_t)i * (off_t)shentsize;
    if (cls == 64) {
        Elf64_Shdr sh;
        if (ncg_apk_pread(fd, &sh, sizeof(sh), (long)at) != (long)sizeof(sh)) return -1;
        out->addr = sh.sh_addr;
        out->offset = sh.sh_offset;
        out->size = sh.sh_size;
        out->name_off = sh.sh_name;
        out->flags = (uint32_t)sh.sh_flags;
    } else {
        Elf32_Shdr sh;
        if (ncg_apk_pread(fd, &sh, sizeof(sh), (long)at) != (long)sizeof(sh)) return -1;
        out->addr = sh.sh_addr;
        out->offset = sh.sh_offset;
        out->size = sh.sh_size;
        out->name_off = sh.sh_name;
        out->flags = sh.sh_flags;
    }
    return 0;
}

/* ── T4 专用：在 stub 阶段查 .text 段 ────────────────────────────────
 *
 * 为什么不复用 ncg_find_section：那函数编译进 .ncxh 段（密文），
 * 而 T4 的 boot_key 必须在【stub 阶段、.ncxh 尚未解开时】就能算出来。
 * 按本文件开头的调用纪律"stub 只能调 .text 里的函数"，这里另写一份
 * 最小实现，编进 .text。
 *
 * 只取 .text 一项，不做通用遍历（省体积，也减少 stub 的攻击面）。
 * ELF32/64 双支持见上方的 ncg_elf_hdr / ncg_elf_shdr。 */
/* ── 从 /proc/self/maps 反查「本 so 的真实可读路径」（2026-12-10）──────
 *
 * ⚠️⚠️ 为什么需要：dladdr() 返回的 dli_fname 是【linker 记录的加载路径】，
 *   它不一定能 open()。
 *
 *   真机事故（囧次元 1.0.17，DT_NEEDED 挂 38 个 so 时）：
 *     · 快手 SDK（com.kwad.sdk.crash.b.So）从 /data/user/0/.../ksad_dex/
 *       dexJar.jar 里 System.loadLibrary 加载业务 so；
 *     · 该 so 的 DT_NEEDED 链把 libnc.so 拉起来 —— linker 在【那个 jar 的
 *       ClassLoader namespace】里重新映射了一份 libnc.so（Android 8.0+
 *       namespace 隔离，同一 .so 在不同 ns 里是不同实例）；
 *     · 这一份的 dladdr → dli_fname 是 ".../dexJar.jar!/lib/arm64-v8a/libnc.so"
 *       （jar 内 zip 路径），open() 必失败；
 *     · → ncg_stub_find_text 返 -1 → ncg_boot_key 返 -1 → 读槽失败 → -11/-13
 *       → 锁箱不解 → constructor 执行 .ncx 密文 → SIGILL。
 *     崩溃栈：#00 libnc.so+0x8a66c（.ncx 内）/ #01 call_constructors
 *
 *   注意 namespace 隔离还带来第二个后果：**每份映射有自己的 .bss**，
 *   所以 ncguard_unlock 的 `static int done` 天然不共享 —— 这是「同一进程
 *   出现两次 nc0 rc= 日志」的来源，不是 bug。
 *
 * 做法：按 soname 在 maps 里找「同一个 so 的、以 / 开头的真实路径」。
 *   优先 /proc/self/root 前缀（SELinux 下对 /data/app 更稳，与
 *   ncg_find_apk_path 同一纪律）。找到后由调用方 open 验证。
 *
 * 返回 0 = 找到并写入 out；-1 = 没找到。 */
__attribute__((noinline))
int ncg_stub_realpath_from_maps(const char *so_path, char *out, size_t cap) {
    /* soname：so_path 的最后一段（可能是 "libnc.so"，也可能是
     * ".../dexJar.jar!/lib/arm64-v8a/libnc.so" 的 "libnc.so"） */
    char _pr[24];
    const char *_prs = ncg_path_s(NCG_PATH_PROCROOT, _pr, sizeof(_pr));
    if (!_prs) return -1;
    const size_t prl = strlen(_prs);
    const char *slash = strrchr(so_path, '/');
    const char *soname = slash ? slash + 1 : so_path;
    size_t snl = strlen(soname);
    if (snl == 0 || snl >= 64) return -1;

    char _mb[24];
    const char *_mp = ncg_path_s(NCG_PATH_MAPS, _mb, sizeof(_mb));
    if (!_mp) return -1;

    int fd = open(_mp, O_RDONLY);
    if (fd < 0) return -1;

    /* ⚠️ 2026-12-16 修：原来这里是 `static char buf[512]`（文件作用域
     * → 进 .bss）。三个这样的 buf = +1.5KB 的 .bss → **踩 K-10 / K-01**：
     * .bss 变大 → .ncxhr/.ncxr 与 .bss 的页面归属变 →
     * ncg_page_has_writable_neighbor 判定变 → SIGILL，而崩溃点完全不
     * 指向"多了一个数组"。K-10 的修法就是【放栈上】。
     * 512B 很小（本函数已有 char line[1024] 在栈上），改栈上零风险。 */
    char buf[512];
    char line[1024];
    size_t ll = 0;
    ssize_t n;
    int hit = -1;
    while (hit != 0 && (n = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            char c = buf[i];
            if (c != '\n' && ll + 1 < sizeof(line)) { line[ll++] = c; continue; }
            line[ll] = 0;
            ll = 0;

            /* 行里必须含 soname（且其后是行尾/空白，避免 libnc.so.x 误配） */
            char *q = strstr(line, soname);
            if (!q) continue;
            char *after = q + snl;
            if (*after != '\0' && *after != ' ' && *after != '\t') continue;

            /* 取路径起点：往前扫到空白，且必须以 '/' 开头 */
            char *start = q;
            while (start > line && start[-1] != ' ' && start[-1] != '\t') start--;
            if (*start != '/') continue;
            /* 拒绝 jar 内 zip 路径与 anon 语法 */
            int bad = 0;
            for (char *t = start; t < after; t++) {
                if (*t == '!' || *t == '[' || *t == ']') { bad = 1; break; }
            }
            if (bad) continue;

            size_t l = (size_t)(after - start);
            /* ⚠️ 2026-12-29 修（nox issue #4 P1-1）：原先按 12 字节前缀算，
             *    实际 "/proc/self/root" 是 15 字节 → 超长路径会写越界 1~4 B。
             *    统一按 sizeof(kProcRoot)-1 计算，并同时校验 rc/out 容量。 */
            if (l == 0 || l + 1 > cap) continue;

            /* ① /proc/self/root 前缀（SELinux 下更稳） */
            if (prl + l + 1 <= 600 && prl + l + 1 <= cap) {
                char rc[600];
                memcpy(rc, _prs, prl);
                memcpy(rc + prl, start, l);
                rc[prl + l] = 0;
                if (ncg_apk_readable(rc) == 0) {
                    memcpy(out, rc, prl + l + 1);
                    hit = 0;
                    break;
                }
            }
            /* ② 原路径 */
            memcpy(out, start, l);
            out[l] = 0;
            if (ncg_apk_readable(out) == 0) { hit = 0; break; }
        }
    }
    close(fd);
    return hit;
}

__attribute__((noinline))
int ncg_stub_find_text(const char *so_path, ncg_shdr_t *out) {
    int fd = ncg_apk_open_ro(so_path);
    /* ⚠️ 2026-12-10：open 失败时先尝试从 maps 反查真实路径。
     * 触发场景：从 jar 内 / 其它 namespace 加载（见上方长注释）。
     * 这是【唯一】能让「多份映射各自解锁」成立的路径 —— 少了它，
     * 第二份映射必然执行 .ncx 密文。 */
    if (fd < 0) {
        /* 诊断（2026-12-10）：多 namespace 事故排查需要知道两件事 ——
         *   ① dladdr 给的原始路径是什么（多半是 jar 内 zip 路径）
         *   ② maps 反查有没有找到、找到的是什么
         * 用既有 NCG_TR_U1_SO_PATH / NCG_TR_U1_ROOTCAND_OK 两个 id 承载，
         * 不新增枚举（改枚举要同步 gen-trace.py，代价大于收益）。 */
        ncg_trace_s(NCG_TR_U1_SO_PATH, so_path);
        char real[1024];
        int rr = ncg_stub_realpath_from_maps(so_path, real, sizeof(real));
        ncg_trace_i(NCG_TR_U1_ROOTCAND, (long long)rr);
        if (rr == 0) {
            ncg_trace_s(NCG_TR_U1_ROOTCAND_OK, real);
            fd = ncg_apk_open_ro(real);
            ncg_trace_i(NCG_TR_U1_PLAINCAND, (long long)fd);
        }
    }
    if (fd < 0) return -1;
    uint8_t cls;
    uint64_t shoff;
    uint16_t shnum, shstrndx, shentsize;
    if (ncg_elf_hdr(fd, &cls, &shoff, &shnum, &shstrndx, &shentsize) != 0) {
        ncg_apk_close(fd); return -1;
    }
    ncg_shdr_t shstr;
    if (ncg_elf_shdr(fd, cls, shoff, shentsize, shstrndx, &shstr) != 0) {
        ncg_apk_close(fd); return -1;
    }

    char name[16];
    /* 段名只可能是 ".text"，逐项比对前 16 字节即可 */
    for (int i = 0; i < shnum; i++) {
        ncg_shdr_t sh;
        if (ncg_elf_shdr(fd, cls, shoff, shentsize, i, &sh) != 0) break;
        if (sh.name_off >= shstr.size) continue;
        long n = ncg_apk_pread(fd, name, sizeof(name) - 1,
                               (long)(shstr.offset + sh.name_off));
        if (n <= 0) continue;
        name[n] = 0;
        if (strcmp(name, ".text") == 0) { *out = sh; ncg_apk_close(fd); return 0; }
    }
    ncg_apk_close(fd);
    return -1;
}

/* ── ncg_boot_key 已拆到 nc_guard_crypto.c
 *
 * 为什么拆：要给本函数上【指令级 VMP】，而 VMP 与 annotate 互斥 ——
 * 文件级 AMICE_VM_VIRTUALIZE 才能覆盖它，而本文件不能整文件开 VMP
 * （25+ 个无关函数含重型 I/O）。
 * ⚠️ 拆走后对 NC_OBF 的使用只剩 ncg_stub_recover。 */

/* ═══════════════════════════════════════════════════════════════════
 * 第一部分：密文 unlock 本体（进 .ncxh，构建期被锁）
 * ═══════════════════════════════════════════════════════════════════ */

/* ── master：HKDF 的 ikm，构建期随机化后藏进 .ncxhr
 *
 * 原为 `static const` 全 0x11 占位符躺在 .rodata —— `od` 一条命令读出，
 * 配合 APK 里的证书即可离线算出 k_so（8 分钟解开 .ncx），全程不需运行。
 *
 * ⚠️ 只换成随机数【不够】：随机值若仍是 .rodata 裸常量，`od` 一样读出来。
 *    必须同时做到"值随机"+"藏在读不到的地方" → 放进 .ncxhr 随整段锁成密文。
 *
 * 运行期链路：碎片 → XOR_KEY → wrapped_k_stub → k_stub → 解 head
 *            → master → k_so
 *
 * ⚠️ 为什么用 .ncxhr 而不是 .ncxh：后者是 AXR（可执行），clang 拒绝让
 *    数据进去（section type conflict）。签名表用 .ncxr 也是同一原因。
 * ⚠️ 为什么必须与 head 用同一把 k_stub：用 k_so 加密就成"k_so 的派生需要
 *    先解开 k_so 加密的东西"—— 循环依赖。而 stub 只需碎片、零 I/O。
 * ⚠️ 未锁箱时 master 保持全零，运行期检测到全零即视为未锁（与 magic 同语义）。
 *    锁箱器强制写随机值并断言非全零，故全零不可能是合法 master。 */
__attribute__((section(NC_SEC_HEADRO), used, retain, aligned(16)))
static uint8_t ncg_master[32] = {0};

/* RC4 —— 与 so-section-lock.py 的 rc4() 逐字节同算法 */
NC_VMP_FUNC
__attribute__((section(NC_SEC_HEAD), used, retain, noinline))
static void ncg_rc4(const uint8_t *key, size_t keylen,
                    const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t S[256];
    int i, j;
    for (i = 0; i < 256; i++) S[i] = (uint8_t)i;
    for (i = 0, j = 0; i < 256; i++) {
        j = (j + S[i] + key[i % keylen]) & 0xFF;
        uint8_t t = S[i]; S[i] = S[j]; S[j] = t;
    }
    for (i = 0, j = 0; len-- > 0; ) {
        uint8_t c;
        i = (i + 1) & 0xFF;
        j = (j + S[i]) & 0xFF;
        uint8_t t = S[i]; S[i] = S[j]; S[j] = t;
        c = S[(S[i] + S[j]) & 0xFF];
        *out++ = *in++ ^ c;
    }
    /* 用后即毁：S 盒 + 密钥流状态是 RC4 的全部秘密，函数返回后
     * 不应留在栈上等 dump。支持就地调用（in == out）。 */
    ncg_wipe(S, sizeof(S));
}

/* 判断 [addr, addr+len) 覆盖的页范围内，是否存在其它 SHF_WRITE 的段。
 *
 * 存在 → 该页不能设只读（否则同页的可写段也变只读 → 之后写入即 SIGSEGV）。
 * 详见 踩坑记录 K-01 */
/* ⚠️ 2026-11-12：参数宽度统一成 uint64_t。
 * 原因：Amice 把它算成 [64, 32, 32, 32]，而调用点传的是 [64, 64, 64, 64]
 * → "argument 1 width mismatch"。uintptr_t/size_t 在 LLVM IR 里虽然是 i64，
 * 但 Amice 的 native call 参数宽度推断在某些路径上按 32 处理——
 * 显式用 uint64_t 让两侧都无歧义。 */
__attribute__((section(NC_SEC_HEAD), used, retain, noinline))
static int ncg_page_has_writable_neighbor(const char *so_path, uint64_t sh_addr,
                                          uint64_t page) {
    /* 判据：`sh_addr`（**链接期**地址，调用方正在解的那一段）所在的 4K
     * 页里，有没有【别的】SHF_WRITE 段。
     *
     * 有 → 这一页不能设成只读（否则同页的可写段也变只读 → 之后写就
     *       SIGSEGV）。没有 → 设只读（最小权限）。
     *
     * ═══ 为什么参数是 sh_addr（链接期），不是运行期地址 ═══
     *
     * 旧签名是「(so_path, addr, len, page)」，其中 addr 是**运行期**地址，
     * 而本函数要与段表的 `sh_addr`（**链接期**）比 —— 两者差一个 base。
     * 旧实现为回避 base，就**反推「当前段是谁」**：
     *
     *     对每个段假设它是当前段 → base = addr - sh_addr →
     *     验 `addr 落在它范围内 && base % page == 0` → **取第一个通过者**
     *
     * ⚠️⚠️ 这是一个**歧义**：只要「页内偏移相同」，多个段就都能通过。
     * 2026-12-15 真机（Redmi / Android 17）撞上了：
     *
     *     .ncxr               addr=0x195238  页内偏移 0x238
     *     .note.android.ident addr=0x000238  页内偏移 0x238  ← 同一个！
     *
     * 于是 .note.android.ident（第一 PT_LOAD 的 NOTE 段，周围没有可写邻居）
     * 被当成「当前段」→ found=0 → 把 .ncxr 那页设成**只读** →
     * 同页的 **.ncxhr（master 密钥，32 B）也变只读** → 之后「用后即毁」
     * 抹 master 时 **SIGSEGV**（pc 在 .text 的清零循环，SEGV_ACCERR 写）。
     *
     * 为什么之前没事：`.ncxr` 的页内偏移每版都变（它跟在 .ncx 后面）。
     * 上一版是 0xb150（偏移 0x150）→ 不撞 → 侥幸通过；这版凑成 0x238 → 崩。
     *
     * ═══ 修法 ═══
     *
     * **不再猜「当前段是谁」**：调用方（ncg_decrypt_one_seg）手里就有
     * `segs[0].addr`（它正在解的那一段的链接期地址）→ 直接传进来。
     * 于是两边都是链接期地址，坐标系一致，判据回到本来的形状。
     *
     * ⚠️ 中间我试过两个错方案（都实测被打回，记在这里免得下次再走）：
     *   ① 用 `addr & ~(page-1)` 与 `sh_addr & ~(page-1)` 比
     *      → 差 base，永远比不中 → found 恒 0 → 又崩（V7 打红）
     *   ② 用「页内偏移」比 → 页内偏移相等 ≠ 同一页 → 同样错
     * 教训：**这一页的判定必须只用同一个坐标系**。
     */
    int fd = ncg_apk_open_ro(so_path);
    if (fd < 0) return 1;                    /* 保守：放宽权限，不误伤 */
    uint8_t cls;
    uint64_t shoff;
    uint16_t shnum, shstrndx, shentsize;
    if (ncg_elf_hdr(fd, &cls, &shoff, &shnum, &shstrndx, &shentsize) != 0
        || shnum > 4096) {
        ncg_apk_close(fd); return 1;
    }
    ncg_shdr_t *shs = (ncg_shdr_t *)calloc(shnum, sizeof(ncg_shdr_t));
    if (!shs) { ncg_apk_close(fd); return 1; }
    for (int i = 0; i < shnum; i++) {
        if (ncg_elf_shdr(fd, cls, shoff, shentsize, i, &shs[i]) != 0) {
            free(shs); ncg_apk_close(fd); return 1;
        }
    }
    ncg_apk_close(fd);

    const uint64_t cur_page = sh_addr & ~(page - 1);
    int found = 0;
    for (int i = 0; i < shnum; i++) {
        if ((shs[i].flags & SHF_ALLOC) == 0) continue;
        if ((shs[i].flags & SHF_WRITE) == 0) continue;
        if (shs[i].size == 0) continue;
        uint64_t wlo = shs[i].addr & ~(page - 1);
        uint64_t whi = ((shs[i].addr + shs[i].size - 1) & ~(page - 1)) + page;
        if (whi <= cur_page || cur_page + page <= wlo) continue;  /* 不同页 */
        found = 1;
        break;
    }
    free(shs);
    return found;
}

/* 在 ELF 文件里按名字找段（ELF32 + ELF64 双支持，2026-11-02）。
 *
 * 原先只支持 ELF64 且注释写"ELF32 是既有缺口，本轮不扩范围"——但
 * `APP_ABI := armeabi-v7a arm64-v8a`，v7a 产物就是 ELF32，缺口等于
 * 32 位设备上加固包必然 SIGILL。复用 ncg_elf_hdr / ncg_elf_shdr。 */
NC_VMP_FUNC
__attribute__((section(NC_SEC_HEAD), used, retain, noinline))
static int ncg_find_section(const char *so_path, const char *name,
                            ncg_shdr_t *out) {
    int fd = ncg_apk_open_ro(so_path);
    if (fd < 0) return -1;
    uint8_t cls;
    uint64_t shoff;
    uint16_t shnum, shstrndx, shentsize;
    if (ncg_elf_hdr(fd, &cls, &shoff, &shnum, &shstrndx, &shentsize) != 0) {
        ncg_apk_close(fd); return -1;
    }

    ncg_shdr_t *shs = (ncg_shdr_t *)calloc(shnum, sizeof(ncg_shdr_t));
    if (!shs) { ncg_apk_close(fd); return -1; }
    for (int i = 0; i < shnum; i++) {
        if (ncg_elf_shdr(fd, cls, shoff, shentsize, i, &shs[i]) != 0) {
            free(shs); ncg_apk_close(fd); return -1;
        }
    }

    const ncg_shdr_t *strh = &shs[shstrndx];
    char *strtab = (char *)calloc(strh->size + 1, 1);
    if (!strtab) { free(shs); ncg_apk_close(fd); return -1; }
    if (ncg_apk_pread(fd, strtab, strh->size, (long)strh->offset)
        != (long)strh->size) {
        free(strtab); free(shs); ncg_apk_close(fd); return -1;
    }

    int found = -1;
    for (int i = 0; i < shnum; i++) {
        if (shs[i].name_off >= strh->size) continue;
        const char *n = strtab + shs[i].name_off;
        if (strcmp(n, name) == 0) { *out = shs[i]; found = 0; break; }
    }
    free(strtab);
    free(shs);
    ncg_apk_close(fd);
    return found;
}

/* so 路径解析：用 head 本体的地址 dladdr（dladdr 是 libc 的，但本体已在
 * 明文状态才被调用，所以这里用 libc 无妨——约束只针对明文 stub） */
NC_VMP_FUNC
__attribute__((section(NC_SEC_HEAD), used, retain, noinline))
static int ncg_resolve_self(const void *self_addr, void **base, char *path,
                            size_t pathcap) {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (!self_addr) return -1;
    if (dladdr(self_addr, &info) == 0
        || info.dli_fbase == NULL) return -1;
    *base = info.dli_fbase;
    if (info.dli_fname) {
        strncpy(path, info.dli_fname, pathcap - 1);
        path[pathcap - 1] = 0;
        return 0;
    }
    return -1;
}

/* ── P1-a 辅助（2026-10-19）：运行期定位自身 APK / 自身包名 ───────────
 *
 * 为什么不解析 AndroidManifest.xml 拿包名：
 *   那要在运行期跑一个 AXML 二进制解析器（字符串池 + 资源映射），
 *   任何边界 bug 都是新的崩溃源（参见报错四十九：为自检新增的类没生成
 *   → ULE 被 catch 吞掉 → 连带跳过心跳 → watchdog 误杀）。
 *   本机制只做"校验"不做"发现"：包名从 /proc 拿，指纹在构建期写进 slot，
 *   两者对不上就 fail-closed。零新增解析器、零新崩溃面。
 */

/* 从 /proc/self/cmdline 取包名（第一个 NUL 分隔字段）。
 *
 * ⚠️ 2026-10-19：Android 的 cmdline 是【进程名】，不一定是包名——
 * 子进程会带 ":remote" / ":push" / ":service" 之类后缀。若不截断，
 * 主进程能通过指纹校验、子进程全部 fail-closed(-12) → 正常功能挂掉。
 * 这里统一截到第一个 ':' 之前，与 AndroidManifest 的 package 对齐。 */
/* ncg_self_pkg 已移到 nc_guard_crypto.c（2026-11-06，VMP 覆盖）*/


/* 包名指纹：slot[NC_OFF_PKG_SHA] 的 8 字节 vs 运行期 SHA256(包名)[:8]。
 *
 * ⚠️ 返回【实际异或偏差】而不是 bool —— 这是刻意的"消除判定点"：
 *    返回 bool 的话攻击者把 if 改成 return 1（4 字节）即绕过；
 *    返回偏差值后被混进 k_so，匹配时全零（行为不变）、不匹配时污染密钥
 *    （解出乱码 → MAC 失败），**没有 if 可 patch**。
 *
 * 为什么不解析 AndroidManifest.xml 拿包名：那要跑一个 AXML 二进制解析器
 * （字符串池 + 资源映射），任何边界 bug 都是新的崩溃源。本机制只做
 * "校验"不做"发现"：包名从 /proc 拿，指纹在构建期写进 slot。 */
/* ncg_pkg_fault 已移到 nc_guard_crypto.c（2026-11-06，VMP 覆盖）*/


/* ── 反多开：APK 路径白名单
 *
 * 双开(/data/user/<uid>/)与虚拟空间(/data/data/<宿主>/virtual/)里包名与主环境
 * 完全相同 → 包名指纹校验照样通过。**包名绑定挡不住同包名的另一个实例。**
 *
 * 取法：不做判定点，只污染密钥（与 ncg_pkg_fault 同一思路）。
 *   合法路径 → *fault 全 0 → 密钥不变
 *   异常路径 → *fault 非 0 → k_so 污染 → MAC 失败 → fail-closed
 *   调用方没有 if，无法「改成 return 1」绕过。
 *
 * 白名单：/data/app/ /mnt/expand/ /data/user_de/
 * 黑名单：/data/user/ /data/data/ /data/local/tmp/
 *
 * ⚠️ 路径字面量不落明文（「首字节 + 长度」轻量比对，非完整字符串）。
 *    这是【混淆】不是【加密】，别高估。
 *
 * 详见 踩坑记录 K-03 */

/* 判「异常安装路径」，结果写到 fault 的 8 字节里（不做 if 判定）。
 *
 * 调用方把它和 ncg_pkg_fault 的偏差【一起】异或进 k_so，两者不可分离：
 * 攻击者想只绕过路径，就得让本函数返回全 0——但那要求他知道正确算法与
 * 常量，而常量在 .ncxh 密文段里。
 *
 * ⚠️ 规则表用 XOR 0x5A 加密存储：直接写 "/data/user/" 会让 strings
 *    `strings -n 6 | grep /data/user` 一行扫出来，等于把「我们在查双开」
 *    告诉攻击者。加密后文件里只有 0x75 0x3E 0x3B ... 这样的字节序列。
 *    生成方式见 commit message。
 *    这是【混淆】不是【加密】——如实标注，别高估。 */
NC_VMP_FUNC
__attribute__((section(NC_SEC_HEAD), used, retain, noinline))
static void ncg_apk_path_fault(const char *apk_path, uint8_t fault[8]) {
    /* 扁平存储：所有规则拼在一个数组里，用 (off,len,bad) 索引。
     * 不能用「复合字面量数组」做静态初始化（C 不允许非常量初始化器）。 */
    static const uint8_t kEnc[] = {
        /* 黑名单 */
        0x75,0x3E,0x3B,0x2E,0x3B,0x75,0x2F,0x29,0x3F,0x28,0x75,                     /* /data/user/ */
        0x75,0x3E,0x3B,0x2E,0x3B,0x75,0x3E,0x3B,0x2E,0x3B,0x75,                     /* /data/data/ */
        0x75,0x3E,0x3B,0x2E,0x3B,0x75,0x36,0x35,0x39,0x3B,0x36,0x75,0x2E,0x37,0x2A,0x75, /* /data/local/tmp/ */
        /* 白名单 */
        0x75,0x3E,0x3B,0x2E,0x3B,0x75,0x3B,0x2A,0x2A,0x75,                         /* /data/app/ */
        0x75,0x37,0x34,0x2E,0x75,0x3F,0x22,0x2A,0x3B,0x34,0x3E,0x75,               /* /mnt/expand/ */
        0x75,0x3E,0x3B,0x2E,0x3B,0x75,0x2F,0x29,0x3F,0x28,0x05,0x3E,0x3F,0x75,     /* /data/user_de/ */
    };
    static const struct { int off; int len; int bad; } kRules[] = {
        {  0, 11, 1 },   /* 黑名单：双开 */
        { 11, 11, 1 },   /* 黑名单：虚拟空间 */
        { 22, 16, 1 },   /* 黑名单：手动 push */
        { 38, 10, 0 },   /* 白名单：正常安装 */
        { 48, 12, 0 },   /* 白名单：SD 卡 */
        { 60, 14, 0 },   /* 白名单：DE 存储 */
    };
    const int n = (int)(sizeof(kRules) / sizeof(kRules[0]));

    /* ⚠️ 宿主测试豁免
 *
 * NCG_PATH_STRICT 生产定义、宿主测试不定义 → 放行。
 * 理由：Termux 家目录就在 /data/data/com.termux/ 下，与"虚拟空间"前缀
 * 相同，光看前缀无法区分；测试用相对路径加载产物必然命中黑名单。 */
#if !defined(NCG_PATH_STRICT)
    for (int i = 0; i < 8; i++) fault[i] = 0;
    (void)apk_path; (void)kEnc; (void)kRules;
    return;
#endif

    /* 基线：只对【绝对路径】施加白名单。
     *
     * 为什么放行相对路径：宿主测试（nox/test.sh 的 V5/V6/V7）用
     * `cd fake/<pkg> && exec ... ./lib/arm64-v8a/libtest.so` 加载，
     * ncg_find_apk_path 据此反推出相对路径 `./fake/<pkg>/base.apk`。
     * 若把「非 / 开头」判为异常，宿主测试全部失败，而 Android 上
     * apk_path 永远来自 /proc/self/maps，必然是绝对路径。
     *
     * 安全边界（如实）：攻击者若能让 maps 里出现相对路径就绕过本项——
     * 但 /proc/self/maps 的路径列由内核填，用户在 Android 上无法伪造
     * 成相对路径。所以这条放行不构成实际绕过面。 */
    uint32_t bad = 0u;
    /* ⚠️ 2026-12-16 补（CNB issue #1 第 7 条）：先算长度，别读到 '\0' 之后。
     *    规则最长 16 字节，而 apk_path 短于它时会读进 `'\0'` 后的未初始化
     *    栈字节；循环里用 `k < path_len ? apk_path[k] : 0` 占位即可。
     *
     * ⚠️⚠️ 2026-12-29 修（nox issue #4 P0-1）：这里【不能】拿 path_len 与
     *    rule.len 做整串等长比较 —— 规则表是前缀规则（真实路径比前缀长），
     *    加长度相等判断会让 3 条黑名单永不命中、fault 恒 0（反多开全失效）。
     *    只比前 len 字节即可；路径比规则短时，`k < path_len ? ... : 0` 使
     *    diff 非零（规则字节 XOR 0x5A 后不含 0），不会误命中。 */
    size_t path_len = 0;
    while (apk_path[path_len] != '\0') path_len++;

    /* 逐条比对，命中即把正负标志累加。
     * ⚠️ 不早退：早退会让攻击者按耗时推断命中了哪条，
     * 且 -Oz 可能把「首个不等就跳走」优化掉，留下可 patch 的跳转。 */
    for (int i = 0; i < n; i++) {
        /* 逐字节比较，累积「不相等的字节数」。
         * ⚠️ 必须用计数而不是布尔：布尔会被编译器折成早退分支，
         *    留下一条可 patch 的条件跳转（本轮首版就是这么错的）。 */
        uint32_t diff = 0;
        for (int k = 0; k < kRules[i].len; k++) {
            /* k < len ≤ path_len 时才读；否则用 0 占位（diff 已非零） */
            uint8_t c = (k < (int)path_len) ? (uint8_t)apk_path[k] : (uint8_t)0;
            uint8_t e = (uint8_t)(kEnc[kRules[i].off + k] ^ 0x5A);
            diff |= (uint32_t)(c ^ e);
        }
        /* diff == 0 → 全等 → 该规则生效 */
        bad += (uint32_t)(((diff - 1u) >> 31) & (uint32_t)kRules[i].bad);
    }

    /* 摊到 8 字节：全 0 = 通过、非 0 = 污染密钥。
     * 不用 memset（-Oz 会把死存储删掉，见 ncg_wipe 的教训）。 */
    for (int i = 0; i < 8; i++)
        fault[i] = (uint8_t)((bad >> ((i & 3) * 8)) & 0xFF);
}

#ifdef NCG_PATH_TEST
/* 宿主测试入口（test.sh V22c）：生产构建不定义 NCG_PATH_TEST，不编进来。 */
__attribute__((visibility("default"), noinline))
int ncg_path_test_fault(const char *apk_path) {
    uint8_t f[8];
    ncg_apk_path_fault(apk_path, f);
    int nz = 0;
    for (int i = 0; i < 8; i++) nz |= f[i];
    return nz;
}
#endif


/* 定位自身 APK 路径。两条来源：
 *   ① /proc/self/maps 中含 "base.apk" 的行（extractNativeLibs=false 时
 *      so 直接映射自 APK；true 时也能命中，因为 ART 会映射 APK）
 *   ② 由 so 自身路径反推：.../lib/<abi>/libnc.so → .../base.apk
 * 与 sig_check.c:find_apk_path() 同思路，但不复用它——那是冻结模块，
 * 且这里在密文段里，必须自包含。 */
/* ncg_find_apk_path 已移到 nc_guard_crypto.c（2026-11-06，VMP 覆盖）*/



/* 用后即毁交接区 —— 定义已移到 nc_guard_crypto.c（2026-11-06）。
 * ⚠️ 为什么不能定义在本文件：本文件混有 .ncxh（AXR 可执行）段的函数，
 * 无段属性的全局变量会被 clang 归到「当前段」，与 ncg_rc4 冲突并报
 *     'ncg_head_live' causes a section type conflict with 'ncg_rc4'
 * 这是 AGENTS.md §2.2 记的老坑（数据不能进 AXR 段）。
 * 挪到 crypto.c（该文件无 AXR 段，两个变量会进通常的 .bss/.data）。
 * 声明见 nc_guard_internal.h。 */

/* ── unlock 本体主流程：解出 .ncx 业务段 ──────────────────────
 * 由明文 stub 解密后才可调用（此前它是密文）。
 * 返回 0 成功；负值含义与 nc_guard_unlock.c 的码表一致。 */
/* ── 证书/包名派生 k_so（2026-11-12 从 ncg_head_unlock 拆出）──────────
 *
 * 为什么拆：主函数 428 行 / 34 个局部变量，Amice 报 values=25（预算 32）。
 * 这一段自带 apk_path[512] 与三个派生/污染步骤，是峰值的主要来源之一。
 *
 * ⚠️ 语义完全不变，特别是那两条【污染】纪律：
 *   ① 包名不符 → pkg_fault 非 0 → 摊进 k_so → 解出乱码（不是 if 分支）
 *   ② APK 路径异常 → path_fault 非 0 → 同样摊进 k_so
 *   刻意不做 `if (!path_ok) return -12` —— 那会变成可一条指令 patch
 *   掉的判定点（2026-10-22 的教训）。改这段时不要"优化"成 if。
 *
 * 返回 0 成功并把派生结果写进 k_out；-12 = 证书/包名任一不可得（fail-closed）。 */
NC_VMP_FUNC
__attribute__((section(NC_SEC_HEAD), used, retain, noinline))
static int ncg_derive_kso_bound(const char *so_path,
                                const uint8_t master[32],
                                uint8_t *der, size_t *der_len,
                                char *pkg, size_t pkgcap,
                                const uint8_t *slotdata,
                                uint8_t k_out[16]) {
    char apk_path[1024];

    apk_path[0] = '\0';
    /* ⚠️ 2026-11-24 细分 fail-closed 码（原三个 return -12 混成一类）：
     *   -12 = 定位不到 APK（maps/so反推全失败 —— 抽壳/改包结构）
     *   -13 = APK 找到了但证书读不出（Signing Block 被破坏/剥离）
     *   -14 = 包名对不上（applicationId 改名 / 双开 / 虚拟空间）
     * 三者修法完全不同，混用让排障只能靠猜（2026-11-24 用户需求：
     * "日志要直接定位关键地方"）。消费方兼容：report 的 RPT_FAIL_KSO
     * 仍覆盖 -12~-14（"证书/包名"大类文案），logcat 侧细分。 */
    if (ncg_find_apk_path(so_path, apk_path, sizeof(apk_path)) != 0) return -12;
    if (ncg_apk_first_cert_der(apk_path, der, 1536, der_len) != 0) return -13;
    if (ncg_self_pkg(pkg, pkgcap) != 0) return -14;
    if (ncg_derive_k_so_from_der(master, der, *der_len, pkg, k_out) != 0)
        return -13;   /* 派生失败 = DER 内容异常，归入"证书读不出"类 */

    /* 污染一：包名（详见 ncg_pkg_fault 的注释） */
    {
        uint8_t fault[8];
        ncg_pkg_fault(slotdata, pkg, fault);
        for (int i = 0; i < 16; i++) k_out[i] ^= fault[i & 7];
        ncg_wipe(fault, sizeof(fault));
    }
    /* 污染二：APK 路径（反多开）。与包名同款数据依赖，不做分支。 */
    {
        uint8_t pf[8];
        ncg_apk_path_fault(apk_path, pf);
        for (int i = 0; i < 16; i++) k_out[i] ^= pf[i & 7];
        ncg_wipe(pf, sizeof(pf));
    }
    return 0;
}

/* ── 密文完整性校验（2026-11-12 从 ncg_head_unlock 拆出）──────────────
 *
 * 为什么拆：Amice 的 values 按 alloca 计，主函数超预算（VM 只有 32 个
 * x 寄存器，实测 values=25）。这一段自带 k_mac[16]+got_mac[32]+hcbuf[256]
 * 三个栈槽，抽出去能降峰值。
 *
 * ⚠️ 语义与时序完全不变：仍是「先验后解」，且在 mprotect/解密【之前】。
 *    MAC 不符 → 一个字节都不解 → 段保持密文 → 调用即 SIGILL（fail-closed）。
 *    不擦调用方的 key —— 由调用方统一处理（行为等价）。
 *
 * 返回 0 通过；-11 不通过；-12 密钥派生失败。 */
NC_VMP_FUNC
__attribute__((section(NC_SEC_HEAD), used, retain, noinline))
static int ncg_verify_seg_mac(const uint8_t master[32],
                              const uint8_t *der, size_t der_len,
                              const char *pkg,
                              const ncg_shdr_t *segs, int nseg,
                              const void *base,
                              const uint8_t *slotdata) {
    uint8_t k_mac[16], got_mac[32];
    const uint8_t *want = slotdata + NC_OFF_EXPMAC;
    uint8_t diff = 0;
    int i;

    if (ncg_derive_k_mac_from_der(master, der, der_len, pkg, k_mac) != 0)
        return -12;

    {
        _Alignas(KHMAC_CTX_ALIGN) unsigned char hcbuf[KHMAC_CTX_SIZE];
        khmac_ctx *hc = (khmac_ctx *)hcbuf;
        khmac_init(hc, k_mac, 16);
        for (i = 0; i < nseg; i++) {
            const uint8_t *p = (const uint8_t *)base + segs[i].addr;
            khmac_update(hc, p, segs[i].size);
        }
        khmac_final(hc, got_mac);
        memset(hcbuf, 0, sizeof(hcbuf));
    }
    for (i = 0; i < 32; i++) diff |= (uint8_t)(got_mac[i] ^ want[i]);
    ncg_wipe(k_mac, sizeof(k_mac));
    ncg_wipe(got_mac, sizeof(got_mac));
    return (diff != 0) ? -11 : 0;
}

/* ── 分段解密 + 段权限 + 完整性基线（2026-11-12 从 ncg_head_unlock 拆出）
 *
 * 为什么拆：Amice 的 values 按 alloca 计，主函数超预算。
 * 这一段自带循环变量、segkey[16]、buf 等栈槽，抽出去降峰值。
 *
 * 语义与拆分前完全一致：逐段 mprotect(RW[+X]) → 派生段密钥 → RC4 解
 * → 恢复最小权限 → 采集完整性基线（ncg_baseline_init）。
 *
 * ⚠️ 段序必须与 so-section-lock.py 的 _SEG_KEYS 一致（代码段在前）。
 * ⚠️ 失败路径擦 k_out；成功时 k_out 保留（后续要用）。
 * ⚠️ 返回码同原实现：-8/-9/-10/-12。
 */
/* ── 解一个段（2026-11-12 从 ncg_decrypt_segments 的循环体抽出）───────
 *
 * 为什么拆：ncg_decrypt_segments 报 values=28/29（预算 32）。
 * 循环体自带 tgt/len/is_code/s/e/segkey/buf/prot 等 8 个局部量，
 * 每次迭代都在峰值上。抽成独立函数后主函数只剩循环变量。
 *
 * ⚠️ 语义逐字保留，特别是「数据段若与可写段同页则保持 RW」那段
 *    （2026-10-30 修 SIGSEGV 的实证结论，不要简化）。
 * ⚠️ 返回码：-8 (mprotect RW) / -10 (mprotect 恢复) / -12 (派生)。
 *    -9 原为 malloc 失败；2026-11-27 改成就地解密后不再分配堆，-9 不再出现
 *    （保留码值不复用，避免上层诊断文案错位）。
 */
/* ── ncg_decrypt_one_seg 的上下文（2026-11-12）────────────────────────
 *
 * 为什么打包：Amice 报 "only up to 8 flattened scalar ... arguments"。
 * 原参数表 9 个（so_path/base/master/der/der_len/pkg/sg/i/ps/k_out），
 * 其中 master[32] / k_out[16] 是数组，扁平化后占位更多。
 * 把「派生密钥需要的四个值」打包成一个指针，参数降到 6 个。
 */
struct ncg_seg_ctx {
    const uint8_t *master;   /* 32 字节 */
    const uint8_t *der;
    size_t der_len;
    const char *pkg;
    size_t seg_ord;          /* 段号：决定用哪把钥匙，见 ncg_decrypt_one_seg */
    const char *so_path;     /* ncg_page_has_writable_neighbor 要用 */
    /* 2026-11-13：本产物是否有 .ncq（VM 字节码段）。 */
    int has_ncq;
    /* 2026-11-13：本产物是否有 .nct（第二套 VMP 解释器段）。
     * .nct 是【可选段】—— 没开第二套 VMP 的构建没有它。
     * 段序必须动态决定，写死索引会让钥匙错配：
     *   有 .nct： 0=.nct(k_nct)  1=.ncx(k_so)  2=.ncxr(k_so_r)
     *   无 .nct： 0=.ncx(k_so)   1=.ncxr(k_so_r)
     * 曾写死成 "0→k_nct / 1→k_so / 2→k_so_r"，无 .nct 时把 k_nct 用在
     * .ncx 上 → 解出乱码 → test.sh 的 V6 报"正常包也会挂"。 */
    int has_nct;
};

NC_VMP_FUNC
__attribute__((section(NC_SEC_HEAD), used, retain, noinline))
static int ncg_decrypt_one_seg(const void *base,
                               const struct ncg_seg_ctx *cx,
                               uint64_t seg_ord,
                               const ncg_shdr_t *sg_in,
                               uint8_t k_out[16]) {
    /* 2026-11-12：入参用非 const 局部别名接一下 ——
     * const 指针参数在 -Oz 下会被 LLVM 标 captures(none)，
     * 而 Amice 的 native call 宽度推断对该属性处理有误
     * （报 "argument 1 width mismatch: value is 64, callee expects 32"）。 */
    const char *so_path = cx->so_path;
    const ncg_shdr_t *sg = sg_in;
    /* ⚠️ 2026-11-12：ps（页大小）在循环外已算好，这里重取一次——
     * 少传一个参数（Amice 只支持 8 个扁平参数）。
     * getpagesize() 是常量，重取代价可忽略。 */
    const uintptr_t ps = (uintptr_t)getpagesize();
    /* sg 已指向 &segs[原 i]，所以循环体里一律用 segs[0]；
     * 而「哪一段」这个信息用 seg_ord 单独带（决定用 k_so 还是 k_so_r）。 */
    const ncg_shdr_t *segs = sg;
    {
        uint8_t *tgt = (uint8_t *)base + segs[0].addr;
        size_t len = (size_t)segs[0].size;
        /* 数据段不需要 EXEC；代码段需要 */
        int is_code = (segs[0].flags & SHF_EXECINSTR) != 0;
        uintptr_t s = (uintptr_t) tgt & ~(ps - 1);
        uintptr_t e = ((uintptr_t) tgt + len - 1 & ~(ps - 1)) + ps;
        if (mprotect((void *) s, e - s,
                     PROT_READ | PROT_WRITE | (is_code ? PROT_EXEC : 0)) != 0) {
            ncg_wipe(k_out, 16);
            return -8;
        }
        /* ── 段密钥（2026-10-28，逆向报告 §6.2）───────────────────────
         * 第 0 段（.ncx 代码）用 k_so；第 1 段（.ncxr 常量表）用 k_so_r。
         * 与锁箱侧 so-section-lock.py 的 _SEG_KEYS 顺序必须逐字节一致。
         *
         * 为什么必须分钥匙：RC4 是流密码，两段共用 k_so 且都从 keystream
         * 偏移 0 起 = two-time-pad 误用。实测已知 .ncxr 明文
         * （96 字节签名表，结构高度可猜）即可反推 .ncx 前 96 字节明文。
         *
         * 向后兼容：老产物（只有 .ncx、nseg==1）仍走 k_so，行为与历史一致。
         * 老产物若有两段（升级前的锁箱产物），.ncxr 会被 k_so_r 解出乱码 →
         * MAC 覆盖两段密文，验签在解密【之前】已经比对过密文，不受影响；
         * 但解出的表是乱码 → 判定必然失败（fail-closed，不会静默放行）。
         * 这不是兼容性 bug，是刻意的格式版本边界：老包必须用老 so。 */
        uint8_t segkey[16];
        /* 2026-11-13：段序【动态】决定，与 so-section-lock.py 的
         * _KEY_BY_NAME 按段名映射保持一致。
         *
         *   有 .nct： 0=.nct→k_nct   1=.ncx→k_so   2=.ncxr→k_so_r
         *   无 .nct： 0=.ncx→k_so    1=.ncxr→k_so_r
         *
         * ⚠️ 为什么 .nct 必须排在 .ncx 之前解密：
         *   .ncx 里的函数带 VMP wrapper，wrapper 第一条就 bl 到解释器、
         *   读 .nct 里的字节码。若 .nct 还是密文 → 解释器把密文当 opcode
         *   → 跳到无效地址 → 真机 SIGILL（2026-11-12 实测，崩溃点
         *   constant at libnc.so+0x82598，.ncx 段内）。
         *   而 k_nct 只需 master（来自 .ncxhr，二级锁箱已解），与 .ncx
         *   无依赖，所以"先解 .nct"不构成循环依赖。 */
        {
            /* ── 段密钥分派（2026-11-13）──────────────────────────────
             * 段序（与 protect.sh 的 --section 严格一致）：
             *   0  .ncx   业务代码+壳   k_so   (nc-so-v1)
             *   1  .ncxr  签名表        k_so_r (nc-so-r-v1)
             *
             * ⚠️ .nct/.ncv 已不加密（见 segs[] 处注释），所以不在这里。
             *    它们的钥匙派生函数（k_nct/k_bc/k_bc2）保留 —— 将来若要
             *    重新启用加密，改回 segs[] 与这里即可，钥匙链是现成的。
             * ⚠️ .ncxr 是可选段（NC_GUARD_SECTIONED 未定义时没有它）。
             *    索引必须动态算：写死会让钥匙错配（2026-11-12 踩过：
             *    无 .ncxr 时把 k_so_r 用在 .ncx 上 → 解出乱码 → V6 红）。 */
            const size_t kso_idx  = (size_t)0;
            const size_t ksor_idx = (size_t)1;
            (void)cx->has_nct;   /* 保留字段：加密开关改回时会用到 */
            (void)cx->has_ncq;
            if (seg_ord == kso_idx) {
                memcpy(segkey, k_out, 16);
            } else if (seg_ord == ksor_idx) {
                if (ncg_derive_k_so_r_from_der(cx->master, cx->der, cx->der_len,
                                               cx->pkg, segkey) != 0) {
                    ncg_wipe(k_out, 16);
                    return -12;
                }
            } else {
                /* 段数超过契约（_KEY_BY_NAME 只有 3 项）—— 说明锁箱侧
                 * 与运行期的段序契约漂移，fail-closed 而不是猜。 */
                ncg_wipe(k_out, 16);
                return -12;
            }
        }
        /* 就地解密：不再 malloc 一块临时明文堆缓冲。
         *
         * 旧实现 `malloc(len)` → 解密 → memcpy → free，会在堆里留下一整段
         * 明文（.ncx 业务代码 / .ncxr 常量表），且 free 不会擦除；root/Frida
         * 一次堆扫描即可绕过静态链直接拿到明文。
         *
         * ncg_rc4 的读写是逐字节锁步（*out++ = *in++ ^ c），in == out 安全。
         * 段此前已 mprotect 成可写，就地覆盖不会额外放宽权限。 */
        ncg_rc4(segkey, 16, tgt, tgt, len);
        ncg_wipe(segkey, sizeof(segkey));
        if (is_code) __builtin___clear_cache((char *)tgt, (char *)(tgt + len));
        /* ⚠️ 段权限恢复的坑（实测复现，别简化）
         *
         * 原实现对数据段设 PROT_READ（只读）——前提是"该页只属于它"。
         * 但 .ncxr 与 .bss 同页时，mprotect 粒度是页 → 把整页设只读 →
         * .bss 也变只读 → 之后任何 .bss 写入即 SIGSEGV。
         *
         * 修法：数据段若与"本来可写"的段同页，保持 RW。
         * 密文段的安全性靠"内容是密文"，不靠页权限。
         * 详见 踩坑记录 K-01 */
        {
            int prot = PROT_READ;
            if (is_code) {
                prot |= PROT_EXEC;
                /* 2026-12-29（nox issue #4 P3-2）：原 NC_CODE_SEG_RWX 死开关
                 * 已删。docs/so防护架构.md §15.2/§15.4：VMP 数据在 .ncw/.ncs
                 * （rw-），.ncx 只放代码与 wrapper（r-x），无需 RWX。 */
            } else {
                /* 数据段：同页若含 .data/.bss（原始权限可写），保持 RW，
                 * 否则会误伤。判据：检查覆盖该段的整页范围内，
                 * 是否有其它段要求 SHF_WRITE。 */
                if (ncg_page_has_writable_neighbor(so_path,
                                                   segs[0].addr, ps)) {
                    prot |= PROT_WRITE;
                }
            }
            if (mprotect((void *) s, e - s, prot) != 0) {
                ncg_wipe(k_out, 16);
                return -10;
            }
        }
    }
    return 0;
}

NC_VMP_FUNC
__attribute__((section(NC_SEC_HEAD), used, retain, noinline))
static int ncg_decrypt_segments(const char *so_path, const void *base,
                                const uint8_t master[32],
                                const uint8_t *der, size_t der_len,
                                const char *pkg,
                                const ncg_shdr_t *segs, int nseg,
                                int has_nct, int has_ncq,
                                uint8_t k_out[16]) {
    /* ── 解密：逐段处理，权限各自最小 ──────────────────────────────
     * 代码段解完是 RX（可执行不可写），常量表段解完是 R（只读不可执行）。
     * 给数据段加 X 是没有必要的权限扩大——它从来不需要执行。
     * 页对齐：目标段可能与相邻段同页（历史报错五十：.ncx 与 .text 尾部
     * 同页导致 pwrite 写坏代码）。这里是 mprotect 而非 pwrite，同页只会
     * 让权限短暂放宽，不会破坏内容；但 mprotect 粒度是页，所以范围必须
     * 按页对齐，否则会失败。 */
    uintptr_t ps = getpagesize();
    for (int i = 0; i < nseg; i++) {
        struct ncg_seg_ctx cx;
        cx.master = master; cx.der = der; cx.der_len = der_len;
        cx.pkg = pkg; cx.so_path = so_path;
        cx.has_nct = has_nct;   /* 2026-11-13：段序动态分派的关键 */
        cx.has_ncq = has_ncq;
        cx.seg_ord = (size_t)i;
        int src = ncg_decrypt_one_seg(base, &cx, (uint64_t)i, &segs[i], k_out);
        if (src != 0) return src;
    }

    /* ── 记录解密后 .ncx 明文的完整性基线
     *
     * ⚠️ 必须在【这里】（解密完成的时刻）采集，不能等 watchdog 首轮 ——
     * 否则攻击者在 unlock 返回后、首轮轮询前挂的 hook 会被当成正确基线。
     * ⚠️ 能这样比的前提：.ncx 段零重定位（实测 365 个重定位全在 .ncx 之后），
     * 故文件字节 == 内存字节。 */
    {
        uint8_t *addrs[NC_CODE_SEG_MAX];
        uint32_t sizes[NC_CODE_SEG_MAX];
        for (int i = 0; i < nseg && i < NC_CODE_SEG_MAX; i++) {
            addrs[i] = (uint8_t *)base + segs[i].addr;
            sizes[i] = (uint32_t)segs[i].size;
        }
        ncg_baseline_init(addrs, sizes, nseg);
    }
    return 0;
}

NC_VMP_FUNC
__attribute__((section(NC_SEC_HEAD), used, retain, noinline))
int ncg_head_unlock(const void *self_addr) {
    void *base;
    char so_path[1024];

    /* ── 阶段追踪（2026-11-14）───────────────────────────────────────
     *
     * 每个阶段【一进入】就写一行到磁盘并 close。崩在第 N 步，磁盘上就
     * 有前 N-1 步的记录，最后一行即崩溃点（详见 nc_guard_internal.h 的
     * ncg_trace 注释）。
     *
     * ⚠️ 追踪点只加在【分支入口】和【失败返回前】，不加在每条语句前 ——
     *    后者会让日志淹没在噪音里，反而看不出阶段边界。 */
    ncg_trace(NCG_TR_U1_ENTER);
    /* 2026-12-12：U20 加载来源放这里，与 U1_ENTER 同一时机。
     * 曾在 ncg_death_notice（.ncxh 密文段内，不能做文件 I/O）和
     * ncg_boot_init（constructor(50) 太早，FUSE 未就绪）两处都写不出来，
     * 而 U1_ENTER 实测稳定可写 —— 对齐到它。 */
    ncg_trace_i(NCG_TR_U20_LOAD_DELTA, (long long)ncg_origin_delta);
    ncg_trace(ncg_origin_cached == 1 ? NCG_TR_LOAD_ORIGIN_NEEDED
               : ncg_origin_cached == 0 ? NCG_TR_LOAD_ORIGIN_DIRECT
                                        : NCG_TR_LOAD_ORIGIN_UNKNOWN);
    /* 前向声明：探针定义在文件后段（与 maps 扫描同处），这里先声明 */
    void ncg_probe_instances_fwd(const void *);
    if (ncg_resolve_self(self_addr, &base, so_path, sizeof(so_path)) != 0) {
        ncg_trace(NCG_TR_U1_FAIL);
        return -1;
    }
    ncg_trace_s(NCG_TR_U1_OK_PATH, so_path);
    /* 实测探针（2026-12-10）：数出本进程 libnc.so 的真实映射份数。
     * 放在这里（拿到 base 之后、解锁之前）—— 此时 maps 已含本实例，
     * 且尚未做任何 mprotect，数据最干净。 */
    ncg_probe_instances_fwd(base);

    ncg_shdr_t sec, slot;
    ncg_trace(NCG_TR_U2_ENTER);
    if (ncg_find_section(so_path, NC_SEC_CODE, &sec) != 0) {
        ncg_trace_s(NCG_TR_U2_FAIL, NC_SEC_CODE);
        return -2;
    }
    ncg_trace_i(NCG_TR_U2_OK_SIZE, (long long)sec.size);

    ncg_trace(NCG_TR_U3_ENTER);
    if (ncg_find_section(so_path, NC_SEC_SLOT, &slot) != 0) {
        ncg_trace_s(NCG_TR_U3_FAIL, NC_SEC_SLOT);
        return -3;
    }
    ncg_trace_i(NCG_TR_U3_OK_SIZE, (long long)slot.size);

    ncg_trace(NCG_TR_U4_ENTER);
    if (sec.size == 0) {
        ncg_trace(NCG_TR_U4_FAIL);
        return -4;
    }
    ncg_trace(NCG_TR_U4_OK);

    ncg_trace(NCG_TR_U5_ENTER);
    if ((sec.flags & SHF_ALLOC) == 0) {
        ncg_trace_i(NCG_TR_U5_FAIL, (long long)sec.flags);
        return -5;
    }
    ncg_trace(NCG_TR_U5_OK);

    uint8_t slotdata[NC_SLOT_SIZE];
    /* scrbuf：probe（8B）与 dec（96B）共用的暂存区，两者作用域不重叠。
     * 合并后少一个 alloca（Amice 的 values 按 alloca 计）。 */
    uint8_t scrbuf[NC_SLOT_SIZE];
    memset(slotdata, 0, sizeof(slotdata));
    ncg_trace_s(NCG_TR_U6_ENTER, so_path);
    int fd = ncg_apk_open_ro(so_path);
    if (fd < 0) {
        ncg_trace(NCG_TR_U6_FAIL);
        return -6;
    }
    ncg_trace_i(NCG_TR_U6_OK_FD, (long long)fd);

    ncg_trace(NCG_TR_U7_ENTER);
    long got = ncg_apk_pread(fd, slotdata, sizeof(slotdata), (long)slot.offset);
    ncg_apk_close(fd);
    if (got < 32) {
        ncg_trace_i(NCG_TR_U7_FAIL, (long long)got);
        return -7;
    }
    ncg_trace_i(NCG_TR_U7_OK_BYTES, (long long)got);

    /* ── T4（2026-10-28）：.nck 已加密，先解密 ──────────────────────
     * .nck 整段（96 字节）在锁箱时被 boot_key 加密（见 _encrypt_slots）。
     * 这里 pread 拿到的是密文，必须先用同一把 boot_key 解开才能读字段。
     *
     * ⚠️ 2026-10-29 修正：这里原来【无条件】解密，但未锁箱（开发期）
     *    .nck 本就是明文 —— 无条件解会解出乱码然后被误判成"未锁"。
     *    改为先看 .ncks 的 magic 判断是否已锁，只有已锁才解 .nck。
     * ⚠️ boot_key 不缓存（缓存＝又一处常驻明文）。这里重算一次，
     *    代价是再跑一次 CRC+HKDF（实测微秒级），只在 constructor 一次。 */
    int so_locked = 0;
    {
        /* 用 .ncks 的 magic 判"是否已锁"（.ncks[0:8) 永远明文） */
        ncg_shdr_t nks;
        if (ncg_find_section(so_path, NC_SEC_STUBSLOT, &nks) == 0
            && nks.size >= NC_OFF_FRAGS_ENC) {
            int pfd = ncg_apk_open_ro(so_path);
            if (pfd >= 0) {
                memset(scrbuf, 0, sizeof(scrbuf));
                if (ncg_apk_pread(pfd, scrbuf, 8, (long)nks.offset) == 8
                    && ncg_magic_ok(scrbuf, NCG_MAGIC_SEED_STUB))
                    so_locked = 1;
                ncg_apk_close(pfd);
            }
        }
    }
    ncg_trace(NCG_TR_U8_ENTER);
    ncg_trace_i(NCG_TR_U8_STATE, (long long)so_locked);
    if (so_locked && slot.size >= NC_SLOT_SIZE) {
        /* 2026-11-12：原先这里再调一次 dladdr(&ncg_head_unlock) ——
         * 那是本函数内的第二次「取自身地址」，会让 Amice 判定
         * "non-call address uses" 并跳过 VMP。
         * 而 so_path / base 在本函数开头已由 ncg_resolve_self 得到，
         * 直接复用即可，语义完全相同（同一 so，同一基址）。 */
        uint8_t bk2[16];
        ncg_trace(NCG_TR_U9_ENTER);
        if (ncg_boot_key(so_path, (uintptr_t)base, bk2) != 0) {
            ncg_wipe(bk2, sizeof(bk2));
            ncg_trace(NCG_TR_U9_FAIL);
            return -12;   /* fail-closed */
        }
        ncg_trace(NCG_TR_U9_OK_BK);
        {
            ncg_rc4(bk2, 16, slotdata, scrbuf, NC_SLOT_SIZE);
            memcpy(slotdata, scrbuf, NC_SLOT_SIZE);
            ncg_wipe(scrbuf, sizeof(scrbuf));
        }
        ncg_wipe(bk2, sizeof(bk2));
    }
    if (!ncg_magic_ok(slotdata, NCG_MAGIC_SEED_SLOT)) {
        ncg_trace(NCG_TR_U10_UNLOCKED);
        return 0;   /* 未锁，无需解锁 */
    }
    ncg_trace(NCG_TR_U10_LOCKED);

    /* ── 槽完整性（fail-open 修复）
     *
     * 原实现 `int have_mac = (got >= 96) && (slot.sh_size >= 96); if (have_mac) {验}`
     * 把 .nck 段表 sh_size 改小即整块跳过校验，而 sh_size 不在 crc32(.text)
     * 覆盖范围也不在任何 MAC 里 → 改它零成本。
     *
     * 实测四变体：A 原样 59 / B 只改 sh_size→0 得 59（放行，漏洞）/
     * C 只篡改 -11（MAC 有效）/ D 关 MAC+篡改 137（篡改生效）。
     *
     * 铁律：magic 判"未锁"在前（开发期不锁箱要能跑）；magic 之后
     * **不允许**再有"长度不够就放行"的分支。本仓库第三次复发同类病。
     * 详见 踩坑记录 K-04 */
    if (got < NC_SLOT_SIZE || slot.size < NC_SLOT_SIZE) {
        /* 此刻尚未派生任何密钥（key[] 在下方才声明），故只需清槽缓冲。
         * 清 slotdata 是既有纪律：它含 wrapped 值，不留残渣。 */
        memset(slotdata, 0, sizeof(slotdata));
        return -11;   /* 复用"密文/密钥不匹配"语义，不新增码值 */
    }

    static int ncg_unlocked = 0;
    if (ncg_unlocked) return 0;

    uint8_t key[16];
    {
        uint8_t xk[8];
        ncg_xor_key(slotdata, xk);
        for (int i = 0; i < 16; i++) key[i] = slotdata[16 + i] ^ xk[i & 7];
        ncg_wipe(xk, sizeof(xk));
    }

    /* ═══ 运行期证书派生（取代 slot 里的 wrapped k_so）═══
     *
     * 修的是强度报告的核心指控「证书绑定是构建期属性、运行期零参与」：
     * 此前 k_so 直接由 slot[16:32] ^ XOR_KEY 得到，意味着【拿到 so 就能
     * 离线解密，不需要 APK 也不需要证书】。实测 20 秒纯静态 PoC 即可
     * dump 出全部明文（见 .p1a/attack_poc.py）。
     *
     * 现在：从【已安装的 APK】读第一签名者证书 → SHA256 → HKDF 派生 k_so。
     * slot[16:32] 保留但不再参与派生，只是未启用证书绑定时的兼容路径。
     *
     * fail-closed：证书读不到 / 派生结果与 slot 里的指纹不符 → 返回 -12
     * 不解密。与「重签必须用同一 keystore」的契约一致，只是从提示升级为强制。 */
    /* der_buf/pkg_buf 用 static：约 1.6KB 栈上开对 ART 的 8KB 线程栈偏大，
     * 且本函数全进程只跑一次，static 无并发风险（有 ncg_unlocked 守门）。 */
    static uint8_t der_buf[1536];
    static char pkg_buf[128];
    size_t der_len = 0;

    /* master 来自 head 段内的 ncg_master（2026-10-19 随机化 + 藏进密文）。
     *
     * 本函数【自身就在 head 段内】，所以执行到这里时 ncg_master 已经是
     * 明文（stub 已把整段解开）。这是关键前提：master 的可见性完全
     * 依附于"head 是否已解开"。
     *
     * 全零 = 未锁箱（开发期）：此时不应派生任何真密钥。用全零 master 走
     * 一遍 HKDF 也能算出结果，但那种产物本就未加密（.ncx 明文），
     * 所以行为等价于"没加锁"，不构成安全降级。
     * 锁箱器强制：master 必须非全零，否则 fail-fast。 */
    const uint8_t *master = ncg_master;
    {
        uint8_t acc = 0;
        for (int i = 0; i < 32; i++) acc |= master[i];
        if (acc == 0) {
            /* 未锁箱：走原来的路径（.ncx 本就是明文，不需要解密密钥），
             * 但也不应把全零 master 当成"有效派生源"去算 —— 直接返回 0
             * 让上层走"未锁"分支（magic 不匹配时本就返回 0）。 */
            ncg_trace(NCG_TR_U11_ZERO);
            return 0;
        }
        ncg_trace(NCG_TR_U11_NONZERO);
    }
    /* 2026-11-12：拆成独立函数（降寄存器压力）。两条污染纪律不变。 */
    {
        uint8_t k_cert[16];
        int krc;
        ncg_trace(NCG_TR_U12_ENTER);
        krc = ncg_derive_kso_bound(so_path, master, der_buf, &der_len,
                                   pkg_buf, sizeof(pkg_buf), slotdata, k_cert);
        if (krc != 0) {
            ncg_wipe(k_cert, sizeof(k_cert));
            ncg_wipe(key, sizeof(key));
            memset(slotdata, 0, sizeof(slotdata));
            /* 最常撞见的失败：证书与产物不匹配（换 key 重签）、
             * 包名不匹配（改了 applicationId）
             *
             * ⚠️⚠️ 2026-11-25 修（Nivii 排查三天才定位）：
             *   这里原本写死 `return -12`，把 ncg_derive_kso_bound 的
             *   -13（证书读不出）/ -14（包名对不上）**全部吞成 -12**。
             *   于是 v0.9.53 加的 rc 细分形同虚设，诊断日志一直误导排查
             *   方向（"定位不到 APK"实为"证书读不出"）。
             *   现改为透传 krc —— 上层 death_notice 才能给出准确人话。 */
            ncg_trace_i(NCG_TR_U12_FAIL_RC, (long long)krc);
            return krc;
        }
        memcpy(key, k_cert, 16);
        ncg_wipe(k_cert, sizeof(k_cert));
        ncg_trace(NCG_TR_U12_OK_KSO);
    }


    /* ── 2026-10-19：受保护资产是两个段（代码 + 常量表）────────────
     * 实测报告 §8.1 的核心缺陷：判定算法（nc_verify_t1）与两张签名表
     * （SIG_SALT / SIG_HASH_STORED）原先全在明文 .rodata，攻击者 od
     * 一条命令读出、5 分钟反推出 32 字节通过凭据。加密层只保护了
     * ncVerify 这个转发壳，核心留在明文中——"锁很好，钥匙挂门上"。
     *
     * 现在拆成两段，共用一把 k_so、一个 MAC：
     *   .ncx     代码（AXR）—— nc_verify_t1 等
     *   .ncxr  常量表（AWR，不可执行）—— SIG_SALT / SIG_HASH_STORED
     * 为什么必须分两段：clang 拒绝 let const 数据进 AXR 段
     * （'causes a section type conflict'），见 nc_link.c 的注释。
     *
     * 向后兼容：老产物只有 .ncx、没有 .ncxr，此时 nseg=1，
     * MAC 与解密行为与历史版本逐字节一致（单段时 MAC 输入 == 该段密文）。 */
    ncg_shdr_t segs[4];      /* .nct / .ncq / .ncx / .ncxr（后两个可选） */
    int nseg = 0;
    /* 2026-11-13：段序 —— .nct 必须排在最前。
     *
     * 为什么不是 .ncx 打头：.ncx 里的函数带 VMP wrapper，wrapper 第一条
     * 就 bl 到解释器、读 .nct 里的字节码。若 .nct 仍为密文 → 解释器把
     * 密文当 opcode → 跳无效地址 → 真机 SIGILL（2026-11-12 实测，崩溃点
     * constant at libnc.so+0x82598，落在 .ncx 段内）。
     * 而 k_nct 只需 master（.ncxhr 已解），与 .ncx 无依赖 → 先解不循环。
     *
     * ⚠️ .nct 是可选段（没开第二套 VMP 的构建没有它），所以 has_nct
     *    要传给 ncg_decrypt_one_seg 做动态钥匙分派。
     * ⚠️ 三处段序必须一致：本函数的 segs[] / ncg_decrypt_one_seg 的
     *    kso_idx / so-section-lock.py 的 _KEY_BY_NAME（后者按名映射，
     *    与位置无关，但 MAC 覆盖顺序仍要与这里一致）。 */
    int has_nct = 0;
    int has_ncq = 0;
    /* ⚠️ .nct/.ncv 不参与解锁（用户决定不加密这两段）
     *
     * 实测收益/代价：.ncv 128KB 加密后 APK 压后从 37KB 涨到 128KB（+91KB）；
     * .nct 104KB 从 45KB 涨到 104KB（+59KB）。加密段熵 8.0，zlib 压不动。
     * 而强度增益接近零：① 解释器是通用 VM 规则，Amice 开源可抄；
     * ② 必须能执行 → 运行期必然内存明文，frida dump 就有；
     * ③ 所有段共用同一 master，攻破一次全开 —— 收益一次性、代价线性。
     *
     * 保留加密：.ncx / .ncxr / .ncxh（体积小 + 是判定逻辑本身）。 */
    /* .ncv（第二套字节码）同样不参与解锁 —— 理由同上。 */

    segs[nseg++] = sec;
    {
        ncg_shdr_t ro;
        if (ncg_find_section(so_path, NC_SEC_CONST, &ro) == 0
            && ro.size > 0 && (ro.flags & SHF_ALLOC)) {
            segs[nseg++] = ro;
        }
    }

    uint8_t *target = (uint8_t *)base + sec.addr;

    /* 完整性校验：先验后解（位置在 mprotect/解密之前）。
     * 2026-11-12：拆成独立函数（降 alloca）。⚠️ 时序不变。 */
    ncg_trace_i(NCG_TR_U13_NSEG, (long long)nseg);
    {
        int mrc = ncg_verify_seg_mac(master, der_buf, der_len, pkg_buf,
                                     segs, nseg, base, slotdata);
        if (mrc != 0) {
            ncg_wipe(key, sizeof(key));
            if (mrc == -12) memset(slotdata, 0, sizeof(slotdata));
            /* -11 = MAC 不符（段内容/段序与锁箱侧不一致）
             * -12 = 派生失败（证书/包名） */
            ncg_trace_i(NCG_TR_U14_FAIL, (long long)mrc);
            return mrc;
        }
        ncg_trace(NCG_TR_U14_OK);
    }

    /* 2026-11-12：拆成独立函数（降 alloca）。逐段解密+权限+基线都在里面。 */
    {
        ncg_trace(NCG_TR_U15_ENTER);
        int drc = ncg_decrypt_segments(so_path, base, master, der_buf, der_len,
                                       pkg_buf, segs, nseg, has_nct, has_ncq,
                                       key);
        if (drc != 0) {
            /* 失败也要擦：key 此时可能已是完整 k_so（前几段已解成功）。 */
            ncg_wipe(key, sizeof(key));
            ncg_wipe(slotdata, sizeof(slotdata));
            ncg_trace_i(NCG_TR_U15_FAIL, (long long)drc);
            return drc;
        }
        ncg_trace(NCG_TR_U15_OK);
    }
    /* 成功路径同样擦：此前只在失败分支擦，k_so 会一直留在栈上，
     * 一次栈 dump 就能拿它解 .ncx/.ncxr，等于绕过整条静态链。 */
    ncg_wipe(key, sizeof(key));
    /* 全 96 字节都擦：旧实现只清前 16 字节（magic 区），后 80 字节仍含
     * MAC / 包名指纹 / 诱饵槽，不符合「用后即毁」纪律。 */
    ncg_wipe(slotdata, sizeof(slotdata));
    ncg_unlocked = 1;
    ncg_trace(NCG_TR_U16_DONE);

    /* 用后即毁已挪至 ncguard_unlock（.text 侧）——第一版放在这里
     * （ncg_head_unlock 尾部）是错的：PC 还在本段执行时把自己置零
     * → SIGSEGV（T4 实测 CRASH(139)）。见 ncguard_unlock 内大注释。 */
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════
 * 第二部分：明文 stub（.text，攻击者唯一能直接读到的部分）
 * ═══════════════════════════════════════════════════════════════════ */

/* stub 的密钥槽：由 so-section-lock.py 在锁箱时写入（88 字节，见上方布局图）
 *
 * ⚠️ 2026-10-18 为什么不存 entry_delta（入口符号 − 段起始偏移）：
 *   那需要从 .symtab 读符号地址，而 NDK ndk-build 默认 strip 符号表
 *   （CI 39074690534 实测：lock_head 报「符号 ncg_head_unlock 不在
 *   .symtab」→ protect.sh exit 1 → 构建失败）。
 *   也不能靠"让 CI 不 strip"绕过——那会把 frida_port_probe /
 *   xposed_maps_probe 等探针名暴露进符号表，等于泄露检测意图。
 *   改用【段头信息】推导：strip 只删 .symtab/.strtab，section header
 *   table 始终完整，段地址与段大小照样拿得到。
 *   镜像基址 = &ncg_stub_slot(运行期, PC 相对) − stub_slot_sh_addr(链接期) */
__attribute__((section(NC_SEC_STUBSLOT), used, aligned(1), retain))
const volatile unsigned char ncg_stub_slot[NC_STUB_SIZE] = {0};

/* CRC32（IEEE 802.3，多项式 0xEDB88320）。软件实现——不用 __crc32d：
 * 那需要 -march=armv8-a+crc，而 armeabi-v7a 根本没有该指令，arms 上编译
 * 直接失败。实测软件版对 1.4KB（stub 区）耗时 8.4 us，可接受。
 * 用途：代码自绑定（见 ncg_self_bound_kstub）。 */
static uint32_t ncg_crc32(const uint8_t *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1)));
    }
    return ~c;
}

/* 代码自绑定恢复 k_stub。
 *
 * cipher_key = k_stub ^ fold(crc32(.text))。改任何一处明文代码 → CRC 变 →
 * 密钥错 → head 解出乱码 → SIGILL。
 *
 * 能自洽的前提：.text 段 addr == offset 且整体无重定位（实测重定位全部
 * 落在 .text 之外），所以锁箱期按文件算的 CRC == 运行期按内存算的 CRC。
 * 详见 docs/踩坑记录.md 的 K-02（密钥链） */
uint32_t ncg_self_crc;   /* 由 ncguard_unlock() 在调用前算好 */

/* ── 解密后代码段完整性基线
 *
 * 动机：解锁成功后 .ncx 明文常驻映射页，此后【再无任何自检】。Frida 的
 * Interceptor 默认走 inline hook —— 必然改写该页指令，而实现对"代码被改"
 * 完全无感知。
 *
 * ⚠️ 基线必须在解密完成【那一刻】采集（ncg_baseline_init），不在 watchdog
 *    首轮 —— 否则攻击者在 unlock 返回后、首轮轮询前挂的 hook 会被当成
 *    正确基线，检测永久失效。
 * ⚠️ 校验函数 ncg_code_check() 放 .ncx 加密段（它是防御本体，静态视角
 *    必须是密文）；调用方 ncguard_code_check() 留在 .text（它是 unlock
 *    的使用者，标段即死锁）。
 * ⚠️ 未解锁态（开发期）一律返回"通过"：基线长度 0 即视为未锁。
 * ⚠️ 比对用恒定时间累或而非早退（避免攻击者按耗时推断匹配了多少字节）。
 *
 * 能力边界：能挡 inline hook / 代码段 patch 后加载。
 * 挡不住 PLT/GOT hook、ART 层 hook、以及把校验函数自身 patch 成恒真。
 * 后者只能靠"校验逻辑在密文段"提高门槛。 */

static volatile uint8_t  *ncg_bl_base[NC_CODE_SEG_MAX];
static volatile uint32_t  ncg_bl_len[NC_CODE_SEG_MAX];
static volatile uint32_t  ncg_bl_crc[NC_CODE_SEG_MAX];
static volatile int       ncg_bl_n;      /* 已采集段数；0 = 未解锁/未采集 */

/* 采集基线。由 ncg_head_unlock（.ncxh 内）在解密并 mprotect 之后调用。
 * 只读内存、零 I/O；CRC 用 .text 里现成的 ncg_crc32。
 * 入参是已解析好的运行期地址与长度（.ncxh 侧持有 Elf64_Shdr，不把该
 * 结构体的布局知识复制到 .text —— 少一处"改一处漏一处"的契约副本）。 */
__attribute__((noinline))
static void ncg_baseline_init(uint8_t *const *addrs, const uint32_t *sizes,
                              int nseg) {
    int n = nseg > NC_CODE_SEG_MAX ? NC_CODE_SEG_MAX : nseg;
    int i;
    for (i = 0; i < n; i++) {
        ncg_bl_base[i] = addrs[i];
        ncg_bl_len[i] = sizes[i];
        ncg_bl_crc[i] = ncg_crc32(addrs[i], (size_t)sizes[i]);
    }
    ncg_bl_n = n;
}

/* 用后即毁交接区：定义/前向声明见 ncg_head_unlock 上方。
 * stub（ncg_stub_recover）解出 .ncxh 后把明文区间写这里，
 * ncg_head_unlock 完成使命后按它自毁。 */

/* ncg_magic_ok 已移到 nc_guard_crypto.c（2026-11-06，VMP 覆盖）*/

/* ncg_rd32 已移到 nc_guard_crypto.c（2026-11-06，VMP 覆盖）*/


/* ── 不可优化的清零（2026-10-22）──────────────────────────────────────
 * 为什么不能直接用 memset：编译器有权删除"死存储"——当它判定某块栈内存
 * 在函数返回前不再被读取时，会把 memset 整条优化掉，密钥就留在栈上了。
 *
 * 实测证据（-Oz，本仓源码）：ncguard_unlock 里有 6 处 memset 清密钥，
 * 但反汇编里只有 2 条零写入指令 —— 其余 4 处被优化掉了。
 *
 * 做法：通过 volatile 指针写 0。volatile 告诉编译器"这个写入有可观测
 * 副作用，不许删"，因此每次都会生成真实的 strb。
 * ⚠️ 不用 explicit_bzero：那是 BSD/glibc 扩展，Android bionic 的可用性
 *   随 API level 变化，且会引入 PLT 表项（本项目明令禁止）。
 * ⚠️ 不用 memset_s：那是 C11 附录 K 的可选接口，NDK 未提供。
 * 本实现零依赖、零 PLT、任何工具链都能编。 */
void ncg_wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

/* ── SHA-256-CTR 密钥流
 *
 * 取代原【16 字节周期 XOR】（cipher[i] = plain[i] ^ k[i & 15]）。
 * 周期 XOR 只能提供"混淆"，提供不了"抗已知明文"：ARM64 函数序言高度可猜，
 * 对密文做间隔 16 的自相关即可看出周期 → 恢复 k_stub_eff 全 16 字节。
 *
 * 为什么用 SHA-256 而不是 RC4：RC4 的 256 字节 S 盒初始化循环是"这是 RC4"
 * 的活招牌，且会撑大 stub（攻击者唯一能直读的部分）。而 SHA-256 已在
 * .text 明文段可用（stub 已在用它验 head MAC）→ 零新增依赖、零新增 PLT。
 *
 * ⚠️ 域分隔：head 与 master 共用同一把 k_stub_eff，都从 counter=0 起算
 *    即构成 two-time pad。dom 区分：0x01=.ncxh，0x02=.ncxhr。
 * ⚠️ 两侧必须逐字节一致（构建期见 so-section-lock.py 的 ctr_xor()，
 *    跨语言对拍由 test-so-lock.sh 的 T32 负责）。
 * ⚠️ 本函数必须在 .text —— stub 解 head 时就要用它，标进 .ncxh 就是
 *    "用密文解密文"（本文件已踩过两次的坑）。 */
#define NC_CTR_DOM_HEAD    0x01
#define NC_CTR_DOM_HEADRO  0x02

/* ncg_ctr_xor 已移到 nc_guard_crypto.c（2026-11-06，VMP 覆盖）*/


/* ── ncguard_stub_recover 已拆到 nc_guard_crypto.c
 * 理由同上（VMP 与 annotate 互斥，要文件级开关）。 */

/* ═══════════════════════════════════════════════════════════════════
 * 第三部分：对外接口与触发（.text 明文）
 * ═══════════════════════════════════════════════════════════════════ */

/* ── 解密后代码段完整性校验
 * 比对 ncg_baseline_init 采的基线。恒定时间累或（不早退）。
 * 未解锁态（基线长度 0）一律返回"通过"。 */
#if defined(NC_GUARD_SECTIONED)
#  define NC_CHECK_SECTION __attribute__((section(NC_SEC_CODE), retain, used, noinline))
#else
#  define NC_CHECK_SECTION
#endif

/* 返回 1 = 完好，0 = 被改过。
 * 未解锁/未采集基线（ncg_bl_n == 0）时返回 1 —— 保证开发期"不锁箱也能跑"。
 *
 * ⚠️ 全程零 I/O、零 malloc：只对已映射的内存重算 CRC。
 *   不用"读文件比对"（env_check.c 的 self_text_crc_probe 那种形态）——
 *   这里比的是【解密后的明文】，而文件里是密文，二者天然不同。
 */
NC_CHECK_SECTION
static int ncg_code_check_impl(void) {
    int n = ncg_bl_n;
    int i, ok = 1;
    if (n <= 0) return 1;        /* 未锁箱 / 尚未解锁：不判定 */
    if (n > NC_CODE_SEG_MAX) n = NC_CODE_SEG_MAX;
    for (i = 0; i < n; i++) {
        volatile uint8_t *p = ncg_bl_base[i];
        uint32_t len = ncg_bl_len[i];
        uint32_t want = ncg_bl_crc[i];
        uint32_t got;
        if (!p || len == 0) continue;
        got = ncg_crc32((const uint8_t *)p, (size_t)len);
        /* 恒定时间风格的累或：不早退，避免"匹配了多少字节"可从耗时推断 */
        ok &= (got == want);
    }
    return ok;
}

/* 对外入口（.text，明文）：供 env_check.c 的 watchdog 周期调用。
 *
 * ⚠️ 为什么不把这段逻辑直接写进 env_check.c：
 *   env_check.c 在 sigcheck-only 组合下【不参与编译】（protect.sh 的拷贝
 *   清单只在勾了 envcheck 时拷它）。若检测只存在于它的 watchdog，则
 *   "只勾签名校验"的组合完全没有周期检测 —— 而那是最常见的组合之一。
 *   放在本文件（任何组合都必编）才是全覆盖的。
 *
 * ⚠️ weak 引用：env_check.c 若不在工程里，本函数无人调用（无害）；
 *   若在，则 watchdog 每轮调它。用普通 extern 即可，不需要 weak——
 *   因为调用方在 env_check.c（可选），被调用方在此（必有）。
 */
int ncguard_code_check(void) {
    return ncg_code_check_impl();
}

/* ── 自包含周期检测线程（补 sigcheck-only 缺口）
 *
 * sigcheck-only 组合下没有 env_check 的 watchdog，代码段被改无人发现。
 * 本线程只做一件事：周期比对 ncg_baseline_init 采的基线。
 *
 * ⚠️ 只在解锁成功后启动（未解锁时 .ncx 是密文，CRC 比对没意义）。
 * ⚠️ 放 .text：要能被 constructor 调用，且自身不在被校验段内。 */
#ifndef NC_CODE_CHECK_INTERVAL_SEC
#define NC_CODE_CHECK_INTERVAL_SEC 25
#endif

/* 极简的"自我了断"：不引 libc、不走 PLT（与项目既有纪律一致）。
 * 用 __builtin_trap 而非 abort：arm64 上生成 brk #1 → SIGILL，
 * 会留 tombstone，且二进制里没有 abort@plt 可被 patch。 */
static void ncg_self_kill(void) {
    for (;;) {
        __builtin_trap();
    }
}

static void *ncg_code_watchdog(void *arg) {
    (void)arg;
    for (;;) {
        /* 用 nanosleep 而非 sleep：避免与 env_check 的 sleep 语义混淆，
         * 且 nanosleep 不占额外栈。失败也无所谓，继续下一轮。 */
        struct timespec ts;
        ts.tv_sec = NC_CODE_CHECK_INTERVAL_SEC;
        ts.tv_nsec = 0;
        nanosleep(&ts, NULL);
        if (!ncg_code_check_impl()) {
            ncg_self_kill();
        }
    }
    return NULL;
}

static void ncg_code_watchdog_start(void) {
#if !defined(NC_NO_SELF_WATCHDOG)
    static int started = 0;
    pthread_t t;
    pthread_attr_t attr;
    if (started) return;
    started = 1;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&t, &attr, ncg_code_watchdog, NULL) != 0) {
        /* 起不来线程：不在这里杀（避免"线程资源紧张"被误判成攻击）。
         * 检测仍有 env_check 那条路；且基线采集已完成，selftest 仍可用。
         * 静默失败优于误杀正常用户 —— 与 error 四十九 的教训同向。 */
    }
    pthread_attr_destroy(&attr);
#else
    /* 构建侧显式关闭（env_check 已有同功能线程） */
#endif
}

/* 与 nc_guard_unlock.c 同名的对外入口：nc_guard_jni.c 的 selftest 依赖它 */
int ncguard_unlock(void) {
    static int done = 0;
    if (done) return 0;

    /* ── T4：读槽到本函数栈缓冲（2026-10-28 / 10-29 修正）────────────
     * 顺序很关键：自绑定 CRC 要读 slot[36:40]/[40:44]，而那是密文区，
     * 必须先解密。
     * ⚠️ 2026-10-29：不再有全局副本，改为本函数栈缓冲，用完即 wipe。 */
    uint8_t slot_buf[NC_STUB_SIZE];
    int slot_ok = 0;
    {
        char _p[1024];
        Dl_info _di;
        memset(&_di, 0, sizeof(_di));
        if (dladdr((const void *)&ncguard_unlock, &_di) != 0
            && _di.dli_fbase && _di.dli_fname) {
            strncpy(_p, _di.dli_fname, sizeof(_p) - 1);
            _p[sizeof(_p) - 1] = 0;
            if (ncg_slot_read(_p, (uintptr_t)_di.dli_fbase, slot_buf) == 0)
                slot_ok = 1;
        }
    }

    /* 阶段3 自绑定：先算自身代码 CRC，再进 stub 恢复。
     *
     * 区间取【ncguard_unlock 函数自身起始, 长度由 slot[36:40] 记录】——
     * 锁箱期把这段代码当作"受保护代码"，其 CRC 直接混进 k_stub。
     * 区间必须【不含】CRC 计算代码本身（否则自指、无解），所以：
     *   - 区间起点 = ncg_stub_recover 的地址（stub 主体）
     *   - 区间长度 = slot 里存的长度（锁箱期由 Python 按段表算）
     * 未锁时 slot 无 magic，ncg_self_crc 保持 0，stub 会直接返回，
     * 不影响开发期"不锁箱也能跑"。
     * ⚠️ 2026-10-28：字段读取一律走 ncg_slot_live（解密后的副本），
     *    不再读 ncg_stub_slot（文件里的密文）。 */
    if (slot_ok) {
        uint32_t code_addr = ncg_rd32(slot_buf + NC_OFF_CODE_ADDR);
        uint32_t code_len  = ncg_rd32(slot_buf + NC_OFF_CODE_LEN);
        if (code_len > 0 && code_len < (64u << 20) && code_addr != 0) {
            /* 镜像基址 = slot 运行期地址 − slot 链接期地址（同 stub 的算法） */
            uintptr_t base = (uintptr_t) ncg_stub_slot
                             - (uintptr_t) ncg_rd32(slot_buf + 24);
            const uint8_t *code = (const uint8_t *)(base + code_addr);
            ncg_self_crc = ncg_crc32(code, code_len);
        }
    }

    (void)ncg_decoy_sink();      /* 诱饵消费：防 .data 碎片被 gc-sections 回收 */
    /* 先确保 head 本体是明文。
     * ⚠️ 2026-11-06：签名变了 —— so_path / base 由本函数传入（上面已算好）。
     *    原先 stub 自己 dladdr(&自身) 取这两个值，那是 non-call address use，
     *    会让 VMP 判定跳过它。现在取地址只发生在本函数（.text，不虚拟化）。 */
    {
        char _sp[1024];
        uintptr_t _base = 0;
        Dl_info _di;
        int _ok = 0;
        memset(&_di, 0, sizeof(_di));
        if (dladdr((const void *)&ncguard_unlock, &_di) != 0
            && _di.dli_fbase && _di.dli_fname) {
            strncpy(_sp, _di.dli_fname, sizeof(_sp) - 1);
            _sp[sizeof(_sp) - 1] = 0;
            _base = (uintptr_t)_di.dli_fbase;
            _ok = 1;
        }
        if (_ok) ncguard_stub_recover(_sp, _base);
    }
    /* 2026-11-12：把自身地址传进去，替掉 .ncxh 内部那两处
     * dladdr(&自身)。理由见 ncg_resolve_self 与 ncg_head_unlock 的注释：
     * 函数内取自身地址会被 Amice 判 "non-call address uses" 而跳过 VMP。
     * 本函数在 .text（不虚拟化），取地址在这里是安全的。 */
    int rc = ncg_head_unlock((const void *)&ncguard_unlock);  /* 再调本体解 .ncx */

#if NCG_REPORT_ENABLE
    /* ── 自检报告（2026-11-13）─────────────────────────────────────────
     *
     * 排障核心需求："不知道锁没锁上、位置对不对、VMP 有没有生效、几套"。
     * 这里在解锁【之后】采集一次段状态 —— 与解锁前的熵对比就能证明
     * "确实解密了"，不用反汇编、不用重构建。
     *
     * ⚠️ 必须在 .text（本函数）里做：ncg_head_unlock 在 .ncxh 密文段，
     *    那里不能做文件 I/O（也用不到还没解开的段信息）。
     * ⚠️ 失败静默：ncg_report_flush 内部吞掉所有 I/O 错误，绝不影响解锁。
     * ⚠️ 失败时也要打 —— 失败时的段状态恰恰最需要看。 */
    {
        char _rp[1024];
        uintptr_t _rbase = 0;
        Dl_info _rdi;
        memset(&_rdi, 0, sizeof(_rdi));
        if (dladdr((const void *)&ncguard_unlock, &_rdi) != 0
            && _rdi.dli_fname) {
            strncpy(_rp, _rdi.dli_fname, sizeof(_rp) - 1);
            _rp[sizeof(_rp) - 1] = 0;
            _rbase = (uintptr_t)_rdi.dli_fbase;
        } else {
            _rp[0] = 0;
        }
        if (_rp[0]) {
            /* ⚠️ 报告缓冲必须在【栈上】：全局数组会撑大 .bss，
             *    改变 .ncxhr 与 .bss 的页面归属 → ncg_page_has_writable_neighbor
             *    判定变化 → SIGILL（2026-11-13 实测踩过，rc=132）。 */
            char rbuf[NCG_REPORT_CAP];
            /* nseg 在 ncg_head_unlock 内部，这里重新数一遍：
             * 用于对照锁箱侧的 --section 段数（不一致则 MAC 必失败）。 */
            int rnseg = 0;
            {
                /* ⚠️ 2026-12-29 修（nox issue #4 P1-2）：只数真正参与
                 * 解密/验 MAC 的 .ncx/.ncxr。.nct/.ncv 不加密（见
                 * ncg_head_unlock 的 segs[] 构造），原来把它们算进来
                 * 会让报告写「4 段全部解密」而实际只有 2 段。 */
                static const char *names[] = {NC_SEC_CODE, NC_SEC_CONST};
                unsigned int ni;
                for (ni = 0; ni < sizeof(names) / sizeof(names[0]); ni++) {
                    ncg_shdr_t t;
                    if (ncg_find_section(_rp, names[ni], &t) == 0
                        && t.size > 0 && (t.flags & SHF_ALLOC)) rnseg++;
                }
            }
            ncg_report_build(rbuf, sizeof(rbuf), _rp, _rbase, rc, rnseg);
            (void)ncg_report_flush(rbuf, strlen(rbuf));
        }
    }
#endif

    if (rc == 0) {
        done = 1;
        /* 2026-12-29（nox issue #4 P0-2/P1-4）：字符串段 key 在 master
         * 清零前派生并缓存一次；否则 master 清掉后 ncguard_str 会把
         * .ncxs 密文当明文返回（fail-open），且每次调用都重读 APK。 */
        {
            uint8_t acc_m = 0;
            for (int i = 0; i < 32; i++) acc_m |= ncg_master[i];
            if (acc_m != 0) (void)ncguard_str_prepare(ncg_master);
        }
        /* 提交二（2026-10-30）：基线已由 ncg_head_unlock 采集完毕，
         * 此处启动周期校验线程（sigcheck-only 组合的唯一检测来源）。
         * 必须在 rc==0 之后：未解锁时 .ncx 是密文，CRC 比对没有意义。 */
        ncg_code_watchdog_start();
        /* ══ 用后即毁（针对破解复盘"最致命破绽"）══
         *
         * 攻击面：stub XOR 解出 .ncxh 明文后，攻击者在 SIGILL handler 里抢 dump。
         * 此前明文从解密起【直到进程死】一直驻留。
         *
         * 现在只抹 master（32B）：断掉"dump 全内存 → 离线重算 k_so"这条路。
         * dump 到的是全零 master，有调度器代码也推不出密钥。
         *
         * ⚠️ .ncxh 代码区【不抹】—— 两轮实测均 SIGSEGV：
         *   ① 在 ncg_head_unlock 尾部自抹：PC 在本段内执行时自毁 → 崩
         *   ② 挪到 .text 侧仍崩：抹除 + clear_cache 破坏 .ncxh 段内的
         *      链接器常量池/veneer（ARM64 ldr-literal 池就在函数尾同 section），
         *      I-cache 失效后取指落在已毁数据
         * 代价：代码区驻留 = "逻辑可读但无密钥可用"（复盘攻击者正卡在这）。
         *
         * ⚠️ 抹除必须在【本函数】（.text）里做，不能在 ncg_head_unlock
         *   （.ncxh 内）—— 那里 PC 还在本段，自毁会取到半新半旧的指令流。 */
        {
            /* ⚠️ 下面两行不是残留：ncg_head_live/_len 由明文 stub 写入
             * （见 ncg_stub_recover 尾部），此处消费一次以维持"交接区"语义——
             * 曾设计为抹 .ncxh 代码区用，抹除方案放弃后该值仍必须被引用，
             * 否则 --gc-sections 会回收这两个变量（实测产物字节变化）。 */
            volatile uint8_t *self = (volatile uint8_t *)ncg_head_live;
            uint32_t n = ncg_head_live_len;
            (void)self; (void)n;
            /* 真正的抹除：master（32B）。*/
            {
                volatile uint8_t *m = ncg_master;
                for (int i = 0; i < 32; i++) m[i] = 0;
            }
        }
    }
    /* ── 用后即毁：一级密钥槽副本 ─────────────────────────────────────
     *
     * slot_buf 里是【已解密】的 .ncks 内容：XOR 碎片（可重组 k_stub）、
     * wrapped 值、代码区间元数据。此前它从读入到函数返回一直留在栈上，
     * 一次栈 dump 就能重建二级锁箱密钥 —— 比静态逆整条链便宜得多。
     *
     * 位置：必须在所有使用点之后（最后一次读在自绑定 CRC 块），
     * 且在任何 return 之前。本函数只有一个出口，放在这里即可。 */
    ncg_wipe(slot_buf, sizeof(slot_buf));

    /* 死亡/结果通告（2026-11-24）：无论成败，logcat 必有一条锁箱结论。
     * 失败时这是唯一的可靠通道（文件日志撞 FUSE 竞态，见 ncg_death_notice）。 */
    ncg_death_notice(rc);
    return rc;
}

/* so 加载即跑：先解 head 本体，再由本体解业务段。
 * 优先级 50：早于任何可能的其它 constructor，确保业务段在 App 代码前就绪。 */
__attribute__((constructor(50)))
static void ncg_boot_init(void) {
    /* ⚠️ 来源采样必须【放在最前】：__builtin_return_address(0/1) 依赖于
     * 当前栈深度，一旦先进了别的函数（哪怕内联）拿到的就不是 linker 了。
     * 这里 ncg_boot_init 是 linker 直接调的（.init_array 里的函数指针），
     * 所以 RA0 = ncg_boot_init 的返回地址（在 linker 的 call_constructors 里），
     * RA1 = 上上层的返回地址。 */
    ncg_origin_cached = ncg_load_origin(&ncg_origin_delta);
    /* U20 的两次 ncg_trace 已挪到 ncg_head_unlock（与 U1_ENTER 同一时机）。
     * 这里写不出来：constructor(50) 是进程最早阶段，/storage 的 FUSE
     * 尚未就绪 → ncg_debug_log_path 返回失败 → 静默丢弃。实测两轮才定位
     * （v0.9.90 在这里写 U20，真机日志里 34 条 trace 都在，独缺 U20）。 */
    (void) ncguard_unlock();
}

/* maps 扫描子函数（2026-11-06 从 ncg_find_apk_path 拆出）。
 * 为什么拆：主函数有 17 个基本块、5 个 phi，VMP 实测报
 *     skip function "ncg_find_apk_path": values=22
 *     VM x-register budget exceeded
 * phi 会被 translator 固定到 VM 寄存器贯穿全函数，是压力主因。
 * 拆出扫描循环后主函数只剩线性调度，压力大降。
 *
 * ⚠️ noinline 不可省（-Oz 会内联回去，拆分失效）。 */
/* 从一行 maps 里提取可用的 base.apk 路径。返回长度，0 = 该行不可用。
 *
 * ==== 为什么不能"取第一个 '/'"（2026-11-24 真机 SIGBUS）====
 * 旧实现是 `strchr(line, '/')`，把第一个斜杠到 "base.apk" 之间整段当路径。
 * Android 12+ 的 dalvik 匿名映射行会撞上：
 *
 *   [anon:dalvik-classes.dex extracte...=/com.xixin.box-xxx==/base.apk]
 *                                       ↑ 第一个 '/' 在这里
 * 取出来是 `/com.xixin.box-xxx==/base.apk]` —— 缺前缀、带尾部 ']'，
 * open() 必失败 → ncg_apk_first_cert_der 返 -1 → ncg_derive_kso_bound
 * 返 -12 → 锁箱不解 → .ncx 保持密文 → 执行密文 → SIGBUS 0x89bcef3231。
 *
 * 该行只在**包内多个 dex 被 dalvik 映射**时才出现 —— 于是「去校验注入
 * classes2.dex」这个无关操作会让加固包必崩，且崩溃地址每次相同
 * （确定性路径错误，不是随机内存问题）。
 *
 * ==== 判据（全部满足才接受）====
 *   ① 路径以 '/' 开头            ② 以 "base.apk" 结尾且后面无 ']' / '!' / '/'
 *   ③ 不含 '[' ']' '='          ④ 能 open 打开（最终判据，在调用方做）
 */
__attribute__((noinline))
static size_t ncg_path_from_maps_line(const char *line, char *out, size_t cap,
                                      const char *self_pkg,
                                      const char *baseapk, size_t blen) {
    /* 只认行尾就是 base.apk 的（排除 `base.apk!/lib/...` 这种 APK 内
     * zip 路径 —— 那是加载 .so 用的，不是 APK 本体）。 */
    const char *p = strstr(line, baseapk);
    if (!p) return 0;
    const char *after = p + blen;
    if (*after == ']') return 0;               /* anon 行，明确拒绝 */
    if (*after != '\0' && *after != '\n' && *after != ' ') return 0;

    /* 路径起点：maps 行 path 是最后一个字段，往前扫到空白。
     * 起点必须是 '/'，否则这一行没有绝对路径（anon 行的 `[anon:` 就是这种）。 */
    const char *start = p;
    while (start > line && start[-1] != ' ' && start[-1] != '\t') start--;
    if (*start != '/') return 0;

    size_t l = (size_t)(after - start);
    if (l == 0 || l >= cap) return 0;

    /* 拒绝 anon 语法残留：路径里出现 '[' 或 ']' 一定不是真文件路径。
     * ⚠️ 不能拒绝 '='：Android 的安装目录名常含 '='（如 `~~xp==`），
     *    那是 base64 风格的随机目录，合法。判 anon 行靠上面"起点不是 /"
     *    与"尾部不是 ]"两条已经足够。 */
    for (const char *q = start; q < after; q++) {
        if (*q == '[' || *q == ']') return 0;
    }

    /* ⚠️⚠️ 2026-12-10 安全修复：候选必须是【自己的】APK。
     *
     * 真机事故（囧次元 1.0.17）：快手 SDK 在自己进程里映射了
     *   /data/app/~~J6zj7BAonmnSkp7ThXTrBA==/com.youdao.dict-.../base.apk
     * 而本函数只找「第一个含 base.apk 的行」，于是把它当成了自己的 APK
     *   → 读到有道词典的证书 → 派生出的 k_so 错 → MAC 校验失败 → -11
     *   → .ncx 不解 → constructor 执行密文 → SIGILL。
     *
     * 这不只是兼容问题，是【安全漏洞】：攻击者在自己进程里 mmap 任意一个
     * 用相同证书签名的 APK，就能让锁箱读到「正确」的证书而放行。
     *
     * Android 的安装目录命名规则是固定的：
     *     /data/app/~~<base64>/<包名>-<base64>/base.apk
     * 所以判据是「路径里必须出现 '/<自己包名>-'」。self_pkg 为空时
     * 不做校验（保持旧行为，仅用于宿主测试）。
     *
     * 注意不能简单用 strstr(path, pkg)：包名可能互为前缀
     * （com.a 与 com.a.b），加 '/' 前缀与 '-' 后缀才能精确切分。 */
    if (self_pkg && self_pkg[0]) {
        size_t pl = strlen(self_pkg);
        int ok = 0;
        const char *q = start;
        while ((q = strstr(q, self_pkg)) != NULL) {
            /* 左边必须是 '/'，右边必须是 '-' */
            if (q > start && q[-1] == '/' && q[pl] == '-') { ok = 1; break; }
            q++;
        }
        if (!ok) return 0;
    }

    memcpy(out, start, l);
    out[l] = '\0';
    return l;
}

__attribute__((noinline))
/* 从 so 路径反推包名（2026-12-10）。
 *
 *     /data/app/~~<base64>/<包名>-<base64>/lib/arm64/libnc.so
 *                           ↑ 这一段
 *
 * 为什么需要：ncg_self_pkg 读 /proc/self/cmdline，在 constructor(50) 极早期
 * 可能拿不到（且它是「去校验」类工具 hook 的目标）。而 so 路径是 dladdr
 * 给的，一定存在，且里面就含包名 —— 更可靠的第二来源。
 *
 * 返回 0 = 成功；-1 = 路径形态不认识。
 */
__attribute__((noinline))
static int ncg_pkg_from_so_path(const char *so_path, char *out, size_t cap) {
    if (!so_path || !out || cap < 2) return -1;
    /* 找 ".../<段>/lib/<abi>/xxx.so" 里的 "/lib/" */
    char _lb[16];
    const char *_lbs = ncg_path_s(NCG_PATH_LIBSLASH, _lb, sizeof(_lb));
    if (!_lbs) return -1;
    const char *lib = strstr(so_path, _lbs);
    if (!lib || lib == so_path) return -1;
    /* 往回找这一段之前的 '/' */
    const char *end = lib;                      /* 指向 '/lib/' 的 '/' */
    const char *begin = end;
    while (begin > so_path && begin[-1] != '/') begin--;
    if (begin == end) return -1;
    /* begin..end 就是 "<包名>-<base64>"，取到【第一个】'-' 之前。
     *
     * ⚠️ 必须是第一个，不能是最后一个：base64 段自身可能含 '-'。
     * 实测反例（囧次元 1.0.17）：
     *     com.dskiow.cjsq.p1-8cyny5iPBtbLpSxJ-D4E3A==
     *                       ↑ 第一个 '-'            ↑ 最后一个 '-'（切这里就错）
     * Android 包名只允许 [A-Za-z0-9_.]，**不含 '-'**，所以第一个 '-' 一定是
     * 包名与 base64 的分界。这个 bug 是 test-maps-pkg-filter.py 第 11 组抓到的。 */
    const char *dash = NULL;
    for (const char *t = begin; t < end; t++) {
        if (*t == '-') { dash = t; break; }
    }
    if (!dash || dash == begin) return -1;
    size_t l = (size_t)(dash - begin);
    if (l == 0 || l >= cap) return -1;
    memcpy(out, begin, l);
    out[l] = '\0';
    return 0;
}

__attribute__((noinline))
/* ── 实测探针：本进程里 libnc.so 到底被映射了几份（2026-12-10）────────
 *
 * 为什么要写这个：先前凭「logcat 里 nc0 出现 2 次」推断「有 2 份实例」，
 * 那是【猜测】。可能有的实例没打日志（例如 rc 提前返回），也可能实际
 * 有 5~10 份。没有实测就据此设计优化方案，等于在错误前提上盖房子。
 *
 * 统计口径：
 *   · maps 含 "libnc.so" 的行数 —— 注意一份 so 通常有 2~4 个映射段
 *     （r--p 只读段 / r-xp 代码段 / rw-p 数据段），所以这个数字【不是】
 *     实例数，只用于判断「有没有多份」以及粗估
 *   · 不同的 inode 数 —— 这个才是关键：同一文件被 dlopen 两次（同 inode）
 *     还是不同文件副本（不同 inode）
 *   · 再加上 inode → 出现次数，能算出每个 inode 对应几组映射
 *
 * ⚠️ 只在 maps 可读时工作；读不到就只打 0，不阻断解锁。 */
void ncg_probe_instances_fwd(const void *self_base) {
    char _mb[24];
    const char *mp = ncg_path_s(NCG_PATH_MAPS, _mb, sizeof(_mb));
    if (!mp) return;

    int fd = open(mp, O_RDONLY);
    if (fd < 0) return;
    char _ln[16];
    const char *_lns = ncg_path_s(NCG_PATH_LIBNC, _ln, sizeof(_ln));
    if (!_lns) { close(fd); return; }

    /* ⚠️ 2026-12-16 修：原来这里是 `static char buf[512]`（文件作用域
     * → 进 .bss）。三个这样的 buf = +1.5KB 的 .bss → **踩 K-10 / K-01**：
     * .bss 变大 → .ncxhr/.ncxr 与 .bss 的页面归属变 →
     * ncg_page_has_writable_neighbor 判定变 → SIGILL，而崩溃点完全不
     * 指向"多了一个数组"。K-10 的修法就是【放栈上】。
     * 512B 很小（本函数已有 char line[1024] 在栈上），改栈上零风险。 */
    char buf[512];
    char line[1024];
    size_t ll = 0;
    ssize_t n;
    int lines = 0;
    /* 最多记 8 个不同 inode（实际不会有这么多，防越界） */
    unsigned long ino[8];
    int nino = 0;
    /* 最多记 32 个映射区间 */
    unsigned long rstart[32], rend[32];
    int nrange = 0;

    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            char c = buf[i];
            if (c != '\n' && ll + 1 < sizeof(line)) { line[ll++] = c; continue; }
            line[ll] = 0;
            ll = 0;

            if (!strstr(line, _lns)) continue;
            lines++;

            /* 记录映射区间的起止地址（用于数实例） */
            {
                unsigned long a0 = 0, a1 = 0;
                const char *q = line;
                int hi = 0;
                while (*q && hi < 16) {
                    char c = *q;
                    int v;
                    if (c >= '0' && c <= '9') v = c - '0';
                    else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
                    else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
                    else break;
                    a0 = a0 * 16 + (unsigned long)v;
                    hi++; q++;
                }
                if (*q == '-') {
                    q++;
                    hi = 0;
                    while (*q && hi < 16) {
                        char c = *q;
                        int v;
                        if (c >= '0' && c <= '9') v = c - '0';
                        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
                        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
                        else break;
                        a1 = a1 * 16 + (unsigned long)v;
                        hi++; q++;
                    }
                }
                if (a1 && nrange < 32) { rstart[nrange] = a0; rend[nrange] = a1; nrange++; }
            }

            /* maps 行格式：addr perms offset dev inode path
             *   "7c00-7c01 r-xp 00001000 fd:05 1234 /data/.../libnc.so"
             * 倒数第二个字段是 inode。取法：找到路径起点，再往前回溯两段。 */
            {
                const char *pth = strstr(line, "/");
                unsigned long cur = 0;
                int got = 0;
                if (pth && pth > line) {
                    /* 从路径前一个空格往前，跳过路径本身之前那格（inode）之前
                     * 没有更简单的办法——直接扫描整行取最后一个 "dev:xx NNNN" */
                    const char *t = line;
                    unsigned long last_num = 0;
                    while (t < pth) {
                        if (*t >= '0' && *t <= '9') {
                            unsigned long v = 0;
                            while (t < pth && *t >= '0' && *t <= '9') {
                                v = v * 10 + (unsigned long)(*t - '0');
                                t++;
                            }
                            last_num = v;
                            got = 1;
                            continue;
                        }
                        t++;
                    }
                    cur = last_num;
                }
                if (!got) continue;
                /* 记录不同 inode */
                {
                    int seen = 0;
                    for (int k = 0; k < nino; k++) if (ino[k] == cur) { seen = 1; break; }
                    if (!seen && nino < 8) ino[nino++] = cur;
                }
            }
        }
    }
    close(fd);

    ncg_trace_i(NCG_TR_U17_MAPS_LINES, (long long)lines);
    ncg_trace_i(NCG_TR_U18_DISTINCT_INODES, (long long)nino);
    ncg_trace_i(NCG_TR_U19_SELF_BASE,
                (long long)(((uintptr_t)self_base) & 0xFFFFFFFFUL));

    /* ⚠️ 2026-12-16 修（CNB issue #1 第 3 条）：这两条原来走
     * `__android_log_print` 的**明文格式串**：
     *      "PROBE lines=%d inodes=%d self=%08lx"
     *      "PROBE range[%d]=%08lx-%08lx"
     * → `strings libnc.so | grep PROBE` 一条命令即可看出
     *   「在数映射份数 + 阈值 0x1000」= 把我们自己的探测意图送出去。
     *   按 AGENTS §0.5 的判据（写下字符串就问 strings 能不能搜到）不合格。
     *
     * 改走密文表（与 U1~U20 同一机制）：
     *   NCG_TR_PROBE_SUM   = 一条汇总行（payload 里放 lines/inodes/self）
     *   NCG_TR_PROBE_RANGE = 每个映射区间一条（payload 里放 k/起/止）
     * 走 ncg_trace_s / ncg_trace_i → 写 ncguard_log.md（FUSE 就绪后）
     * + logcat（不依赖 FUSE）。
     *
     * ⚠️ 为什么还保留 logcat 这一路：首次实测（2026-12-11）发现日志文件里
     *    没出现这三行，原因是 ncg_debug_log_path 在构造早期可能失败；
     *    而 logcat 走 /dev/log socket，构造早期必然可用。
     *    诊断数据必须拿到，不能靠猜 —— 密文化下这条路仍然通
     *    （rp_trace_by_id → rp_trace_line → 里面就有 logcat 分支）。 */
    {
        char pb[96];
        char fmt[64];
        /* ⚠️ 2026-12-16：格式串也走密文表（原来 "lines=%d ..." 是明文 ——
         *    CNB issue 复核 #2：字段名 lines/inodes/self 已经把「在数映射
         *    行数和 inode」说清了，泄露量不比 PROBE 前缀少）。 */
        ncg_trace_text(NCG_TR_PROBE_SUM_FMT, fmt, sizeof(fmt));
        snprintf(pb, sizeof(pb), fmt,
                 lines, nino,
                 (unsigned long)(((uintptr_t)self_base) & 0xFFFFFFFFUL));
        ncg_trace_s(NCG_TR_PROBE_SUM, pb);
        /* 逐行打印映射区间：靠【起始地址成组】数出真实实例数。
         * 同一实例的各段起始地址落在连续的一小段范围内（base ~ base+0x130000），
         * 不同实例的 base 相差很远（实测 0x76aaf000 vs 0xf4c1c000）。
         * 只打行数看不出是几份 —— 5→13 是「多 8 行」，8 不能被 5 整除，
         * 说明不止 1 份额外实例。必须打印地址才能数清。 */
        for (int k = 0; k < nrange && k < 32; k++) {
            char rb[64];
            char rfmt[64];
            ncg_trace_text(NCG_TR_PROBE_RANGE_FMT, rfmt, sizeof(rfmt));
            snprintf(rb, sizeof(rb), rfmt, k, rstart[k], rend[k]);
            ncg_trace_s(NCG_TR_PROBE_RANGE, rb);
        }
    }
}

int ncg_scan_maps_for_base_apk(const char *maps_path,
                                      char *out, size_t cap) {
    int fd = open(maps_path, O_RDONLY);
    if (fd < 0) return -1;

    /* 自己的包名：用于剔除「别人的 base.apk」（2026-12-10 安全修复）。
     *
     * 两个来源，按可靠性排序：
     *   ① ncg_self_pkg（/proc/self/cmdline）—— 语义最直接，但 constructor
     *      极早期可能拿不到，且 open/read 是 hook 目标；
     *   ② 从自身 so 路径反推 —— dladdr 给的路径一定在，不依赖任何 I/O 之外的
     *      东西，且路径里就含包名。
     * 两个都失败 → self_pkg 置空 → 退回旧行为（不过滤）。这是刻意取舍：
     * 宁可弱一点也不让正常包全部 fail-closed（宿主测试也没有 cmdline）。
     *
     * ⚠️ 真机上 ② 几乎总能成功，所以「读到别人 APK」这条路已被堵住。 */
    char self_pkg[128];
    self_pkg[0] = 0;
    {
        int _pr = ncg_self_pkg(self_pkg, sizeof(self_pkg));
        if (_pr != 0 || self_pkg[0] == 0) {
            self_pkg[0] = 0;
            /* ① 失败 → ② 从 so 路径反推 */
            Dl_info _di;
            memset(&_di, 0, sizeof(_di));
            if (dladdr((const void *)&ncg_scan_maps_for_base_apk, &_di) != 0
                && _di.dli_fname) {
                if (ncg_pkg_from_so_path(_di.dli_fname, self_pkg,
                                         sizeof(self_pkg)) != 0)
                    self_pkg[0] = 0;
            }
        }
        /* 诊断：让真机日志能直接看出包名过滤有没有生效 */
        ncg_trace_s(NCG_TR_U1_ROOTCAND_OK, self_pkg[0] ? self_pkg : "(none)");
    }

    char _ba[16];
    const char *_bas = ncg_path_s(NCG_PATH_BASEAPK, _ba, sizeof(_ba));
    if (!_bas) { close(fd); return -1; }
    const size_t _bl = strlen(_bas);

    /* maps 可能上百 KB，按块读，逐行拼装。
     * buf 只是【读块】，line 才累积一行 —— 换行符跨块时 ll 继续累积，
     * 所以 buf 小于 line 不影响正确性。 */
    /* ⚠️ 2026-12-16 修：原来这里是 `static char buf[512]`（文件作用域
     * → 进 .bss）。三个这样的 buf = +1.5KB 的 .bss → **踩 K-10 / K-01**：
     * .bss 变大 → .ncxhr/.ncxr 与 .bss 的页面归属变 →
     * ncg_page_has_writable_neighbor 判定变 → SIGILL，而崩溃点完全不
     * 指向"多了一个数组"。K-10 的修法就是【放栈上】。
     * 512B 很小（本函数已有 char line[1024] 在栈上），改栈上零风险。 */
    char buf[512];
    char line[1024];
    size_t ll = 0;
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            char c = buf[i];
            if (c == '\n' || ll + 1 >= sizeof(line)) {
                line[ll] = 0;
                ll = 0;
                if (ncg_path_from_maps_line(line, out, cap, self_pkg,
                                            _bas, _bl) > 0) {
                    /* 最终判据：能读才算数（防"格式合法但文件不存在"）。
                     *
                     * ⚠️⚠️ 2026-11-25 真机事故（Nivii）：这里原本是
                     *   `int t = open(out, O_RDONLY); if (t >= 0) ...`
                     *   而 open 正是「去签名校验」工具（本项目的 libusign.so）
                     *   会 inline hook 的 17 个函数之一 —— 它把这个 open
                     *   重定向到诱饵包 code_cache/sigfix-origin.apk。
                     *   而锁箱跑在 constructor(50)（进程最早），此时 SigFix
                     *   还没释放 origin.apk → 重定向目标不存在 → open 失败
                     *   → maps 路判失败 → 回退路也失败 → -12 → 密文 SIGILL。
                     *
                     *   诊断日志铁证（v0.9.57）：
                     *     U1-A OK maps 命中 =/data/app/.../base.apk
                     *     U1-RC rc = -12        ← 路径正确但 open 失败
                     *
                     * 修法：改用 ncg_apk_readable()（内联 faccessat，不经
                     * libc）。与 ncg_find_apk_path 的回退路同一纪律：
                     * **任何读自身 APK 的路径都必须内联 svc**。
                     * （AGENTS.md 早写明这条；本次是漏改的第二处。） */
                    if (ncg_apk_readable(out) == 0) {
                        close(fd);
                        return 0;
                    }
                    /*LSG 诊断：命中但不可读的 rc（v0.9.58）*/
                    ncg_trace_i(NCG_TR_U1_MAPS_NG_RC,
                                (long long)ncg_apk_readable(out));
                }
            } else {
                line[ll++] = c;
            }
        }
    }
    close(fd);
    return -1;
}

/* ── 证书读取诊断的桥接（2026-11-25）────────────────────────────────
 *
 * 为什么放在【文件末尾】而不是开头：需要 nc_guard_internal.h 的
 * NCG_TR_CERT_* 枚举与 ncg_trace/ncg_trace_i 声明，而那个头在本文件
 * 中段才 include（开头放会编译失败：undeclared identifier）。
 *
 * 为什么用弱符号桥接：nc_guard_key.c 被 test.sh 的 V11a/V13c 跨语言
 * 对拍驱动【单独链接】，它不能引 internal.h（否则拖进 ncg_trace 的
 * 实现 → 链接失败）。所以那边声明 `__attribute__((weak))` 的回调，
 * 本文件（生产构建）提供实现；对拍驱动不提供 → NULL → 判空跳过。
 *
 * id 映射：key.c 用自己的 0x70xx 局部编号，这里翻译成真正的 NCG_TR_*。
 * 两边一一对应，改一处必须改另一处（注释里已互相指向）。 */
enum {
    NCG_KT_ID_CERT_OPEN_NG   = 0x7001,
    NCG_KT_ID_CERT_FD        = 0x7002,
    NCG_KT_ID_CERT_FSIZE     = 0x7003,
    NCG_KT_ID_CERT_NO_EOCD   = 0x7004,
    NCG_KT_ID_CERT_CDOFF     = 0x7005,
    NCG_KT_ID_CERT_NO_FOOTER = 0x7006,
    NCG_KT_ID_CERT_NO_MAGIC  = 0x7007,
    NCG_KT_ID_CERT_BLKSZ     = 0x7008
};
void ncg_key_trace_i(int id, long long v) {
    switch (id) {
        case NCG_KT_ID_CERT_OPEN_NG: ncg_trace_i(NCG_TR_CERT_OPEN_NG, v); break;
        case NCG_KT_ID_CERT_FD:      ncg_trace_i(NCG_TR_CERT_FD, v); break;
        case NCG_KT_ID_CERT_FSIZE:   ncg_trace_i(NCG_TR_CERT_FSIZE, v); break;
        case NCG_KT_ID_CERT_CDOFF:   ncg_trace_i(NCG_TR_CERT_CDOFF, v); break;
        case NCG_KT_ID_CERT_BLKSZ:   ncg_trace_i(NCG_TR_CERT_BLKSZ, v); break;
        default: break;
    }
}
void ncg_key_trace(int id) {
    switch (id) {
        case NCG_KT_ID_CERT_NO_EOCD:   ncg_trace(NCG_TR_CERT_NO_EOCD); break;
        case NCG_KT_ID_CERT_NO_FOOTER: ncg_trace(NCG_TR_CERT_NO_FOOTER); break;
        case NCG_KT_ID_CERT_NO_MAGIC:  ncg_trace(NCG_TR_CERT_NO_MAGIC); break;
        default: break;
    }
}
