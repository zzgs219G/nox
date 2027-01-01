/* nc_guard_crypto.c — boot_key 派生（2026-11-06 从 nc_guard_boot.c 拆出）
 *
 * ── 为什么单独一个文件 ──────────────────────────────────────────────
 * 要给 ncg_boot_key 上【指令级 VMP】，而 VMP 与 annotate 属性互斥。
 *
 *   annotate 会把函数地址写进 @llvm.global.annotations 表，Amice 的
 *   vm_virtualize 因此判定该函数 "has non-call address uses" 并安全跳过。
 *   实测日志原文（CI 42075245237）：
 *     skip function "ncg_xor_key": function has non-call address uses
 *
 *   Amice 只提供两种启用方式：
 *     ① annotate("+vm_virtualize")  → 逐函数，但有上面的地址引用冲突
 *     ② AMICE_VM_VIRTUALIZE=true    → 整个编译单元
 *   没有"按函数名指定"的第三方途径。
 *
 *   所以把需要 VMP 的函数拆到独立文件，对该文件用文件级全局开关：
 *   既不经过 annotate（无地址引用冲突），又不会波及 nc_guard_boot.c 里
 *   那一百多个无关函数。
 *
 * ── 为什么只搬 ncg_boot_key，不连带搬它的依赖 ──────────────────────
 *   ncg_boot_key 依赖两个辅助函数（都在 nc_guard_boot.c 的 .text 里）：
 *     ncg_stub_find_text   内嵌 open/pread/close/strcmp —— 重型 I/O
 *     ncg_boot_crc32       纯计算
 *   若一并搬进本文件并开 VMP，它们也会被虚拟化：体积暴涨、强度零收益
 *   （通用的 ELF 读取逻辑没有"配方"价值）。所以它们留在原地，
 *   只去掉 static 由 nc_guard_internal.h 提供声明。
 *
 * ── 搬走为什么安全（实测过，不是推断）──────────────────────────────
 *   ncg_boot_key 不碰 ncg_stub_slot，不靠 PC 相对寻址反推镜像基址 ——
 *   基址由调用方以 base 参数传入。跨编译单元调用只影响寻址方式，
 *   不影响它拿到的值。
 *
 *   （对照：ncg_slot_read 靠 &ncg_stub_slot 反推基址，改外部符号会让它
 *    从 PC 相对变成 GOT 间接寻址。那条风险在 docs/so防护架构.md §3.2，
 *    已实测验证反推结果仍正确，留给 P2。）
 *
 * ── ⚠️ 必须留在 .text（明文段）────────────────────────────────────
 *   本函数在 .ncxh 尚未解密时就要运行（stub 阶段要它算 boot_key 才能
 *   解 .ncks）。所以本文件【不加 section 属性】—— 加了就是"用密文解密文"，
 *   本仓库已踩过两次（head 段锁箱、master 解密的 RC4）。
 *
 *   代价：本函数体在静态视角下可读。这就是必须上 VMP 的原因 ——
 *   攻击者读懂它就等于拿到 boot_key 的配方。
 *
 * ── 与构建期的契约 ────────────────────────────────────────────────
 *   本函数与 so-section-lock.py 的 _derive_boot_key() 必须逐字节同规则：
 *     ikm  = CRC32(区间)(4B 大端) || 区间首 16B || 区间末 16B
 *     salt = NC_BOOT_SALT_INIT
 *     info = NC_BOOT_INFO ("nc-boot-v1")
 *   区间 = .text 起始连续 min(NC_BOOT_SPAN, .text 实际长度) 字节。
 *   改任一侧必须同步另一侧，否则产物在真机上解不开槽（症状是 SIGILL，
 *   不指向派生逻辑）。
 */
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>               /* open/read：ncg_self_pkg / ncg_find_apk_path 用 */
#include <sys/mman.h>            /* mprotect：ncguard_stub_recover 用 */
#include <dlfcn.h>               /* Dl_info：本文件已不直接用，保留以免
                                  * 调用方头文件顺序变化时踩空 */

#include "nc_guard_layout.h"
#include "nc_guard_internal.h"
#include "nc_guard_paths.h"     /* ncg_path_s / NCG_PATH_CMDLINE：路径密文表 */
#include "nc_guard_key.h"        /* khkdf_sha256 / khmac_sha256 */

/* CTR 域分隔（2026-11-06 随 ncguard_stub_recover 上移到本文件）。
 * head 与 master 共用同一把 k_stub_eff，若都从 counter=0 起算即构成
 * two-time pad（密文 XOR 可还原明文 XOR）。dom 区分两段。
 * ⚠️ 与 so-section-lock.py 的 CTR_DOM_HEAD / CTR_DOM_HEADRO 必须逐一相等。 */
#define NC_CTR_DOM_HEAD    0x01
#define NC_CTR_DOM_HEADRO  0x02

/* 计算 boot_key（16 字节）。调用方用完必须 ncg_wipe。
 * 参数：so_path（由调用方用 dladdr 取得）、base（镜像基址）。
 * 返回 0 成功；-1 表示 .text 定位失败或区间配置错误（fail-closed）。
 *
 * ⚠️ 不加 NC_OBF（annotate）：本文件的 VMP 由 make-zip-lib.sh 用
 *    AMICE_VM_VIRTUALIZE=true 文件级开关控制，两者互斥（见文件头）。 */
int ncg_boot_key(const char *so_path, uintptr_t base, uint8_t out[16]) {
    ncg_shdr_t text;
    if (ncg_stub_find_text(so_path, &text) != 0) return -1;

    /* 区间长度自适应：取 min(上限, .text 实际长度)。
     * ⚠️ 2026-10-28 CI 踩坑：原先把 BACK+FWD 写成常量相加，
     *    armeabi-v7a 的 .text 只有 12000 字节 < 16384 → 锁箱 fail-fast。
     *    改成自适应后两个 ABI 都能工作，且与 Python 侧 take min 同规则。 */
    size_t span = (size_t)NC_BOOT_SPAN;
    if (span > (size_t)text.size) span = (size_t)text.size;
    if (span < (size_t)NC_BOOT_SPAN_MIN) return -1;   /* 区间过小，强度不足 */

    const uint8_t *lo = (const uint8_t *)base + text.addr;
    uint32_t crc = ncg_boot_crc32(lo, span);

    /* ikm = CRC(4B 大端) || 区间首 16B || 区间末 16B
     * 补首尾原始字节：4 字节 CRC 碰撞空间只有 2^32，补入原始字节
     * 可让敏感度接近全区间。 */
    uint8_t ikm[36];
    ikm[0] = (uint8_t)(crc >> 24); ikm[1] = (uint8_t)(crc >> 16);
    ikm[2] = (uint8_t)(crc >> 8);  ikm[3] = (uint8_t)crc;
    memcpy(ikm + 4, lo, 16);
    memcpy(ikm + 20, lo + span - 16, 16);

    static const uint8_t salt[16] = NC_BOOT_SALT_INIT;
    /* ⚠️ 2026-11-06 P0：info 不再直接用 NC_BOOT_INFO 字面量。
     * 那个宏一旦被本文件引用，字符串就会以明文进 .rodata ——
     * 实测 v0.9.5 产物里 "nc-boot-v1" 在 0xcd96，r2 一条 axt 就
     * 定位到 VM wrapper 旁边，等于告诉攻击者"这里是 boot_key 派生"。
     * 现在从密文表还原到栈缓冲，二进制里不留常量。
     * 派生结果逐字节不变（已用同一 ikm/salt 对拍验证）。 */
    {
        uint8_t info[16];
        size_t ilen = ncg_label_boot(info, sizeof(info));
        if (ilen == 0) {                    /* 配置错误 → fail-closed */
            ncg_wipe(ikm, sizeof(ikm));
            return -1;
        }
        khkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt),
                     info, ilen, out, 16);
        ncg_wipe(info, sizeof(info));       /* 派生输入用完即擦 */
    }
    ncg_wipe(ikm, sizeof(ikm));
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════
 * 第二部分：二级锁箱的开箱本体（2026-11-06 从 boot.c 拆出）
 * ═══════════════════════════════════════════════════════════════════ */

/* 从已解密的槽恢复 k_stub（16 字节）。
 * 2026-11-06 从 ncguard_stub_recover 拆出（第四次拆分）。
 *
 * 两段循环：
 *   ① k[i] = slot[8+i] ^ XOR_KEY[i&7]        —— wrapped k_stub 拆封
 *   ② k[i] ^= fold(crc32(.text))             —— 代码自绑定（阶段3）
 *
 * ⚠️ 为什么必须混入 CRC 而不是"算 CRC 后比较、不等就 return"：
 *    比较式只需 patch 掉那条分支即可绕过（单点）；
 *    混入式则 CRC 错→密钥错→head 解出乱码→后续校验全失效，没有单点可 patch。
 *    这就是"链式依赖"对"独立 patch"的本质差别。
 *
 * ⚠️ noinline 不可省（-Oz 会内联回去，拆分失效 → 基本块数不降）。
 */
__attribute__((noinline))
static void ncguard_derive_kstub(const volatile unsigned char *slot,
                                 uint8_t k[16]) {
    uint8_t xk[8];
    ncg_xor_key(slot, xk);

    /* ① 拆封 wrapped k_stub */
    for (int i = 0; i < 16; i++)
        k[i] = (uint8_t)(slot[8 + i] ^ xk[i & 7]);
    ncg_wipe(xk, sizeof(xk));

    /* ② 把 4 字节 CRC 折叠进 16 字节密钥（每 4 字节异或一次同一 CRC，
     *    保证 16 字节全部参与，且不引入额外依赖）。 */
    {
        uint32_t crc = ncg_self_crc;
        for (int i = 0; i < 16; i++)
            k[i] ^= (uint8_t)((crc >> ((i & 3) * 8)) & 0xFF);
    }
}

/* 前向声明：ncguard_head_decrypt 调用它，但它的定义在文件靠后。 */
static void ncguard_headro_unlock(const uint8_t k[16],
                                  const volatile unsigned char *slot,
                                  uintptr_t img_base);

/* 改权限 → 解密 .ncxh → 交接明文区间 → 解 master（2026-11-06 第三次拆分）。
 * 与 ncguard_stub_recover / ncguard_head_mac_ok 同因：降寄存器压力。
 *
 * ⚠️ 时序与拆分前逐字对应，不可改：
 *    1. mprotect 成 RWX（失败 → return，段保持密文 → 调用即 SIGILL）
 *    2. ncg_ctr_xor 解 head（dom=0x01）
 *    3. clear_cache + 交接明文区间给 ncg_head_live
 *    4. 解 master 段（dom=0x02）
 *
 * ⚠️ mprotect 失败必须【立即 return】，不能继续解密 —— 那是 fail-closed
 *    与 fail-open 的分界（历史上这里曾漏查返回值，导致往只读页写 → SIGSEGV，
 *    且症状与"段被篡改"的 SIGILL 混淆，排查方向完全错）。
 * ⚠️ noinline 不可省（-Oz 会内联回去，拆分失效）。
 */
__attribute__((noinline))
static void ncguard_head_decrypt(const uint8_t k[16],
                                 const volatile unsigned char *slot,
                                 uintptr_t img_base,
                                 uint8_t *start, uint32_t head_size) {
    uintptr_t ps = getpagesize();
    uintptr_t s = (uintptr_t) start & ~(ps - 1);
    uintptr_t e = ((uintptr_t) start + head_size - 1 & ~(ps - 1)) + ps;
    if (mprotect((void *) s, e - s, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        return;   /* 权限没改成功 → 不解密，段保持密文 → 调用即 SIGILL */
    }

    /* dom=0x01 与 master 段（0x02）分域，避免 two-time pad。 */
    ncg_ctr_xor(k, NC_CTR_DOM_HEAD, start, head_size);

    __builtin___clear_cache((char *) start, (char *)(start + head_size));

    /* 用后即毁的交接：把明文区间交给 .text 全局（head 自毁时读）。
     * volatile 写：该值跨"函数返回"被另一个 TU 段的代码读取，且时机在
     * 攻击者可见的窗口内，编译器不得缓存/重排。 */
    ncg_head_live = start;
    ncg_head_live_len = head_size;

    /* 解 master 段。失败不阻断 —— master 保持全零时 ncg_head_unlock
     * 会判定"未锁"返回 0（fail-safe：未锁状态下 .ncx 本就是明文）。 */
    ncguard_headro_unlock(k, slot, img_base);

    /* 2027-01-01：head 解密完成后把 .xv3n 所在页恢复成只读+可执行（RX）。
     * 之前只 mprotect 成 RWX 解密，之后没恢复 → 进程 maps 永久留一页 rwxp
     * （#16 探针会判可疑 W+X 映射）。该页只覆盖可执行段（.xv3n / .ncr），
     * 解密后只执行不再改写；master 清零在 .text 侧，不依赖写这页。
     * mprotect 失败不回滚已完成的解密（回滚反而破坏解锁），仅保持现状。 */
    (void) mprotect((void *) s, e - s, PROT_READ | PROT_EXEC);
}

/* 校验 .ncxh 密文的 HMAC（P0-b）。
 * 2026-11-06 从 ncguard_stub_recover 拆出 —— 与 ncguard_headro_unlock 同因：
 * 降低单函数寄存器压力，好让 VMP 能接受（原因见 ncguard_headro_unlock 注释）。
 *
 * ⚠️ 对【密文】算，不对明文算：密文在解密前就可读，所以可以"先验后解"；
 *    若对明文算就必须先解密再验，篡改的明文已经落盘生效，晚一步。
 *
 * ⚠️ k_mac_head 的恢复与 k_stub 同源（都是 wrapped ^ XOR_KEY）。
 *    调 khmac_sha256 不破坏"stub 无智力"约束 —— 它只是复用 .text 里
 *    现成的密码学原语，本函数仍没有 ELF 解析、RC4 S 盒、密钥派生。
 *
 * 返回 1 = 通过；0 = 不通过（或参数异常）。
 * 内部用完即擦 k_mac / got_mac，不给调用方留密钥材料。
 *
 * ⚠️ noinline 不可省：实测 -Oz 会内联回去，拆分即失效。
 */
__attribute__((noinline))
static int ncguard_head_mac_ok(const volatile unsigned char *slot,
                               const uint8_t *cipher, uint32_t cipher_len) {
    if (!slot || !cipher || cipher_len == 0) return 0;

    uint8_t k_mac[16], got_mac[32];
    {
        uint8_t xk[8];
        ncg_xor_key(slot, xk);
        for (int i = 0; i < 16; i++)
            k_mac[i] = (uint8_t)(slot[NC_OFF_K_MAC_HEAD + i] ^ xk[i & 7]);
        ncg_wipe(xk, sizeof(xk));
    }
    khmac_sha256(k_mac, 16, cipher, cipher_len, got_mac);

    const volatile unsigned char *want = slot + NC_OFF_EXPMAC_HEAD;
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++)
        diff |= (uint8_t)(got_mac[i] ^ want[i]);

    ncg_wipe(k_mac, sizeof(k_mac));
    ncg_wipe(got_mac, sizeof(got_mac));
    return diff == 0;
}

/* 解开 master 数据段（.ncxhr，32 字节）。
 * 2026-11-06 从 ncguard_stub_recover 拆出 —— 目的是降低单函数寄存器压力，
 * 好让 VMP 能接受它（原因见调用处的注释）。
 *
 * ⚠️ 必须与 ncguard_stub_recover 同在 .text（明文）：
 *    调用点仍在 .ncxh 尚未解密的时刻之前/之后紧邻，不能进加密段。
 * ⚠️ 调用纪律：只能用 .text 里的函数（ncg_ctr_xor 满足）。
 *    绝不能调 ncg_rc4 —— 它在 .ncxh 段里，此刻还是密文。
 *
 * 参数：
 *   k         已恢复的 k_stub（16 字节，调用方在用完后负责 wipe）
 *   slot      已解密的 .ncks 槽副本（只读，不解密它自己）
 *   img_base  镜像基址（调用方已算出）
 *
 * 失败处理（与拆分前一致）：段缺失 / 大小异常 / mprotect 失败 → 什么都不做，
 * master 保持全零 → ncg_head_unlock 检测到全零即判定"未锁"返回 0。
 * 这是 fail-safe 而非 fail-open：未锁状态下 .ncx 本就是明文。
 *
 * ⚠️⚠️ noinline 不可省：实测 -Oz 会把它整个内联回 ncguard_stub_recover，
 *    那样寄存器压力一点没降、拆分等于没做（拆完第一版就是这样，IR 里
 *    根本找不到这个函数的 define）。加 noinline 后才是两个独立的函数，
 *    各自过 VM 寄存器预算。
 */
__attribute__((noinline))
static void ncguard_headro_unlock(const uint8_t k[16],
                                  const volatile unsigned char *slot,
                                  uintptr_t img_base) {
    uint32_t ro_addr = ncg_rd32(slot + NC_OFF_HEADRO_ADDR);
    uint32_t ro_size = ncg_rd32(slot + NC_OFF_HEADRO_SIZE);
    if (ro_addr == 0 || ro_size == 0 || ro_size > (1u << 16)) return;

    uint8_t *ro = (uint8_t *)(img_base + ro_addr);
    uintptr_t ps = getpagesize();
    uintptr_t rs = (uintptr_t) ro & ~(ps - 1);
    uintptr_t re = ((uintptr_t) ro + ro_size - 1 & ~(ps - 1)) + ps;
    if (mprotect((void *) rs, re - rs, PROT_READ | PROT_WRITE) != 0) return;

    /* dom=0x02 与 head 段（0x01）分域，避免 two-time pad。 */
    ncg_ctr_xor(k, NC_CTR_DOM_HEADRO, ro, ro_size);

    /* ⚠️ 恢复成 RW 而不是 R —— 实测踩过：.ncxhr 与 .data/.bss 同页
     * （arm64：.data 0x13ca8、head_ro 0x13cd0、.bss 0x13cf0，同在页 0x13000）。
     * mprotect 粒度是页，设成 READ 会把 .bss 也变只读 → 之后任何 .bss
     * 写入即 SIGSEGV。这页本就是 RW，恢复 RW 才是还原原状；
     * 密文段的保护靠"内容是密文"，不靠页权限。 */
    (void) mprotect((void *) rs, re - rs, PROT_READ | PROT_WRITE);
}

/* 明文 stub：把 .ncxh 还原成明文。
 * 全程无循环展开以外的分支、无 libc 调用、无磁盘 I/O。
 * 未锁（slot magic 不匹配）时直接返回——段本就是明文。
 *
 * ⚠️ 2026-11-06：本函数已拆到 nc_guard_crypto.c 上 VMP。
 *    拆走的直接原因是【本函数原先取了自己的地址】：
 *        dladdr((const void *)&ncg_stub_recover, &info)
 *    Amice 的 vm_virtualize 会检查函数的所有 use，除"直接调用"和
 *    "@llvm.global.annotations" 之外一律判为 "has non-call address uses"
 *    并【静默跳过】该函数（crates/amice/src/aotu/vm_virtualize/mod.rs:128）。
 *    取自身地址传给 dladdr 正是这种 use，所以原样搬过去必然被跳过。
 *
 *    改法：把"取地址"移到调用方 ncguard_unlock（.text，不虚拟化）——
 *    它本来就已经为自绑定 CRC 算好了 so_path / base（见其定义处），
 *    这里改成参数传入，零额外成本、零新增依赖。
 *
 * ⚠️ 参数语义：
 *    so_path  自身的 .so 路径（由调用方 dladdr 取得，非 NULL）
 *    base     镜像基址（同上）
 *    两者都由调用方保证非空；本函数不再自己取。
 *
 * ⚠️ 时序约束（与拆分前完全一致，未变）：
 *    先验 MAC 再 mprotect 再解密；用后即毁。
 *    VMP 引入的 VM 帧（sub sp,sp,#0xc0）不影响这个顺序 —— 它只是把
 *    函数体编译成字节码，控制流语义不变。
 */
void ncguard_stub_recover(const char *so_path, uintptr_t base) {
    /* ── T4（2026-10-28 / 2026-10-29 修正）：解密槽到【本函数栈缓冲】───
     * 修正理由见 ncg_slot_read 上方注释：不再有 .bss 常驻明文副本。
     * 本函数用完即 wipe，全进程不留第二份。 */
    static int recovered = 0;
    if (recovered) return;                         /* 本进程已解过 */

    /* ⚠️ 2026-11-06：原先这里自己 dladdr(&ncg_stub_recover) 取路径与基址。
     * 那是一次"取自身地址"的 non-call use → VMP 判定跳过本函数。
     * 现在两个值由调用方 ncguard_unlock 传入（它本来就算好了）。 */
    if (!so_path || !base) return;                  /* fail-closed */

    uint8_t slot[NC_STUB_SIZE];
    if (ncg_slot_read(so_path, base, slot) != 0) {
        ncg_wipe(slot, sizeof(slot));
        return;                                    /* fail-closed */
    }

    /* 恢复 k_stub：slot[8:24] ^ XOR_KEY，再混入自身代码 CRC（阶段3 自绑定）。
     *
     * 混入方式刻意选【异或进密钥】而不是"算 CRC 后比较、不等就 return"：
     *   - 比较式：攻击者 patch 掉那条比较分支即可绕过（只多 1 处 patch）
     *   - 混入式：CRC 错了密钥就错，head 解出乱码 → 后续所有校验都失效，
     *     没有单点可以 patch 掉。这是"链式依赖"对"独立 patch"的本质差别。
     * 代码改一位 → CRC 变 → k_stub 变 → head 段解出乱码 → SIGILL。 */
    /* 恢复 k_stub（2026-11-06 第四次拆分：算法搬进独立函数）。
     * 原先是两段 for 循环内联在此 —— 每个循环展开成 ~6 个基本块，
     * 合计把本函数推到 16 个基本块。而 Amice 的 translator 会把
     * 【跨 basic-block 的值 pin 到 VM 寄存器】（translator.rs:2876），
     * 于是 slot/k/start/head_size 全被钉死 → values 逼近 32 上限。
     * 抽出去后本函数基本块数降到个位数。 */
    uint8_t k[16];
    ncguard_derive_kstub(slot, k);

    uint32_t stub_sh_addr = ncg_rd32(slot + 24);
    uint32_t head_sh_addr = ncg_rd32(slot + 28);
    uint32_t head_size    = ncg_rd32(slot + 32);

    /* 合理性守卫：任一为 0 或段大小荒谬 → 视为未锁/损坏，直接放弃 */
    if (head_size == 0 || head_size > (64u << 20)
        || stub_sh_addr == 0 || head_sh_addr == 0) return;

    /* 镜像基址 = slot 自身运行期地址 − slot 链接期地址。
     * &ncg_stub_slot 由编译器生成 PC 相对引用（adr/add），运行期天然正确，
     * 且该符号是 static —— strip .symtab 不影响它的可链接性（本地编译产物
     * 里 nm 看不到它，但代码照常引用）。这是绕开"符号表被 strip"的关键。 */
    uintptr_t img_base = (uintptr_t) &ncg_stub_slot - stub_sh_addr;

    /* head 段起始 = 基址 + head 段链接期虚拟地址 */
    uint8_t *start = (uint8_t *)(img_base + head_sh_addr);

    /* ── P0-b：先验 MAC 再解密（2026-10-18）──────────────────────
     * 2026-11-06 抽成独立函数 ncguard_head_mac_ok（降寄存器压力）。
     * ⚠️ 位置不变，仍在 mprotect / 解密【之前】：
     *    一旦 MAC 不符，head 一个字都不改 → 段保持密文 →
     *    后续调用踩密文 = SIGILL（fail-closed，与 .ncx 的 -11 语义对等）。
     * ⚠️ 返回值语义：1 = 通过；0 = 不通过或参数异常。
     *    不通过时必须【立即返回】且不解密，保持与拆分前完全一致的时序。 */
    if (!ncguard_head_mac_ok(slot, start, head_size)) {
        ncg_wipe(k, sizeof(k));
        ncg_wipe(slot, sizeof(slot));
        return;
    }


    /* ── mprotect + 解 head + 交接（2026-11-06 第三次拆分）──────────
     * 前两轮把峰值存活从 18 降到 14/13，仍超 32 的预算
     * （CI：values=14 Some(Xor) / values=13 Some(GetElementPtr)，
     *   spilled=1 used_spill_slots=1 —— 溢出槽也用到了极限）。
     * 剩余压力是算法本质：slot[112] + k[16] + start + head_size + img_base
     * 必须同时活到末尾，收窄作用域压不下去。所以把收尾整段移出去，
     * 本函数只做「准备 → 校验 → 委派」。 */
    ncguard_head_decrypt(k, slot, img_base, start, head_size);
    ncg_wipe(k, sizeof(k));
    /* ⚠️ 槽副本用完必须立刻擦（本函数是它唯一的生命周期边界）。
     *    这样 .bss / 栈上都不留密钥材料。 */
    ncg_wipe(slot, sizeof(slot));
    recovered = 1;
}


/* ═══════════════════════════════════════════════════════════════════
 * 第三部分：解密链基础函数（2026-11-06 从 boot.c 迁入，为 VMP 覆盖）
 * ═══════════════════════════════════════════════════════════════════
 *
 * 依据：docs/so逆向文档/ 的零信息逆向报告 §5.2 列出 10 个"明文、
 * 零 CFF 分派头"的函数，逆向者靠它们读懂了架构。
 *
 * ⚠️ 只迁入【纯计算、不在解密关键路径】的：
 *      ncg_magic_ok   报告 0x3f858  魔数比对
 *      ncg_rd32       报告 0x3fc80  varint 读取
 *
 * ⚠️ 2026-12-29 注释修正（nox issue #4 P3-1）：ncg_ctr_xor 最终已迁入
 *    本文件（见下方 625 行，随本文件被 VMP 覆盖）；「先不迁」已过时。
 *    迁移过程：首次迁入曾致 CI V7 崩（clang 18 不复现/未定位），后续
 *    保留迁移并按 12/12 VMP 清单验证通过，本文件现含 ncg_ctr_xor 与
 *    ncg_ctr_xor_off 两个变体。
 *
 * ⚠️ 迁入后必须仍在 .text（明文段）：stub 阶段 .ncxh 尚未解密时就要调用。
 */

/* 生成式 magic 比较（2026-10-19）：字面量不进二进制。
 * want 由 NC_SEED_* 与碎片密钥运行期异或得出，不落在 .rodata。
 * ⚠️ 恒定时间不受影响：magic 不是秘密（攻击者能从密文段反推），
 *    这里求的是"没有明文字面量可搜"，不是防时序侧信道。
 *
 * ⚠️ 2026-10-20 修正口径：碎片密钥【不参与】本比较。
 *    早期注释写"攻击者需先拿到碎片密钥才能看出它是 magic"——那是错的。
 *    本函数只做 got[i] ^ seed[i] 累或，碎片密钥只在 ncg_xor_key() 里
 *    用于恢复 k_stub/k_mac。真实收益仅一条：strings 搜不到 "NCKEYLOCK"/
 *    "NCSTUBLK" 字面量。攻击者 dump 到 slot 前 8 字节即可直接比对。
 *    （已删除的 ncg_eq8 是同一语义的前身，语义等价，勿再引入。）
 *
 * 历史：旧实现叫 ncg_eq8(got, "NCKEYLOCK")，-O2 下被内联进
 *       ncguard_unlock（连同 ncg_rd32/XOR 循环，2026-10-18 实测约
 *       200 行 / 736B，2026-10-20 复测 225 行）。2026-10-19 改种子形式后
 *       ncg_eq8 已无调用方，
 *       2026-10-20 删除（-Wall 报 unused function；删除前后 .text
 *       section size 逐一相同，零字节影响）。 */
int ncg_magic_ok(const volatile unsigned char *got,
                        const uint8_t seed[8]) {
    uint8_t diff = 0;
    for (int i = 0; i < 8; i++) diff |= (uint8_t)(got[i] ^ seed[i]);
    return diff == 0;
}
uint32_t ncg_rd32(const volatile unsigned char *p) {
    uint32_t v = 0;
    for (int i = 3; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}


/* ── 包名/APK 路径解析（2026-11-06 迁入，为大栈数组改造后上 VMP）──────
 *
 * 依据：docs/so逆向文档/ 报告 §5.2 把 0x3ff9c（so→apk 路径）列为明文。
 *
 * ⚠️ 迁入前先做了两处改造，否则 VMP 会因寄存器预算跳过它们：
 *   ncg_self_pkg       char buf[256]  → 128
 *   ncg_find_apk_path  static buf[8192] → 512（line[1024] 累积逻辑不变）
 * 实测 23 通过 0 失败，行为未变。
 *
 * ⚠️ 必须在 .text（明文）：stub 阶段就要用它定位 APK 读证书。 */

int ncg_self_pkg(char *out, size_t cap) {
    char _cb[24];
    const char *_cp = ncg_path_s(NCG_PATH_CMDLINE, _cb, sizeof(_cb));
    /* ⚠️⚠️ 2026-12-10 安全修复：改走内联 svc，不用 libc open/read。
     *
     * 为什么：本函数在 constructor(50) 里被调（极早），此时 libc 可能尚未
     * 完成初始化；更重要的是 **open/read 正是「去签名校验」类工具 inline
     * hook 的目标**（见 ncg_apk_open_ro 的长注释）。读到被重定向的 cmdline
     * = 拿到错误的包名 = 包名过滤形同虚设 = 锁箱读到别人的 APK 证书。
     *
     * 这正是 AGENTS §2 的纪律：「任何读自身关键信息的路径都必须内联 svc」。
     * 本函数此前是漏改的一处（与 2026-11-25 Nivii 事故同一类）。
     *
     * 失败行为不变：返回 -1，调用方按「拿不到包名」处理。 */
    int fd = _cp ? ncg_apk_open_ro(_cp) : -1;
    if (fd < 0) return -1;
    /* ⚠️ 2026-11-06 从 256 降到 128：为让本函数能过 VMP 的寄存器预算。
     * /proc/self/cmdline 的第一个字段是进程名（= 包名，或带 :remote 后缀），
     * Android 包名上限 255 但那已是极端值；实务上 <64。
     * 128 覆盖正常包名，超长的按截断处理（后续 strlen 长度检查会拒绝）。 */
    char buf[128];
    /* 用内联 svc 的 pread（off=0）而非 read：read 会移动 fd 偏移，
     * 而 pread 不依赖 fd 状态，语义更明确，且与 ncg_apk_pread 同一纪律。 */
    long n = ncg_apk_pread(fd, buf, sizeof(buf) - 1, 0);
    ncg_apk_close(fd);
    if (n <= 0) return -1;
    buf[n] = 0;
    char *colon = strchr(buf, ':');
    if (colon) *colon = 0;
    size_t l = strlen(buf);
    if (l == 0 || l >= cap) return -1;
    memcpy(out, buf, l + 1);
    memset(buf, 0, sizeof(buf));
    return 0;
}
/* maps 扫描子函数已移到 nc_guard_boot.c（2026-11-06）。
 * 为什么移走：它有 13 个基本块 / 6 个 phi，VMP 会尝试虚拟化它并因
 * 寄存器预算超限而报警（phi 被固定到 VM 寄存器贯穿全函数）。
 * 放回非 VMP 的 boot.c 后 VMP 根本不会看它 —— 与"整文件不虚拟化"
 * 同样的效果，但保留了 ncg_find_apk_path 本身可被 VMP 覆盖。 */

/* 定位自身 APK 路径：先扫 /proc/self/maps，再按 so 路径反推。
 * ⚠️ 必须在 .text（明文）：stub 阶段就要用它读证书。 */
int ncg_find_apk_path(const char *so_path, char *out, size_t cap) {
    char _mb[24];
    const char *_mp = ncg_path_s(NCG_PATH_MAPS, _mb, sizeof(_mb));
    /* 诊断（2026-11-25）：每路结果进 ncguard_log，用于定位 -12 的真因。
     * ⚠️ 用 NCG_TR_* 枚举（密文表），文案在 gen-trace.py 里。 */
    ncg_trace(NCG_TR_U1_MAPS_TRY);
    if (_mp && ncg_scan_maps_for_base_apk(_mp, out, cap) == 0) {
        ncg_trace_s(NCG_TR_U1_MAPS_HIT, out);
        return 0;
    }
    ncg_trace(NCG_TR_U1_MAPS_MISS);

    /* 回退：从 so 路径反推 .../lib/<abi>/libnc.so → .../base.apk
     *
     * ⚠️⚠️ 2026-11-24 真机事故（Nivii，extractNativeLibs=true）：
     *   旧实现【只拼字符串、从不验证】，直接 return 0。
     *   extractNativeLibs=true 时 so 解压到 lib/<abi>/，maps 里【没有】
     *   base.apk 映射行 → maps 路必失败 → 落到本分支 → 拼出
     *   ".../com.x-xxx==/base.apk" → 后续读证书 open 失败 → -12 →
     *   .ncx 不解 → 执行密文 → SIGILL（pc 在 libnc.so constructor 内）。
     *   症状是"锁箱 U1~U10 全成功、卡在 U12"，极易误判成证书不匹配。
     *
     *   第一线 sig_check.c 的 apk_locate_so_dir 早就有 access(R_OK) 校验
     *   + /proc/self/root 前缀（SELinux 可读路径），两条线不同步。
     *
     * 现在与第一线对齐：候选按"有 /proc/self/root 前缀 → 原路径"顺序
     * 逐个 access(R_OK)，**全失败返回 -1**（让调用方 fail-closed 走
     * 明确的 -12，而不是拿死路径去读到 -12 掩盖真因）。 */
    {
        /* ⚠️ 2026-12-10：so_path 可能是 jar 内 zip 路径
         *   （".../dexJar.jar!/lib/arm64-v8a/libnc.so"，多 namespace 加载时）。
         *   那种形态下 strstr("/lib/") 会命中 "!/lib/"，拼出
         *   ".../dexJar.jar!/base.apk" —— 必然不存在。
         *   先用 maps 反查真实 so 路径，拼出来的 base.apk 才对。
         *   （失败也无妨：下面两条候选各有 readable 校验，会自然 fail-closed） */
        char real_so[1024];
        const char *so_use = so_path;
        if (ncg_stub_realpath_from_maps(so_path, real_so, sizeof(real_so)) == 0)
            so_use = real_so;

        char _lb[16];
        const char *_lbs = ncg_path_s(NCG_PATH_LIBSLASH, _lb, sizeof(_lb));
        if (!_lbs) return -1;
        const char *lib = strstr(so_use, _lbs);
        char cand[1024];
        char rootcand[1040];
        size_t dirlen, bl;
        char _base[16];
        const char *_bases = ncg_path_s(NCG_PATH_SLASHBASEAPK, _base,
                                        sizeof(_base));
        if (!_bases) return -1;

        ncg_trace_s(NCG_TR_U1_SO_PATH, so_path);
        if (!lib) {
            ncg_trace(NCG_TR_U1_NO_LIB);
            return -1;
        }
        dirlen = (size_t)(lib - so_use);
        bl = strlen(_bases);

        /* ① /proc/self/root 前缀：SELinux 下对 /data/app 更稳（同第一线）
         * ⚠️ 2026-12-29 修（nox issue #4 P1-1）：前缀按实际长度计算，
         *    路径字面量走密文表（P3-5），不再进 .rodata。 */
        char _pr[24];
        const char *_prs = ncg_path_s(NCG_PATH_PROCROOT, _pr, sizeof(_pr));
        if (!_prs) return -1;
        const size_t prl = strlen(_prs);
        if (dirlen + bl + 1 <= sizeof(rootcand) - prl) {
            memcpy(rootcand, _prs, prl);
            memcpy(rootcand + prl, so_use, dirlen);
            memcpy(rootcand + prl + dirlen, _bases, bl + 1);
            {
                int _r = ncg_apk_readable(rootcand);
                ncg_trace_i(NCG_TR_U1_ROOTCAND, (long long)_r);
                if (_r == 0 && strlen(rootcand) + 1 <= cap) {
                    memcpy(out, rootcand, strlen(rootcand) + 1);
                    ncg_trace_s(NCG_TR_U1_ROOTCAND_OK, rootcand);
                    return 0;
                }
            }
        }
        /* ② 原路径 */
        if (dirlen + bl + 1 <= sizeof(cand)) {
            memcpy(cand, so_use, dirlen);
            memcpy(cand + dirlen, _bases, bl + 1);
            {
                int _r = ncg_apk_readable(cand);
                ncg_trace_i(NCG_TR_U1_PLAINCAND, (long long)_r);
                if (_r == 0 && strlen(cand) + 1 <= cap) {
                    memcpy(out, cand, strlen(cand) + 1);
                    ncg_trace_s(NCG_TR_U1_PLAINCAND_OK, cand);
                    return 0;
                }
            }
        }
    }
    return -1;
}
void ncg_pkg_fault(const uint8_t *slotdata, const char *pkg,
                          uint8_t fault[8]) {
    const uint8_t *want = slotdata + NC_OFF_PKG_SHA;
    uint8_t h[32];
    ksha256((const uint8_t *)pkg, strlen(pkg), h);
    for (int i = 0; i < 8; i++) fault[i] = (uint8_t)(h[i] ^ want[i]);
    ncg_wipe(h, sizeof(h));
}

/* 用后即毁交接区（2026-11-06 从 boot.c 迁入）。
 * stub 解出 .ncxh 明文后写这里，ncguard_unlock 消费后抹除。
 * ⚠️ volatile：该值跨"函数返回"被另一段代码读取，且时机在攻击者可见
 *    窗口内，编译器不得缓存/重排。 */
volatile uint8_t *ncg_head_live;
volatile uint32_t ncg_head_live_len;

/* ── SHA-256-CTR 解密（报告 0x402f8 decodeBits）─────────────────────
 * 2026-11-06 从 nc_guard_boot.c 迁入，随本文件被 VMP 覆盖。
 * ⚠️ 它此前迁入过一次，CI 的 V7 崩了（执行结果空），当时回滚。
 *    现在做诊断实验：先迁入，用 vmp-diag job 看 VMP 是跳过还是生成
 *    错误代码 —— 两种情况的修法完全不同。
 */
__attribute__((noinline))
void ncg_ctr_xor(const uint8_t k[16], uint8_t dom,
                        uint8_t *buf, uint32_t len) {
    uint8_t msg[21], ks[32];
    memcpy(msg, k, 16);
    msg[16] = dom;
    for (uint32_t off = 0, ctr = 0; off < len; off += 32, ctr++) {
        msg[17] = (uint8_t)ctr;
        msg[18] = (uint8_t)(ctr >> 8);
        msg[19] = (uint8_t)(ctr >> 16);
        msg[20] = (uint8_t)(ctr >> 24);
        ksha256(msg, 21, ks);
        uint32_t n = (len - off > 32) ? 32 : (len - off);
        for (uint32_t j = 0; j < n; j++) buf[off + j] ^= ks[j];
    }
    /* 密钥材料用完即毁（同 ncg_wipe 纪律：memset 会被优化掉） */
    ncg_wipe(msg, sizeof msg);
    ncg_wipe(ks, sizeof ks);
}


/* 带【段内偏移】的 SHA-256-CTR：从 src 解到 dst（两者可不同）。
 *
 * ═══ 为什么需要这个变体，而不是复用 ncg_ctr_xor ═══════════════════════
 *
 * `ncg_ctr_xor` 是【整段原地】解密：counter 从 0 起，长度 = 整个缓冲区。
 * 而字符串段（.ncxs）的用法是「从段里某一条字符串开始解 N 字节」：
 *
 *     .ncxs: [串A\x00][串B\x00][串C\x00]...
 *     ncguard_str(串B, buf, cap) → 要从 counter = offsetof(串B) 起算
 *
 * 若 counter 从 0 起算，解出来的 keystream 与锁箱期加密时用的不一致
 * → 乱码。所以必须把「段内偏移」折进 counter。
 *
 * ═══ counter 的取法（锁箱侧必须逐字节同规则）═══════════════════════
 *
 *   ctr = (seg_off + i) / 32        —— 按 32 字节块推进
 *   ks  = SHA256(k || dom || LE32(ctr))
 *   out[j] = in[j] ^ ks[(seg_off + j) % 32]
 *
 * 即：把整个段当成一条连续的 CTR 流，字符串解密只是从中间某点开始取。
 * 这样锁箱侧只需对整段做一次流加密，运行期能任意位置单独解密。
 *
 * ⚠️ seg_off 必须 32 对齐才能保证两边一致 —— 由生成器保证（见
 *    so-section-lock.py 的 --strsec：段内每条字符串都按 32 对齐填充）。
 *    不对齐时下面的取模运算仍然正确，只是不能靠"整段一次加密"来
 *    验证，必须逐条算。生成器选择对齐是为了简单可靠。
 *
 * ⚠️ 返回值：0 成功 / -1 参数非法。不加 -2 之类的细分码 —— 调用方
 *    只有"成/败"两种处理，多码值只会让上层诊断文案错位。
 */
int ncg_ctr_xor_off(const uint8_t k[16], uint8_t dom, uint32_t seg_off,
                    const uint8_t *src, uint8_t *dst, uint32_t len) {
    if (!k || !src || !dst) return -1;
    if (len == 0) return 0;

    uint8_t msg[21], ks[32];
    memcpy(msg, k, 16);
    msg[16] = dom;

    uint32_t ctr = seg_off / 32;
    uint32_t skip = seg_off % 32;
    for (uint32_t i = 0; i < len; ) {
        msg[17] = (uint8_t)ctr;
        msg[18] = (uint8_t)(ctr >> 8);
        msg[19] = (uint8_t)(ctr >> 16);
        msg[20] = (uint8_t)(ctr >> 24);
        ksha256(msg, 21, ks);

        for (uint32_t j = skip; j < 32 && i < len; j++, i++) {
            dst[i] = (uint8_t)(src[i] ^ ks[j]);
        }
        skip = 0;
        ctr++;
    }

    /* ⚠️ 必须在这里擦：ks 是本条字符串的完整 keystream，留着等于
     *    把明文送到下一次调用。同 ncg_ctr_xor 的纪律。 */
    ncg_wipe(msg, sizeof msg);
    ncg_wipe(ks, sizeof ks);
    return 0;
}
