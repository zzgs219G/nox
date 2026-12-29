#!/usr/bin/env bash
# make-zip-lib.sh — 打【静态库形态】发行包
#
# 用法：ANDROID_NDK_HOME=/path/to/ndk ./scripts/make-zip-lib.sh [版本号]
#
# 产出：dist/nox-<版本>.zip
#
# 本脚本做两件事（一条命令走完，不需要额外前置步骤）：
#   ① 把 so-guard/*.c 交叉编译成双 ABI 静态库 libnox.a
#   ② 打包：只发 头文件 + Python 工具 + .a，【不发 C 源码】
#
# 与本目录 make-zip-src.sh 的区别（两套并存，按需选用）：
#   make-zip-src.sh  → 发 so-guard/*.c 源码（给要改代码/审查的人）
#   make-zip-lib.sh  → 只发 so-guard/*.h + *.py + lib/<abi>/libnox.a
#
# ⚠️ 三个必须知道的限制（如实，别高估）：
#   ① Python 无法二进制化：so-section-lock.py（锁箱算法）、so_section_mark.py
#      仍是明文。所以 C 实现藏住了，但【锁箱格式依然公开】。
#      要真正保密只能做服务（对方上传 so，服务器加密后返回）。
#   ② .a 与 NDK/编译器版本绑定。用 clang-XX 编的 .o 不能和 clang-YY 混链。
#   ③ 消费方链接时必须加 -Wl,--whole-archive：ncguard_unlock 是 constructor，
#      无人显式引用 → 默认被丢弃。实测"5 个加密段塌成 1 个，连 unlock 都不见了"。
#
# 前置：ANDROID_NDK_HOME 必须指向 NDK（双 ABI 交叉编译要用）。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
GUARD="$ROOT/scripts/so-guard"
LIBROOT="$ROOT/build-lib"

VER="${1:-$(git describe --tags --always 2>/dev/null || echo dev)}"
OUT="dist/nox-${VER}.zip"

# ── 1. 编译双 ABI 静态库 ────────────────────────────────────────────
# 编译参数与 nox CLI 的 CFLAGS_BASE 保持一致（否则行为不同）。
#   -fvisibility=hidden        内部符号不外泄（.a 里看不到 ncg_* 导出面）
#   -fno-ident                 去编译器指纹
#   -ffunction/data-sections   配消费方 --gc-sections 瘦身
#   -DNC_GUARD_SECTIONED       启用段标记（不加则 __attribute__((section)) 不生效）
CFLAGS="-fPIC -fvisibility=hidden -fno-ident -fno-omit-frame-pointer -Oz \
        -ffunction-sections -fdata-sections -DNC_GUARD_SECTIONED \
        -DNCG_PATH_STRICT \
        -I$GUARD"

# ── Amice 混淆（2026-11-06，用户要求）────────────────────────────────
# 为什么在【发布时】混淆而不是消费方编译时：
#   本脚本产出的是 libnox.a（已编译好的机器码），消费方直接链接。
#   Amice 是编译期 LLVM pass，只能在【编译源码】时生效 —— 消费方拿到 .a
#   后已经无法再混淆里面的函数了。
#   这正是之前混淆空转的根因：消费方开了 AMICE_MBA=true，但
#   nc_guard_boot.c 是以 .a 形式链接进来的，插件碰不到它。
#   实测证据（2026-11-05）：ncg_boot_key 里 HKDF 调用处
#   （adrp+add 取 "nc-boot-v1"）在混淆前后的反汇编逐条指令一致。
#
# 用法：设了 AMICE_BUNDLE 就混淆，没设就普通编译（默认，保持向后兼容）
#   AMICE_BUNDLE=/path/to/amice-android-ndk-rXX-linux-x86_64 ./scripts/make-zip-lib.sh
#
# 混淆只作用于带 NC_OBF 标注的函数（nc_guard_boot.c 里的 3 个解密链函数），
# 不是全局 —— 全局混淆会把 RC4/HMAC/ELF 解析也搅乱，收益为零且体积翻倍。
if [[ -n "${AMICE_BUNDLE:-}" ]]; then
    [[ -f "$AMICE_BUNDLE/amice/lib/libamice.so" ]] || {
        echo "✗ AMICE_BUNDLE 指向的目录缺 amice/lib/libamice.so: $AMICE_BUNDLE" >&2
        exit 1
    }
    [[ -d "$AMICE_BUNDLE/amice/llvm-lib" ]] || {
        echo "✗ 缺 amice/llvm-lib —— 插件依赖的 host libLLVM.so 在此（官方 NDK 不含）" >&2
        exit 1
    }
    CFLAGS+=" -DNC_AMICE_ANNOTATE -fpass-plugin=$AMICE_BUNDLE/amice/lib/libamice.so"

    # ── 构建期 VMP 盐（2026-12-07）──────────────────────────────────
    #
    # 为什么要：amice 的 function_key 原来只吃【函数自身内容】+ 一个固定
    # 常量 → 同一份源码每次编译出的 VM 字节码完全相同。两个后果：
    #   ① 差分攻击：对比 v0.9.79/v0.9.80 两个只差一行的产物，
    #      差异片段就是那行代码的字节码 → 反复做可建「源码↔字节码」对照表
    #   ② 离线复现：攻击者本机编同一份源码，得到一模一样的字节码
    # 加一个每构建随机的盐后，opcode 选择与字节流 key 每次都不同。
    #
    # ⚠️ 可复现性取舍：默认每次打包随机取盐 → 同一 commit 重打会得到
    #    不同字节码。若要复现历史产物，显式传同一个盐：
    #        AMICE_VM_BUILD_SALT=0x1234... ./scripts/make-zip-lib.sh
    #    盐值记在 dist/ 的构建日志里（下面会打印），便于日后复现。
    if [ -z "${AMICE_VM_BUILD_SALT:-}" ]; then
        AMICE_VM_BUILD_SALT="0x$(od -An -N8 -tx8 /dev/urandom | tr -d ' \n')"
        echo "▶ VMP 构建盐（本次随机生成）: $AMICE_VM_BUILD_SALT"
        echo "   ↳ 重打同一 commit 若要复现字节码，传同一个值：AMICE_VM_BUILD_SALT=$AMICE_VM_BUILD_SALT"
    else
        echo "▶ VMP 构建盐（外部指定）: $AMICE_VM_BUILD_SALT"
    fi
    export AMICE_VM_BUILD_SALT

    # ── descriptor 种子盐（2026-12-07）──────────────────────────────
    #
    # 与上面的 BUILD_SALT 作用于不同层，两者必须都有：
    #   AMICE_VM_BUILD_SALT      → function_key → 字节码「怎么编码」
    #   AMICE_VM_DESCRIPTOR_SALT → descriptor seed → 解释器「怎么还原」
    #                              （token 映射 / descriptor 表加密 / 解码 key 流）
    #
    # 少了第二个，攻击者仍能用公开 profile + 函数名算出 seed，
    # 进而解密 descriptor 表、反算 token —— 这是还原字节码的必经环节。
    if [ -z "${AMICE_VM_DESCRIPTOR_SALT:-}" ]; then
        AMICE_VM_DESCRIPTOR_SALT="0x$(od -An -N8 -tx8 /dev/urandom | tr -d ' \n')"
        echo "▶ descriptor 种子盐（本次随机生成）: $AMICE_VM_DESCRIPTOR_SALT"
    else
        echo "▶ descriptor 种子盐（外部指定）: $AMICE_VM_DESCRIPTOR_SALT"
    fi
    export AMICE_VM_DESCRIPTOR_SALT
    # 打印 pass 的跳过原因（VMP 遇到不支持的函数会静默保留原实现，
    # 没有日志就分不清"混淆生效"和"被跳过"——2026-11-06 实测踩过：
    # ncg_xor_key 的 VMP 指令数反而从 210 降到 15，实际是被跳过+退回原样）
    export RUST_LOG="${RUST_LOG:-amice=debug}"
    echo "▶ Amice 混淆已启用（只作用于 NC_OBF 标注的函数）"
else
    echo "▶ 未设 AMICE_BUNDLE，普通编译（无混淆）"
fi
# ⚠️ 必须包含 nc_guard_jni：它提供 Java_com_nc_link_NcLink_selftest()。
#    jian_box 的 inject-javacheck.py 会注入对 NcLink.selftest() 的调用，
#    缺这个符号 → UnsatisfiedLinkError → Guard 的 .catch 判定"so 缺失"
#    → fail-closed 杀进程（真机实测：装完启动即闪退，logcat 报
#      No implementation found for NcLink.selftest）。
#    这不是可选项 —— 漏了它整包起不来。
# nc_guard_xor（2026-11-06）：XOR_KEY 重组，从 boot.c 拆出以便单独 VMP
# ⚠️ 这里是【生产静态库】的编译清单，必须包含全部 .c。
#    新增源文件时同步这里 —— 2026-11-13 实测踩过：加了 nc_guard_report.c
#    但漏加进本清单，产物里 boot.c 引用的 ncg_report_build 变成未定义符号，
#    症状是消费方 dlopen 报 `cannot locate symbol`（分 TU 编译不报错）。
#
#    与 test.sh 的 guard_compile 不同：那边要【排除】nc_guard_jni.c
#    （宿主未必有 jni.h），这边是 NDK 交叉编译，jni.h 必在，所以要包含。
LIB_SRCS="nc_guard_boot nc_guard_probe nc_guard_key nc_guard_paths nc_guard_jni nc_guard_xor nc_guard_crypto nc_guard_report nc_guard_decoy nc_guard_strdec"

: "${ANDROID_NDK_HOME:?双 ABI 交叉编译需要 ANDROID_NDK_HOME（指向 NDK 根目录）}"
_prebuilt="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt"
AR=$(command -v llvm-ar || command -v ar) || {
    echo "✗ 找不到 ar / llvm-ar，无法打包静态库" >&2; exit 1; }

rm -rf "$LIBROOT"
for abi in arm64-v8a armeabi-v7a; do
    case "$abi" in
        arm64-v8a)   _tgt=aarch64-linux-android21-clang ;;
        armeabi-v7a) _tgt=armv7a-linux-androideabi21-clang ;;
    esac
    CC=$(ls -d "$_prebuilt"/*/bin/"$_tgt" 2>/dev/null | head -1)
    [ -n "$CC" ] || { echo "✗ NDK 里找不到 $_tgt" >&2; exit 1; }

    # 混淆时编译器必须来自 bundle 自带的 NDK：
    # Amice 插件按 LLVM 主版本编译，与 NDK clang 严格绑定。错配不是报错，
    # 是段错误（实测 CI 42055440429：clang 18 加载 r29 插件 → exit 139）。
    if [[ -n "${AMICE_BUNDLE:-}" ]]; then
        _bundle_ndk=$(find "$AMICE_BUNDLE" -maxdepth 1 -type d -name 'android-ndk-*' | head -1)
        [[ -n "$_bundle_ndk" ]] || {
            echo "✗ bundle 里找不到自带的 NDK（期望 android-ndk-rXX/）" >&2
            echo "  插件与 NDK clang 必须配套，用别的 NDK 会段错误" >&2
            exit 1
        }
        _bcc=$(ls -d "$_bundle_ndk"/toolchains/llvm/prebuilt/*/bin/"$_tgt" 2>/dev/null | head -1)
        [[ -n "$_bcc" ]] || { echo "✗ bundle NDK 里找不到 $_tgt" >&2; exit 1; }
        CC="$_bcc"
        export LD_LIBRARY_PATH="$AMICE_BUNDLE/amice/llvm-lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    fi

    _out="$LIBROOT/$abi"
    mkdir -p "$_out"
    echo "[$abi] 编译器: $CC"
    for f in $LIB_SRCS; do
        # shellcheck disable=SC2086
        # ── VMP 清单（2026-12-07 实测校准，逐函数结果见 docs/VMP覆盖清单.md）
        #
        # 三类文件必须用不同模式，这是踩出来的（2026-12-05 给三个文件统一加
        # AMICE_VM_ONLY_ANNOTATED=1，结果 crypto/xor 的 VMP 全丢）：
        #
        #   nc_guard_crypto / nc_guard_xor —— 文件级全量（_vmp_annotated=0）
        #     源码里【没有】annotate（xor.c 头注释写明"VMP 与 annotate 互斥，
        #     只有文件级"）。加 ONLY_ANNOTATED 会让文件里一个函数都不处理。
        #
        #   nc_guard_boot / nc_guard_key —— 注解模式（_vmp_annotated=1）
        #     它们混了不该 VMP 的函数：boot.c 有 .text 明文 stub
        #     （ncguard_unlock 等，必须在 .ncxh 解密前就能跑），
        #     key.c 有 ncg_apk_first_cert_der（1060B 重型 APK I/O）。
        #     全量开会把那些也虚拟化 → 自锁 或 体积暴涨。
        #
        # ⚠️ 注解路径【不需要】AMICE_VM_VIRTUALIZE 就能把 pass 拉起来
        #    （amice-macro 的 overlay_annotations），但前提是 -fpass-plugin
        #    挂着。这里的 if 保证只在设了 AMICE_BUNDLE 时才走 VMP 分支。
        #
        # ⚠️ 当前覆盖率（实测 run 47714756156）：
        #      crypto 12/12 · key 18/20 · xor 1/1 · boot 0/9
        #    boot.c 那 9 个是 Amice 的技术上限（VM 只有 x0..x31，
        #    RC4 的 S 盒 / ELF 解析压不进去），不是配置错误，别改开关。
        #    它们不含秘密（只是流程），不要为它们重构。
        case "$f" in
            nc_guard_xor|nc_guard_crypto) _vmp=1; _vmp_annotated=0 ;;
            nc_guard_boot)                _vmp=1; _vmp_annotated=1 ;;
            # nc_guard_key.c（2026-12-05）：密钥派生最后一步。
            # 走注解模式（17 个函数逐个标了 NC_VMP_FUNC）——不能用文件级全量：
            # 本文件还有 ncg_apk_first_cert_der（1060B，重型 APK I/O + 解析）
            # 和 ksha/khmac 那套标准算法，全量会把它们也塞进 VM，
            # 体积暴涨且大概率因寄存器压力失败。只保护"配方"那 17 个。
            nc_guard_key)                 _vmp=1; _vmp_annotated=1 ;;
            *)                            _vmp=0; _vmp_annotated=0 ;;
        esac
        if [[ "$_vmp" == "1" && -n "${AMICE_BUNDLE:-}" ]]; then
            # ── VMP profile 选择（2026-11-06）──────────────────────────
            # 默认用本仓库自带的 nox-vmp-func（= 官方 ruoke 示例同款配置）：
            #   runtime.scope = func          每函数独立分派运行时
            #   handler_clone = func          每函数独立 handler 副本
            # 而不是 Amice 内置的 amice-simple-vmp（module 级共享）——
            # 后者让 6~7 个受保护函数共用一套解释器/opcode 编码，
            # 攻击者逆一次 VM 语义就能读全部，成本不是 ×N 而是 ×1。
            #
            # ⚠️ 为什么用 AMICE_VM_PROFILE_PATH 而不是 annotate("vm_profile=...")：
            #    annotate 会与 VMP 自身的地址引用检查冲突（本文件上方已说明
            #    两者互斥），所以只能走环境变量这条路。
            # ⚠️ 关掉 nox-vmp-func 的办法：设 AMICE_VMP_PROFILE=simple
            #    回退到内置 profile（体积小一半，但失去函数级隔离）。
            _vmpprof="${AMICE_VMP_PROFILE:-func}"
            if [[ "$_vmpprof" == "func" ]]; then
                _profdir="$GUARD/vmp-profile-func"
                [[ -f "$_profdir/manifest.toml" ]] || {
                    echo "✗ VMP profile 缺失: $_profdir/manifest.toml" >&2
                    echo "  该目录是函数级隔离的配置源，缺了会静默退回 module 共享" >&2
                    echo "  如需回退：AMICE_VMP_PROFILE=simple" >&2
                    exit 1
                }
                # ── 段归属（2026-11-13，用户架构）──────────────────
                #   .ncr  第一套 VMP 的【解释器】   ← 本行配置，明文，必须 AX
                #   .ncq  字节码（纯数据）          ← 可整体加密
                #   .ncs  descriptor / native 表    ← 含重定位，必须明文
                #
                # ⚠️ 解释器与数据必须不同段：clang 拒绝同段既有函数又有 const
                #    数据（error: causes a section type conflict）。
                # ⚠️ .ncr 必须可执行（AX）：里面是 ARM64 代码，放进只读数据段
                #    执行即 SIGSEGV。amice 生成函数时自动带 EXECINSTR。
                # ⚠️ 第一套解释器【不能加密】：解 .ncx 的钥匙（k_so）要执行
                #    .ncr 里的代码（ncg_boot_key 被 VMP），加密即自锁。
                # ⚠️ 不能用 "${_vmp_annotated:+...}" —— 冒号形式在值为 "0" 时
                #    仍会展开（"0" 是非空字符串）。必须显式比 "1"，
                #    否则 crypto/xor 又会被加上 ONLY_ANNOTATED → VMP 全丢。
                _only_env=()
                [[ "$_vmp_annotated" == "1" ]] && _only_env=(AMICE_VM_ONLY_ANNOTATED=1)
                env AMICE_VM_VIRTUALIZE=true AMICE_VM_PROFILE_PATH="$_profdir" \
                    AMICE_VM_BUILD_SALT="$AMICE_VM_BUILD_SALT" \
                    AMICE_VM_DESCRIPTOR_SALT="$AMICE_VM_DESCRIPTOR_SALT" \
                    "${_only_env[@]}" \
                    AMICE_VM_INSN_SECTION=".ncr" \
                    AMICE_VM_DATA_SECTION=".ncq,.ncs" \
                    "$CC" -c $CFLAGS "$GUARD/$f.c" -o "$_out/$f.o"
            else
                _only_env=()
                [[ "$_vmp_annotated" == "1" ]] && _only_env=(AMICE_VM_ONLY_ANNOTATED=1)
                env AMICE_VM_VIRTUALIZE=true \
                    AMICE_VM_BUILD_SALT="$AMICE_VM_BUILD_SALT" \
                    AMICE_VM_DESCRIPTOR_SALT="$AMICE_VM_DESCRIPTOR_SALT" \
                    "${_only_env[@]}" \
                    AMICE_VM_INSN_SECTION=".ncr" \
                    AMICE_VM_DATA_SECTION=".ncq,.ncs" \
                    "$CC" -c $CFLAGS "$GUARD/$f.c" -o "$_out/$f.o"
            fi
        else
            "$CC" -c $CFLAGS "$GUARD/$f.c" -o "$_out/$f.o"
        fi
        printf "  %-20s %s 字节\n" "$f.o" "$(stat -c%s "$_out/$f.o")"
    done
    "$AR" rcs "$_out/libnox.a" "$_out"/*.o
    rm -f "$_out"/*.o
    echo "  → $_out/libnox.a ($(stat -c%s "$_out/libnox.a") 字节)"
done

# ── 2. 打包 ─────────────────────────────────────────────────────────
echo ""
echo "打包 $OUT ..."
rm -rf dist build-zip
mkdir -p dist build-zip/nox

STAGE="build-zip/nox"

# 工具
cp nox "$STAGE/"
chmod +x "$STAGE/nox"

# 设施：头文件 + Python + 双 ABI 静态库（无 .c）
# ⚠️ 头文件必须发：消费方 protect.sh 要拷它进 NDK 工程，
#    make-sig-hash.sh 要从它抽 NC_SEC_CONST 段名。
# ⚠️ .a 必须按 ABI 分目录：Application.mk 固定
#    APP_ABI := armeabi-v7a arm64-v8a，NDK 只从 <abi>/ 子目录取库。
#    放错层级 = 链接期找不到 = 空壳 so。
mkdir -p "$STAGE/so-guard/lib"
cp scripts/so-guard/*.h scripts/so-guard/*.py "$STAGE/so-guard/"
# noxlock（Rust 核心，2026-12-19）：只有「本机编出来的 libnoxlock.so」才随包。
# 它是**构建期**工具（Linux x86_64 上跑的），不是 Android 库 —— 不进 lib/<abi>/。
# ⚠️ 没有就不放（noxlock.py 会自动回落纯 Python，结果一致，打一行 ⚠️）。
# ⚠️ 名字必须 libnoxlock.so：noxlock.so 与 noxlock.py 同名，import 会先中 .so。
if [ -f "$ROOT/scripts/so-guard/libnoxlock.so" ]; then
    cp "$ROOT/scripts/so-guard/libnoxlock.so" "$STAGE/so-guard/"
    echo "   noxlock: 已带上 libnoxlock.so ($(stat -c%s "$ROOT/scripts/so-guard/libnoxlock.so") B)"
else
    echo "   noxlock: 本机没编（无 libnoxlock.so）→ 包里走纯 Python"
fi
# VMP profile（2026-11-06）：函数级隔离的配置源。
# ⚠️ 必须随包发：消费方的源码形态若自己开混淆（protect.sh 的 AMICE_BUNDLE
#    分支）需要它；且 amice bundle 里【不含】profile 源码（profile 是编进
#    libamice.so 的），所以只能我们提供。
# ⚠️ 体积 628 KB（isa.vm 184K + lowering.vm 420K），压完约 60 KB。
#    不能省：缺了它 make-zip-lib.sh 会 fail-fast（见 VMP 分支的检查）。
if [ -d scripts/so-guard/vmp-profile-func ]; then
    cp -R scripts/so-guard/vmp-profile-func "$STAGE/so-guard/"
fi
rm -rf "$STAGE/so-guard/__pycache__"
cp -R "$LIBROOT"/arm64-v8a "$LIBROOT"/armeabi-v7a "$STAGE/so-guard/lib/"

# 样本与示例
mkdir -p "$STAGE/fixtures"
cp fixtures/sample.c fixtures/make-fixture-apk.py "$STAGE/fixtures/"
if [ -f fixtures/sample.apk ]; then
    cp fixtures/sample.apk "$STAGE/fixtures/"
else
    echo "  ⚠ fixtures/sample.apk 不存在，包内自测将无法零参数运行"
fi

mkdir -p "$STAGE/example"
cp example/mycode.c example/run.sh "$STAGE/example/"
chmod +x "$STAGE/example/run.sh"

# 自测与文档
cp test.sh "$STAGE/"
chmod +x "$STAGE/test.sh"
cp README.md "$STAGE/"
cp AGENTS.md "$STAGE/"   # AI 接手维护时的必读契约

# 混淆相关的验收工具（2026-11-06）
# 为什么必须进包：这两个脚本的用途是"验产物"，而消费方拿到的正是产物。
# 不发的话，消费方无法确认自己手里的 .a 到底有没有 VMP —— 而那正是
# 本项目最容易误判的一点（曾在确认 VMP 的产物上，用 grep 特征指令的
# 办法得出完全相反的结论；正确判据是看目标文件的 VM 子段数）。
mkdir -p "$STAGE/scripts"
cp scripts/check-obf.sh scripts/check-vmp-eligibility.py "$STAGE/scripts/"
chmod +x "$STAGE/scripts/check-obf.sh" "$STAGE/scripts/check-vmp-eligibility.py"

# 版本标记：解压后 `cat nox/VERSION` 即知版本，不用回仓库查 tag。
# 消费者（artifact-pipeline 的 ensure_nox）也靠它做版本校验与日志。
printf '%s\n' "$VER" > "$STAGE/VERSION"

# ── 构建来源记录（2026-12-07）──────────────────────────────────────
#
# 为什么需要：VERSION 只写版本号，而版本号是【打包参数】，不是 commit。
# 于是出现过一个真实的可追溯性缺口：云端用 main 的实时 HEAD 编译，
# 打包参数写 v0.9.80，但当时仓库里【没有】v0.9.80 这个 tag ——
# 事后补 tag 时，main 可能已经又变了，zip 与 tag 就对不上，
# 「这版包到底是哪份代码」无法回答。
#
# 现在把 commit 一起写进包内，消费者核对时有据可查：
#   cat nox/BUILD_INFO    → 版本 / commit / commit 时间 / 是否带混淆
#
# ⚠️ 不在 CI 里强制「必须有 tag」：本地打包（开发期）经常没有 tag，
#    强制会把正常流程卡住。改为【记录事实 + 让消费者侧可以断言】
#    （release-nox.sh 会核对这里与仓库 tag 的一致性）。
BUILD_SHA=$(git rev-parse HEAD 2>/dev/null || echo "unknown")
BUILD_SHA_SHORT=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_DATE=$(git log -1 --format=%cI 2>/dev/null || echo "unknown")
BUILD_DIRTY=""
if [ -n "$(git status --porcelain 2>/dev/null)" ]; then
    BUILD_DIRTY=" (dirty: 有未提交改动)"
fi
BUILD_OBF="${AMICE_BUNDLE:+yes}"; BUILD_OBF="${BUILD_OBF:-no}"
cat > "$STAGE/BUILD_INFO" <<EOF
version: $VER
commit: $BUILD_SHA
commit_short: $BUILD_SHA_SHORT$BUILD_DIRTY
commit_date: $BUILD_DATE
obfuscated: $BUILD_OBF
built_at: $(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
echo "▶ 构建来源: $BUILD_SHA_SHORT$BUILD_DIRTY (混淆=$BUILD_OBF)"

# 包内快速上手说明
cat > "$STAGE/QUICKSTART.md" <<'EOF'
# 三分钟上手（静态库形态）

本包**不含 C 源码**，加密设施以 `so-guard/lib/<abi>/libnox.a` 形式提供。

## 1. 解压并自测

    unzip nox-*.zip && cd nox
    ./test.sh

## 2. 用你自己的代码

    ./nox protect 你的代码.c --apk 你的签名APK -o libyour.so --abi arm64-v8a

## 必须知道的三条

1. **链接必须加 `-Wl,--whole-archive`**
   `ncguard_unlock` 是 constructor，无人显式引用 → 默认会被丢弃。
   不加的后果：加密段 5 个塌成 1 个，连 unlock 都不见了。
   `nox` 工具已自动处理；手工链接时要自己加。

2. **`.a` 与 NDK/编译器版本绑定**
   用 clang-XX 编的 `.o` 不能和 clang-YY 混链。请用配套 NDK 版本。

3. **Python 工具仍是明文**
   `so-section-lock.py`（锁箱算法）无法编译，锁箱格式依然公开。
   本形态藏的是 C 实现，不是锁箱协议。
EOF

# ── 打包 ──
cd build-zip
if command -v zip >/dev/null 2>&1; then
    zip -qr "../$OUT" "nox"
else
    python3 - "$OUT" "nox" <<'PY'
import os, sys, zipfile
out, base = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(os.path.join('..', out), 'w', zipfile.ZIP_DEFLATED) as z:
    for root, dirs, files in os.walk(base):
        for f in files:
            p = os.path.join(root, f)
            z.write(p, p)
print('已用 python zipfile 打包')
PY
fi
cd "$ROOT"
rm -rf build-zip

echo ""
echo "✅ $OUT ($(stat -c%s "$OUT") 字节)"
echo ""
echo "包内清单："
if command -v unzip >/dev/null 2>&1; then
    unzip -l "$OUT" | tail -30
else
    python3 -c "
import zipfile,sys
with zipfile.ZipFile('$OUT') as z:
    for i in z.infolist(): print('  %8d  %s' % (i.file_size, i.filename))
"
fi
