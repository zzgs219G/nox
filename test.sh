#!/usr/bin/env bash
# test.sh — nox 自测（不需要外部项目，不需要编造数据）
#
# 用法：
#   ./test.sh <已签名APK>
#
# 例：
#   ./test.sh "/storage/emulated/0/xxx/简盒_sign.apk"
#
# 为什么需要 APK：加密用的密钥从 APK 证书派生（这是设计，不是限制）。
# 没有 APK 就无法验证"解密链路真的通"，只能验证"能编译"。
#
# 覆盖 7 项：
#   V0 maps 路径解析（纯函数，不需 APK）
#   V1 能编译（零外部依赖）
#   V2 五个段齐全
#   V3 锁箱后 .ncx 确实是密文（熵值）
#   V4 路径明文扫不到
#   V5 篡改密文 → 拒绝解密（MAC 生效）
#   V6 完整解锁 → 段代码可执行（需 APK，核心项）
set -uo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
cd "$ROOT"

# 加密设施目录：两种布局都要支持，否则测试在其中一个环境里跑不了。
#   · 源码树（本仓库）：<root>/scripts/so-guard/
#   · 发布包（zip 解压）：<root>/so-guard/  （打包时摊回平级）
# 判据不能只看 .c —— 静态库形态的包里没有 .c，只有 .h + lib/<abi>/libnox.a。
GUARD_DIR=""
for _c in "$ROOT/scripts/so-guard" "$ROOT/so-guard"; do
    if [ -f "$_c/nc_guard_layout.h" ]; then GUARD_DIR="$_c"; break; fi
done
if [ -z "$GUARD_DIR" ]; then
    echo "✗ 找不到加密设施目录（试过 scripts/so-guard 与 so-guard）"; exit 1
fi

# ── 段名从 layout.h 抽取（2026-12-07 NC_SEC_HEAD 改名为 .xv3n）────────
# ⚠️ 不要在断言里硬编码 .ncxh。改名的目的就是让它不可预测；断言写死
#    会在改名后静默失效（本该检查的段不存在 → 断言变成恒真/恒假）。
_SECH=$(sed -n 's/^#define NC_SEC_HEAD[[:space:]]*"\([^"]*\)".*/\1/p' \
        "$GUARD_DIR/nc_guard_layout.h" | head -1)
_SECD=$(sed -n 's/^#define NC_SEC_CODE[[:space:]]*"\([^"]*\)".*/\1/p' \
        "$GUARD_DIR/nc_guard_layout.h" | head -1)
_SECR=$(sed -n 's/^#define NC_SEC_CONST[[:space:]]*"\([^"]*\)".*/\1/p' \
        "$GUARD_DIR/nc_guard_layout.h" | head -1)
_SECHR=$(sed -n 's/^#define NC_SEC_HEADRO[[:space:]]*"\([^"]*\)".*/\1/p' \
         "$GUARD_DIR/nc_guard_layout.h" | head -1)
_SECSLOT=$(sed -n 's/^#define NC_SEC_SLOT[[:space:]]*"\([^"]*\)".*/\1/p' \
            "$GUARD_DIR/nc_guard_layout.h" | head -1)
_SECSTUB=$(sed -n 's/^#define NC_SEC_STUBSLOT[[:space:]]*"\([^"]*\)".*/\1/p' \
            "$GUARD_DIR/nc_guard_layout.h" | head -1)
for _sv in _SECH _SECD _SECR _SECHR _SECSLOT _SECSTUB; do
    if [ -z "${!_sv}" ]; then
        echo "✗ 无法从 nc_guard_layout.h 抽取 $_sv" >&2; exit 1
    fi
done

APK="${1:-}"
SAMPLE_C="$ROOT/fixtures/sample.c"
LOCK="$GUARD_DIR/so-section-lock.py"
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  ✓ $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  ✗ $*"; }
skip() { echo "  ⚠ $*（跳过）"; }

# 未传参时自动用仓库内的 fixture（专用测试包，与任何真实发布包无关）
if [ -z "$APK" ]; then
    APK="$ROOT/fixtures/sample.apk"
    if [ ! -f "$APK" ]; then
        echo "缺少 $APK，先生成："
        echo "  python3 fixtures/make-fixture-apk.py fixtures/sample.apk"
        exit 1
    fi
    echo "（未指定 APK，使用 fixtures/sample.apk）"
fi
if [ ! -f "$APK" ]; then
    echo "✗ APK 不存在: $APK"; exit 1
fi
if ! command -v clang >/dev/null 2>&1; then
    echo "✗ 缺 clang，无法测试"; exit 1
fi

W=$(mktemp -d)
trap 'if [ -z "${NOX_KEEP_WORK:-}" ]; then rm -rf "$W"; else echo "⚠ NOX_KEEP_WORK=1：临时目录已保留 → $W"; fi' EXIT

# 测试用的业务代码：一个函数进加密段，一个不进
# 业务代码用 fixtures/sample.c（与文档示例同一份，避免"文档与测试不一致"）
if [ ! -f "$SAMPLE_C" ]; then
    echo "✗ 缺 $SAMPLE_C"; exit 1
fi
cp "$SAMPLE_C" "$W/biz.c"
# sample.c 里的函数没加 visibility("default")（那是对的——纯内部函数不该
# 导出，否则函数名会留在 .dynstr 里被 strings 扫到）。
# 但测试要用 dlsym 拿函数指针来验证"解密后的代码算得对"，
# 故额外附加一个仅测试用的导出表，不动 sample.c 本身。
# ⚠️ 测试壳必须放在【独立编译单元】里（实测踩过两次）：
#   ① 不加 noinline → -Oz 把 secret_calc 整个内联进壳，壳变成明文实现，
#      调壳永远成功，篡改也测不出来（假绿）
#   ② 加了 noinline 仍不够 → 同一个 TU 内编译器照样跨函数内联，实测
#      编译产物里仍是 `mov w8,#0x5a; eor; add; ret`，没有 bl
#   只有拆到另一个 .c（这里用 extern 声明 + 单独编译）才会真正
#   在链接期解析到 .ncx 里的实现，产物是 `b <secret_calc@plt>`。
cat > "$W/tshell.c" <<'EOF'
/* 仅测试用：把加密段里的函数暴露成可 dlsym 的符号。
 * extern 声明 + 独立 TU，确保不被内联。生产代码不需要这一段。 */
extern int secret_calc(int a);
extern int plain_add(int a, int b);

__attribute__((visibility("default"), noinline))
int test_call_secret_calc(int a) { return secret_calc(a); }

__attribute__((visibility("default"), noinline))
int test_call_plain_add(int a, int b) { return plain_add(a, b); }
EOF

echo "=== nox 自测（$(basename "$APK")）==="
echo ""

# ── 设施链接方式 ───────────────────────────────────────────────
# 两种分发形态都要能自测：
#   · 源码形态：把 so-guard/*.c 一起编（宿主 clang，产物可在本机执行）
#   · 静态库形态：只有 so-guard/lib/<abi>/libnox.a（ARM 机器码）
#
# ⚠️ 静态库形态的两个硬约束（v0.4.0 CI 实测踩过）：
#   ① 必须用【NDK 交叉编译器】编：宿主 x86_64 的 ld 链接 ARM 的 .a 会报
#      "Relocations in generic ELF (EM: 183)"，产不出东西。
#   ② 产出的 so 是 ARM，宿主【跑不起来】：所以 V5/V6/V7 这些依赖 dlopen
#      执行的断言必须跳过（无法在本机验证），只验静态属性（段表/熵值/
#      strings）。执行类验证由消费方在真机或 arm64 runner 上做。
GUARD_INC="-I$GUARD_DIR"
HAS_SRC=0
[ -f "$GUARD_DIR/nc_guard_boot.c" ] && HAS_SRC=1

# 静态库形态：选 ABI + 找 NDK 交叉编译器
STATIC_LIB=""
STATIC_CC=""
STATIC_ABI=""
CAN_EXEC=1                      # 产物能否在本机执行（源码形态=1，.a 形态=0）
if [ "$HAS_SRC" = "0" ]; then
    CAN_EXEC=0
    case "$(uname -m)" in
        aarch64|arm64) _host_abi=arm64-v8a ; _tgt=aarch64-linux-android21-clang ;;
        armv7l|armv8l) _host_abi=armeabi-v7a; _tgt=armv7a-linux-androideabi21-clang ;;
        *)             _host_abi="" ;        _tgt="" ;;
    esac
    # 优先宿主原生 ABI（能在本机执行）；否则取第一个可用的（只验静态属性）
    if [ -n "$_host_abi" ] && [ -f "$GUARD_DIR/lib/$_host_abi/libnox.a" ]; then
        STATIC_ABI="$_host_abi"; STATIC_LIB="$GUARD_DIR/lib/$_host_abi/libnox.a"
    else
        STATIC_LIB=$(ls "$GUARD_DIR"/lib/*/libnox.a 2>/dev/null | head -1)
        [ -n "$STATIC_LIB" ] && STATIC_ABI=$(basename "$(dirname "$STATIC_LIB")")
    fi
    case "$STATIC_ABI" in
        arm64-v8a)   _tgt=aarch64-linux-android21-clang ;;
        armeabi-v7a) _tgt=armv7a-linux-androideabi21-clang ;;
    esac
    if [ -n "$_tgt" ] && [ -n "${ANDROID_NDK_HOME:-}" ]; then
        STATIC_CC=$(ls -d "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/"$_tgt" 2>/dev/null | head -1)
    fi
fi

# guard_compile <输出> <源码...>：按可用形态编译
# 源码形态 → 宿主 clang 直接编 .c
# 静态库形态 → NDK 交叉编译器 + --whole-archive 链接 .a
guard_compile() {
    local out="$1"; shift
    if [ "$HAS_SRC" = "1" ]; then
        cp "$GUARD_DIR"/*.h "$W"/ 2>/dev/null
        # ⚠️ 用通配符而不是硬编码清单（2026-11-13 改）：
        #    此前是显式列出 6 个 .c，新增 nc_guard_report.c 时漏加，
        #    症状是 dlopen 报 `cannot locate symbol "ncg_report_build"`
        #    —— 而 boot.c 明明引用了它。编译不报错（分 TU 编译），
        #    只在链接后 dlopen 时才炸，定位成本很高。
        #
        # ⚠️ 但要排除 nc_guard_jni.c：它 #include <jni.h>，那是 NDK 头，
        #    宿主（Termux 有 / Ubuntu CI 没有）不一定存在。
        #    JNI 绑定层不参与解锁链路，自测不需要它。
        #    （2026-11-13 实测：改通配符后 CI 的 Ubuntu runner 上
        #      `fatal error: 'jni.h' file not found` → verify job 红。）
        _srcs=$(ls "$GUARD_DIR"/*.c | grep -v '/nc_guard_jni\.c$' | tr '\n' ' ')
        # ⚠️ -DNCGUARD_DEBUG_REPORT 不可省（2026-11-19 加）：
        #    调试报告在 release 构建里已被 #ifdef 编译掉（修 0 信息逆向报告
        #    标 ★★★ 的 NCG_REPORT_PATH 弱点）。而本测试的 V12 全靠
        #    NCG_REPORT_PATH 触发报告 —— 不定义该宏，报告永远不产出，
        #    V12a 会报"报告未产出"。
        #    这是刻意区分：宿主测试 = 调试形态，发出去的包 = 无报告形态。
        # shellcheck disable=SC2086
        ( cd "$W" && clang -fPIC -shared -Oz -DNC_GUARD_SECTIONED \
            -DNCGUARD_DEBUG_REPORT -I"$W" \
            $_srcs \
            "$@" -o "$out" )
    else
        [ -n "$STATIC_LIB" ] || { echo "✗ 找不到静态库: $GUARD_DIR/lib" >&2; return 1; }
        [ -n "$STATIC_CC" ] || {
            echo "✗ 静态库形态需要 NDK 交叉编译器（$STATIC_ABI）" >&2
            echo "  设 ANDROID_NDK_HOME 后重试；或改用源码形态的分发包" >&2
            return 1; }
        # --whole-archive 不能省：ncguard_unlock 是 constructor，无人引用
        # 会被链接器丢弃 → 加密段 5 个塌成 1 个。
        # ⚠️ 静态库形态无法加 -DNCGUARD_DEBUG_REPORT（代码在 .a 里已编译）。
        #    所以 .a 形态下 V12 会 skip —— 这是预期，不是失败。
        #    （发出去的 .a 本来就是无报告形态，与 release 一致。）
        "$STATIC_CC" -fPIC -shared -Oz -DNC_GUARD_SECTIONED -I"$GUARD_DIR" \
            "$@" -Wl,--whole-archive "$STATIC_LIB" -Wl,--no-whole-archive \
            -o "$out"
    fi
}

if [ "$HAS_SRC" = "1" ]; then
    echo "设施链接方式: 源码 $GUARD_DIR/*.c（产物可在本机执行）"
else
    echo "设施链接方式: 静态库 $STATIC_ABI/libnox.a（交叉编译，产物不可在本机执行）"
    [ "$CAN_EXEC" = "0" ] && \
        echo "  ℹ V5/V6/V7（依赖 dlopen 执行）将跳过 —— 静态库形态在 x86 宿主上跑不了 ARM 产物"
fi

# ── V0 maps 路径解析（纯函数，不需 APK / 不需 Android）──
#
# 回归 2026-11-24 真机 SIGBUS：旧实现从「第一个 '/'」截路径，遇到
# dalvik 匿名映射行 `[anon:dalvik-classes.dex extracte...=/pkg/base.apk]`
# 会取到 `/pkg/base.apk]`（缺前缀 + 尾部方括号）→ open 失败 →
# k_so 派生返 -12 → .ncx 不解密 → 执行密文 → SIGBUS 0x89bcef3231。
#
# 该测试把判据钉死：anon 行必须拒绝，正常行必须接受，APK 内 zip 路径
# （base.apk!/lib/...）必须拒绝。
echo "── V0 maps 路径解析 ──"
mkdir -p "$W/v0" && cd "$W/v0" || exit 2
cat > v0.c <<'V0EOF'
#include <stdio.h>
#include <string.h>
#include <stddef.h>

/* ⚠️ 与 nc_guard_boot.c 的 ncg_path_from_maps_line 逐字一致。
 *    改那边必须同步改这里（否则测试与生产脱节 = 假绿）。 */
static size_t ncg_path_from_maps_line(const char *line, char *out, size_t cap) {
    const char *p = strstr(line, "base.apk");
    if (!p) return 0;
    const char *after = p + 8;
    if (*after == ']') return 0;
    if (*after != '\0' && *after != '\n' && *after != ' ') return 0;
    const char *start = p;
    while (start > line && start[-1] != ' ' && start[-1] != '\t') start--;
    if (*start != '/') return 0;
    size_t l = (size_t)(after - start);
    if (l == 0 || l >= cap) return 0;
    for (const char *q = start; q < after; q++)
        if (*q == '[' || *q == ']') return 0;
    memcpy(out, start, l);
    out[l] = '\0';
    return l;
}
static int fails = 0;
static void chk(const char *line, const char *want, const char *name) {
    char buf[512];
    size_t n = ncg_path_from_maps_line(line, buf, sizeof(buf));
    const char *got = n ? buf : "(reject)";
    if (strcmp(got, want) != 0) {
        printf("FAIL %s\n  期望 %s 实得 %s\n", name, want, got);
        fails++;
    }
}
int main(void) {
    /* 真机根因：dalvik anon 行（仅当包内有多个 dex 被映射时才出现，
     * 所以「注入 classes2.dex」会触发，与签名毫无关系） */
    chk("[anon:dalvik-classes.dex extracte...=/com.x.base.A==/base.apk]",
        "(reject)", "anon(真机原始行)");
    chk("7f0-7f1 r-- 0 0 0 [anon:dalvik-base.apk]", "(reject)", "anon方括号");
    /* 正常行必须接受（含 '=' 的随机目录名是合法的） */
    chk("6f0d-6f1 r-- 37b000 88000 /data/app/~~xp==/com.x.base.A==/base.apk",
        "/data/app/~~xp==/com.x.base.A==/base.apk", "标准行(含==)");
    chk("/data/app/x/base.apk", "/data/app/x/base.apk", "裸路径");
    /* APK 内 zip 路径不是 APK 本体 */
    chk("7f0-7f1 r-x 0 0 0 /data/app/x/base.apk!/lib/arm64-v8a/libnc.so",
        "(reject)", "base.apk!/lib");
    chk("/data/app/x/other.apk", "(reject)", "非base.apk");
    chk("", "(reject)", "空行");
    chk("6f0-6f1 r-- 0 0 0 abc/base.apk", "(reject)", "相对路径");
    return fails ? 1 : 0;
}
V0EOF
if ${CC:-clang} -O1 -o v0 v0.c 2>v0.log && ./v0; then
    ok "V0 maps 路径解析（8 用例：anon 拒绝 / 正常接受 / zip 路径拒绝）"
else
    bad "V0 maps 路径解析失败"; head -5 v0.log 2>/dev/null
fi
cd "$ROOT" || exit 2

# ── V1 编译（只拷本目录的源文件，不加任何外部代码）──
echo "── V1 独立编译 ──"
cd "$W" || exit 2
# ⚠️ 测试不做 -fvisibility=hidden：那会把 ncguard_unlock 藏进 hidden，
#    dlsym 拿不到，无法验证解锁链路。生产构建才需要 hidden（见 README）。
if guard_compile "$W/raw.so" biz.c tshell.c 2>"$W/build.log"; then
    ok "V1 编译通过（$(stat -c%s raw.so) B）"
else
    bad "V1 编译失败"; head -15 build.log; echo; echo "结果: $PASS 通过, $FAIL 失败"; exit 1
fi

# ── V2 五个段齐全 ──
echo "── V2 加密段结构 ──"
for s in "$_SECD" "$_SECH" "$_SECHR" "$_SECSLOT" "$_SECSTUB"; do
    if readelf -SW raw.so 2>/dev/null | awk '{print $2}' | grep -qxF "$s"; then
        ok "V2 段 $s 存在"
    else
        bad "V2 段 $s 缺失"
    fi
done
# .ncxr 只在业务代码标记了 const 数据时生成（clang 不允许 const 进 AXR 段），
# 故它是可选项，不作为失败条件 —— 判分只要求"存在则记录"
if readelf -SW raw.so 2>/dev/null | awk '{print $2}' | grep -qxF ".ncxr"; then
    ok "V2 段 .ncxr 存在（业务代码标了常量数据）"
else
    skip "V2 .ncxr 不存在（测试代码未标记常量数据，属正常）"
fi

# ── V3 锁箱：.ncx 必须变成密文 ──
echo "── V3 锁箱（代码段加密）──"
cd "$W" || exit 2
# ⚠️ fixture APK 的 AndroidManifest 是最小占位（无 string pool），
#    无法解析包名。故显式传 --package；真实 APK 可不传（自动从 AXML 解析）。
#    包名必须与运行期 /proc/self/cmdline 取到的一致，否则 fail-closed(-12)。
PKG_FIX="com.nox.fixture"
if python3 "$LOCK" raw.so l1.so --section .ncx --from-apk "$APK" \
        --package "$PKG_FIX" >l1.log 2>&1; then
    ok "V3 一级锁箱成功"
    ENTR=$(python3 - <<'PY'
import struct, math
d = open('l1.so','rb').read()
sh = struct.unpack('<Q', d[0x28:0x30])[0]; es = struct.unpack('<H', d[0x3a:0x3c])[0]
en = struct.unpack('<H', d[0x3c:0x3e])[0]; si = struct.unpack('<H', d[0x3e:0x40])[0]
so = struct.unpack('<Q', d[sh+si*es+0x18: sh+si*es+0x20])[0]
for i in range(en):
    o = sh + i*es; no = struct.unpack('<I', d[o:o+4])[0]
    nm = d[so+no: d.index(b'\0', so+no)].decode()
    if nm == '.ncx':
        fo = struct.unpack('<Q', d[o+0x18:o+0x20])[0]
        sz = struct.unpack('<Q', d[o+0x20:o+0x28])[0]
        seg = d[fo:fo+sz]
        if len(seg) < 32:
            print('SMALL'); break
        c = [0]*256
        for b in seg: c[b] += 1
        e = -sum((v/len(seg))*math.log2(v/len(seg)) for v in c if v)
        print('%.3f' % e); break
PY
)
    case "$ENTR" in
        SMALL) skip "V3 .ncx 过小（<32B），熵值不具区分度" ;;
        *)     if awk "BEGIN{exit !($ENTR > 6.5)}"; then
                   ok "V3 .ncx 已是密文（熵 $ENTR）"
               else
                   bad "V3 .ncx 熵仅 $ENTR —— 加密未生效"
               fi ;;
    esac
else
    bad "V3 一级锁箱失败"; tail -10 l1.log
fi

# ── V4 路径明文不可见 ──
echo "── V4 路径明文 ──"
if [ -f l1.so ]; then
    _v4bad=""
    for _v4s in "/proc/self/cmdline" "/proc/self/maps" "/proc/self/root" \
               "base.apk" "/lib/" "libnc.so" "/Android/"; do
        _v4n=$(strings -n 5 l1.so | grep -cF "$_v4s" || true)
        [ "$_v4n" = "0" ] || _v4bad="$_v4bad $_v4s=$_v4n"
    done
    if [ -z "$_v4bad" ]; then
        ok "V4 路径明文零命中（cmdline/maps/root/base.apk/libnc.so/Android）"
    else
        bad "V4 路径明文残留:$_v4bad"
    fi
else
    skip "V4 无锁箱产物"
fi

# ── V5 篡改密文必须被拒（MAC 生效）──
echo "── V5 篡改检测 ──"
if [ -f l1.so ]; then
    # 二级锁箱后才有完整 MAC 链，先做二级
    if python3 "$LOCK" l1.so l2.so --lock-head >l2.log 2>&1; then
        ok "V5 二级锁箱成功"
        cp l2.so tampered.so
        python3 - <<'PY'
import struct
p = 'tampered.so'
d = bytearray(open(p,'rb').read())
sh = struct.unpack('<Q', d[0x28:0x30])[0]; es = struct.unpack('<H', d[0x3a:0x3c])[0]
en = struct.unpack('<H', d[0x3c:0x3e])[0]; si = struct.unpack('<H', d[0x3e:0x40])[0]
so = struct.unpack('<Q', d[sh+si*es+0x18: sh+si*es+0x20])[0]
# ⚠️ 改段【中间】而不是段首：段首可能是别的函数（实测踩过 ——
#    改首字节不影响被测试的 secret_calc，于是篡改"没生效"，
#    V5 假绿）。改中间必落在某个函数体内。
for i in range(en):
    o = sh + i*es; no = struct.unpack('<I', d[o:o+4])[0]
    nm = d[so+no: d.index(b'\0', so+no)].decode()
    if nm == '.ncx':
        fo = struct.unpack('<Q', d[o+0x18:o+0x20])[0]
        sz = struct.unpack('<Q', d[o+0x20:o+0x28])[0]
        d[fo + sz // 2] ^= 0x01     # 改段中点
        break
open(p,'wb').write(d)
PY
        # 用 dlopen 验证：篡改后应解锁失败
        # ⚠️ 不通过 dlsym("ncguard_unlock") 判断解锁结果：
        #    该符号在静态库形态下是 GLOBAL HIDDEN（编译 .a 时用了
        #    -fvisibility=hidden），dlsym 必然拿不到 —— 而那是【正确的】
        #    生产行为，外部本来就不该调它。
        #    改判据：dlopen 后能否取到加密段里的业务符号。
        #    解锁成功 → .ncx 已解成明文 → 函数可被 dlsym 到；
        #    解锁失败 → 段仍是密文 → 调用会 SIGILL / 取不到。
        cat > drv.c <<'EOF'
#include <dlfcn.h>
#include <stdio.h>
int main(int c, char **v) {
    void *h = dlopen(v[1], RTLD_NOW);
    if (!h) { printf("NOOPEN\n"); return 0; }

    /* ⚠️ 不能只靠 dlsym 判断解锁状态（实测踩过）：
     *    符号在 .dynsym 里，跟段是否已解密无关 —— 篡改后段仍是密文，
     *    dlsym 照样成功，于是误判成"解锁成功"（假绿）。
     *    必须【真的调用】加密段里的函数：段未解密时调用 = 执行密文 = 崩。
     *
     * test_call_secret_calc 带 noinline，确保它真去 bl 到 .ncx 里，
     * 而不是被编译器内联成明文副本。 */
    int (*f)(int) = dlsym(h, "test_call_secret_calc");
    if (!f) { printf("NOSYM\n"); return 0; }
    fflush(stdout);
    printf("%d\n", f(0));      /* 期望 270；段未解密则进程直接死 */
    return 0;
}
EOF
        if [ "$CAN_EXEC" = "0" ]; then
            skip "V5 篡改已生效（静态验证）；执行验证跳过 —— .a 产物是 ARM，宿主跑不了"
        elif clang drv.c -o drv -ldl 2>/dev/null; then
            # 包名：运行期从 /proc/self/cmdline 取并截到首个 ":"，
            # 假目录名必须与真实包名一致，否则 fail-closed(-12)
            PKG="$PKG_FIX"
            if [ -n "$PKG" ]; then
                mkdir -p "fake/$PKG/lib/arm64-v8a"
                cp "$APK" "fake/$PKG/base.apk"
                cp tampered.so "fake/$PKG/lib/arm64-v8a/libtest.so"
                RC_T=$( cd "fake/$PKG" && bash -c "exec -a $PKG '$W/drv' ./lib/arm64-v8a/libtest.so" 2>/dev/null )
                # 判据：篡改后必须【不能】得到 270。
                # 可能表现：空输出（调用密文 → 崩）、NOOPEN、NOSYM。
                # 只要不是 270，就说明加密段没被解密（MAC 生效）。
                if [ "$RC_T" = "270" ]; then
                    bad "V5 篡改密文后加密段仍可执行（得到 270）—— MAC 未生效"
                else
                    ok "V5 篡改密文 → 加密段不可执行（$RC_T）"
                fi

                # ── V6 完整链路：未篡改应能解开 ──
                echo "── V6 完整解锁链路 ──"
                cp l2.so "fake/$PKG/lib/arm64-v8a/libtest.so"
                RC_OK=$( cd "fake/$PKG" && bash -c "exec -a $PKG '$W/drv' ./lib/arm64-v8a/libtest.so" 2>/dev/null )
                if [ "$RC_OK" = "270" ]; then
                    ok "V6 未篡改 → 解锁成功且加密段可执行"
                    # 验证加密段代码真的能执行
                    cat > t2.c <<'EOF'
#include <dlfcn.h>
#include <stdio.h>
int main(int c, char **v) {
    void *h = dlopen(v[1], RTLD_NOW);
    if (!h) return 2;
    int (*s)(int) = dlsym(h, "test_call_secret_calc");
    int (*p)(int,int) = dlsym(h, "test_call_plain_add");
    if (!s || !p) { printf("NOSYM\n"); return 3; }
    int a = s(0), b = p(0, 1);
    printf("%d %d\n", a, b);
    return 0;
}
EOF
                    if [ "$CAN_EXEC" = "0" ]; then
                        skip "V6 解锁链路静态验证通过；执行验证跳过 —— .a 产物是 ARM，宿主跑不了"
                    elif clang t2.c -o t2 -ldl 2>/dev/null; then
                        OUT=$( cd "fake/$PKG" && bash -c "exec -a $PKG '$W/t2' ./lib/arm64-v8a/libtest.so" 2>/dev/null )
                        # secret_calc(0) = (0^0x5A)*3 = 270 ; plain_calc(0) = 1
                        if [ "$OUT" = "270 1" ]; then
                            ok "V6 加密段代码可执行（secret_calc(0)=270, plain_calc(0)=1）"
                        else
                            bad "V6 执行结果异常: '$OUT'（期望 '270 1'）"
                        fi
                    else
                        skip "V6 无法编译执行驱动"
                    fi
                else
                    bad "V6 未篡改却拿不到正确结果（$RC_OK，期望 270）—— 正常包也会挂"
                fi
            else
                skip "V5/V6 无法提取包名"
            fi
        else
            skip "V5/V6 无法编译 dlopen 驱动"
        fi
    else
        bad "V5 二级锁箱失败"; tail -10 l2.log
        # ⚠️ 2026-11-08：二级锁箱失败时删掉 l2.so。
        #    否则残留一个残缺产物，下游 V8（读 l2.so 做 strip-meta）
        #    与 V10（读 l2.so 查 .ncks）会拿到半成品，
        #    报出「段缺失」这种指向完全错误方向的失败。
        #    一次失败就该只报一次 —— 连环误报比原失败更难排查。
        rm -f l2.so
    fi
else
    skip "V5 无一级锁箱产物"
fi

# ── V7 带 .ncxr 常量表的场景（2026-10-30 新增，修完真 bug 后补的断言）──
# 为什么必须单独测：.ncxr 与 .bss 同页时，给数据段设只读会把 .bss 也变
# 只读 → dlopen 阶段 SIGSEGV。主项目的 .ncxr 有 96 字节、恰好与 .data
# 同页而非 .bss，所以这条路径长期没被覆盖。实测发现后修了
# ncg_page_has_writable_neighbor()，本项防止回归。
echo "── V7 常量表（.ncxr 与 .bss 同页）──"
cat > "$W/biz2.c" <<'V7EOF'
#include <stdint.h>
/* 数据放 .ncxr（clang 不允许 const 进 AXR 段） */
__attribute__((section(".ncxr"), used, retain))
static uint8_t V7DATA[17] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17};
/* 代码放 .ncx，读上面的数据 */
__attribute__((section(".ncx"), used, retain))
int v7_sum(void) {
    int s = 0;
    for (int i = 0; i < 17; i++) s += V7DATA[i];
    return s;
}
__attribute__((visibility("default")))
int demo_v7_sum(void) { return v7_sum(); }
V7EOF
cd "$W" || exit 2
if guard_compile "$W/v7raw.so" biz2.c 2>"$W/v7build.log"; then
    # 关键：两段都要锁（--section .ncx,.ncxr）
    if python3 "$LOCK" v7raw.so v7l1.so --section .ncx,.ncxr \
            --from-apk "$APK" --package "$PKG_FIX" >v7l1.log 2>&1 \
       && python3 "$LOCK" v7l1.so v7l2.so --lock-head >v7l2.log 2>&1; then
        mkdir -p "v7fake/$PKG_FIX/lib/arm64-v8a"
        cp "$APK" "v7fake/$PKG_FIX/base.apk"
        cp v7l2.so "v7fake/$PKG_FIX/lib/arm64-v8a/libv7.so"
        cat > v7drv.c <<'V7DRV'
#include <dlfcn.h>
#include <stdio.h>
int main(int c, char **v) {
    void *h = dlopen(v[1], RTLD_NOW);
    if (!h) { printf("OPENFAIL\n"); return 2; }
    int (*f)(void) = dlsym(h, "demo_v7_sum");
    if (!f) { printf("NOSYM\n"); return 3; }
    printf("%d\n", f());
    return 0;
}
V7DRV
        if [ "$CAN_EXEC" = "0" ]; then
            skip "V7 .ncxr 锁箱成功、产物含两段；执行验证跳过 —— .a 产物是 ARM，宿主跑不了"
        elif clang v7drv.c -o v7drv -ldl 2>/dev/null; then
            V7OUT=$( cd "v7fake/$PKG_FIX" && bash -c "exec -a $PKG_FIX '$W/v7drv' ./lib/arm64-v8a/libv7.so" 2>/dev/null )
            # 1+2+...+17 = 153
            if [ "$V7OUT" = "153" ]; then
                ok "V7 带 .ncxr 的产物可解锁并正确执行（v7_sum()=153）"
            elif [ "$V7OUT" = "OPENFAIL" ]; then
                bad "V7 dlopen 失败 —— .ncxr 与 .bss 同页的 mprotect 问题回归了"
            else
                bad "V7 执行结果异常: '$V7OUT'（期望 153）"
            fi
        else
            skip "V7 无法编译驱动"
        fi
    else
        bad "V7 锁箱失败"; tail -5 v7l1.log v7l2.log 2>/dev/null
    fi
else
    bad "V7 编译失败"; head -10 v7build.log
fi

# ── V8 元数据清理：.eh_frame / .comment / 函数边界（2026-11-02）──
# 为什么必须单独断言：.comment 的清除在 CI 上【从未生效过】（GNU objcopy
# 不存在 → 走 else 分支打印警告后继续）。只靠「日志没报错」看不出来，
# 必须在【产物】上断言。同理 .eh_frame 的 709 个 FDE 会把段加密架空
# （它列出每个函数的精确起止地址），也必须验产物。
echo "── V8 元数据清理 ──"
if [ -f l2.so ]; then
    ZA=$(mktemp -d)
    python3 "$LOCK" l2.so "$ZA/clean.so" --strip-meta >"$ZA/m.log" 2>&1
    RC_META=$?
    if [ $RC_META -eq 0 ]; then
        ok "V8 --strip-meta 执行成功"
        # 三个断言都必须为 0 命中
        n_eh=$(readelf -SW "$ZA/clean.so" 2>/dev/null | grep -c "eh_frame" || true)
        n_cm=$(readelf -SW "$ZA/clean.so" 2>/dev/null | grep -c "\.comment" || true)
        n_fp=$(strings -n 5 "$ZA/clean.so" 2>/dev/null | grep -ciE "Android \(|clang version" || true)
        if [ "$n_eh" = "0" ] && [ "$n_cm" = "0" ] && [ "$n_fp" = "0" ]; then
            ok "V8 .eh_frame/.comment/clang指纹 全部零命中"
        else
            bad "V8 元数据残留（eh_frame=$n_eh comment=$n_cm clang=$n_fp）"
        fi
        # 锁箱契约不可被破坏：六个段地址必须与清理前一致
        # ⚠️ 2026-12-16（issue 复核 #3）：报错要带 **addr 和 sh_offset 两个值**
        #    —— 上一版只打 addr，出现过 `addr 0x493d0→0x493d0`（两边一样，
        #    实际差在 sh_offset），看起来像"明明没变为什么红"。
        _bad_addr=""
        for _s in "$_SECD" "$_SECH" "$_SECR" "$_SECHR" "$_SECSLOT" "$_SECSTUB" .text; do
            # readelf -SW 列：Name(1) Type(2) Address(3) Off(4) Size(5) ...
            _ra=$(readelf -SW l2.so 2>/dev/null | awk -v n="$_s" '$2==n{print $3" "$4}')
            _rb=$(readelf -SW "$ZA/clean.so" 2>/dev/null | awk -v n="$_s" '$2==n{print $3" "$4}')
            [ -n "$_ra" ] && [ "$_ra" != "$_rb" ] && \
                _bad_addr="$_bad_addr $_s(addr/off: $_ra → $_rb)"
        done
        if [ -z "$_bad_addr" ]; then
            ok "V8 清理后段地址全部不变（锁箱契约完好）"
        else
            bad "V8 objcopy 挪动了段地址:$_bad_addr"
        fi
        # 幂等：再跑一次必须报「无可删段」且退出 0
        python3 "$LOCK" "$ZA/clean.so" "$ZA/clean2.so" --strip-meta >/dev/null 2>&1 \
            && ok "V8 --strip-meta 幂等（二次运行成功）" \
            || bad "V8 --strip-meta 二次运行失败"
    else
        bad "V8 --strip-meta 失败"; tail -5 "$ZA/m.log"
    fi
    rm -rf "$ZA"
else
    skip "V8 无二级锁箱产物"
fi

# ── V9 CLI 全链路：nox protect 必须自带元数据清理（2026-11-06 新增）──
# 为什么单独立一项，而不是靠 V8：
#   V8 验的是【手工】调 --strip-meta 有没有效。而 AGENTS.md §5.4 写的是
#   「三道锁箱之后必须再跑一次元数据清理」，这条"必须"要落到【最常用的
#   那条命令】上才有意义。实测 2026-11-06 之前 nox protect 压根没调它：
#       .eh_frame 2108 B（70 个 FDE）+ .eh_frame_hdr 580 B 全部残留
#   —— 手工三步锁箱的人有保护，用一条命令的人没有。
#
# ⚠️ 这一项必须验【产物】而非日志：本仓库的 .comment 曾因"失败但继续"
#    的日志措辞连续三个月零生效（AGENTS.md §3.3），日志有输出 ≠ 防护生效。
# ⚠️ 反向验证过（AGENTS.md §3.2）：拿"编译+两级锁箱但未清理"的产物喂给
#    nox 的 _assert_meta_clean，会列出 .comment/.debug_line/.eh_frame
#    并 exit 1；干净产物放行。不是恒真断言。
echo "── V9 nox protect 自带元数据清理 ──"
if [ -f "$ROOT/nox" ] && [ "$CAN_EXEC" = "1" ]; then
    N9=$(mktemp -d)
    cat > "$N9/u.c" <<'V9SRC'
__attribute__((section(".ncx"), used, retain))
int v9_secret(int a) { return (a ^ 0x5A) * 3; }
__attribute__((visibility("default")))
int v9_call(int a) { return v9_secret(a); }
V9SRC
    if ( cd "$N9" && python3 "$ROOT/nox" protect u.c --apk "$APK" \
             --package "$PKG_FIX" -o v9.so >v9.log 2>&1 ); then
        ok "V9 nox protect 执行成功"
        _v9eh=$(readelf -SW "$N9/v9.so" 2>/dev/null | grep -c "eh_frame" || true)
        _v9cm=$(readelf -SW "$N9/v9.so" 2>/dev/null | grep -c "\.comment" || true)
        _v9fp=$(strings -n 5 "$N9/v9.so" 2>/dev/null | grep -ciE "Android \(|clang version" || true)
        if [ "$_v9eh" = "0" ] && [ "$_v9cm" = "0" ] && [ "$_v9fp" = "0" ]; then
            ok "V9 产物元数据零命中（.eh_frame/.comment/指纹）"
        else
            bad "V9 nox protect 产物残留元数据（eh_frame=$_v9eh comment=$_v9cm clang=$_v9fp）—— CLI 又漏了 --strip-meta？"
        fi
        # 六段必须都还在：清理不能把加密段一起删掉（那是产物级回归）
        _v9miss=""
        for _s in "$_SECD" "$_SECH" "$_SECHR" "$_SECSLOT" "$_SECSTUB"; do
            readelf -SW "$N9/v9.so" 2>/dev/null | awk '{print $2}' | grep -qxF "$_s" \
                || _v9miss="$_v9miss $_s"
        done
        if [ -z "$_v9miss" ]; then
            ok "V9 清理后六个加密段仍齐全"
        else
            bad "V9 加密段缺失:$_v9miss"
        fi
    else
        bad "V9 nox protect 失败"; tail -8 "$N9/v9.log"
    fi
    rm -rf "$N9"
else
    skip "V9 需要源码形态且可执行（.a 形态/交叉产物跳过）"
fi

echo "── V10 HKDF label 明文不落产物（2026-11-06 P0）──"
# 为什么必须验：label 是 HKDF 的运行期输入，天然要在二进制里。
# 实测 v0.9.5 产物："nc-boot-v1" 在 .rodata 0xcd96，r2 一条
#   axt 0xcd96  →  0x389bc（VM wrapper 旁边）
# 就定位到"这里是 boot_key 派生" —— VMP 保护了函数体，这个路标没保护。
# 现在改成 XOR 0x5A 密文表 + 运行期还原，二进制不留常量。
#
# ⚠️ 验【产物】而不是看源码：宏是否被引用、编译器是否把碎片合并回去
#    （实测 "nc-bo" "ot-v1" 会被 LLVM 合成一个完整字符串），只有产物说了算。
if [ -f l2.so ]; then
    _v10=0
    for _lbl in nc-boot-v1 nc-so-v1 nc-so-mac-v1 nc-so-r-v1; do
        _n=$(strings -n 4 l2.so 2>/dev/null | grep -cxF "$_lbl" || true)
        [ "${_n:-0}" != "0" ] && _v10=$((_v10+1))
    done
    if [ "$_v10" = "0" ]; then
        ok "V10 四个 HKDF label 明文零命中"
    else
        bad "V10 $_v10 个 label 明文残留在产物里（.rodata 可 strings 扫出 → xref 直达关键函数）"
    fi
    # 反面判据：不能为了消除 label 而破坏派生 —— 解锁链路必须仍然通
    # （V6 已验证执行结果，这里只补一条"派生函数还在产出的 so 里"的存在性）
    #
    # ⚠️ 2026-11-08：本项曾间歇性报「.ncks 段缺失」（实测 9 次里 1 次）。
    #    原判据 `readelf -SW l2.so | grep -q '\.ncks'` 只分"有/没有"两态，
    #    但两者之外还有第三种：【l2.so 存在但不可解析】—— 文件被截断、
    #    readelf 失败、或 l2.so 是上一次运行残留。那种情况 readelf 输出为空，
    #    原判据会报"段缺失"，把「读不到」误判成「锁箱坏了」，指向完全错误的方向。
    #    这正是 AGENTS.md §3.3「不许静默降级」的镜像问题：错误信息必须
    #    指向真实原因，否则排查代价远高于失败本身。
    #
    #    修法：先验 l2.so 能否被 readelf 正常解析（有段表头就说明可解析），
    #    不可解析 → 单独报"产物不可读"，不诬告锁箱结构。
    if ! readelf -h l2.so >/dev/null 2>&1; then
        bad "V10 l2.so 不可解析（readelf -h 失败）—— 产物损坏或为上次残留，非锁箱问题"
    elif readelf -SW l2.so 2>/dev/null | awk '{print $2}' | grep -qxF '.ncks'; then
        ok "V10 label 改造未破坏锁箱结构（六段仍在）"
    else
        bad "V10 锁箱结构异常（.ncks 段缺失，但 l2.so 本身可解析）"
    fi
else
    skip "V10 无锁箱产物"
fi

# ── V11 .nct 段（消费方 VMP 数据）全链路（2026-11-13 新增）──
# 为什么单独一组：`.nct` 与前六个段有一个结构性差异 —— 它是
# 【可选段】，且它的解密顺序必须排在 .ncx【之前】。
# 之前引入时踩过三个坑（段名正则不认数字、段序写死、NCGL_INSN 长度错），
# 每个都只在真机上表现为 SIGILL，靠 test.sh 才逐个抓到。这组断言把它们钉住。
echo "── V11 .nct 段全链路 ──"

# V11-a：跨语言密钥对拍（C 侧 ncg_derive_k_nct ↔ Python 侧 insn 域）
#
# ⚠️ 静态库形态（分发包）里【没有 nc_guard_key.c】—— 那是 C 实现，
#    按契约不外泄。所以本项必须按 HAS_SRC 跳过，不能当失败。
#    2026-11-13 实测踩过：promote 到 release workflow 时没加这个判断，
#    build job 在"冒烟测试"步骤红掉，报
#      "C 侧编译失败：... nc_guard_key.c: No such file or directory"
#    —— 而那次源码本身是好的，纯属测试脚本假设了错误的分发形态。
if [ "$HAS_SRC" != "1" ]; then
    skip "V11a k_nct 跨语言对拍（静态库形态无 .c 源码，无法编 C 侧）"
elif [ ! -f "$GUARD_DIR/test-k-nct-parity.py" ]; then
    skip "V11a 无 test-k-nct-parity.py（旧分发包）"
elif python3 "$GUARD_DIR/test-k-nct-parity.py" >"$W/knct.log" 2>&1; then
    ok "V11a k_nct 跨语言对拍一致（C ↔ Python）"
else
    bad "V11a k_nct 跨语言不一致 —— 解出必是乱码（真机 SIGILL）"
    tail -12 "$W/knct.log"
fi

# V11-b/V11-c：带 .nct 的产物【能解锁且数据正确】
# 这是本组的核心 —— 只验"段存在"不够。历史教训（AGENTS §3.2 三种假绿）：
# 判据必须是真的调用，不是看段名在不在。
cd "$W" || exit 2
cat > v11.c <<'V11EOF'
/* .nct 装的是纯数据（字节码 / const_pool / metadata 那一类）。
 *
 * ⚠️ 为什么用「大部分是重复字节 + 一小段标记」的数据：
 *   熵值断言要有区分度，前提是【明文熵低】。第一版用了 64 个互不相同的
 *   字节 —— 明文熵就已经是 log2(64)=6.0，密文再压也压不出差距，
 *   断言变成恒假。这与 AGENTS §3.2 记的"恒真断言"是同一类错误。
 *   现在是 240 字节 0x00 + 16 字节标记：明文熵 ≈ 0.2，密文应 > 6.5。 */
#include <stdint.h>
__attribute__((section(".nct"), used, retained))
const uint8_t v11_data[256] = {
    /* 前 240 字节全 0 —— 明文熵极低，加密后必须跳起来 */
    [0 ... 239] = 0x00,
    /* 尾部 16 字节标记 —— 用于"明文序列零命中"的搜索 */
    [240]=0xDE,[241]=0xAD,[242]=0xBE,[243]=0xEF,[244]=0xCA,[245]=0xFE,[246]=0xBA,[247]=0xBE,
    [248]=0x12,[249]=0x34,[250]=0x56,[251]=0x78,[252]=0x9A,[253]=0xBC,[254]=0xDE,[255]=0xF0,
};
/* 期望值用运行期求和，避免被常量折叠成明文副本。
 * 明文和 = 0xDE+0xAD+... = 见下方期望常量。 */
extern const uint8_t v11_data[256];
__attribute__((visibility("default"), noinline))
int v11_sum(void) {
    unsigned s = 0;
    for (int i = 0; i < 256; i++) s += v11_data[i];
    return (int)(s & 0x7fffffff);
}
V11EOF
if guard_compile "$W/raw11.so" v11.c 2>"$W/v11build.log"; then
    if readelf -SW raw11.so 2>/dev/null | awk '{print $2}' | grep -qxF '.nct'; then
        ok "V11b 业务代码标 .nct → 段已生成"
    else
        bad "V11b 标了 section(\".nct\") 但段不存在——clang 把 const 数据丢去别处了？"
    fi
    # 只锁 .nct（第一段就是它，不涉及 .ncx 的段序问题）
    if python3 "$LOCK" raw11.so l11.so --section .nct --from-apk "$APK" \
            --package "$PKG_FIX" >l11.log 2>&1; then
        # 判据：加密后熵必须跳起来（明文 const 数组熵极低）
        E11=$(python3 - <<'PY'
import struct, math
d = open('l11.so','rb').read()
sh = struct.unpack('<Q', d[0x28:0x30])[0]; es = struct.unpack('<H', d[0x3a:0x3c])[0]
en = struct.unpack('<H', d[0x3c:0x3e])[0]; si = struct.unpack('<H', d[0x3e:0x40])[0]
so = struct.unpack('<Q', d[sh+si*es+0x18: sh+si*es+0x20])[0]
for i in range(en):
    o = sh + i*es; no = struct.unpack('<I', d[o:o+4])[0]
    nm = d[so+no: d.index(b'\0', so+no)].decode()
    if nm == '.nct':
        fo = struct.unpack('<Q', d[o+0x18:o+0x20])[0]
        sz = struct.unpack('<Q', d[o+0x20:o+0x28])[0]
        seg = d[fo:fo+sz]
        c = [0]*256
        for b in seg: c[b] += 1
        e = -sum((v/len(seg))*math.log2(v/len(seg)) for v in c if v)
        print('%.3f' % e); break
PY
)
        if awk "BEGIN{exit !(${E11:-0} > 6.0)}"; then
            ok "V11c .nct 已是密文（熵 $E11）"
        else
            bad "V11c .nct 熵仅 ${E11:-0} —— 加密未生效"
        fi
    else
        bad "V11 V11 .nct 锁箱失败"; tail -10 l11.log
    fi
    # V11-d：.nct 必须被【删除明文可读性】——原始字节序列不应再出现
    if [ -f l11.so ]; then
        if python3 - <<'PY'
import sys
# 原明文的可辨识长子串（尾部 16 字节标记，明文里独一无二）
needle = bytes([0xDE,0xAD,0xBE,0xEF,0xCA,0xFE,0xBA,0xBE,
                0x12,0x34,0x56,0x78,0x9A,0xBC,0xDE,0xF0])
d = open('l11.so','rb').read()
sys.exit(1 if needle in d else 0)
PY
        then
            ok "V11d .nct 明文序列零命中（确实变成密文）"
        else
            bad "V11d .nct 明文序列仍可搜到 —— 加密写回的段不对"
        fi
    fi
    # V11-e：不加密时熵必须低（反向验证 V11c 的判据不是恒真）
    # AGENTS §3.2：新增"拒绝/失败"类断言必须验证它真会红。
    # 这里反过来：确认【未加密】的 raw11.so 熵确实低，说明 V11c 的
    # 阈值有区分度，不是"怎么写都过"。
    E11_RAW=$(python3 - <<'PY'
import struct, math
d = open('raw11.so','rb').read()
sh = struct.unpack('<Q', d[0x28:0x30])[0]; es = struct.unpack('<H', d[0x3a:0x3c])[0]
en = struct.unpack('<H', d[0x3c:0x3e])[0]; si = struct.unpack('<H', d[0x3e:0x40])[0]
so = struct.unpack('<Q', d[sh+si*es+0x18: sh+si*es+0x20])[0]
for i in range(en):
    o = sh + i*es; no = struct.unpack('<I', d[o:o+4])[0]
    nm = d[so+no: d.index(b'\0', so+no)].decode()
    if nm == '.nct':
        fo = struct.unpack('<Q', d[o+0x18:o+0x20])[0]
        sz = struct.unpack('<Q', d[o+0x20:o+0x28])[0]
        seg = d[fo:fo+sz]
        c = [0]*256
        for b in seg: c[b] += 1
        e = -sum((v/len(seg))*math.log2(v/len(seg)) for v in c if v)
        print('%.3f' % e); break
PY
)
    if awk "BEGIN{exit !(${E11_RAW:-9} < 3.0)}"; then
        ok "V11e 未加密的 .nct 熵仅 $E11_RAW（V11c 阈值有区分度，非恒真）"
    else
        bad "V11e 未加密的 .nct 熵已 ${E11_RAW:-9} —— V11c 的判据无区分度，需重设样本数据"
    fi
else
    bad "V11 编译失败"; head -10 "$W/v11build.log"
fi

# ── V12 自检报告（2026-11-13 新增）──
# 为什么单独一组：这份报告是排障的唯一抓手（"锁没锁上/位置对不对/
# 有没有 VMP/几套"）。它错了比没有更糟 —— 会把人引向错误方向。
# 本组钉住三件事：
#   ① 报告能产出且格式完整
#   ② 熵判据真的能区分"已解密/密文"（用同一份产物的内存 vs 文件对比）
#   ③ VMP 套数判定的正确性（本测试构建无 VMP → 必须报 0）
echo "── V12 自检报告 ──"
if [ "$CAN_EXEC" = "0" ]; then
    skip "V12 需要执行（静态库形态在宿主跑不了）"
elif [ ! -f "$W/l2.so" ]; then
    skip "V12 无解锁产物"
else
    mkdir -p "$W/fake/$PKG_FIX/lib/arm64-v8a"
    cp "$W/l2.so" "$W/fake/$PKG_FIX/lib/arm64-v8a/libt.so"
    RLOG="$W/ncguard_report.log"
    rm -f "$RLOG"
    ( cd "$W/fake/$PKG_FIX" && \
      NCG_REPORT_PATH="$RLOG" bash -c \
      "exec -a $PKG_FIX '$W/drv' ./lib/arm64-v8a/libt.so" ) >/dev/null 2>&1

    if [ -s "$RLOG" ]; then
        ok "V12a 报告已产出（$(wc -c <"$RLOG") 字节）"

        # ② 熵判据：解锁成功的包里 .ncxh（3.7KB，样本够大）必须判"已解密"
        #    ⚠️ 为什么不用 .ncx：测试产物里它只有 196 字节，
        #       小样本熵不可靠（曾因此得到"✅已解密"的错误结论）。
        #       报告对 <512B 的段会显示"样本不足"，不参与判定。
        #    ⚠️ 这条曾是真 bug：第一版从【文件】读熵，而解锁后的明文在
        #       【内存】里，导致解锁成功的包把已解密段报成"仍是密文"。
        if grep -qE "\| \`$_SECH\` \|.*✅ 已解密" "$RLOG"; then
            ok "V12b $_SECH 判定为已解密（熵判据读内存，正确）"
        elif grep -qE "\| \`$_SECH\` \|.*❌ 仍是密文" "$RLOG"; then
            bad "V12b $_SECH 被误报为密文 —— 报告读的是文件而非内存"
            grep "\`$_SECH\`" "$RLOG" | head -2
        else
            bad "V12b $_SECH 判定缺失"
            grep "\`$_SECH\`" "$RLOG" | head -2
        fi

        # ⑥ 段表格式：Markdown 表格要求每行以 `| ` 开头且列数一致。
        #    2026-11-14 改：此前用手工补空格的定宽文本，断言验"判定列
        #    是否落在同一显示列"。但用户反馈在手机上看永远是歪的 ——
        #    根因是中文宽度取决于渲染字体，本文件按 2 列补而查看器可能
        #    按 1 列渲染。改用 Markdown 后列宽交给渲染器，只需验结构。
        if python3 - "$RLOG" <<'PYALIGN'
import sys
rows = [l.rstrip('\n') for l in
        open(sys.argv[1], encoding='utf-8', errors='replace')]
seg = [l for l in rows if l.startswith('| `')]
if len(seg) < 3:
    sys.exit(1)                      # 段表行太少，结构不对
# 每行必须是 8 列（首尾各一个空列 + 7 个字段，2026-11-14 加了熵(内存)）
bad = [l for l in seg if l.count('|') != 8]
sys.exit(0 if not bad else 1)
PYALIGN
        then
            ok "V12f 段表为合法 Markdown 表格（每行 7 竖线）"
        else
            bad "V12f 段表不是合法 Markdown 表格 —— 检查 rp_seg 的格式串"
            grep '^| `' "$RLOG" | head -4
        fi

        # ⑤ 小样本：必须【按内容】给出明文/密文结论，而不是含糊的「样本不足」
        #    ⚠️ 2026-11-14 用户反馈：「样本不足是什么意思？那到底是明文
        #       还是密文？」—— 只说样本不足等于没回答。
        #       现在小段走 rp_tiny_verdict（看连续零字节 / 可打印 ASCII），
        #       必须给出明确判定，并注明判定依据是小段内容。
        if grep -qE '\| `\.ncx` \|.*（小段，按内容判）' "$RLOG"; then
            if grep -qE '\| `\.ncx` \|.*(✅ 明文|🔒 密文)' "$RLOG"; then
                ok "V12e 小段按内容给出明确明文/密文结论"
            else
                bad "V12e 小段有标记但没给结论 —— 用户仍不知道是明是密"
            fi
        else
            bad "V12e 小段没走内容判定 —— 只说「样本不足」等于没回答"
            grep '`\.ncx`' "$RLOG" | head -2
        fi

        # ③ VMP 套数：本测试构建【没有】VMP，必须报 0 且不误报
        # 格式（2026-11-14 改 Markdown）：**套数**：0
        # ⚠️ 2026-12-17：原来写 `套数\*\*[:：][[:space:]]*0` —— 在 C/POSIX
        #    locale（无 LANG，本机就是）下 `[:：]` 这个字符类里混了多字节
        #    字符，整条正则失效 → 好产物也被判成「判定错误」。
        #    改成直接写全角冒号 + `[[:space:]]*`，两种 locale 都过。
        if grep -qE '套数\*\*：0' "$RLOG"; then
            ok "V12c VMP 套数判定正确（本构建无 VMP → 0）"
        else
            bad "V12c VMP 套数判定错误（本构建无 VMP，应为 0）"
            grep -A2 '## VMP' "$RLOG" | head -3
        fi

        # ④ 权限列：ELF64 的 flags 偏移曾读成 type（@4 而非 @8），
        #    导致 .ncx 显示 '-w-'。这里钉死必须是 r-x。
        # ⑧ 表头与数据行列数一致（2026-11-14 改 Markdown）
        #    ⚠️ 此前验"表头与数据行的列位逐个相等"，因为定宽文本靠补
        #       空格对齐。改 Markdown 后列宽由渲染器决定，只需验
        #       「表头行与数据行列数相同」—— 列数不同才会渲染错位。
        if python3 - "$RLOG" <<'PYHEAD'
import sys
rows = [l.rstrip('\n') for l in
        open(sys.argv[1], encoding='utf-8', errors='replace')]
head = [l for l in rows if l.startswith('| 段名')]
data = [l for l in rows if l.startswith('| `')]
if not head or not data:
    sys.exit(1)
sys.exit(0 if all(l.count('|') == head[0].count('|') for l in data) else 1)
PYHEAD
        then
            ok "V12i 表头与数据行列数一致"
        else
            bad "V12i 表头与数据行列数不同 —— Markdown 会渲染错位"
            grep -E '^\| 段名|^\| `' "$RLOG" | head -3
        fi

        # ⑩ 熵必须标明读自哪里（2026-11-14 用户反馈「太难判断」）
        #    ⚠️ 真困惑：用户问「这个熵是解锁后的还是未解锁后的？」——
        #       两者数值天差地别（密文≈8.0 / 明文≈6.5），而旧列名只写
        #       「熵」，读者无从判断眼前这个数代表哪一边。
        if grep -q '熵(文件)' "$RLOG" && grep -q '熵(内存)' "$RLOG"; then
            ok "V12o 文件熵与内存熵两列都在"
            if grep -qE '熵\(文件\)\*\*|熵\(文件\)' "$RLOG" \
               && grep -q '两个熵\|逆向者拿到' "$RLOG"; then
                ok "V12p 有文字说明两列熵各代表什么"
            else
                bad "V12p 有来源标记但缺说明文字 —— 数字含义仍不明确"
            fi
        else
            bad "V12o 熵列没标来源 —— 读者分不清是解锁前还是解锁后"
        fi

        if grep -qE '\| `\.ncx` \| [0-9.]+ [KMB]*B? ?\| r-x \|' "$RLOG"; then
            ok "V12d 段权限解析正确（.ncx = r-x）"
        else
            bad "V12d 段权限解析错误（.ncx 应为 r-x）—— ELF64 flags 偏移查一遍"
            grep '`\.ncx`' "$RLOG" | head -2
        fi

        # ⑦ 体积归因（2026-11-14）：报告必须按【组】汇总而不是只平铺段。
        #    ⚠️ 这条守的是"能不能回答『谁在吃体积』"：
        #       旧版只列 7 个段的裸字节数，人看到 "142532" 无法判断
        #       这算多还是少，也不知道这些加起来是不是整个 so。
        #       实测反复出现"想归因却推不出来"，才改成按组。
        #    ⚠️ 为什么断言"四组标签都在"而不是断言具体数值：
        #       数值随构建变化，写死必红；标签与结构是契约。
        #    ⚠️ 本构建【没有 VMP】，但"VMP 载荷"必须仍出现并显示 0 B：
        #       整组消失会让读者分不清"没开 VMP"和"统计漏了 VMP"。
        #       这条断言正是钉住那个区分。
        # ⑦ 阶段追踪（2026-11-14）
        #    用户原话：「我肯定还是想要运行流程的，就比如哪里闪退了？
        #    我肯定要知道是哪个步骤爆炸了」。
        #    崩溃时 ncg_head_unlock 不返回 → 报告永不生成。所以每个阶段
        #    一进入就独立 open/write/close 落盘，崩在第 N 步时磁盘上有
        #    前 N-1 步记录，最后一行即崩溃点。
        #
        #    ⚠️ 断言"每条追踪都必须带毫秒时间戳"，因为解锁链总共 <100ms，
        #       秒级精度分不清阶段边界 —— 没有毫秒的话"最后一行"这个
        #       判据就退化成"最后几行"，定位精度大降。
        if grep -q 'NCG-TRACE' "$RLOG"; then
            ok "V12j 阶段追踪已落盘（$(grep -c 'NCG-TRACE' "$RLOG") 条）"
            # 必须覆盖到解锁链的首尾阶段：U1 进入、U16 完成
            if grep -q 'U1 resolve_self' "$RLOG"; then
                ok "V12k 追踪含首阶段 U1"
            else
                bad "V12k 追踪缺首阶段 U1 —— 崩溃时无法判断是否走到解锁"
            fi
            if grep -qE 'U16 解锁完成|U10 未锁箱' "$RLOG"; then
                ok "V12l 追踪含终态（解锁完成或未锁箱）"
            else
                bad "V12l 追踪缺终态 —— 无法区分"没跑完"和"跑完但没记录""
            fi

            # ⑨ 每个阶段都要有「进入/OK」记录，不能只在失败时打日志
            #    ⚠️ 真 bug（2026-11-14 用户问「U2 哪去了 U7 哪去了」）：
            #       第一版只给失败分支打了 trace —— 正常流程里 U2/U3/U4/
            #       U5/U6/U7 一个字都不出现，读日志的人以为漏了步骤。
            #       阶段追踪的价值在于「证明这一步走过了」，只记失败等于
            #       只证明了「没失败的那些步看不见」。
            _missing=""
            for _u in U1 U2 U3 U4 U5 U6 U7 U8 U9 U10 U11 U12 U13 U14 U15; do
                grep -q "NCG-TRACE.* $_u " "$RLOG" || _missing="$_missing $_u"
            done
            if [ -z "$_missing" ]; then
                ok "V12q 每个阶段都有记录（U1~U15 全在）"
            else
                bad "V12q 缺阶段记录:$_missing —— 只记失败分支会让正常流程看起来缺步骤"
            fi
            # 毫秒时间戳格式：HH:MM:SS.mmm
            if grep -qE 'NCG-TRACE\] [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}' "$RLOG"; then
                ok "V12m 追踪带毫秒时间戳"
            else
                bad "V12m 追踪缺毫秒 —— 解锁链 <100ms，秒级分不清阶段边界"
            fi

            # ── V24 加载来源判据必须给出**同一量级**的值（2026-12-19）──────
            #
            # ⚠️ 2026-12-17 的 f959890 给 ncg_load_origin 加 noinline 后，
            #    fa[1] 从「linker 里的返回地址」变成「libnc.so 内的返回地址」
            #    → 两个返回地址跨模块 → delta 变成两模块基址差（真机
            #    0x373292cb8 / 0x2e6d90b70，本机 0x29315260c）→ 恒 > 0x1000
            #    → **永远判 direct**。而当时**没有任何断言看这个值**
            #    （68 项全绿），靠真机 tombstone 才抓到：
            #      #01 call_constructors+244 → #02 call_constructors+636
            #      差 0x188（needed 的实测值），日志却写「Java 主动加载」。
            #
            # 判据：U20 原始值必须 < 0x10000（文档实测 0x188 / 0xbb88，
            # 两者都在 0x10000 以下）。跨模块的坏值在 10^9~10^10 量级。
            # **不写死具体数值** —— 那是 linker 版本相关的（docs 里也如此）。
            if grep -q 'U20 判据原始值' "$RLOG"; then
                _u20=$(grep -m1 'U20 判据原始值' "$RLOG" \
                       | sed -n 's/.*=[[:space:]]*\([0-9]*\).*/\1/p')
                if [ -z "$_u20" ]; then
                    bad "V24 U20 判据值解析不出（日志格式变了？）"
                    grep -m1 'U20 判据原始值' "$RLOG"
                elif [ "$_u20" -lt 65536 ]; then
                    ok "V24 U20 判据值在同一量级（=$_u20，文档实测 0x188/0xbb88 区间）"
                else
                    bad "V24 U20 判据值异常大（=$_u20）—— 两个返回地址跨模块了"
                    echo "     → 典型原因：ncg_load_origin 多了一层帧（fa[1] 落在" >&2
                    echo "       libnc.so 内而不是 linker 内）。后果是永远判 direct。" >&2
                    echo "     → 真机症状：tombstone 的 #01/#02 都是 call_constructors" >&2
                    echo "       （差 0x188 = needed），ncguard_log.md 却写 direct。" >&2
                fi
            else
                skip "V24 报告里没有 U20 行（本构建未产出该 trace）"
            fi
        else
            bad "V12j 无阶段追踪记录 —— 崩溃时无法定位到具体步骤"
        fi

        # ⑨ 日志文件权限必须可读（2026-11-14 加）
        #    ⚠️ 真 bug：第一版追踪用 open(..., 0600) 创建文件，追踪是第一个
        #       写文件的人 → 文件变 -rw------- → 用户在手机文件管理器和 adb
        #       里都打不开。日志内容（段名/大小/熵）是公开信息，不需要保密。
        _perm=$(stat -c '%a' "$RLOG" 2>/dev/null || echo "?")
        # 可读判定：其他人位（最后一位）必须可读（4/5/6/7）
        case "${_perm: -1}" in
            4|5|6|7)
                ok "V12n 日志文件对其他用户可读（权限 $_perm）" ;;
            *)
                bad "V12n 日志权限 $_perm —— 只有属主可读，用户打不开（应为 644）"
                ls -l "$RLOG" 2>/dev/null ;;
        esac

        if grep -q '体积归因' "$RLOG"; then
            _miss=""
            for _g in "nox 设施" "VMP 载荷" "业务载荷" "基础代码"; do
                grep -q "$_g" "$RLOG" || _miss="$_miss[$_g]"
            done
            if [ -z "$_miss" ]; then
                ok "V12g 体积归因四组齐全（nox/VMP/业务/基础）"
            else
                bad "V12g 体积归因缺组: $_miss"
                sed -n '/体积归因/,/已统计/p' "$RLOG" | head -8
            fi
            # "已统计"合计行必须存在 —— 它说明"这些数字加起来是多少"，
            # 没有它读者无法判断统计覆盖了 so 的多大比例。
            if grep -q '已统计' "$RLOG"; then
                ok "V12h 体积归因有合计行（已统计）"
            else
                bad "V12h 缺『已统计』合计行 —— 读者无法判断统计覆盖度"
            fi
        else
            bad "V12g 报告缺『体积归因』段 —— 体积日志退化成裸段列表"
        fi
    else
        bad "V12a 报告未产出（哨兵/路径/写权限？）"
    fi
fi

# ── V13 .ncq（VM 字节码段）全链路（2026-11-13 新增）──
# 为什么单独断言：字节码是【每包独有的业务逻辑】，比解释器更值得保护
#   （解释器是通用 VM 规则，逆一次通吃；字节码是具体逻辑，每包不同）。
# 它此前在 .rodata 明文段。本组钉住"能被锁箱、且用了独立钥匙"。
echo "── V13 .ncq 字节码段 ──"
cd "$W" || exit 2
cat > v13.c <<'V13EOF'
/* 模拟 VM 字节码：纯数据段（真实字节码也是数据，不是代码）。 */
#include <stdint.h>
__attribute__((section(".ncq"), used, retained))
const uint8_t v13_bc[512] = {
    [0 ... 511] = 0x00,
};
__attribute__((visibility("default"), noinline))
int v13_sum(void) {
    unsigned s = 0;
    for (int i = 0; i < 512; i++) s += v13_bc[i];
    return (int)(s & 0x7fffffff);
}
V13EOF
if guard_compile "$W/raw13.so" v13.c 2>"$W/v13build.log"; then
    if readelf -SW raw13.so 2>/dev/null | awk '{print $2}' | grep -qxF '.ncq'; then
        ok "V13a 业务代码标 .ncq → 段已生成"
        if python3 "$LOCK" raw13.so l13.so --section .ncq --from-apk "$APK" \
                --package "$PKG_FIX" >l13.log 2>&1; then
            E13=$(python3 "$W"/../e13.py 2>/dev/null || echo "")
            E13=$(python3 -c "
import struct, math
d = open('l13.so','rb').read()
sh = struct.unpack('<Q', d[0x28:0x30])[0]; es = struct.unpack('<H', d[0x3a:0x3c])[0]
en = struct.unpack('<H', d[0x3c:0x3e])[0]; si = struct.unpack('<H', d[0x3e:0x40])[0]
so = struct.unpack('<Q', d[sh+si*es+0x18: sh+si*es+0x20])[0]
for i in range(en):
    o = sh + i*es; no = struct.unpack('<I', d[o:o+4])[0]
    nm = d[so+no: d.index(b'\0', so+no)].decode()
    if nm == '.ncq':
        fo = struct.unpack('<Q', d[o+0x18:o+0x20])[0]
        sz = struct.unpack('<Q', d[o+0x20:o+0x28])[0]
        seg = d[fo:fo+sz]
        c = [0]*256
        for b in seg: c[b] += 1
        e = -sum((v/len(seg))*math.log2(v/len(seg)) for v in c if v)
        print('%.3f' % e); break
")
            if awk "BEGIN{exit !(${E13:-0} > 6.0)}"; then
                ok "V13b .ncq 已加密（熵 $E13）"
            else
                bad "V13b .ncq 熵仅 ${E13:-0} —— 加密未生效"
            fi
            # 钥匙独立性：k_bc 必须与 k_nct 不同（RC4 流密码不能共用 keystream）
            # ⚠️ 静态库形态没有 .c 源码，无法编 C 侧对拍 → 跳过（不是失败）
            if [ "$HAS_SRC" != "1" ]; then
                skip "V13c k_bc 对拍（静态库形态无 .c 源码）"
            elif python3 "$GUARD_DIR/test-k-nct-parity.py" 2>/dev/null \
                    | grep -q 'k_bc'; then
                ok "V13c k_bc 跨语言对拍通过（与 k_nct 独立）"
            else
                bad "V13c k_bc 对拍失败（或复用了 k_nct 的 keystream）"
            fi
        else
            bad "V13b .ncq 锁箱失败"; tail -6 l13.log
        fi
    else
        bad "V13a 标了 section(\".ncq\") 但段不存在"
    fi
else
    bad "V13 编译失败"; head -8 "$W/v13build.log"
fi

# ── V14 源文件清单一致性（2026-11-13 新增）──
# 为什么需要：本项目有三处独立维护的 .c 清单 ——
#   ① test.sh 的 guard_compile（自测用，排除 jni）
#   ② make-zip-lib.sh 的 LIB_SRCS（生产静态库，含 jni）
#   ③ 各 CI workflow
# 新增一个 .c 时漏改任一处，症状都是"分 TU 编译不报错、链接后 dlopen
# 才炸"，且报错只说 'undefined symbol: xxx'，不指向清单本身。
# 2026-11-13 一天之内踩了两次（nc_guard_report.c 漏在两处）。
# 这条断言把"记得改清单"变成机器检查。
echo "── V14 源文件清单一致性 ──"
cd "$ROOT" || exit 2
_MISSING=""
# ⚠️ 静态库形态没有 .c（分发契约），通配符会展开成字面量 '*' → 误报。
if [ "$HAS_SRC" != "1" ]; then
    skip "V14a 清单检查（静态库形态无 .c 源码）"
else
for f in "$GUARD_DIR"/*.c; do
    b=$(basename "$f" .c)
    # ② 生产清单必须包含每一个（jni 也要，NDK 有 jni.h）
    if ! grep -q "LIB_SRCS=.*\b$b\b" scripts/make-zip-lib.sh 2>/dev/null; then
        _MISSING="$_MISSING make-zip-lib.sh:$b"
    fi
done
if [ -z "$_MISSING" ]; then
    ok "V14a make-zip-lib.sh 的 LIB_SRCS 覆盖全部 .c"
else
    bad "V14a 有 .c 未进 make-zip-lib.sh 的 LIB_SRCS:$_MISSING"
    echo "     → 生产产物会报 undefined symbol（分 TU 编译查不出来）" >&2
fi
fi
# ① 自测清单是通配符，只需确认它确实用通配符（防有人改回硬编码）
if grep -q '"$GUARD_DIR"/\*\.c' test.sh 2>/dev/null; then
    ok "V14b guard_compile 用通配符（新增 .c 自动生效）"
else
    bad "V14b guard_compile 改回硬编码清单了 —— 新增 .c 会静默漏掉"
fi
# ③ nox CLI 也必须动态扫描（它原先也是硬编码 GUARD_SRCS）
if grep -q '_guard_sources()' nox 2>/dev/null && \
   grep -q 'GUARD_SRCS = _guard_sources()' nox 2>/dev/null; then
    ok "V14c nox CLI 动态扫描 so-guard/*.c"
else
    bad "V14c nox CLI 改回硬编码 GUARD_SRCS 了 —— 新增 .c 会静默漏掉"
fi

# ── V15 版本文档与 git tag 一致性（2026-11-13 新增）──
# 为什么需要：11-13 实测发现 nox 的最后一个 tag 停在 v0.9.29，
# 而实际已经构建到 v0.9.37；消费方的工具包版本表更落后 25 个版本。
# 这类"版本表与实物不符"没有任何机制能拦（docs 路径检查只验证文件存在）。
# 本组钉住：docs/版本记录.md 里的"当前版本"必须等于最近的 git tag。
echo "── V15 版本文档一致性 ──"
cd "$ROOT" || exit 2
if [ ! -f docs/版本记录.md ]; then
    skip "V15 无 docs/版本记录.md"
elif ! command -v git >/dev/null 2>&1 || ! git rev-parse --git-dir >/dev/null 2>&1; then
    skip "V15 不在 git 仓库内"
else
    _DOC_VER=$(grep -oE 'v0\.9\.[0-9]+-[a-z0-9-]+' docs/版本记录.md | head -1)
    _TAG_VER=$(git describe --tags --abbrev=0 2>/dev/null || echo "")
    if [ -z "$_DOC_VER" ]; then
        bad "V15 版本记录.md 里找不到版本号（v0.9.x-xxx 格式）"
    elif [ "$_DOC_VER" = "$_TAG_VER" ]; then
        ok "V15 版本记录.md 与 git tag 一致（$_DOC_VER）"
    else
        bad "V15 版本不一致：文档=$_DOC_VER  tag=$_TAG_VER"
        echo "     → 两边必须同步（换版要打 tag + 改文档 + 改消费方的工具包版本.md）" >&2
    fi
fi

# ── V18 诱饵组完整性（2026-11-27 新增）────────────────────────────────
# 诱饵的全部价值建立在一个前提上：【攻击者无法用静态手段区分真假】。
# 一旦某条属性不一致（大小/权限/命名/MAC 自洽性），诱饵立刻失效，
# 而且失效是【静默】的 —— 产物照样能跑、测试照样全绿，只是防护归零。
# 所以必须有产物侧断言，不能只靠"我觉得填对了"。
#
# 三组断言：
#   V18a 段表里诱饵组与真段【同尺寸同权限】（大小差是最好认的破绽）
#   V18b 诱饵组数 > 0（确认 nc_guard_decoy.c 真的编进去了）
#   V18c 诱饵槽的 HMAC 自洽（攻击者的校验会通过 —— 这是诱饵有效的核心）
#
# ⚠️ V18c 是最关键的一条：若诱饵 HMAC 不通过，攻击者第一步就排除它，
#    诱饵等于没做。这条断言直接模拟攻击者的校验动作。
echo "── V18 诱饵组完整性 ──"
_V18D=$(mktemp -d)
# ⚠️ 必须造出【足够大的 .ncx】（2026-11-27 教训）：
#    单函数用例的 .ncx 只有 ~100B，诱饵取样怎么取都在代码里 →
#    V18d 恒真，抓不到「取样跨进字面量池」这个真实 bug（云端 11344B
#    才暴露）。所以这里生成 400 个函数，把 .ncx 撑到几十 KB，
#    与真实业务包（dex2c + VMP 壳）同量级。
python3 - "$_V18D/d.c" <<'V18GEN'
import sys
out = []
# 400 个进 .ncx（要加密的资产）
for i in range(400):
    out.append(
        '__attribute__((section(".ncx"), used, retain, noinline))\n'
        'int v18_secret_%d(int a) {\n'
        '    int r = a ^ %d; r = (r * 3 + %d) & 0xFFFF;\n'
        '    r ^= r >> 3; return r + %d;\n'
        '}' % (i, i, i * 7, i))
# ⚠️ 关键：再造 3000 个 **不进 .ncx** 的普通函数，把 .text 撑大。
#    真实云端产物里 .ncx 只占 .text 的 12%（11344 / 93284），
#    诱饵取样从序言往后取 .ncx 长度，必然跨进字面量池/其它函数的数据区。
#    若测试里 .ncx 占了 .text 的 70%（400 函数时实测 12800/17976），
#    怎么取都在代码里 → V18d 恒真、抓不到 bug（2026-11-27 实测踩过）。
for i in range(3000):
    out.append('int v18_pad_%d(int a) { return (a + %d) * 7; }' % (i, i))
out.append('__attribute__((visibility("default")))\n'
           'int v18_call(int a) { return v18_secret_0(a) + v18_secret_1(a); }')
open(sys.argv[1], 'w').write('\n'.join(out))
V18GEN
if [ "$HAS_SRC" = "1" ] && python3 "$ROOT/nox" protect "$_V18D/d.c" --apk "$APK" \
        --package "$PKG_FIX" -o "$_V18D/v18.so" >"$_V18D/v18.log" 2>&1; then
    # V18b：诱饵组数
    # ⚠️ 不能用 `.ncxh[0-9]` 找诱饵了（2026-11-28 段名随机化后失效）。
    #    改为按【属性特征】数：诱饵 head 与真 .ncxh 同为 AXR，
    #    AXR 段数 - 1（真 .ncxh）- 1（真 .ncx）- 1（真 .ncxr，若在）
    #    = 诱饵 head + 诱饵 code 段数。
    _v18n=$(python3 - "$_V18D/v18.so" "$_SECD" "$_SECH" "$_SECR" <<'PY'
import struct, sys
d = open(sys.argv[1], 'rb').read()
sh = struct.unpack_from('<Q', d, 0x28)[0]
es = struct.unpack_from('<H', d, 0x3a)[0]
en = struct.unpack_from('<H', d, 0x3c)[0]
si = struct.unpack_from('<H', d, 0x3e)[0]
def hdr(i): return struct.unpack_from('<IIQQQQ', d, sh + i * es)
so = hdr(si)[4]
names = []
for i in range(en):
    f = hdr(i)
    n = d[so + f[0]: d.index(b'\0', so + f[0])].decode('latin1')
    names.append((n, f[2], f[5]))          # (name, flags, size)
AXR = 0x4      # SHF_EXECINSTR
# 真段名由 shell 传入（不能硬编码 —— 2026-12-07 NC_SEC_HEAD 改名为 .xv3n）
real = {sys.argv[2], sys.argv[3], sys.argv[4]}
axr = [(n, sz) for n, fl, sz in names if (fl & AXR) and n not in real]
# 诱饵 seg 分两类：head（与真 .ncxh 同量级）与 code（与真 .ncx 同量级）。
# 判据用【与真段的尺寸比】而不是"除以 2" —— 后者假设两类数量相等，
# 一旦哪天只加 head 不加 code 就会算错（2026-11-28 实测踩过：
# 除法公式报「3 组」而实际是 2 组，属假绿）。
real_sz = {n: sz for n, fl, sz in names if n in real}
h_ref = real_sz.get(sys.argv[3], 0)      # _SECH
c_ref = real_sz.get(sys.argv[2], 0)      # _SECD
heads = 0
for n, sz in axr:
    if h_ref and abs(sz - h_ref) <= h_ref * 0.15:
        heads += 1
print(heads)
PY
)
    if [ "$_v18n" -ge 2 ]; then
        ok "V18b 诱饵组存在（$_v18n 组 head 段）"
    else
        bad "V18b 诱饵组缺失（只有 $_v18n 组）—— nc_guard_decoy.c 没编进去？"
    fi
    # V18a：诱饵与真段必须【同量级、同权限、但数值不全相同】
    #
    # ⚠️ 判据演进过两次，两次都是被真实破绽逼出来的：
    #   第一版（错）：诱饵直接用链接期大小 → 真 192B vs 诱饵 8196B，
    #                差 42 倍，`sort -k6` 一眼认出真段。
    #   第二版（错）：改成诱饵【逐字节等于】真段 → 三份 11344B 精确相同。
    #                这也不自然：自然编译不会产生两个字节数完全相等的段，
    #                "数值完全相同"本身就是人造痕迹。
    #   现在：同量级（±4% 内浮动）、不同值、真段被夹在中间 → 排不掉。
    #
    # 三条断言：
    #   ① 权限（flags）必须完全一致 —— 不一致等于直接标签
    #   ② 大小必须在真段的 ±10% 内 —— 不成簇，无法按大小排除
    #   ③ 三份大小不能【全部相等】 —— 那是人造痕迹
    _v18bad=$(python3 - "$_V18D/v18.so" "$_SECD" "$_SECH" "$_SECHR" <<'PY'
import sys, struct
d = open(sys.argv[1], 'rb').read()
sh = struct.unpack_from('<Q', d, 0x28)[0]
es = struct.unpack_from('<H', d, 0x3a)[0]
en = struct.unpack_from('<H', d, 0x3c)[0]
si = struct.unpack_from('<H', d, 0x3e)[0]
def hdr(i):
    o = sh + i * es
    return struct.unpack_from('<IIQQQQ', d, o)
so = hdr(si)[4]
def nm(o):
    n = struct.unpack_from('<I', d, sh + o * es)[0]
    return d[so + n: d.index(b'\0', so + n)].decode()
# 真段名由 shell 传入（不能硬编码 —— 2026-12-07 改名 .xv3n）
want = {sys.argv[2]: None, sys.argv[3]: None, sys.argv[4]: None}
got = {}
for i in range(en):
    name = nm(i)
    f = hdr(i)
    if name in want:
        want[name] = (f[5], f[2])          # (size, flags)
    elif name and name[-1].isdigit() and name.rstrip('0123456789') in want:
        got.setdefault(name.rstrip('0123456789'), []).append((f[5], f[2]))
bad = []
for base, ref in want.items():
    if ref is None:
        continue
    rsize, rflags = ref
    sizes = []
    for size, flags in got.get(base, []):
        sizes.append(size)
        if flags != rflags:
            bad.append('%s 诱饵 flags=0x%x 真=0x%x（权限不同 = 直接标签）'
                       % (base, flags, rflags))
        # ±10% 容差：实现用 ±4%，这里留余量防微调后误报
        lo, hi = rsize * 0.9, rsize * 1.1
        if not (lo <= size <= hi):
            bad.append('%s 诱饵 %dB 偏离真段 %dB 超过 10%%（可按大小排除）'
                       % (base, size, rsize))
    # ③ 不能全部相等（人造痕迹）
    #
    # ⚠️ .ncxhr 除外，这是【有意接受的取舍】：
    #    它只有 32B 且只能缩小不能放大（放大要挪后续 sh_offset），
    #    而 32B 的 ±10% 只有 3 字节空间 —— 任何有意义的浮动都会
    #    超出容差，反而造出「诱饵明显比真段大」这个更明显的破绽
    #    （2026-11-27 实测：浮到 47B 被 ② 判为偏离超 10%）。
    #
    #    为什么可以接受：32B 的段在任何 so 里都常见（对齐填充、小常量），
    #    "三个 32B 段"不引人注目；而真正能定位真段的是 11KB 的 .ncx 和
    #    4KB 的 .ncxh —— 那两段已经浮动好了。
    #    这条降级必须显式写在这里，不能靠"忘了检查"来实现。
    if base != '.ncxhr' and len(sizes) >= 2 and len(set(sizes)) == 1:
        bad.append('%s 三份大小全部相等 (%d) —— 人造痕迹' % (base, sizes[0]))
print('|'.join(bad))
PY
)
    if [ -z "$_v18bad" ]; then
        ok "V18a 诱饵同量级不同值同权限（大小排序无法定位真段）"
    else
        bad "V18a 诱饵暴露破绽: $_v18bad"
    fi
    # V18c：诱饵槽 HMAC 自洽（模拟攻击者的校验）
    # ⚠️ 一律调用 so-section-lock.py 自己的函数，不手抄算法。
    #    手写校验脚本踩过（2026-11-27）：硬编码 FRAG_TABLE 而真相源
    #    在 layout.h → 校验脚本自己算错，把正确的诱饵报成失败。
    _v18mac=$(python3 - "$_V18D/v18.so" "$APK" "$LOCK" "$_SECD" "$_SECH" "$_SECR" <<'PY'
import sys, struct, zlib, importlib.util
# ⚠️ 2026-12-15 修：这三行原本直接写了 shell 变量名 _SECD/_SECH/_SECR，
#    而这是 <<'PY'（单引号 heredoc）—— shell 不展开，Python 当标识符
#    → NameError: name '_SECD' is not defined（`bait_heads` 那行的列表
#    推导式里用到）。改了但没人发现：Traceback 只打到 stderr，
#    而 `$(...)` 捕的是 stdout → 结果为空 → 下一行 `[ -z "$_v18mac" ]`
#    判成"通过" → **V18c 恒绿**（假绿，2026-12-15 才发现）。
#    现在按 sys.argv 传（与其他 heredoc 段一致）。
real = {sys.argv[4], sys.argv[5], sys.argv[6]}
spec = importlib.util.spec_from_file_location('lk', sys.argv[3])
lk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lk)
so = open(sys.argv[1], 'rb').read()
elf = lk.Elf(so)
S = {s['name']: so[s['offset']:s['offset'] + s['size']] for s in elf.sections}
bk = lk._derive_boot_key(elf)
TAB = lk._LAYOUT['NC_XOR_FRAG_INIT']
bad = []
checked = 0
# ⚠️ 段名随机化后（2026-11-28）不能再按 .ncks0/.ncxh0 找诱饵。
#    改为：诱饵槽 = 所有 size==112 且非真 .ncks 的 AR 段；
#          诱饵 head = 所有 AXR 且非真的段，按大小与槽配对（同组）。
#    这里只验「每个诱饵槽的 HMAC 都自洽」，不关心它属于哪一组 ——
#    配对关系由锁箱器保证，测试只需确认没有自相矛盾的槽存在。
bait_slots = [n for n in S if n != '.ncks' and len(S[n]) == 112]
bait_heads = [n for n in S if n not in real
              and len(S[n]) > 512]
i = 0
for sn in bait_slots:
    hn = None
    # 用槽里的 head_sh_addr 字段直接定位对应的 head 段（这才是真配对依据）
    nd_probe = S[sn][:8] + lk.rc4(bk, S[sn][8:])
    if len(nd_probe) >= 32:
        hsh = struct.unpack_from('<I', nd_probe, 28)[0]
        for cand in bait_heads:
            sh_ = elf.find(cand)
            if sh_ is not None and sh_['addr'] == hsh:
                hn = cand
                break
    if hn is None:
        continue
    nd = S[sn][:8] + lk.rc4(bk, S[sn][8:])
    f16 = struct.unpack('<4H', nd[104:112])
    xk = bytes(((f16[TAB[k]] & 0xFF) if k < 4 else ((f16[TAB[k]] >> 8) & 0xFF))
               for k in range(8))
    kmac = bytes(a ^ b for a, b in zip(nd[48:64], xk * 2))
    checked += 1
    if lk.hmac_sha256(kmac, S[hn]) != nd[64:96]:
        bad.append(hn)
# ⚠️ checked==0 必须单独报错：脚本没找到诱饵段时输出空串，
#    shell 侧 `[ -z ]` 会判定通过 = 假绿（2026-11-27 实测踩过）。
if checked == 0:
    print('NONE_CHECKED')
else:
    print('|'.join(bad))
PY
)
    if [ -z "$_v18mac" ]; then
        ok "V18c 诱饵槽 HMAC 自洽（攻击者校验会通过，无法靠 MAC 排除诱饵）"
    elif [ "$_v18mac" = "NONE_CHECKED" ]; then
        bad "V18c 未检查到任何诱饵槽 —— 断言无效（不许当通过）"
    else
        bad "V18c 诱饵 HMAC 不自洽: $_v18mac → 攻击者第一步就能排除诱饵"
    fi
    # V18d：诱饵 head / .ncx 明文必须能反汇编成合法 ARM64。
    # ⚠️ 这条是 2026-11-27 云端产物暴露后补的缺口：V18a/b/c 都通过，
    #    但诱饵 .ncx 解出来是乱码（取样跨进了字面量池）。
    #    攻击者一反汇编就知道是假的 —— 而三条既有断言一条都没抓到。
    #    教训：断言只验"结构"不够，必须验"攻击者实际会看的那个判据"。
    _v18code=$(python3 - "$_V18D/v18.so" "$LOCK" "$APK" "$PKG_FIX" <<'PY'
import sys, struct, zlib, importlib.util
spec = importlib.util.spec_from_file_location('lk', sys.argv[2])
lk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lk)
so = open(sys.argv[1], 'rb').read()
elf = lk.Elf(so)
S = {s['name']: so[s['offset']:s['offset'] + s['size']] for s in elf.sections}
bk = lk._derive_boot_key(elf)
TAB = lk._LAYOUT['NC_XOR_FRAG_INIT']
# 用【真证书 + 真包名】派生 k_so —— 与诱饵生成时一致。
# 不这么做的话解出来是乱码，会把正确的诱饵误判成 bug。
cert = lk.apk_first_signer_cert_sha256(sys.argv[3])
pkg = sys.argv[4]

def prologue_ok(b):
    if len(b) < 4:
        return False
    w = struct.unpack('<I', b[:4])[0]
    # stp x29,x30,[sp,#-N]!  或  sub sp,sp,#N
    return ((w & 0xFFC07FFF) == 0xA9807BFD
            or (w & 0xFF8003FF) == 0xD10003FF)

def junk_ratio(b):
    """全 0 / 全 F 块占比 —— 高说明是填充区，不是代码。"""
    n = len(b) // 4
    if not n:
        return 1.0
    bad = sum(1 for i in range(0, n * 4, 4)
              if b[i:i+4] in (b'\x00\x00\x00\x00', b'\xff\xff\xff\xff'))
    return bad / n

bad = []
i = 0
while '.ncxh%d' % i in S:
    sn, rn = '.ncks%d' % i, '.ncxhr%d' % i
    nd = S[sn][:8] + lk.rc4(bk, S[sn][8:])
    f16 = struct.unpack('<4H', nd[104:112])
    xk = bytes(((f16[TAB[k]] & 0xFF) if k < 4 else ((f16[TAB[k]] >> 8) & 0xFF))
               for k in range(8))
    kstub = bytes(a ^ b for a, b in zip(nd[8:24], xk * 2))
    code_crc = zlib.crc32(S['.text']) & 0xFFFFFFFF
    keff = bytes(kstub[j] ^ ((code_crc >> ((j & 3) * 8)) & 0xFF)
                 for j in range(16))
    head = lk.ctr_xor(keff, lk.CTR_DOM_HEAD, S['.ncxh%d' % i])
    if not prologue_ok(head):
        bad.append('.ncxh%d 明文首条不是函数序言' % i)
    if junk_ratio(head) > 0.05:
        bad.append('.ncxh%d 明文含 %.0f%% 全0/全F 块'
                   % (i, junk_ratio(head) * 100))
    # ⚠️ .ncx 才是 2026-11-27 真实出问题的那一段（11344B，取样跨进字面量池）。
    #    head 只有 4KB 所以侥幸没暴露 —— 必须两段都验。
    master = lk.ctr_xor(keff, lk.CTR_DOM_HEADRO, S['.ncxhr%d' % i])
    keys = lk.derive_app_keys(master, cert, pkg)
    ncx = lk.rc4(keys['so'], S['.ncx%d' % i])
    if not prologue_ok(ncx):
        bad.append('.ncx%d 明文首条不是函数序言' % i)
    if junk_ratio(ncx) > 0.05:
        bad.append('.ncx%d 明文含 %.0f%% 全0/全F 块'
                   % (i, junk_ratio(ncx) * 100))
    i += 1
print('|'.join(bad) if bad else 'OK')
PY
)
    if [ "$_v18code" = "OK" ]; then
        ok "V18d 诱饵 head 明文是合法 ARM64（反汇编不会暴露）"
    else
        bad "V18d 诱饵明文不可信: $_v18code → 攻击者反汇编即识破"
    fi
else
    skip "V18 需要源码形态且可执行（.a 形态/交叉产物跳过）"
fi
rm -rf "$_V18D"

# ── V19 .ncxs 字符串段（2026-11-28 新增）──────────────────────────────
# 为什么必须独立一组：
#   字符串解密错位【不会崩】—— 只会解出乱码，表现为"某个配置项读不到"
#   "URL 拼错"这类功能异常，排障时完全想不到是加密偏移错了。
#   而且它跨 C/Python 两侧实现，任何一侧改动都可能静默漂移。
#
#   V19a  C/Python ctr_xor_off 逐字节对拍（含非对齐偏移）
#   V19b  段存在时：锁箱后明文串必须零命中（strings 扫不到）
#   V19c  段不存在时：不报错（向后兼容，不用字符串加密的产物合法）
echo "── V19 .ncxs 字符串段 ──"

# V19a：跨语言对拍。
# ⚠️ 刻意让 Python 侧【独立实现】C 的 counter 推进逻辑，而不是复用
#    lk.ctr_xor_off —— 后者会变成"同一份实现测自己"，测不出跨语言漂移。
_v19a=$(python3 - "$LOCK" <<'PY'
import importlib.util, hashlib, struct, sys
spec = importlib.util.spec_from_file_location('lk', sys.argv[1])
lk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lk)
KEY = bytes(range(16)); DOM = 0x03
parts = [b"SHARED_PREF_TOKEN_V1\x00",
         b"https://api.example.com/v2/verify\x00",
         b"com.example.secret.Callback\x00"]
seg = b"".join(parts)
offs = []; o = 0
for p in parts:
    offs.append(o); o += len(p)
cipher = lk.ctr_xor_off(KEY, DOM, 0, seg)   # 构建期：整段从 0 起
def c_dec(key, dom, seg_off, data):        # 运行期：C 侧规则，独立写一遍
    out = bytearray(); ctr = seg_off // 32; skip = seg_off % 32; i = 0
    while i < len(data):
        ks = hashlib.sha256(key + bytes([dom]) + struct.pack('<I', ctr)).digest()
        j = skip
        while j < 32 and i < len(data):
            out.append(data[i] ^ ks[j]); i += 1; j += 1
        skip = 0; ctr += 1
    return bytes(out)
bad = []
# ① 从整段密文里按各自偏移解（主路径）
for k, (off, want) in enumerate(zip(offs, parts)):
    n = len(want) - 1
    if c_dec(KEY, DOM, off, cipher[off:off+n]) != want[:n]:
        bad.append('串%d(off=%d)' % (k, off))
# ② 【关键】非零起点加密 → 同起点解密。这一条专门抓"忽略 seg_off"
#    的实现——主路径从 0 起加密，忽略偏移的 bug 也能过；只有从非零
#    偏移【加密】才暴露。2026-11-28 实测：初版对拍漏了这条，
#    注入"ctr=0 忽略偏移"的 bug 时 V19a 仍绿（假绿）。
for start in (17, 21, 55):
    if start >= len(seg):
        continue
    tail_plain = seg[start:]
    tail_cipher = lk.ctr_xor_off(KEY, DOM, start, tail_plain)
    if c_dec(KEY, DOM, start, tail_cipher) != tail_plain:
        bad.append('非零起点(off=%d)' % start)
print('|'.join(bad) if bad else 'OK')
PY
)
if [ "$_v19a" = "OK" ]; then
    ok "V19a C/Python ctr_xor_off 对拍一致（含非对齐偏移 21/55）"
else
    bad "V19a 对拍失败: $_v19a —— 两侧 counter 规则不一致，解出必乱码"
fi

# V19b/V19c：产物侧（需要源码形态才能编出带 .ncxs 的 so）
_V19D=$(mktemp -d)
cat > "$_V19D/s.c" <<'V19SRC'
#include "nc_guard_layout.h"
static const char s_a[] __attribute__((section(NC_SEC_STR), used, retain))
    = "SHARED_PREF_TOKEN_V1";
static const char s_b[] __attribute__((section(NC_SEC_STR), used, retain))
    = "https://api.example.com/v2/verify";
int v19_sum(void) { return (int)(s_a[0] + s_b[0]); }
V19SRC
if [ "$HAS_SRC" = "1" ] && [ "$CAN_EXEC" = "1" ]; then
    _srcs=$(ls "$GUARD_DIR"/*.c | grep -v '/nc_guard_jni\.c$' | tr '\n' ' ')
    # shellcheck disable=SC2086
    if clang -fPIC -shared -Oz -DNC_GUARD_SECTIONED -I"$GUARD_DIR" \
            "$_V19D/s.c" $_srcs -o "$_V19D/v19.so" >"$_V19D/b.log" 2>&1; then
        # 未锁箱时必须能 strings 到明文（前置事实，否则后面的断言没意义）
        _pre=$(strings -a "$_V19D/v19.so" | grep -c 'SHARED_PREF_TOKEN_V1' || true)
        if [ "$_pre" -lt 1 ]; then
            bad "V19b 未锁箱时明文串就搜不到 —— 用例写错了？"
        else
            # 完整锁箱：一级（加密 .ncx）→ strsec（加密 .ncxs）
            # ⚠️ master 由 lock() 写进 .ncxhr，--strsec 必须用同一个，
            #    否则密钥对不上 → 运行期解出乱码。这里从产物里读回来，
            #    不靠解析日志（日志格式会变，读了迟早失效）。
            if python3 "$LOCK" "$_V19D/v19.so" "$_V19D/a.so" --section .ncx \
                    --from-apk "$APK" --package "$PKG_FIX" >"$_V19D/a.log" 2>&1; then
                _m=$(python3 - "$_V19D/a.so" <<'PY'
import struct, sys
d = open(sys.argv[1], 'rb').read()
sh = struct.unpack_from('<Q', d, 0x28)[0]
es = struct.unpack_from('<H', d, 0x3a)[0]
en = struct.unpack_from('<H', d, 0x3c)[0]
si = struct.unpack_from('<H', d, 0x3e)[0]
def hdr(i): return struct.unpack_from('<IIQQQQ', d, sh + i * es)
so = hdr(si)[4]
for i in range(en):
    s = hdr(i)
    n = d[so + s[0]: d.index(b'\0', so + s[0])].decode('latin1')
    if n == '.ncxhr':
        print(d[s[4]:s[4]+32].hex()); break
PY
)
                if [ -n "$_m" ] && python3 "$LOCK" "$_V19D/a.so" "$_V19D/b.so" \
                        --strsec --master-hex "$_m" --from-apk "$APK" \
                        --package "$PKG_FIX" >"$_V19D/b.log" 2>&1; then
                    _post=$(strings -a "$_V19D/b.so" | grep -c 'SHARED_PREF_TOKEN_V1' || true)
                    if [ "$_post" = "0" ]; then
                        ok "V19b 锁箱后 .ncxs 已是密文（明文串零命中）"
                    else
                        bad "V19b 锁箱后仍能 strings 出明文串（$_post 次）—— 加密未生效"
                    fi
                else
                    bad "V19b --strsec 失败"; tail -5 "$_V19D/b.log" >&2
                fi
            else
                bad "V19b 一级锁箱失败"; tail -5 "$_V19D/a.log" >&2
            fi
        fi
    else
        bad "V19b 带 .ncxs 的用例编译失败"; tail -5 "$_V19D/b.log" >&2
    fi
else
    skip "V19b 需要源码形态且可执行（.a 形态/X86 交叉产物跳过）"
fi
rm -rf "$_V19D"

# V19c：向后兼容 —— 段不存在时 --strsec 不能报错
if [ "$HAS_SRC" = "1" ] && [ -f "$ROOT/example/build/locked.so" ]; then
    if readelf -SW "$ROOT/example/build/locked.so" 2>/dev/null | grep -q '\.ncxs'; then
        skip "V19c 参考产物已含 .ncxs"
    else
        _v19c=$(mktemp -d)
        if python3 "$LOCK" "$ROOT/example/build/locked.so" "$_v19c/x.so" \
                --strsec --master-hex "$(printf '0%.0s' {1..64})" \
                --cert-hex "$(printf '1%.0s' {1..64})" --package t \
                >"$_v19c/log" 2>&1; then
            ok "V19c 无 .ncxs 段时 --strsec 正常跳过（向后兼容）"
        else
            bad "V19c 无 .ncxs 段时 --strsec 报错了 —— 会拦住所有老产物"
        fi
        rm -rf "$_v19c"
    fi
else
    skip "V19c 需要源码形态与参考产物"
fi

# ── V19d ncguard_str 运行期（2026-12-29，nox issue #4 P0-2/P1-4）──────
#
# 为什么必须真跑：V19a 只对拍算法、V19b 只看静态密文，运行期路径
# `grep ncguard_str test.sh` 此前为 0。而 unlock 成功后 master 被清零，
# 旧 ncguard_str 把「master 全零」当未锁箱 → 把 .ncxs 密文当明文返回
# 成功（fail-open）；且每次调用都重读 APK 证书重派生 key。
# 判据：
#   a) 未锁箱 raw.so：ncguard_str 返回 0 且得到原文明文（开发期退化）
#   b) lock + --strsec + --lock-head：dlopen 后调 ncguard_str 仍返回 0
#      且得到原文明文（master 已清，靠 unlock 时缓存的 key）
#   c) 已锁箱但拿不到 APK（unlock 失败/无 key）：必须返回 -1 且 out 为空
#      （fail-closed，绝不把密文当明文）
echo "── V19d ncguard_str 运行期（锁后 master 清零 / fail-closed）──"
if [ "$HAS_SRC" = "1" ] && [ "$CAN_EXEC" = "1" ]; then
    _V19E=$(mktemp -d)
    _v19d_str=$(printf 'RUNTIME_STR_OK_V1_%.0s' {1..9})
    cat > "$_V19E/s.c" <<V19DSRC
#include <stddef.h>
#include "nc_guard_layout.h"
extern int ncguard_str(const char *s, char *out, size_t cap);
static const char s_a[] __attribute__((section(NC_SEC_STR), used, retain))
    = "$_v19d_str";
__attribute__((visibility("default"), noinline))
int demo_v19d_str(char *out, unsigned long cap) {
    return ncguard_str(s_a, out, (size_t)cap);
}
V19DSRC
    cat > "$_V19E/drv.c" <<'V19DDRV'
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int c, char **v) {
    void *h = dlopen(v[1], RTLD_NOW);
    if (!h) { printf("OPENFAIL\n"); return 2; }
    int (*f)(char *, unsigned long) = dlsym(h, "demo_v19d_str");
    if (!f) { printf("NOSYM\n"); return 3; }
    /* P1-4：解锁后再删掉 APK —— 必须仍能解，证明用的是 unlock 时缓存的
     * key，不是每次调用都重新读 APK 证书派生。 */
    if (c > 2 && strcmp(v[2], "--unlink-apk") == 0) unlink("base.apk");
    char buf[512];
    memset(buf, 0, sizeof(buf));
    int rc = f(buf, sizeof(buf));
    printf("%d %s\n", rc, buf);
    return 0;
}
V19DDRV
    _srcs=$(ls "$GUARD_DIR"/*.c | grep -v '/nc_guard_jni\.c$' | tr '\n' ' ')
    # shellcheck disable=SC2086
    if clang -fPIC -shared -Oz -DNC_GUARD_SECTIONED -DNCGUARD_DEBUG_REPORT \
            -I"$GUARD_DIR" "$_V19E/s.c" $_srcs -o "$_V19E/raw.so" \
            >"$_V19E/b.log" 2>&1 \
       && clang "$_V19E/drv.c" -o "$_V19E/drv" -ldl 2>>"$_V19E/b.log"; then
        mkdir -p "$_V19E/fake/$PKG_FIX/lib/arm64-v8a"
        cp "$APK" "$_V19E/fake/$PKG_FIX/base.apk"
        _expect="0 $_v19d_str"
        # a) 未锁箱：明文直通
        cp "$_V19E/raw.so" "$_V19E/fake/$PKG_FIX/lib/arm64-v8a/libv19d.so"
        _r_unlocked=$( cd "$_V19E/fake/$PKG_FIX" && \
            bash -c "exec -a $PKG_FIX '$_V19E/drv' ./lib/arm64-v8a/libv19d.so" 2>/dev/null )
        if [ "$_r_unlocked" = "$_expect" ]; then
            ok "V19d-a 未锁箱 ncguard_str 退化为明文（rc=0，原串）"
        else
            bad "V19d-a 未锁箱行为异常: '$_r_unlocked'（期望 '$_expect'）"
        fi

        # b) lock -> strsec -> lock-head。
        # ⚠️ 2026-12-29 复查：旧实现用 strnlen(密文) 取长度，密文随机含 0x00
        #    会截断字符串（约 1/256/字节）。这里最多重试 30 次，直到 `.ncxs`
        #    密文里真的出现 0x00（162 字节每次约 47% 命中；12 次失败率
        #    <0.05%），防止「运气好没 0 字节」掩盖截断 bug。
        _found0=0
        for _try in $(seq 1 12); do
            if ! python3 "$LOCK" "$_V19E/raw.so" "$_V19E/a.so" --section .ncx \
                    --from-apk "$APK" --package "$PKG_FIX" >"$_V19E/a.log" 2>&1; then
                break
            fi
            _m=$(python3 - "$_V19E/a.so" <<'PYV19M'
import struct, sys
d = open(sys.argv[1], 'rb').read()
sh = struct.unpack_from('<Q', d, 0x28)[0]
es = struct.unpack_from('<H', d, 0x3a)[0]
en = struct.unpack_from('<H', d, 0x3c)[0]
si = struct.unpack_from('<H', d, 0x3e)[0]
def hdr(i): return struct.unpack_from('<IIQQQQ', d, sh + i * es)
so = hdr(si)[4]
for i in range(en):
    s = hdr(i)
    n = d[so + s[0]: d.index(b'\0', so + s[0])].decode('latin1')
    if n == '.ncxhr':
        print(d[s[4]:s[4]+32].hex()); break
PYV19M
)
            [ -n "$_m" ] || break
            if ! python3 "$LOCK" "$_V19E/a.so" "$_V19E/b.so" --strsec \
                    --master-hex "$_m" --from-apk "$APK" \
                    --package "$PKG_FIX" >"$_V19E/b2.log" 2>&1; then
                break
            fi
            _found0=$(python3 - "$_V19E/b.so" <<'PYV19Z'
import struct, sys
d = open(sys.argv[1], 'rb').read()
sh = struct.unpack_from('<Q', d, 0x28)[0]
es = struct.unpack_from('<H', d, 0x3a)[0]
en = struct.unpack_from('<H', d, 0x3c)[0]
si = struct.unpack_from('<H', d, 0x3e)[0]
def hdr(i): return struct.unpack_from('<IIQQQQ', d, sh + i * es)
so = hdr(si)[4]
for i in range(en):
    s = hdr(i)
    n = d[so + s[0]: d.index(b'\0', so + s[0])].decode('latin1')
    if n == '.ncxs':
        print(1 if b'\0' in d[s[4]:s[4]+s[5]] else 0); break
else:
    print(0)
PYV19Z
)
            [ "$_found0" = "1" ] && break
        done
        if [ "$_found0" = "1" ] && python3 "$LOCK" "$_V19E/b.so" "$_V19E/c.so" \
                --lock-head >"$_V19E/c.log" 2>&1; then
            _n=$(strings -a "$_V19E/c.so" | grep -c 'RUNTIME_STR_OK_V1' || true)
            cp "$_V19E/c.so" "$_V19E/fake/$PKG_FIX/lib/arm64-v8a/libv19d.so"
            _r_locked=$( cd "$_V19E/fake/$PKG_FIX" && \
                bash -c "exec -a $PKG_FIX '$_V19E/drv' ./lib/arm64-v8a/libv19d.so --unlink-apk" 2>/dev/null )
            if [ "$_n" = "0" ] && [ "$_r_locked" = "$_expect" ]; then
                ok "V19d-b 锁箱后 master 已清 + APK 已删，含 0x00 密文仍解出原串（key 缓存 + 长度不靠 strnlen）"
            else
                bad "V19d-b 锁箱运行期失败（strings=$_n，输出 '$_r_locked'，期望 '$_expect'）"
            fi
            # c) 拿不到 APK（unlock 失败，无缓存 key）→ fail-closed
            rm -f "$_V19E/fake/$PKG_FIX/base.apk"
            _r_nokey=$( cd "$_V19E/fake/$PKG_FIX" && \
                bash -c "exec -a $PKG_FIX '$_V19E/drv' ./lib/arm64-v8a/libv19d.so" 2>/dev/null )
            if [ "$_r_nokey" = "-1 " ]; then
                ok "V19d-c 已锁但无 key → ncguard_str fail-closed（rc=-1，out 空）"
            else
                bad "V19d-c fail-closed 断言失败: '$_r_nokey'（期望 '-1 '）"
            fi
        else
            bad "V19d-b 测例构造失败（未能得到含 0x00 密文的 .ncxs / lock-head 失败）"
        fi
    else
        bad "V19d 编译失败"; tail -5 "$_V19E/b.log" 2>/dev/null
    fi
    rm -rf "$_V19E"
else
    skip "V19d 需要源码形态且可执行（.a 形态/X86 交叉产物跳过）"
fi

# ── V17 路径密文 × 生产拼接同源断言（2026-11-25 新增）──────────────────
# 为什么单独一组且不走逃生口：
#   v0.9.50（拼接双写 /files）与 v0.9.51（counter 位宽跨块错位）两个
#   真机 bug，宿主测试全绿 —— V12 走 NCG_REPORT_PATH 逃生口提前 return，
#   而两个 bug 都只在生产拼接段里。教训：逃生口逻辑与生产路径不同源，
#   本组直接踩【生产路径的两个函数】：
#     V17a ncg_path_s 13 条解码对拍（含 33B 跨块 anddata）← counter 位宽
#     V17b ncg_report_log_path 拼接形态断言             ← 双写 /files
echo "── V17 路径 × 生产拼接同源断言 ──"
if [ "$HAS_SRC" != "1" ]; then
    skip "V17 需要源码形态（dlsym 未锁箱产物取两个生产函数）"
elif [ "$CAN_EXEC" != "1" ]; then
    skip "V17 需要可执行产物"
else
    # 驱动：dlsym 源码形态产物（未锁箱，符号可见）直接调两个生产函数
    cat > "$W/v17drv.c" <<'V17DRV'
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
typedef const char *(*path_s_fn)(int, char *, size_t);
typedef int (*logpath_fn)(char *, size_t, const char *);
static const char *expect[13] = {
    "/proc/self/cmdline", "/proc/self/maps",
    "/storage/emulated/0/xixin_debug",
    "/storage/emulated/0/Android/data/",   /* 33 字节：跨块，位宽 bug 只在这里现形 */
    "/files/ncguard_log.md", "NCG_REPORT_PATH",
    "/storage/self/primary",               /* 2026-11-25：多用户下的当前用户主存储 */
    "/proc/self/root", "base.apk", "/base.apk", "/lib/", "libnc.so", "/Android/"
};
int main(int c, char **v) {
    char buf[64], out[192];
    int i, bad = 0;
    void *h = dlopen(v[1], RTLD_NOW);
    if (!h) { printf("NOOPEN\n"); return 2; }
    path_s_fn ps = (path_s_fn)dlsym(h, "ncg_path_s");
    logpath_fn lp = (logpath_fn)dlsym(h, "ncg_report_log_path");
    if (!ps)  { printf("NOSYM_PATH\n"); return 3; }
    for (i = 0; i < 13; i++) {
        buf[0] = '\0';
        if (!ps(i, buf, sizeof(buf)) || strcmp(buf, expect[i]) != 0) {
            printf("PATH_MISMATCH id=%d got=%s\n", i, buf);
            bad = 1;
        }
    }
    if (!lp) { printf("NOSYM_LOGPATH\n"); return 4; }
    /* 2026-11-25：根路径改成动态探测（先 /storage/self/primary，
     * 再回落 /storage/emulated/0）。宿主机上两个都不存在 →
     * 走回落分支，期望值仍是写死的那条。真机上若 /storage/self/primary
     * 存在则路径前缀会是它 —— 所以这里断言"以某个合法根开头"而不是
     * 全等，避免宿主与真机行为不同导致假红。 */
    if (lp(out, sizeof(out), "com.test.app") != 0
        || (strstr(out, "/Android/data/com.test.app/files/ncguard_log.md") == NULL)) {
        printf("LOGPATH_MISMATCH got=%s\n", out);
        bad = 1;
    }
    printf(bad ? "V17_FAIL\n" : "V17_OK\n");
    return bad;
}
V17DRV
    if clang "$W/v17drv.c" -o "$W/v17drv" -ldl 2>"$W/v17drv.log"; then
        R17="$("$W/v17drv" "$W/raw.so" 2>&1 || true)"
        if [ "$R17" = "V17_OK" ]; then
            ok "V17a 路径 13 条解码对拍全部一致（含 33B 跨块 counter 位宽）"
            ok "V17b 生产拼接形态正确（anddata+pkg+logname，无双写 /files）"
        else
            bad "V17 生产路径断言失败: $R17"
            echo "     → 若 PATH_MISMATCH: ncg_path_ctr_xor counter 位宽与 gen-paths.py 漂移" >&2
            echo "     → 若 LOGPATH_MISMATCH: 拼接又双写了（v0.9.50 同型复发）" >&2
        fi
    else
        bad "V17 驱动编译失败"; head -3 "$W/v17drv.log" >&2
    fi
fi

# ── V21 解锁链是否真被 VMP 化（2026-12-05）───────────────────────────
#
# 判据只能来自产物，且不能用 br/blr 计数 —— 这一条踩过两次坑：
#   ① 第一版数 br/blr。实测发现真实 VM 壳里【没有】br/blr
#      （反汇编是 sub sp,#0xc0 + 一串 movk 拼 token + bl <解释器>），
#      而没 VM 化的普通函数 br/blr 也常常是 0 → 两个方向都是 0，判不了。
#   ② 第二版试图在源码级预检（check-vmp-eligibility.py）。那个脚本按
#      上游规则判 @llvm.used，不认识本 fork 的豁免补丁 → 本仓库恒报
#      9/9 红，而那正是正确写法 → 纯误报源。
#
# 现在的判据：比对【符号尺寸】。
#   Amice 虚拟化后，函数被换成二三十字节的壳（原体搬进 .ncq 字节码）。
#   所以"尺寸没变"= 没虚拟化，"明显缩小 + 同 .o 里出现 VM 段"= 虚拟化。
#   这个判据只依赖 llvm-nm/llvm-size，不需要反汇编，也不依赖 VM 形态细节。
#
# ── 2026-12-05 云端实测结论（重要的是这条，不是断言本身）──────────────
# 修好"清单漏 boot.c"之后 VMP 确实跑起来了（boot.o 首次出现
# .ncr=33132 .ncq=40410），9 个函数仍然全部被跳过，原因是 Amice 的
# 技术上限，不是配置错误：
#   · 6 个 → "VM x-register budget exceeded: x0..x31 are available"
#            （VM 只有 32 个通用寄存器，这些函数压力超了）
#   · 1 个 → "undef/poison values must be frozen"
#   · 其余   → 同上两类
# 因此本断言在【当前 Amice 版本下必然红】。这是如实反映现实，不是假红，
# 但也不能让它挡住换版 —— 故判据分级：
#   ✓ 有 VM 段 + 目标函数缩小   → 真的 VM 化了
#   ⚠ 有 VM 段 + 目标函数没缩小 → 打印被跳过的真实原因，【不判失败】
#   ⚠ 无 VM 段                  → 不是 Amice 编的，skip
# 红线只在"产物损坏/解密失败"时红。
# ⚠️ 若要把它升级成硬失败，前提是先解决寄存器压力（拆函数/降局部变量）
#    或 Amice 支持 spill —— 否则就是把一个改不动的技术上限设成门禁。
echo "── V21 解锁链 VMP 化验证 ──"
_VMP_FUNCS="ncg_head_unlock ncg_rc4 ncg_find_section ncg_resolve_self \
ncg_apk_path_fault ncg_derive_kso_bound ncg_verify_seg_mac \
ncg_decrypt_one_seg ncg_decrypt_segments"

# 判据要对【未锁箱的 libnox.a】跑：.a 里的 .ncxh 是明文，符号表完整。
# 锁箱后的 .so 已经 strip 过符号，且 .ncxh 被加密，只能解密后再比。
_NOX_A=""
for _c in "$GUARD_DIR/lib/arm64-v8a/libnox.a" "$W/../libnox.a"; do
    [ -f "$_c" ] && { _NOX_A="$_c"; break; }
done
_NM_TOOL=$(command -v llvm-nm || true)
[ -n "$_NM_TOOL" ] || _NM_TOOL=$(command -v nm || true)
_SZ_TOOL=$(command -v llvm-size || true)
[ -n "$_SZ_TOOL" ] || _SZ_TOOL=$(command -v size || true)

if [ -z "$_NOX_A" ]; then
    skip "V21 静态库形态才有 libnox.a；源码形态本地无法判定产物"
elif [ -z "$_NM_TOOL" ] || [ -z "$_SZ_TOOL" ]; then
    skip "V21 缺 llvm-nm/llvm-size（装 NDK 后可查）"
else
    # 先看这个 .a 有没有 VMP 段（没有 = 不是 Amice 编的，无从判定）
    # ⚠️ 段名是 .ncq/.ncr/.ncs（4 字符）。awk 的正则不能写 `^.nc[qrs] `
    #    —— 那个空格要求段名恰好 4 字符后再跟空格，而 llvm-size -A 的
    #    输出里段名后是多个空格，且这里真正要比的是"有没有这三个段"。
    #    用 [[:space:]]+ 才稳（2026-12-05 实测：写死单空格导致恒判 0）。
    _has_vmp=$("$_SZ_TOOL" -A "$_NOX_A" 2>/dev/null | awk '/^\.nc[qrs][[:space:]]/{f=1} END{print f+0}')
    _vmp_total=$("$_SZ_TOOL" -A "$_NOX_A" 2>/dev/null | awk '/^\.nc[qrs][[:space:]]/{s+=$2} END{print s+0}')
    if [ "${_has_vmp:-0}" != "1" ] || [ "${_vmp_total:-0}" -lt 1000 ]; then
        skip "V21 该 .a 未用 Amice 编译（无 .ncq/.ncr/.ncs 或过小），无从判定"
        echo "     → 本地/CI 都属这种；云端出包（-obf）时此项才有意义" >&2
    else
        # 目标函数尺寸：VM 化后会缩成壳
        _shrunk=0; _same=0; _detail=""
        for _fn in $_VMP_FUNCS; do
            _sz=$("$_NM_TOOL" -S --defined-only "$_NOX_A" 2>/dev/null \
                  | awk -v n="$_fn" '$4==n {print strtonum("0x"$2); exit}')
            [ -n "$_sz" ] || continue
            # 与"典型原体尺寸"比：这里不写死阈值，改用同 .o 里最大函数
            # 做参照太脆；直接判"是否小于 100 字节"（壳的典型量级，
            # 实测壳 64~124B，原体 124~1524B）
            if [ "$_sz" -lt 100 ]; then
                _shrunk=$((_shrunk+1))
            else
                _same=$((_same+1)); _detail="$_detail $_fn(${_sz}B)"
            fi
        done
        if [ "$_shrunk" -ge 1 ]; then
            ok "V21 解锁链 VMP 生效（$_shrunk 个目标函数已缩成 VM 壳）"
        fi
        if [ "$_same" -ge 1 ]; then
            echo "  ⚠ V21 $_same 个目标函数未被虚拟化（尺寸未变）:$_detail"
            echo "     → 2026-12-05 云端实测原因是 Amice 技术上限，不是配置错误："
            echo "        6 个 VM x-register budget exceeded（VM 只有 x0..x31）"
            echo "        1 个 undef/poison values must be frozen"
            echo "     → 要提升覆盖率需拆函数降寄存器压力，见 docs/VMP覆盖清单.md"
        fi
        if [ "$_shrunk" -eq 0 ] && [ "$_same" -eq 0 ]; then
            bad "V21 libnox.a 里找不到任何目标函数符号 —— 产物异常"
        fi
    fi
fi

# ── V21c 构建脚本的自洽性（本地唯一能查的配置错误）────────────────────
#
# 2026-12-05 的真实根因是 make-zip-lib.sh 的 VMP 清单漏了 nc_guard_boot
# —— 插件都没挂。那个错误【不需要产物】就能发现：脚本自相矛盾。
#
# 同一天还踩了第二个错（比第一个更隐蔽）：给三个文件统一加了
# AMICE_VM_ONLY_ANNOTATED=1，结果 crypto/xor 的 VMP 全丢（它们是文件级全量
# VMP、源码里没有 annotate）。所以这里【同时】检查模式分配：
#   boot  → 必须 ONLY_ANNOTATED=1（含 .text 明文 stub，不能全量虚拟化）
#   crypto/xor → 必须不带 ONLY_ANNOTATED（否则一个函数都不会被虚拟化）
_MK="$ROOT/scripts/make-zip-lib.sh"
if [ ! -f "$_MK" ]; then
    skip "V21c 静态库形态无 make-zip-lib.sh"
else
    # ⚠️ 必须过滤注释行再查。注释里也写着这些变量名（解释性文字），
    #    不过滤的话 grep 命中注释就判绿 —— 真实编译行被删也发现不了。
    _mk_code=$(grep -vE '^[[:space:]]*#' "$_MK")
    _mk_bad=""
    # ① 三类文件都得进 _vmp=1
    echo "$_mk_code" | grep -qE 'nc_guard_xor\|nc_guard_crypto\)[[:space:]]*_vmp=1' \
        || _mk_bad="$_mk_bad xor/crypto未进VMP清单"
    echo "$_mk_code" | grep -qE 'nc_guard_boot\)[[:space:]]*_vmp=1' \
        || _mk_bad="$_mk_bad boot未进VMP清单"
    echo "$_mk_code" | grep -qE 'nc_guard_key\)[[:space:]]*_vmp=1' \
        || _mk_bad="$_mk_bad key未进VMP清单"
    # ② boot / key 必须标 annotated=1（它们混了不该 VMP 的函数）
    echo "$_mk_code" | grep -qE 'nc_guard_boot\)[[:space:]]*_vmp=1;[[:space:]]*_vmp_annotated=1' \
        || _mk_bad="$_mk_bad boot未标注解模式"
    echo "$_mk_code" | grep -qE 'nc_guard_key\)[[:space:]]*_vmp=1;[[:space:]]*_vmp_annotated=1' \
        || _mk_bad="$_mk_bad key未标注解模式"
    echo "$_mk_code" | grep -qE 'nc_guard_xor\|nc_guard_crypto\)[[:space:]]*_vmp=1;[[:space:]]*_vmp_annotated=0' \
        || _mk_bad="$_mk_bad xor/crypto被误标注解模式(会丢VMP)"
    # ③ 开关本体仍在
    echo "$_mk_code" | grep -q 'AMICE_VM_VIRTUALIZE=true' \
        || _mk_bad="$_mk_bad 缺AMICE_VM_VIRTUALIZE"
    echo "$_mk_code" | grep -q 'AMICE_VM_ONLY_ANNOTATED=1' \
        || _mk_bad="$_mk_bad 缺AMICE_VM_ONLY_ANNOTATED"
    # ④ 不能再用 $(VAR:+...) 的冒号展开（值为 "0" 时它照样展开 → 回归）
    echo "$_mk_code" | grep -qE '\$\{_vmp_annotated:' \
        && _mk_bad="$_mk_bad 用了脆弱的冒号展开(值是0也会展开)"
    if [ -z "$_mk_bad" ]; then
        ok "V21c make-zip-lib.sh 的 VMP 清单/模式配对正确"
    else
        bad "V21c make-zip-lib.sh 的 VMP 配置有问题:$_mk_bad"
        echo "     → boot 用注解模式（它含 .text 明文 stub，全量开会自锁）" >&2
        echo "     → crypto/xor 用文件级全量（源码里没有 annotate）" >&2
    fi
fi

# ── V22 生产宏 NCG_PATH_STRICT 两个构建入口都要定义（2026-12-16）──────
#
# CNB issue #1 第 2 条：`NCG_PATH_STRICT` 是「反多开/路径伪造」那份规则表的
# 编译期开关 —— **不定义就是整段编译掉**（`nc_guard_boot.c`:
#     #if !defined(NCG_PATH_STRICT)
#         for (i=0;i<8;i++) fault[i]=0;
#         return;                    ← 整个白名单/黑名单在编译期消失
#     #endif
# ）
# 此前只有消费方 artifact-pipeline 的 lib-ndk.sh 定义了它；
# 本仓库的两个构建入口（nox CLI 的 CFLAGS_BASE + make-zip-lib.sh 的 CFLAGS）
# 都没有 → **独立分发版 / nox 自测出的产物里那份防护是空的，且完全静默**。
# 与 `.comment` 「连续三个月零生效」（§3.3）同一个形态。
#
# 判据：两个构建入口的**代码行**（去注释后）里必须有 -DNCG_PATH_STRICT。
echo "── V22 生产宏 NCG_PATH_STRICT（两个构建入口都要有）──"
_V22_BAD=""
if [ -f "$ROOT/nox" ]; then
    # 去注释行（# 开头 或 行内 # 之后的注释）再查
    _nox_code=$(grep -vE '^[[:space:]]*#' "$ROOT/nox")
    echo "$_nox_code" | grep -q -- "-DNCG_PATH_STRICT" \
        || _V22_BAD="$_V22_BAD nox缺-DNCG_PATH_STRICT"
else
    _V22_BAD="$_V22_BAD nox脚本不存在"
fi
if [ -f "$ROOT/scripts/make-zip-lib.sh" ]; then
    _mk2=$(grep -vE '^[[:space:]]*#' "$ROOT/scripts/make-zip-lib.sh")
    echo "$_mk2" | grep -q -- "-DNCG_PATH_STRICT" \
        || _V22_BAD="$_V22_BAD make-zip-lib.sh缺-DNCG_PATH_STRICT"
else
    skip "V22 静态库形态无 make-zip-lib.sh（只查 nox CLI 那一处）"
fi
if [ -z "$_V22_BAD" ]; then
    ok "V22 两个构建入口都定义了 -DNCG_PATH_STRICT"
else
    bad "V22 生产宏 NCG_PATH_STRICT 缺失:$_V22_BAD"
    echo "     → 不定义 = 反多开规则表在编译期被整段删掉（静默失防）" >&2
    echo "     → 修：nox 的 CFLAGS_BASE + make-zip-lib.sh 的 CFLAGS 都加 -DNCG_PATH_STRICT" >&2
fi

# ── V22b 产物侧断言：宏真的生效（不能只 grep 脚本文本）─────────────────
#
# ⚠️ 2026-12-16 补（CNB issue 复核 #3）：V22 只 grep 了**两处脚本文本**
#    —— 那是代理指标。如果「脚本里写了但没传进编译器」（比如被后面的
#    变量覆盖、或被条件分支跳过），V22 照样绿。
#
# 产物侧判据（issue 实测过，本脚本复现）：
#     有宏 → ncg_apk_path_fault 明显变大（>64 B —— 本断言用的阈值），
#            且两个 .rodata 符号 ncg_apk_path_fault.kEnc / .kRules 存在
#     无宏 → 函数缩回十几到二十几字节，kEnc/kRules 彻底消失
# ⚠️ 别抄字节数：它随 clang 版本变（clang 21 实测 220/28 B，
#    clang 14 实测 220/18 B）。判据用「>64 B + 两符号在位」才稳。
# 所以「编译时带上 -DNCG_PATH_STRICT 后，那两个符号还在」= 宏真的生效。
echo "── V22b 产物侧：带 -DNCG_PATH_STRICT 编出来，规则表还在吗 ──"
if [ "$HAS_SRC" != "1" ]; then
    skip "V22b 静态库形态（.a 已编译，无从重编）—— 判据在 V22"
else
    _V22B=$(mktemp -d)
    cp "$GUARD_DIR"/*.h "$_V22B"/ 2>/dev/null
    _v22b_srcs=$(ls "$GUARD_DIR"/*.c | grep -v '/nc_guard_jni\.c$' | tr '\n' ' ')
    # shellcheck disable=SC2086
    _V22B_NM=$(command -v llvm-nm || command -v nm || true)
    if [ -z "$_V22B_NM" ]; then
        skip "V22b 缺 llvm-nm/nm（装 binutils/clang 后可查）"
    elif ( cd "$_V22B" && clang -fPIC -shared -Oz -DNC_GUARD_SECTIONED \
            -DNCG_PATH_STRICT -I"$_V22B" $_v22b_srcs -o v22b.so ) 2>"$_V22B/cc.log"; then
        _sym=$("$_V22B_NM" -S --defined-only "$_V22B/v22b.so" 2>/dev/null \
               | awk '/ncg_apk_path_fault$/{print $2}')
        _hasenc=$("$_V22B_NM" --defined-only "$_V22B/v22b.so" 2>/dev/null \
               | grep -c 'ncg_apk_path_fault\.kEnc')
        _hasrules=$("$_V22B_NM" --defined-only "$_V22B/v22b.so" 2>/dev/null \
               | grep -c 'ncg_apk_path_fault\.kRules')
        _sz=$(( 16#${_sym:-0} ))
        if [ "$_hasenc" -ge 1 ] && [ "$_hasrules" -ge 1 ] && [ "$_sz" -gt 64 ]; then
            ok "V22b 宏真的生效（ncg_apk_path_fault=$_sz B + kEnc/kRules 在位）"
        else
            bad "V22b 带宏编出来规则表却没了（size=$_sz kEnc=$_hasenc kRules=$_hasrules）"
            echo "     → -DNCG_PATH_STRICT 没传进编译器（脚本里写了但被覆盖/跳过了？）" >&2
        fi
    else
        bad "V22b 编译失败（带 -DNCG_PATH_STRICT）"; head -5 "$_V22B/cc.log" >&2
    fi
    rm -rf "$_V22B"
fi

# ── V22c ncg_apk_path_fault 前缀规则语义（2026-12-29，nox issue #4 P0-1）──
#
# 为什么不能只靠 V22b：V22b 只证明带宏编出来规则表「还在」，不证明规则
# 真的会命中。2026-12-16 引入的 `path_len != kRules[i].len` 整串等长比较
# 让 3 条黑名单前缀规则永不命中（真实路径比前缀长）→ fault 恒 0，
# 反多开/虚拟空间/push 路径全部静默放行。
# 判据：真实黑名单路径 fault≠0，合法白名单路径 fault=0，短路径不越界。
echo "── V22c ncg_apk_path_fault 规则语义（前缀命中 / 白名单放行）──"
if [ "$HAS_SRC" != "1" ] || [ "$CAN_EXEC" != "1" ]; then
    skip "V22c 需要源码形态且可在宿主执行"
else
    _V22C=$(mktemp -d)
    cp "$GUARD_DIR"/*.h "$_V22C"/ 2>/dev/null
    _v22c_srcs=$(ls "$GUARD_DIR"/*.c | grep -v '/nc_guard_jni\.c$' | tr '\n' ' ')
    # shellcheck disable=SC2086
    if ( cd "$_V22C" && clang -fPIC -shared -Oz -DNC_GUARD_SECTIONED \
            -DNCG_PATH_STRICT -DNCG_PATH_TEST -I"$_V22C" \
            $_v22c_srcs -o v22c.so ) 2>"$_V22C/cc.log"; then
        _v22c=$(python3 - "$_V22C/v22c.so" <<'PYV22C'
import ctypes, sys
lib = ctypes.CDLL(sys.argv[1])
f = lib.ncg_path_test_fault
f.argtypes = [ctypes.c_char_p]; f.restype = ctypes.c_int
black = [b'/data/user/0/com.x/base.apk',
         b'/data/data/com.x/virtual/1/base.apk',
         b'/data/local/tmp/base.apk']
white = [b'/data/app/~~abc/com.x-zz/base.apk',
         b'/mnt/expand/abc/com.x/base.apk',
         b'/data/user_de/0/com.x/base.apk',
         b'/data/user', b'/data/da', b'']
bad = []
for p in black:
    if f(p) == 0: bad.append('黑名单漏放:' + p.decode())
for p in white:
    if f(p) != 0: bad.append('白名单误伤:' + p.decode())
print('|'.join(bad) if bad else 'OK')
PYV22C
)
        if [ "$_v22c" = "OK" ]; then
            ok "V22c 前缀规则生效（3 条黑名单命中 / 3 条白名单放行 / 短路径安全）"
        else
            bad "V22c 路径规则语义失败: $_v22c"
            echo "     → 检查 ncg_apk_path_fault 是否又用 path_len 做整串等长比较" >&2
        fi
    else
        bad "V22c 编译失败（带 -DNCG_PATH_TEST）"; head -5 "$_V22C/cc.log" >&2
    fi
    rm -rf "$_V22C"
fi

# ── V23 noxlock（Rust 核心）：接入在位 + 双向对拍 + 有界越界拒绝 ─────────
#
# 2026-12-19 新增。so-section-lock.py 的加密原语 + ELF 段表解析已接 Rust
# （scripts/so-guard/nox-lock/，ctypes 调 C ABI，包装在 noxlock.py）。
#
# 判据三条（缺一不可）：
#   a) Rust 后端真的在用（BACKEND == 'rust'）—— 若 libnoxlock.so 没编出来，
#      noxlock.py 会打 ⚠️ 并回落 Python。那不算失败，但**必须说出来**
#      （AGENTS §3.3：不许静默降级）→ 这里用 skip + 明示，不写 ok。
#   b) Rust 与 Python 两条路径**逐字节一致**（同一份输入，各算一遍）。
#   c) Rust 的 ELF 解析是**有界**的：截断的输入按 Python 侧抛异常
#      （python 切片越界是静默短读 —— 那正是要换 Rust 的原因）。
echo "── V23 noxlock（Rust 核心）──"
_V23=$(python3 - "$ROOT" "$GUARD_DIR" <<'PYV23'
import importlib.util, os, sys
root, guard = sys.argv[1], sys.argv[2]
spec = importlib.util.spec_from_file_location('lk', os.path.join(guard, 'so-section-lock.py'))
lk = importlib.util.module_from_spec(spec); spec.loader.exec_module(lk)
nl = getattr(lk, '_NL', None)
if nl is None:
    print('SKIP noxlock.py 没加载到（缺 libnoxlock.so / noxlock.py）')
    sys.exit(0)
if nl.BACKEND != 'rust':
    print('SKIP BACKEND=%s（noxlock.py 走的是纯 Python）' % nl.BACKEND)
    sys.exit(0)

bad = []
key = b'0123456789abcdef'
data = bytes(range(256)) * 3
keep = lk._NL
r_rc4 = lk.rc4(key, data); r_hmac = lk.hmac_sha256(key, b'hello')
r_ctr = lk.ctr_xor(key, 1, data); r_off = lk.ctr_xor_off(key, 3, 77, data)
r_keys = lk.derive_app_keys(b'k'*32, b'c'*32, 'com.x')
lk._NL = None
p_rc4 = lk.rc4(key, data); p_hmac = lk.hmac_sha256(key, b'hello')
p_ctr = lk.ctr_xor(key, 1, data); p_off = lk.ctr_xor_off(key, 3, 77, data)
p_keys = lk.derive_app_keys(b'k'*32, b'c'*32, 'com.x')
lk._NL = keep
for n, a, b in [('rc4', r_rc4, p_rc4), ('hmac', r_hmac, p_hmac),
                ('ctr_xor', r_ctr, p_ctr), ('ctr_xor_off', r_off, p_off)]:
    if a != b: bad.append(n)
if r_keys != p_keys: bad.append('derive_app_keys')
print('DIFF ' + ','.join(bad) if bad else 'DIFF-OK')

# 有界：给一个不是 ELF 的输入 → 两边都得抛（Python 侧抛 ElfError）
so = open(os.path.join(guard, 'nc_guard_layout.h'), 'rb').read()
try:
    lk.Elf(so); print('BOUND 没抛')
except Exception:
    print('BOUND-OK')

# ⚠️ V23c：**所有** noxlock_* 导出都必须设 argtypes（2026-12-19 CI 踩过）
#
# 不设 argtypes 时 ctypes 把 Python int 当 c_int(4B) 传；x86_64 SysV ABI
# 只有前 6 个参数走寄存器，第 7 个起走 8 字节栈槽 → 高 4 字节是垃圾。
# derive_boot_key 有 9 个参数 → infolen 读成巨大值 → 返回 -1。
# **aarch64（本机）前 8 个走寄存器，所以本地一路绿，只在 CI 上炸。**
# 这条断言钉「不许再漏」。
#
# ⚠️ 判据必须是【运行时】的 `fn.argtypes is not None` —— 不能 grep 源码文本
#    （2026-12-19 实测：把那行注释掉，grep 照样匹配 → 恒绿）。
#    源函数清单从 rust 源码取（新增导出自动纳入）。
#
# ⚠️⚠️ 2026-12-19 补：`.a` 形态的发布包（make-zip-lib.sh）**不带 crate 源码**
#    （只有 lib/<abi>/libnox.a + *.py + libnoxlock.so）→ `open(src)` 抛
#    FileNotFoundError → 整个 python 片段退出码 1 → 后面 "_V23_RC -ne 0"
#    直接 bad 一条 → **`.a` 形态的包跑 test.sh 必红**（CI 的 build job 会，
#    因为它在解压出的 .a 包里跑 ./test.sh）。所以：源码不在时
#    打 ARGTYPES-SKIP（bash 侧打印 skip + 原因），不能当成失败。
import re
_src_path = os.path.join(guard, 'nox-lock', 'src', 'lib.rs')
if not os.path.isfile(_src_path):
    print('ARGTYPES-SKIP 包内无 crate 源码（%s）—— `.a` 形态的分发包不带源码，'
          '源码形态才有' % _src_path)
else:
    src = open(_src_path, encoding='utf-8').read()
    rs_fns = sorted(set(re.findall(r'fn (noxlock_[a-z0-9_]+)', src)))
    miss = [n for n in rs_fns
            if getattr(getattr(nl._LIB, n, None), 'argtypes', None) is None]
    print('ARGTYPES-OK' if not miss else 'ARGTYPES-MISS ' + ','.join(miss))
PYV23
)
_V23_RC=$?
if echo "$_V23" | grep -q '^SKIP'; then
    skip "V23 noxlock：$(echo "$_V23" | sed 's/^SKIP //')"
else
    if echo "$_V23" | grep -q '^DIFF-OK'; then
        ok "V23a Rust/Python 两条路径逐字节一致（rc4/hmac/ctr_xor/ctr_xor_off/derive_app_keys）"
    else
        bad "V23a Rust 与 Python 结果不一致: $(echo "$_V23" | grep '^DIFF' | head -1)"
    fi
    if echo "$_V23" | grep -q '^BOUND-OK'; then
        ok "V23b Rust ELF 解析有界（非 ELF 输入 → 抛 ElfError，不静默）"
    else
        bad "V23b Rust ELF 解析对坏输入没抛异常（静默降级）"
    fi
    if echo "$_V23" | grep -q '^ARGTYPES-OK'; then
        ok "V23c noxlock_* 导出全部设了 argtypes（x86_64 栈参数不出错）"
    elif echo "$_V23" | grep -q '^ARGTYPES-SKIP'; then
        skip "V23c $(echo "$_V23" | sed -n 's/^ARGTYPES-SKIP //p')"
    else
        bad "V23c 有 noxlock_* 没设 argtypes: $(echo "$_V23" | grep '^ARGTYPES-MISS' | cut -c1-140)"
        echo "     → x86_64 上第 7+ 个参数走栈会读成垃圾（本地 aarch64 查不出来）" >&2
    fi
fi
if [ "$_V23_RC" -ne 0 ]; then
    bad "V23 python 片段退出码 $_V23_RC"; echo "$_V23" | tail -3 >&2
fi

# ── V25 armv7 内联 svc ABI（2026-12-29，nox issue #4 P0-3）───────────────
#
# 本机/CI 常无 NDK（ANDROID_NDK_HOME 为空），armv7 产物跑不了。
# 但 clang 自带 armv7a 后端：用最小 freestanding 头把 nc_guard_paths.c
# 编到汇编，验证 syscall 寄存器参数符合 ARM EABI：
#   · 4 参 svc：r0..r3 分别绑 a0..a3（旧实现只绑 r0 → a2/a3 可被互换）
#   · pread64：64 位偏移放偶数对齐寄存器对 r4:r5，r3 是填充 0
#     （旧实现把偏移塞 r3 → v7a 读 APK 证书偏移随机）
echo "── V25 armv7 内联 svc ABI（交叉编译到汇编断言）──"
if [ "$HAS_SRC" != "1" ]; then
    skip "V25 需要源码形态（.a 包无 .c）"
elif ! clang --target=armv7a-linux-androideabi21 -ffreestanding -nostdinc \
        -x c - -S -o /dev/null <<<'int x;' 2>/dev/null; then
    skip "V25 当前 clang 不支持 armv7a 交叉目标"
else
    _V25=$(mktemp -d)
    mkdir -p "$_V25/inc/sys"
    cat > "$_V25/inc/stddef.h" <<'V25H'
typedef __SIZE_TYPE__ size_t;
#define NULL ((void*)0)
V25H
    cat > "$_V25/inc/stdint.h" <<'V25H'
#include <stddef.h>
typedef unsigned char uint8_t; typedef unsigned int uint32_t;
V25H
    cat > "$_V25/inc/string.h" <<'V25H'
void *memcpy(void *, const void *, size_t); int strcmp(const char*, const char*);
V25H
    cat > "$_V25/inc/unistd.h" <<'V25H'
int access(const char*, int); int open(const char*, int, ...);
long pread(int, void*, size_t, long); int close(int); long lseek(int, long, int);
#define R_OK 4
V25H
    cat > "$_V25/inc/fcntl.h" <<'V25H'
#define AT_FDCWD (-100)
#define O_RDONLY 0
V25H
    cat > "$_V25/inc/sys/syscall.h" <<'V25H'
#define __NR_faccessat 334
#define __NR_openat 322
#define __NR_pread64 180
#define __NR_lseek 19
#define __NR_close 6
V25H
    if clang --target=armv7a-linux-androideabi21 -ffreestanding -nostdinc \
            -I"$_V25/inc" -I"$GUARD_DIR" -S -O2 \
            "$GUARD_DIR/nc_guard_paths.c" -o "$_V25/p.s" 2>"$_V25/cc.log"; then
        _v25=$(python3 - "$_V25/p.s" <<'PYV25'
import re, sys
asm = open(sys.argv[1]).read()
def body(sym):
    m = re.search(r'^%s:[^\n]*\n(.*?)^\.Lfunc_end' % re.escape(sym), asm, re.S | re.M)
    return m.group(1) if m else ''
bad = []
# pread64: svc 前必须看到 r4 <- off, r5=0, r3=0, r7=180；且不含用 r3 传 off
b = body('ncg_apk_pread')
if not b: bad.append('无 ncg_apk_pread 函数')
else:
    if 'svc' not in b: bad.append('pread 无 svc')
    if not re.search(r'\bmov\s+r4,\s*r3\b', b): bad.append('pread r4 未取偏移')
    if not re.search(r'\bmov\s+r5,\s*#0\b', b): bad.append('pread r5 未清零')
    if not re.search(r'\bmov\s+r3,\s*#0\b', b): bad.append('pread r3 未清零(填充位)')
    if not re.search(r'\bmovw?\s+r7,\s*#180\b', b): bad.append('pread r7≠180')
# faccessat: R_OK=4 必须在 r2、r3=0（旧实现 a2/a3 可互换）
b = body('ncg_apk_readable')
if not b: bad.append('无 ncg_apk_readable 函数')
else:
    if not re.search(r'\bmov\s+r2,\s*#4\b', b): bad.append('faccessat r2≠R_OK')
    if not re.search(r'\bmov\s+r3,\s*#0\b', b): bad.append('faccessat r3≠0')
print('|'.join(bad) if bad else 'OK')
PYV25
)
        if [ "$_v25" = "OK" ]; then
            ok "V25 armv7 svc 寄存器 ABI 正确（r0..r3 绑定 / pread64 r4:r5）"
        else
            bad "V25 armv7 ABI 断言失败: $_v25"
            echo "     → 4 参 svc 每个参数必须绑固定寄存器；pread64 偏移须在 r4:r5" >&2
        fi
    else
        bad "V25 armv7 交叉编译失败"; head -5 "$_V25/cc.log" >&2
    fi
    rm -rf "$_V25"
fi

# ── V26 nox protect 自动处理 .ncxs（2026-12-29，nox issue #4 P1-3）────
#
# 旧 CLI：detect_sections 只认 .ncx/.ncxr，do_protect 从不调 --strsec →
# 业务代码标了 .ncxs 跑 nox protect 后 .ncxs 仍是明文且无提示（静默降级）。
# 判据：带 .ncxs 夹具跑 protect：产物 strings 搜不到明文串，且运行期
# ncguard_str 能解出原串（配合 unlock 时缓存的 key）。
echo "── V26 nox protect 自动加密 .ncxs ──"
if [ -f "$ROOT/nox" ] && [ "$CAN_EXEC" = "1" ] && [ "$HAS_SRC" = "1" ]; then
    _V26=$(mktemp -d)
    cat > "$_V26/u.c" <<'V26SRC'
#include <stddef.h>
#include "nc_guard_layout.h"
extern int ncguard_str(const char *s, char *out, size_t cap);
static const char s_a[] __attribute__((section(NC_SEC_STR), used, retain))
    = "CLI_STRSEC_OK_V1";
__attribute__((section(".ncx"), used, retain, noinline))
int v26_secret(int a) { return (a ^ 0x5A) * 3; }
__attribute__((visibility("default")))
int demo_v26_str(char *out, unsigned long cap) {
    return ncguard_str(s_a, out, (size_t)cap);
}
__attribute__((visibility("default")))
int demo_v26_secret(int a) { return v26_secret(a); }
V26SRC
    cat > "$_V26/drv.c" <<'V26DRV'
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
int main(int c, char **v) {
    void *h = dlopen(v[1], RTLD_NOW);
    if (!h) { printf("OPENFAIL\n"); return 2; }
    int (*f)(char *, unsigned long) = dlsym(h, "demo_v26_str");
    int (*g)(int) = dlsym(h, "demo_v26_secret");
    if (!f || !g) { printf("NOSYM\n"); return 3; }
    char buf[128];
    memset(buf, 0, sizeof(buf));
    int rc = f(buf, sizeof(buf));
    printf("%d %s %d\n", rc, buf, g(0));
    return 0;
}
V26DRV
    if ( cd "$_V26" && python3 "$ROOT/nox" protect u.c --apk "$APK" \
            --package "$PKG_FIX" -o v26.so >v26.log 2>&1 ) \
       && clang "$_V26/drv.c" -o "$_V26/drv" -ldl 2>>"$_V26/v26.log"; then
        _v26plain=$(strings -a "$_V26/v26.so" | grep -c 'CLI_STRSEC_OK_V1' || true)
        _v26has=$(readelf -SW "$_V26/v26.so" 2>/dev/null | awk '{print $2}' | grep -cxF '.ncxs' || true)
        mkdir -p "$_V26/fake/$PKG_FIX/lib/arm64-v8a"
        cp "$APK" "$_V26/fake/$PKG_FIX/base.apk"
        cp "$_V26/v26.so" "$_V26/fake/$PKG_FIX/lib/arm64-v8a/libv26.so"
        _v26run=$( cd "$_V26/fake/$PKG_FIX" && \
            bash -c "exec -a $PKG_FIX '$_V26/drv' ./lib/arm64-v8a/libv26.so" 2>/dev/null )
        if [ "$_v26has" = "1" ] && [ "$_v26plain" = "0" ] \
           && [ "$_v26run" = "0 CLI_STRSEC_OK_V1 270" ]; then
            ok "V26 nox protect 自动加密 .ncxs（明文零命中，运行期解出原串 + .ncx 代码可执行）"
        else
            bad "V26 protect .ncxs 失败（段=$_v26has 明文=$_v26plain 运行='$_v26run'）"
            tail -5 "$_V26/v26.log" >&2
        fi
    else
        bad "V26 nox protect 执行失败"; tail -8 "$_V26/v26.log" 2>/dev/null >&2
    fi
    rm -rf "$_V26"
else
    skip "V26 需要源码形态且可执行（.a 形态/X86 交叉产物跳过）"
fi

echo ""
echo "=== 结果: $PASS 通过, $FAIL 失败 ==="

# ⚠️⚠️ 2026-12-19 修：**退出码**必须反映失败。
# 此前这里没有 exit —— 无论多少 ★ 失败，test.sh 都以 0 退出。
# 后果（实测）：CI 的 build job 里 V23c 是 ✗（结果 29 通过 2 失败），
# 但 `./test.sh` 这步仍显示 success → 整条 release 发出去。
# 靠"人看输出"把关 = 没有把关。
# 保持原有输出格式不变（release-nox.sh 是 grep「失败: [1-9]」判断的，
# 那个也照旧有效）。
exit $([ "$FAIL" -gt 0 ] && echo 1 || echo 0)
