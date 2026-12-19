#!/usr/bin/env bash
# build-noxlock.sh — 编译 noxlock 的 Rust 核心（锁箱器的 ELF 段表 + 加密原语）
#
# 用法：bash scripts/build-noxlock.sh
#
# 产物：scripts/so-guard/libnoxlock.so  ← so-section-lock.py 用 ctypes 加载它
#
# ⚠️ 必须叫 libnoxlock.so：noxlock.so 与 noxlock.py 同名，Python 的 import
#    解析会把 .so 排在 .py 前面 → `import noxlock` 报「不是 Python 扩展模块」。
#
# 为什么需要这一步
# ================
# `so-section-lock.py` 里的两件事依赖 Rust 的类型保护（越界是编译期必须处理
# 的错误，FileOff/VirtAddr 是两个不可互赋的 newtype）：
#   ① ELF 段表解析（Python 侧切片越界是**静默短读**，会把垃圾算进密文）
#   ② 加密原语（rc4 / hmac / hkdf / SHA-256-CTR / boot_key）
# 没有 .so 也不影响结果 —— 那份 Python 实现还在，noxlock.py 会打一行 ⚠️
# 并回落到 Python（两边逐字节一致，见 test.sh V23）。
#
# 依赖：cargo（rustc >= 1.85）。crates：sha2 / hmac / crc32fast（3 个，无
#      传递依赖的话很多；Cargo.lock 锁着版本）。
#
# 为什么不是 pyo3：pyo3 要 Python.h（交叉构建环境未必有）、产物还绑 Python
# 版本。ctypes 只要普通 cdylib —— 任何 python3 都能加载。
set -euo pipefail
cd "$(dirname "$0")/.."
NOXROOT=$(pwd)
CRATE="$NOXROOT/scripts/so-guard/nox-lock"
OUT="$NOXROOT/scripts/so-guard/libnoxlock.so"

if ! command -v cargo >/dev/null 2>&1; then
    echo "✗ 找不到 cargo（Rust 工具链）。要 Rust 核心请装 rustup/cargo。" >&2
    echo "  没有它也能跑 —— so-section-lock.py 会自动回落纯 Python（结果一致）。" >&2
    exit 1
fi

cd "$CRATE"
# --locked：Cargo.lock 在位时按锁的版本编（避免换版本导致产物漂）
cargo build --release --locked 2>&1 | tail -6

SO="target/release/libnoxlock.so"
[ -f "$SO" ] || { echo "✗ 编译完找不到 $SO" >&2; exit 1; }
cp "$SO" "$OUT"
chmod 755 "$OUT"
echo "✅ $OUT  ($(stat -c%s "$OUT") 字节)"
echo "   验证：python3 -c \"import sys;sys.path.insert(0,'$NOXROOT/scripts/so-guard');import noxlock;print(noxlock.BACKEND)\""
