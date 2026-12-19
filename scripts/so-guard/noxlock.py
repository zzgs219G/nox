#!/usr/bin/env python3
"""noxlock.py — Rust 核心（nox-lock/）的 ctypes 包装。

为什么有这个文件
================
`so-section-lock.py` 原先全部用 Python 做两件「按字节解析/改写 ELF」的事：
  · 读 ELF 段表（struct.unpack_from 取 6 个字段）
  · 算 RC4 / HKDF / SHA-256-CTR / boot_key
这两块的 bug 都是「偏移错一格 → 静默算错 → 真机 SIGILL」，Python 不报错。
Rust 侧把「越界 = 编译期必须处理的 Option」+「FileOff / VirtAddr 两个 newtype」
写死（`nox-lock/src/lib.rs`），腾出来的正是这个安全边际。

本文件只做一件事：把 Rust 的 C ABI 包成 Python 函数，**签名与
so-section-lock.py 里的同名函数完全一致**（drop-in）。

后端选择（不许静默降级）
========================
  · `noxlock.so` 在 → 走 Rust（`BACKEND == 'rust'`）
  · 不在 → 走纯 Python（`so-section-lock.py` 里原有实现）
    → 打一行 ⚠️ 到 stderr，**不静默**（AGENTS §3.3）。
两边的结果**逐字节相同**（test.sh 的 V23 双向对拍钉住），所以「缺 .so 只是
少了 Rust 的类型保护」，不是结果变了。

编译：`bash scripts/build-noxlock.sh`（需要 cargo；`cargo build --release`
在 nox-lock/ 下产 `target/release/libnoxlock.so`，脚本会拷成本文件的同目录）。
"""
import ctypes
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))

# 候选路径：源码树（scripts/so-guard/noxlock.so）与发布包（同目录 noxlock.so）
_CANDS = [
    # ⚠️ 必须叫 libnoxlock.so 而不是 noxlock.so —— 后者与 noxlock.py 同名，
    #    Python 的 import 解析会把 .so（extension suffix）排在 .py 前面，
    #    `import noxlock` 就变成「不是 Python 扩展模块」的报错。
    os.path.join(_HERE, 'libnoxlock.so'),
    # ⚠️ 目录名是 nox-lock（带连字符）。不是 noxlock —— 2026-12-19 改名时
    #    这里漏改过，症状是"明明编出来了却走纯 Python"。
    os.path.join(_HERE, 'nox-lock', 'target', 'release', 'libnoxlock.so'),
]

_LIB = None
_LIB_ERR = None   # 找不到 vs 加载失败（架构不对）是两回事，文案要分得清
for _p in _CANDS:
    if os.path.isfile(_p):
        try:
            _LIB = ctypes.CDLL(_p)
            break
        except OSError as _e:
            _LIB = None
            _LIB_ERR = '%s: %s' % (_p, _e)

if _LIB is None:
    # 不可静默：把「走了纯 Python」说出来（结果一致，但没有 Rust 的类型保护）
    if _LIB_ERR:
        # ⚠️ 最常见原因：**架构不对** —— zip 里的那份是 CI（x86_64）编的，
        #    在 aarch64 机器上 NDK/aarch64 那份才加载得了。说「未找到」会误导。
        print('⚠️ noxlock.so 加载失败（%s）→ so-section-lock.py 走纯 Python 实现'
              '（多数是本机架构与 .so 不符：跑 scripts/build-noxlock.sh 重编一份）'
              % _LIB_ERR, file=sys.stderr)
    else:
        print('⚠️ noxlock.so 未找到 → so-section-lock.py 走纯 Python 实现'
              '（结果逐字节一致；要 Rust 的类型保护请跑 scripts/build-noxlock.sh）',
              file=sys.stderr)

# `BACKEND` 供 test.sh 断言使用（'rust' | 'python'）
BACKEND = 'rust' if _LIB is not None else 'python'
# ⚠️ `ENABLED` 是给 so-section-lock.py 的判据：光看 `_NL is not None` 不够 ——
#    没有 .so 时本模块**仍能 import**（BACKEND='python'），但一调就 AttributeError
#    （_LIB is None）。所以调用方必须判 ENABLED。
ENABLED = _LIB is not None

_U8P = ctypes.POINTER(ctypes.c_ubyte) if _LIB is not None else None
_BUFP = ctypes.POINTER(ctypes.c_ubyte)   # 指针参数统一用这个（= c_ubyte *）

if _LIB is not None:
    # ⚠️⚠️ 必须设 argtypes/restype（2026-12-19 CI 踩过：verify 红，本地绿）
    #
    # ctypes 的默认转换：Python int → c_int（4 字节）；指针交给 ctypes 自动转换。
    # 而 x86_64 SysV ABI 只有【前 6 个】整数参数走寄存器，第 7 个起走栈，
    # 栈槽是 8 字节 → 只写 4 字节的高半是垃圾。
    #   derive_boot_key 有 9 个参数 → info(7)/infolen(8)/out(9) 走栈
    #   → infolen 读成巨大值 → from_utf8 失败 → 返回 -1（CI 的报错）
    # aarch64（本机）前 8 个走寄存器，所以本地一路绿 —— 典型「只在 CI 的
    # 架构上炸」。
    # 修法：给每个函数声明 argtypes（size_t 用 c_size_t，u64 用 c_uint64）。
    #
    # ⚠️ size_t 在 64 位是 8 字节：不能写 c_uint（4 字节）。用 c_size_t。
    _LIB.noxlock_rc4.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p]
    _LIB.noxlock_rc4.restype = ctypes.c_int
    _LIB.noxlock_hmac_sha256.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p]
    _LIB.noxlock_hmac_sha256.restype = ctypes.c_int
    _LIB.noxlock_hkdf_sha256.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_void_p]
    _LIB.noxlock_hkdf_sha256.restype = ctypes.c_int
    _LIB.noxlock_ctr_xor.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ubyte, ctypes.c_void_p,
        ctypes.c_size_t, ctypes.c_void_p]
    _LIB.noxlock_ctr_xor.restype = ctypes.c_int
    _LIB.noxlock_ctr_xor_off.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ubyte, ctypes.c_uint64,
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
    _LIB.noxlock_ctr_xor_off.restype = ctypes.c_int
    _LIB.noxlock_derive_app_keys.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p]
    _LIB.noxlock_derive_app_keys.restype = ctypes.c_int
    _LIB.noxlock_derive_boot_key.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64, ctypes.c_uint64,
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p]
    _LIB.noxlock_derive_boot_key.restype = ctypes.c_int

    # ELF 句柄 API：句柄是 void*（Rust 侧 *mut ElfHandle）
    _LIB.noxlock_elf_open.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _LIB.noxlock_elf_open.restype = ctypes.c_void_p
    _LIB.noxlock_elf_free.argtypes = [ctypes.c_void_p]
    _LIB.noxlock_elf_free.restype = None
    _LIB.noxlock_elf_shnum.argtypes = [ctypes.c_void_p]
    _LIB.noxlock_elf_shnum.restype = ctypes.c_uint64
    _LIB.noxlock_elf_size.argtypes = [ctypes.c_void_p]
    _LIB.noxlock_elf_size.restype = ctypes.c_uint64
    _LIB.noxlock_elf_data.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                      ctypes.c_size_t]
    _LIB.noxlock_elf_data.restype = ctypes.c_int
    _LIB.noxlock_elf_header.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _LIB.noxlock_elf_header.restype = ctypes.c_int
    _LIB.noxlock_elf_section.argtypes = [ctypes.c_void_p, ctypes.c_uint64,
                                         ctypes.c_void_p]
    _LIB.noxlock_elf_section.restype = ctypes.c_int
    _LIB.noxlock_elf_secname.argtypes = [ctypes.c_void_p, ctypes.c_uint64,
                                         ctypes.c_void_p, ctypes.c_size_t]
    _LIB.noxlock_elf_secname.restype = ctypes.c_int
    _LIB.noxlock_elf_find.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                      ctypes.c_size_t]
    _LIB.noxlock_elf_find.restype = ctypes.c_int64
    _LIB.noxlock_elf_rename.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                        ctypes.c_size_t, ctypes.c_void_p,
                                        ctypes.c_size_t]
    _LIB.noxlock_elf_rename.restype = ctypes.c_int
    _LIB.noxlock_elf_resize.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                        ctypes.c_size_t, ctypes.c_uint64]
    _LIB.noxlock_elf_resize.restype = ctypes.c_int
    _LIB.noxlock_elf_read.argtypes = [ctypes.c_void_p, ctypes.c_uint64,
                                      ctypes.c_uint64, ctypes.c_void_p]
    _LIB.noxlock_elf_read.restype = ctypes.c_int
    _LIB.noxlock_elf_write.argtypes = [ctypes.c_void_p, ctypes.c_uint64,
                                       ctypes.c_void_p, ctypes.c_size_t]
    _LIB.noxlock_elf_write.restype = ctypes.c_int
    _LIB.noxlock_elf_errmsg.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                        ctypes.c_void_p, ctypes.c_size_t]
    _LIB.noxlock_elf_errmsg.restype = ctypes.c_int


def _buf(b):
    """bytes → 可传给 Rust 的 ctypes 数组。"""
    n = len(b)
    if n == 0:
        # 空输入：给一个非 null 的 0 长度指针（Rust 侧 in_slice(_, 0) 接受）
        return (ctypes.c_ubyte * 1)()
    return (ctypes.c_ubyte * n).from_buffer_copy(b)


def _tobytes(a, n):
    """ctypes 数组的前 n 字节 → bytes。"""
    return bytes(memoryview(a).cast('B')[:n]) if n else b''


def _chk(rc, what):
    if rc != 0:
        raise ValueError('noxlock.%s 失败 (rc=%d)' % (what, rc))


# ── 纯函数：与 so-section-lock.py 的同名函数签名一致 ─────────────────────

def rc4(key: bytes, data: bytes) -> bytes:
    k = _buf(key)
    d = _buf(data)
    out = (ctypes.c_ubyte * max(len(data), 1))()
    _chk(_LIB.noxlock_rc4(k, len(key), d, len(data), out), 'rc4')
    return _tobytes(out, len(data))


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    k = _buf(key)
    m = _buf(msg)
    out = (ctypes.c_ubyte * 32)()
    _chk(_LIB.noxlock_hmac_sha256(k, len(key), m, len(msg), out), 'hmac_sha256')
    return _tobytes(out, 32)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    a = _buf(ikm)
    s = _buf(salt)
    i = _buf(info)
    out = (ctypes.c_ubyte * max(length, 1))()
    _chk(_LIB.noxlock_hkdf_sha256(a, len(ikm), s, len(salt), i, len(info),
                                  length, out), 'hkdf_sha256')
    return _tobytes(out, length)


def ctr_xor(key: bytes, dom: int, data: bytes) -> bytes:
    k = _buf(key)
    d = _buf(data)
    out = (ctypes.c_ubyte * max(len(data), 1))()
    _chk(_LIB.noxlock_ctr_xor(k, len(key), ctypes.c_ubyte(dom), d, len(data),
                              out), 'ctr_xor')
    return _tobytes(out, len(data))


def ctr_xor_off(key: bytes, dom: int, seg_off: int, data: bytes) -> bytes:
    k = _buf(key)
    d = _buf(data)
    out = (ctypes.c_ubyte * max(len(data), 1))()
    _chk(_LIB.noxlock_ctr_xor_off(k, len(key), ctypes.c_ubyte(dom),
                                  ctypes.c_uint64(seg_off), d, len(data), out),
         'ctr_xor_off')
    return _tobytes(out, len(data))


# 与 Rust 侧 APP_KEY_DOMS 的顺序一致
APP_KEY_DOMS = ('dex', 'insn', 'so', 'warm', 'mac', 'so_r')


def derive_app_keys(master: bytes, cert_sha256: bytes, package: str) -> dict:
    m = _buf(master)
    c = _buf(cert_sha256)
    p = _buf(package.encode('utf-8'))
    out = (ctypes.c_ubyte * 96)()
    _chk(_LIB.noxlock_derive_app_keys(m, c, p, len(package.encode('utf-8')),
                                      out), 'derive_app_keys')
    return {d: _tobytes(out, 96)[i * 16:(i + 1) * 16]
            for i, d in enumerate(APP_KEY_DOMS)}


def derive_boot_key(text: bytes, span_max: int, span_min: int,
                    salt: bytes, info: str) -> bytes:
    """byte-identical to `_derive_boot_key` 的 ikm/hkdf 部分（入参是 .text 字节）。"""
    t = _buf(text)
    s = _buf(salt)
    i = _buf(info.encode('utf-8'))
    out = (ctypes.c_ubyte * 16)()
    _chk(_LIB.noxlock_derive_boot_key(t, len(text), ctypes.c_uint64(span_max),
                                      ctypes.c_uint64(span_min), s, len(salt),
                                      i, len(info), out), 'derive_boot_key')
    return _tobytes(out, 16)


# ── ELF 段表（有界） ─────────────────────────────────────────────────────

class ElfErr(ValueError):
    """ELF 解析失败（与 so-section-lock.py 的 ElfError 对齐）。"""


def elf_errmsg(data: bytes) -> str:
    b = _buf(data)
    out = (ctypes.c_ubyte * 256)()
    rc = _LIB.noxlock_elf_errmsg(b, len(data), out, 256)
    if rc == 0:
        return ''
    return _tobytes(out, 256).split(b'\0', 1)[0].decode('utf-8', 'replace')


def elf_parse(data: bytes):
    """解析 ELF 段表 → (hdr dict, sections list[dict])，与 Python `Elf` 同形。

    ⚠️ 有界：任何越界/截断/段表不合法都在这里抛 ElfErr（Python 的切片越界
    是**静默短读**，会把垃圾算进密文）。
    """
    b = _buf(data)
    _LIB.noxlock_elf_open.restype = ctypes.c_void_p
    h = _LIB.noxlock_elf_open(b, len(data))
    if not h:
        raise ElfErr(elf_errmsg(data) or 'not an ELF file')
    try:
        n = int(_LIB.noxlock_elf_shnum(ctypes.c_void_p(h)))
        hdr4 = (ctypes.c_uint64 * 4)()
        _chk(_LIB.noxlock_elf_header(ctypes.c_void_p(h), hdr4), 'elf_header')
        out = []
        for i in range(n):
            f = (ctypes.c_uint64 * 6)()
            if _LIB.noxlock_elf_section(ctypes.c_void_p(h), ctypes.c_uint64(i), f) != 0:
                raise ElfErr('elf_section(%d) 失败' % i)
            nb = (ctypes.c_ubyte * 256)()
            ln = _LIB.noxlock_elf_secname(ctypes.c_void_p(h), ctypes.c_uint64(i), nb, 256)
            if ln < 0:
                raise ElfErr('elf_secname(%d) 失败' % i)
            out.append(dict(
                name=_tobytes(nb, ln).decode('utf-8', 'replace'),
                name_off=int(f[0]), type=int(f[1]), flags=int(f[2]),
                addr=int(f[3]), offset=int(f[4]), size=int(f[5]), index=i,
            ))
        hdr = dict(e_shoff=int(hdr4[0]), e_shentsize=int(hdr4[1]),
                   e_shnum=int(hdr4[2]), e_shstrndx=int(hdr4[3]))
        return hdr, out
    finally:
        _LIB.noxlock_elf_free(ctypes.c_void_p(h))


def elf_rename_inplace(data: bytearray, old: str, new: str) -> bool:
    """原地改段名（有界）。成功 True；名字太长 False；出错抛 ElfErr。"""
    b = (ctypes.c_ubyte * max(len(data), 1)).from_buffer(data)
    _LIB.noxlock_elf_open.restype = ctypes.c_void_p
    h = _LIB.noxlock_elf_open(b, len(data))
    if not h:
        raise ElfErr(elf_errmsg(bytes(data)) or 'not an ELF file')
    try:
        ob = old.encode()
        nb = new.encode()
        rc = _LIB.noxlock_elf_rename(ctypes.c_void_p(h), _buf(ob), len(ob),
                                     _buf(nb), len(nb))
        if rc == 1:
            # 把 Rust 侧改完的 data 拷回 Python 的 bytearray
            out = (ctypes.c_ubyte * len(data))()
            if _LIB.noxlock_elf_data(ctypes.c_void_p(h), out, len(data)) == 0:
                data[:] = _tobytes(out, len(data))
            return True
        if rc == 0:
            return False
        raise ElfErr('noxlock_elf_rename 失败')
    finally:
        _LIB.noxlock_elf_free(ctypes.c_void_p(h))


def elf_resize(data: bytearray, name: str, new_size: int) -> bool:
    """改 sh_size（只缩小）。成功 True；不能放大 False；出错抛 ElfErr。"""
    b = (ctypes.c_ubyte * max(len(data), 1)).from_buffer(data)
    _LIB.noxlock_elf_open.restype = ctypes.c_void_p
    h = _LIB.noxlock_elf_open(b, len(data))
    if not h:
        raise ElfErr(elf_errmsg(bytes(data)) or 'not an ELF file')
    try:
        nm = name.encode()
        rc = _LIB.noxlock_elf_resize(ctypes.c_void_p(h), _buf(nm), len(nm),
                                     ctypes.c_uint64(new_size))
        if rc == 1:
            out = (ctypes.c_ubyte * len(data))()
            if _LIB.noxlock_elf_data(ctypes.c_void_p(h), out, len(data)) == 0:
                data[:] = _tobytes(out, len(data))
            return True
        if rc == 0:
            return False
        raise ElfErr('noxlock_elf_resize 失败')
    finally:
        _LIB.noxlock_elf_free(ctypes.c_void_p(h))
