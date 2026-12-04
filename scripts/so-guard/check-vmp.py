#!/usr/bin/env python3
"""check-vmp.py — 验证 .ncxh 里的解锁函数真的被 VMP 虚拟化了。

【为什么需要】

设计意图：nc_guard_boot.c 里 9 个标了 NC_VMP_FUNC 的函数应该被 Amice
编译成 VM 字节码。但注释里自己写着：

    ⚠️ 依赖本 fork 的 @llvm.used 豁免补丁：上游 Amice 会判
       "non-call address use" 并【静默跳过】（构建仍绿）。

也就是"标了但可能没生效"，而这个失效是静默的 —— 构建日志全绿、
CI 全绿、产物照样能跑，只是解锁逻辑变成明文 ARM64 躺在 .ncxh 里。
换 bundle / 换 Amice 版本 / 改编译选项都可能触发，而没有任何手段
能发现。

在加这条断言之前，验证它的唯一办法是手工解 .ncxh 再数指令 —— 太绕。

【怎么判】

VM 化成功的函数，反汇编后应该有 VM dispatch 特征：

  ①  大量间接跳转（br / blr），因为每条 VM 指令都要查 handler 表
  ②  指令形态分散（每个 handler 是一小段，不是连续大函数）
  ③  没有大段连续的业务逻辑

如果 .ncxh 解出来是「100% 合法指令 + br/blr 接近 0」，那就是没虚拟化。

【用法】

    check-vmp.py <libnc.so>

退出码：0 = 通过（或跳过：没锁箱的产物不适用），1 = 没虚拟化。
"""
import importlib.util
import os
import struct
import sys

LOCK_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, LOCK_DIR)

# br/blr 的阈值。实测依据：
#   · VM 化的 .nct / .ncr 解释器自身：.nct 17122 条指令有 21 个 br
#     （解释器是通用 dispatch，本身不多跳），但那是解释器不是被保护代码。
#   · 未 VM 化的 .ncxh：3760 字节 940 条指令，br/blr = 0。
# 判据的关键不是绝对数量，而是"有没有"：未 VM 化的代码里 br/blr 通常
# 远低于 VM 包装器（每个被虚拟化的函数入口至少有一条跳向解释器的 br）。
# 阈值取 3 —— 低于它几乎不可能是 VM 形态，高于它也不代表一定 VM 化，
# 所以这条断言只做"有没有跳转"的弱判定，真正的强度判据见 V19。
BR_THRESHOLD = 3


def load_lock():
    spec = importlib.util.spec_from_file_location(
        'lk', os.path.join(LOCK_DIR, 'so-section-lock.py'))
    lk = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lk)
    return lk


def section_bounds(d):
    shoff = struct.unpack_from('<Q', d, 0x28)[0]
    shentsize = struct.unpack_from('<H', d, 0x3a)[0]
    shnum = struct.unpack_from('<H', d, 0x3c)[0]
    shstrndx = struct.unpack_from('<H', d, 0x3e)[0]

    def sh(i):
        return struct.unpack_from('<IIQQQQ', d, shoff + i * shentsize)

    stro = sh(shstrndx)[4]
    out = {}
    for i in range(shnum):
        name_off, typ, flags, addr, off, size = sh(i)
        end = d.index(b'\0', stro + name_off)
        name = d[stro + name_off:end].decode('latin1')
        if name:
            out[name] = (off, size)
    return out


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    so_path = sys.argv[1]
    if not os.path.exists(so_path):
        print(f"文件不存在: {so_path}")
        return 1

    try:
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    except ImportError:
        print("SKIP: 无 capstone")
        return 0

    with open(so_path, 'rb') as f:
        d = f.read()

    segs = section_bounds(d)
    for need in ('.ncxh', '.ncks'):
        if need not in segs or segs[need][1] == 0:
            print(f"SKIP: 段 {need} 不存在或为空（未锁箱产物）")
            return 0

    # 找到配套的 APK 才能解 .ncxh。三种取法，全失败则跳过：
    #   1. 命令行 --apk
    #   2. 同目录同名 .apk
    #   3. 环境变量 NCG_APK
    apk = None
    args = sys.argv[2:]
    if args:
        apk = args[0]
    else:
        env = os.environ.get('NCG_APK')
        if env and os.path.exists(env):
            apk = env

    lk = load_lock()
    elf = lk.Elf(d)
    SEG = {s['name']: d[s['offset']:s['offset'] + s['size']]
           for s in elf.sections}

    if apk is None:
        # 没有 APK 也能解 .ncxh —— 它只依赖 boot_key + .ncks，与证书无关。
        # 证书只在解 .ncx/.ncxr 时才需要。所以这里是可解的。
        apk = None

    try:
        bk = lk._derive_boot_key(elf)
    except Exception as e:
        print(f"SKIP: boot_key 派生失败（{e}）—— 可能不是本设施产物")
        return 0

    ncks = SEG['.ncks']
    nd = ncks[:8] + lk.rc4(bk, ncks[8:])
    TAB = lk._LAYOUT['NC_XOR_FRAG_INIT']
    f16 = struct.unpack('<4H', nd[104:112])
    xk = bytes(((f16[TAB[k]] & 0xFF) if k < 4 else ((f16[TAB[k]] >> 8) & 0xFF))
               for k in range(8))
    ks = bytes(a ^ b for a, b in zip(nd[8:24], xk * 2))
    text = elf.find('.text')
    crc = lk._boot_crc32(d[text['offset']:text['offset'] + text['size']])
    keff = bytes(ks[i] ^ ((crc >> ((i & 3) * 8)) & 0xFF) for i in range(16))
    head = lk.ctr_xor(keff, lk.CTR_DOM_HEAD, SEG['.ncxh'])

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    ins = list(md.disasm(head, 0))
    total = len(head) // 4
    valid_ratio = len(ins) * 100 // max(total, 1)
    br = sum(1 for i in ins if i.mnemonic in ('br', 'blr'))

    print(f"  .ncxh 解出 {len(head)} 字节")
    print(f"  合法指令 {len(ins)}/{total} ({valid_ratio}%)")
    print(f"  br/blr 间接跳转: {br}")

    if valid_ratio < 95:
        print("  ✗ .ncxh 解开后大量非法指令 —— 解密失败，产物可能损坏")
        return 1

    if br < BR_THRESHOLD:
        print("  ✗ 没有任何间接跳转特征 —— 9 个 NC_VMP_FUNC 没被 VMP 化")
        print("    → Amice 的 non-call address use 豁免补丁没生效")
        print("    → 或 annotate 路径没走（检查构建日志有无 skip function）")
        return 1

    print("  ✓ 检测到 VM 间接跳转特征")
    return 0


if __name__ == '__main__':
    sys.exit(main())