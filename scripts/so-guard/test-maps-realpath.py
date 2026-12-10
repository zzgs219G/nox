#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_maps_realpath.py — 验证「从 maps 反查 so 真实路径」的解析规则。

为什么单独测这个：2026-12-10 真机事故（囧次元 1.0.17）的根因就在这条路径上 ——
linker 在另一个 ClassLoader namespace 里重新映射了 libnc.so，那一份的
dladdr() 返回 jar 内 zip 路径（".../dexJar.jar!/lib/arm64-v8a/libnc.so"），
open() 打不开 → 解锁链断 → .ncx 保持密文 → constructor 执行密文 → SIGILL。

修法是：open 失败时从 /proc/self/maps 按 soname 反查真实路径。
本测试用 Python 复刻 C 侧（ncg_stub_realpath_from_maps）的**逐条判定规则**，
把「哪些 maps 行该被接受、哪些该被拒绝」钉死。

⚠️ 这是规则的镜像测试，不是 C 代码的等价物。它能防住「规则被改坏」，
   不能防住「C 实现写错」。真机验证仍需单独做。
"""
import re
import sys

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}  ({detail})')


def realpath_from_maps(maps_text, so_path):
    """复刻 ncg_stub_realpath_from_maps 的判定规则。

    返回候选路径列表（按优先级：/proc/self/root 前缀 → 原路径），
    空列表表示没有可用命中。
    """
    slash = so_path.rfind('/')
    soname = so_path[slash + 1:] if slash >= 0 else so_path
    if not soname or len(soname) >= 64:
        return []
    out = []
    for line in maps_text.split('\n'):
        q = line.find(soname)
        if q < 0:
            continue
        after = q + len(soname)
        # soname 之后必须是行尾或空白（避免 libnc.so.x 误配）
        if after < len(line) and line[after] not in ' \t':
            continue
        # 路径起点：往前扫到空白，且必须以 '/' 开头
        start = q
        while start > 0 and line[start - 1] not in ' \t':
            start -= 1
        if line[start:start + 1] != '/':
            continue
        # 拒绝 jar 内 zip 路径与 anon 语法
        seg = line[start:after]
        if any(c in seg for c in '![]'):
            continue
        if not seg or len(seg) >= 600 - 12:
            continue
        out.append('/proc/self/root' + seg)
        out.append(seg)
    return out


print('═══ 1. 正常 APK 内 so（extractNativeLibs=false，从 APK 直接 mmap）═══')
maps1 = (
    '7c00000000-7c00100000 r-xp 00000000 fd:05 1234 '
    '/data/app/~~xp==/com.demo-abc==/lib/arm64/libnc.so\n'
)
r = realpath_from_maps(maps1, '/data/app/~~xp==/com.demo-abc==/lib/arm64/libnc.so')
check('能找到路径', len(r) >= 2, str(r))
check('首选 /proc/self/root 前缀（SELinux 下更稳）',
      r and r[0].startswith('/proc/self/root/data/app/'), r[0] if r else '')
check('回退是原路径', r and r[1] == '/data/app/~~xp==/com.demo-abc==/lib/arm64/libnc.so',
      r[1] if len(r) > 1 else '')

print('\n═══ 2. jar 内 zip 路径（本次事故的形态，必须被拒绝）═══')
maps2 = (
    '7c00000000-7c00100000 r-xp 00000000 fd:05 5678 '
    '/data/user/0/com.demo/ksad_dex/dexJar.jar!/lib/arm64-v8a/libnc.so\n'
)
r = realpath_from_maps(maps2, '/data/user/0/com.demo/ksad_dex/dexJar.jar!/lib/arm64-v8a/libnc.so')
check('含 "!" 的 zip 路径被拒绝', r == [], str(r))

print('\n═══ 3. anon 映射行（[anon:...]，无真实文件）═══')
maps3 = (
    '7c00000000-7c00100000 r-xp 00000000 00:00 0 '
    '[anon:dalvik-classes.dex extracted in memory from libnc.so]\n'
)
r = realpath_from_maps(maps3, '/x/libnc.so')
check('anon 行被拒绝（含 "["）', r == [], str(r))

print('\n═══ 4. 前缀误配：libnc.so 与 libnc.so.bak 不能混 ═══')
maps4 = (
    '7c00000000-7c00100000 r-xp 00000000 fd:05 1 '
    '/data/app/x/lib/arm64/libnc.so.bak\n'
)
r = realpath_from_maps(maps4, '/x/libnc.so')
check('libnc.so.bak 不被当成 libnc.so', r == [], str(r))

print('\n═══ 5. 多行同 soname（真实场景：同一 so 有 r-xp / r--p 多个段）═══')
maps5 = (
    '7c00000000-7c00001000 r--p 00000000 fd:05 1 /data/app/x/lib/arm64/libnc.so\n'
    '7c00001000-7c00080000 r-xp 00001000 fd:05 1 /data/app/x/lib/arm64/libnc.so\n'
    '7c00080000-7c00100000 rw-p 00080000 fd:05 1 /data/app/x/lib/arm64/libnc.so\n'
)
r = realpath_from_maps(maps5, '/x/libnc.so')
check('每行都能命中（去重前 6 条）', len(r) == 6, f'{len(r)} 条')
check('路径都正确',
      all(x.endswith('/data/app/x/lib/arm64/libnc.so') for x in r), str(r[:2]))

print('\n═══ 6. soname 长度边界（C 侧卡 < 64）═══')
r = realpath_from_maps(maps1, '/x/' + 'a' * 64 + '.so')
check('soname >= 64 时直接放弃（防栈溢出）', r == [], f'{len(r)} 条')

print('\n═══ 7. maps 行里路径在中间（maps 格式：地址 权限 偏移 dev inode 路径）═══')
maps7 = (
    '7c00000000-7c00100000 r-xp 00000000 fd:05 99 /data/app/x/lib/arm64/libnc.so extra\n'
)
r = realpath_from_maps(maps7, '/x/libnc.so')
check('路径后有额外字段时仍能取对', r and r[1] == '/data/app/x/lib/arm64/libnc.so',
      str(r))

print('\n═══ 8. 完全无关的 maps（不该误命中）═══')
maps8 = (
    '7c00000000-7c00100000 r-xp 00000000 fd:05 1 /system/lib64/libc.so\n'
    '7c00100000-7c00200000 r-xp 00000000 fd:05 2 /system/lib64/libm.so\n'
)
r = realpath_from_maps(maps8, '/x/libnc.so')
check('没有 libnc.so 时不命中', r == [], str(r))

print(f'\n{"─" * 50}\n通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
