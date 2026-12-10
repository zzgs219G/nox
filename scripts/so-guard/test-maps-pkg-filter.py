#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test-maps-pkg-filter.py — 验证 maps 扫 base.apk 时的【包名过滤】规则。

═══ 为什么必须有这个测试 ═══

2026-12-10 真机事故（囧次元 1.0.17）的真根因就在这条规则上：

    U1-A OK maps 命中 =/data/app/~~J6zj7BAonmnSkp7ThXTrBA==/com.youdao.dict-.../base.apk
                                                ↑ 有道词典，不是我们的包

快手 SDK 在自己进程里映射了有道词典的 APK，而 ncg_scan_maps_for_base_apk
只找「第一个含 base.apk 的行」，于是把它当成了自己的 APK → 读到别人的证书
→ 派生出的 k_so 错 → MAC 校验失败 rc=-11 → .ncx 不解 → 执行密文 → SIGILL。

**这不只是兼容问题，是安全漏洞**：攻击者在自己进程里 mmap 任意一个用相同
证书签名的 APK，就能让锁箱读到「正确」的证书而放行。

═══ 判定规则（Android 安装目录命名是固定的）═══

    /data/app/~~<base64>/<包名>-<base64>/base.apk

所以判据 = 路径里必须出现 `/<自己包名>-`。
⚠️ 不能简单 strstr(path, pkg)：包名可能互为前缀（com.a 与 com.a.b），
   必须同时要求左边 '/' 与右边 '-'。

═══ 本测试的性质（如实）═══

这是 C 侧判定的 **Python 镜像**。它能防「规则被改坏」，不能防「C 实现写错」。
真机验证仍需单独做（日志里 U1-A 那行的路径就是判据）。
"""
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


def path_from_maps_line(line, self_pkg):
    """复刻 ncg_path_from_maps_line（含包名过滤）。返回路径或 None。"""
    p = line.find('base.apk')
    if p < 0:
        return None
    after = p + len('base.apk')
    # base.apk 之后必须是行尾 / 换行 / 空白
    if after < len(line) and line[after] not in '\n ':
        return None
    # 路径起点：往前扫到空白，必须以 '/' 开头
    start = p
    while start > 0 and line[start - 1] not in ' \t':
        start -= 1
    if line[start:start + 1] != '/':
        return None
    seg = line[start:after]
    if len(seg) == 0:
        return None
    # anon 语法残留
    if '[' in seg or ']' in seg:
        return None

    # ── 包名过滤（本次修复的核心）──
    if self_pkg:
        pl = len(self_pkg)
        ok = False
        q = 0
        while True:
            q = seg.find(self_pkg, q)
            if q < 0:
                break
            if q > 0 and seg[q - 1] == '/' and q + pl < len(seg) and seg[q + pl] == '-':
                ok = True
                break
            q += 1
        if not ok:
            return None
    return seg


PKG = 'com.dskiow.cjsq.p1'
SELF = ('7c00000000-7c00100000 r--p 00000000 fd:05 1 '
        f'/data/app/~~a43pWEK6cRuszCNMrEa4YQ==/{PKG}-8cyny5iPBtbLpSxJ-D4E3A==/base.apk')
OTHER = ('7c10000000-7c20000000 r--p 00000000 fd:05 2 '
         '/data/app/~~J6zj7BAonmnSkp7ThXTrBA==/com.youdao.dict-NxY9MFQ_ZWXEylvx1YXy9g==/base.apk')

print('═══ 1. 自己的 APK 必须命中 ═══')
r = path_from_maps_line(SELF, PKG)
check('自己的 base.apk 被接受', r is not None, str(r))
check('路径完整', r == SELF[SELF.index('/data'):], r)

print('\n═══ 2. 别人的 APK 必须被拒绝（本次事故的形态）═══')
r = path_from_maps_line(OTHER, PKG)
check('有道词典的 base.apk 被拒绝', r is None, str(r))

print('\n═══ 3. 别人的行在前、自己的在后 → 必须跳过前者 ═══')
lines = [OTHER, SELF]
hits = [path_from_maps_line(x, PKG) for x in lines]
check('第一行（别人）被拒绝', hits[0] is None, str(hits[0]))
check('第二行（自己）被接受', hits[1] is not None, str(hits[1]))

print('\n═══ 4. 包名互为前缀时不能误配 ═══')
# com.dskiow.cjsq.p1 与 com.dskiow.cjsq.p10 互为前缀
longer = ('7c20000000-7c30000000 r--p 00000000 fd:05 3 '
          '/data/app/~~xx==/com.dskiow.cjsq.p10-abc==/base.apk')
r = path_from_maps_line(longer, PKG)
check('com.dskiow.cjsq.p10 不被当成 com.dskiow.cjsq.p1', r is None, str(r))
r = path_from_maps_line(longer, 'com.dskiow.cjsq.p10')
check('反过来（p10 找 p10）能命中', r is not None, str(r))

print('\n═══ 5. self_pkg 为空 → 退回旧行为（不做过滤）═══')
r = path_from_maps_line(OTHER, '')
check('空包名时不过滤（宿主测试场景）', r is not None, str(r))
r = path_from_maps_line(OTHER, None)
check('None 包名时不过滤', r is not None, str(r))

print('\n═══ 6. 包名出现在路径中间但不能当判据 ═══')
# 路径里含包名，但不在 <pkg>- 的位置（例如 zip 内条目名）
weird = ('7c30000000-7c40000000 r--p 00000000 fd:05 4 '
         '/data/app/~~xx==/com.other-abc==/base.apk!classes/com.dskiow.cjsq.p1.dex')
r = path_from_maps_line(weird, PKG)
check('包名不在 <pkg>- 位置时不命中', r is None, str(r))

print('\n═══ 7. anon 行仍要拒绝（回归）═══')
anon = ('7c40000000-7c50000000 r--p 00000000 00:00 0 '
        '[anon:dalvik-classes.dex extracted from base.apk]')
r = path_from_maps_line(anon, PKG)
check('anon 行被拒绝', r is None, str(r))

print('\n═══ 8. 不带 base.apk 的行不命中（回归）═══')
other_so = ('7c50000000-7c60000000 r-xp 00000000 fd:05 5 '
            f'/data/app/~~a43==/{PKG}-abc==/lib/arm64/libnc.so')
r = path_from_maps_line(other_so, PKG)
check('so 行不命中', r is None, str(r))

print("\n═══ 9. base.apk 后跟 '!' 的 zip 内路径要拒绝 ═══")
zipin = ('7c60000000-7c70000000 r--p 00000000 fd:05 6 '
         f'/data/app/~~a43==/{PKG}-abc==/base.apk!/lib/arm64/libnc.so')
r = path_from_maps_line(zipin, PKG)
check('base.apk!/... 被拒绝', r is None, str(r))

print('\n═══ 10. 真实事故快照：两条 maps 行，必须选中自己的 ═══')
real_maps = '\n'.join([
    '7f00000000-7f00100000 r--p 00000000 fd:05 111 /system/fonts/NotoSansCJK.ttc',
    OTHER,
    '7f20000000-7f20100000 r--p 00000000 fd:05 222 /apex/com.android.art/lib64/libart.so',
    SELF,
    '7f40000000-7f40100000 rw-p 00000000 00:00 0 [anon:dalvik-main space]',
])
picked = None
for ln in real_maps.split('\n'):
    got = path_from_maps_line(ln, PKG)
    if got:
        picked = got
        break
check('从真实 maps 里选中自己的 base.apk',
      picked is not None and PKG in picked and 'youdao' not in picked, str(picked))

def pkg_from_so_path(so_path):
    """复刻 ncg_pkg_from_so_path：从 /data/app/~~x/<pkg>-<b64>/lib/abi/x.so 取包名。"""
    lib = so_path.find('/lib/')
    if lib <= 0:
        return None
    end = lib
    begin = end
    while begin > 0 and so_path[begin - 1] != '/':
        begin -= 1
    if begin == end:
        return None
    seg = so_path[begin:end]
    # ⚠️ 取【第一个】'-'：base64 段自身可能含 '-'。
    #    实测反例 com.dskiow.cjsq.p1-8cyny5iPBtbLpSxJ-D4E3A==
    dash = seg.find('-')
    if dash <= 0:
        return None
    return seg[:dash]


print('\n═══ 11. 从 so 路径反推包名（ncg_self_pkg 失败时的第二来源）═══')
cases = [
    ('/data/app/~~nILoVqWzAhBWMKpUNwewoA==/com.dskiow.cjsq.p1-phU5hA9vXvkYBC6fIWa63w==/lib/arm64/libnc.so',
     'com.dskiow.cjsq.p1'),
    ('/data/app/~~a43pWEK6cRuszCNMrEa4YQ==/com.dskiow.cjsq.p1-8cyny5iPBtbLpSxJ-D4E3A==/lib/arm64/libnc.so',
     'com.dskiow.cjsq.p1'),
    # Android 包名不含 '-'，所以含 '-' 的路径不是合法安装目录 ——
    # 取第一个 '-' 会得到 'com.ex'，这是刻意的 fail-safe（宁可切短也不误放行）
    ('/data/app/~~x==/com.ex-ample.app-abc==/lib/arm64/libnc.so', 'com.ex'),
]
for path, want in cases:
    got = pkg_from_so_path(path)
    check(f'{want}', got == want, f'got {got}')

check('jar 内 zip 路径也能反推',
      pkg_from_so_path('/data/user/0/x/dexJar.jar!/lib/arm64-v8a/libnc.so') is None,
      '路径里没有 /data/app 形态，应返回 None（调用方会 fail-closed 到旧行为）')
check('无 /lib/ 的路径返回 None',
      pkg_from_so_path('/system/lib64/libc.so') is None)

print('\n═══ 12. 反推出的包名能用于过滤 ═══')
pkg2 = pkg_from_so_path('/data/app/~~nILoVqWzAhBWMKpUNwewoA==/com.dskiow.cjsq.p1-phU5hA9vXvkYBC6fIWa63w==/lib/arm64/libnc.so')
r = path_from_maps_line(OTHER, pkg2)
check('用反推的包名能拒绝别人的 APK', r is None, str(r))
r = path_from_maps_line(SELF, pkg2)
check('用反推的包名能接受自己的 APK', r is not None, str(r))

print(f'\n{"─" * 50}\n通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
