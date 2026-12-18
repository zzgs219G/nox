//! noxlock — nox 锁箱器（so-section-lock.py）的 Rust 核心。
//!
//! 作用：把 so-section-lock.py 里「按字节解析 ELF 段表」+「加密原语」这两块
//! 挪到 Rust —— 越界是编译期必须处理的错误，文件偏移与虚拟地址用不同类型分开。
//!
//! ⚠️ 这里是**构建期**工具库，不进 so 产物，不触碰任何运行期约束
//!   （段布局 / 零重定位 / 内联 svc 那些是 C 侧的事，与本 crate 无关）。
//!
//! 与 Python 的契约：
//!   · 每个函数必须与 so-section-lock.py 的同名实现**逐字节一致**
//!     （对拍由 test.sh 的 V23 与 Rust 的 cargo test 双向钉住）。

use std::fmt;

// ─────────────────────────────────────────────────────────────────────
// 类型：文件偏移 vs 虚拟地址
//
// 2026-12-16 的踩坑：`readelf -SW` 取列取错（$4 是 Off 却叫它 addr），
// 报错写成 `addr 0x493d0→0x493d0`。这一类混用用不同 newtype 挡住：
// 两者互不可赋，比较也只能同类比。
// ─────────────────────────────────────────────────────────────────────

/// 文件内偏移（sh_offset / 读写位置）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileOff(pub u64);

/// 链接期虚拟地址（sh_addr）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VirtAddr(pub u64);

/// 字节数（sh_size）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteLen(pub u64);

// ─────────────────────────────────────────────────────────────────────
// ELF 段表（ELF64 小端 + ELF32 小端，与 Python 的 Elf 类同语义）
// ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub index: usize,
    pub name: String,
    pub name_off: u32,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: VirtAddr,
    pub offset: FileOff,
    pub size: ByteLen,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfErr {
    NotElf,
    NotLittleEndian(u8),
    UnknownClass(u8),
    NoShdrTable,
    ShstrndxOutOfRange,
    BadShentsize(u16, u16),
    Truncated(&'static str),
    NotFound(String),
    NotAlloc(String),
    RenameTooLong,
    ResizeGrow,
}

impl fmt::Display for ElfErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ElfErr::NotElf => write!(f, "not an ELF file"),
            ElfErr::NotLittleEndian(v) => {
                write!(f, "only little-endian supported (got EI_DATA={v})")
            }
            ElfErr::UnknownClass(v) => write!(f, "unknown EI_CLASS={v}"),
            ElfErr::NoShdrTable => write!(f, "ELF has no section header table"),
            ElfErr::ShstrndxOutOfRange => write!(f, "e_shstrndx out of range"),
            ElfErr::BadShentsize(got, want) => {
                write!(f, "unexpected e_shentsize={got} (want {want})")
            }
            ElfErr::Truncated(what) => write!(f, "truncated while reading {what}"),
            ElfErr::NotFound(n) => write!(f, "section {n} not found"),
            ElfErr::NotAlloc(n) => {
                write!(f, "section {n} is not SHF_ALLOC; runtime cannot map it")
            }
            ElfErr::RenameTooLong => write!(f, "new name longer than old name"),
            ElfErr::ResizeGrow => write!(f, "resize only shrinks"),
        }
    }
}

pub struct Elf {
    pub data: Vec<u8>,
    pub is64: bool,
    pub e_shoff: u64,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
    pub sections: Vec<Section>,
    pub strtab_off: u64,
}

fn rd_u16(d: &[u8], off: usize) -> Result<u16, ElfErr> {
    let b = d.get(off..off + 2).ok_or(ElfErr::Truncated("u16"))?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn rd_u32(d: &[u8], off: usize) -> Result<u32, ElfErr> {
    let b = d.get(off..off + 4).ok_or(ElfErr::Truncated("u32"))?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn rd_u64(d: &[u8], off: usize) -> Result<u64, ElfErr> {
    let b = d.get(off..off + 8).ok_or(ElfErr::Truncated("u64"))?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

impl Elf {
    /// 与 Python `Elf.__init__` 同规则（同样的错误分支、同样的校验）。
    pub fn parse(data: Vec<u8>) -> Result<Self, ElfErr> {
        if data.len() < 6 || &data[0..4] != b"\x7fELF" {
            return Err(ElfErr::NotElf);
        }
        if data[5] != 1 {
            return Err(ElfErr::NotLittleEndian(data[5]));
        }
        let is64 = data[4] == 2;
        if data[4] != 1 && data[4] != 2 {
            return Err(ElfErr::UnknownClass(data[4]));
        }
        let (e_shoff, e_shentsize, e_shnum, e_shstrndx, sh_size) = if is64 {
            (
                rd_u64(&data, 0x28)?,
                rd_u16(&data, 0x3A)?,
                rd_u16(&data, 0x3C)?,
                rd_u16(&data, 0x3E)?,
                64u16,
            )
        } else {
            (
                rd_u32(&data, 0x20)? as u64,
                rd_u16(&data, 0x2E)?,
                rd_u16(&data, 0x30)?,
                rd_u16(&data, 0x32)?,
                40u16,
            )
        };
        if e_shoff == 0 || e_shnum == 0 {
            return Err(ElfErr::NoShdrTable);
        }
        if e_shstrndx >= e_shnum {
            return Err(ElfErr::ShstrndxOutOfRange);
        }
        if e_shentsize != sh_size {
            return Err(ElfErr::BadShentsize(e_shentsize, sh_size));
        }

        let mut sections = Vec::with_capacity(e_shnum as usize);
        for i in 0..e_shnum as usize {
            let off = e_shoff
                .checked_add((i as u64) * (e_shentsize as u64))
                .ok_or(ElfErr::Truncated("shdr offset"))? as usize;
            let (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size) = if is64 {
                (
                    rd_u32(&data, off)?,
                    rd_u32(&data, off + 4)?,
                    rd_u64(&data, off + 8)?,
                    rd_u64(&data, off + 16)?,
                    rd_u64(&data, off + 24)?,
                    rd_u64(&data, off + 32)?,
                )
            } else {
                (
                    rd_u32(&data, off)?,
                    rd_u32(&data, off + 4)?,
                    rd_u32(&data, off + 8)? as u64,
                    rd_u32(&data, off + 12)? as u64,
                    rd_u32(&data, off + 16)? as u64,
                    rd_u32(&data, off + 20)? as u64,
                )
            };
            sections.push(Section {
                index: i,
                name: String::new(),
                name_off: sh_name,
                sh_type,
                flags: sh_flags,
                addr: VirtAddr(sh_addr),
                offset: FileOff(sh_offset),
                size: ByteLen(sh_size),
            });
        }
        let strtab_off = sections[e_shstrndx as usize].offset.0;
        let strtab = data
            .get(strtab_off as usize..)
            .ok_or(ElfErr::Truncated("shstrtab"))?;
        for s in sections.iter_mut() {
            let no = s.name_off as usize;
            if no > strtab.len() {
                s.name = String::new();
            } else {
                let end = strtab[no..]
                    .iter()
                    .position(|&c| c == 0)
                    .map(|p| no + p)
                    .unwrap_or(strtab.len());
                s.name = String::from_utf8_lossy(&strtab[no..end]).into_owned();
            }
        }

        Ok(Elf {
            data,
            is64,
            e_shoff,
            e_shentsize,
            e_shnum,
            e_shstrndx,
            sections,
            strtab_off,
        })
    }

    pub fn find(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn require_shf_alloc(&self, name: &str) -> Result<(), ElfErr> {
        const SHF_ALLOC: u64 = 0x2;
        let s = self.find(name).ok_or_else(|| ElfErr::NotFound(name.into()))?;
        if s.flags & SHF_ALLOC == 0 {
            return Err(ElfErr::NotAlloc(name.into()));
        }
        Ok(())
    }

    /// 有界读：越界返回 Err，不静默算错（Python 那边切片越界是静默短读）。
    pub fn read(&self, off: FileOff, n: ByteLen) -> Result<&[u8], ElfErr> {
        let a = off.0 as usize;
        let b = a.checked_add(n.0 as usize).ok_or(ElfErr::Truncated("read"))?;
        self.data.get(a..b).ok_or(ElfErr::Truncated("read"))
    }

    /// 有界写（覆盖式）：越界拒绝。
    pub fn write(&mut self, off: FileOff, bytes: &[u8]) -> Result<(), ElfErr> {
        let a = off.0 as usize;
        let b = a.checked_add(bytes.len()).ok_or(ElfErr::Truncated("write"))?;
        if b > self.data.len() {
            return Err(ElfErr::Truncated("write"));
        }
        self.data[a..b].copy_from_slice(bytes);
        Ok(())
    }

    /// 原地改段名（只改 shstrtab 里的字符串，与 Python `_rename_section_inplace` 同规则）。
    pub fn rename_inplace(&mut self, name: &str, new_name: &str) -> Result<bool, ElfErr> {
        let idx = self
            .sections
            .iter()
            .position(|s| s.name == name)
            .ok_or_else(|| ElfErr::NotFound(name.into()))?;
        let old_len = self.sections[idx].name.len();
        let raw = new_name.as_bytes();
        if raw.len() > old_len {
            return Ok(false);
        }
        let base = self.strtab_off + self.sections[idx].name_off as u64;
        let mut buf = vec![0u8; old_len];
        buf[..raw.len()].copy_from_slice(raw);
        self.write(FileOff(base), &buf)?;
        self.sections[idx].name = new_name.to_string();
        Ok(true)
    }

    /// 改 sh_size（只缩小），与 Python `_resize_section` 同规则。
    pub fn set_size(&mut self, name: &str, new_size: u64) -> Result<bool, ElfErr> {
        let idx = self
            .sections
            .iter()
            .position(|s| s.name == name)
            .ok_or_else(|| ElfErr::NotFound(name.into()))?;
        if new_size > self.sections[idx].size.0 {
            return Ok(false);
        }
        let shdr = self.e_shoff + (idx as u64) * (self.e_shentsize as u64);
        let field_off = if self.is64 { 32 } else { 20 };
        let pos = (shdr + field_off) as usize;
        if self.is64 {
            if pos + 8 > self.data.len() {
                return Err(ElfErr::Truncated("sh_size"));
            }
            self.data[pos..pos + 8].copy_from_slice(&new_size.to_le_bytes());
        } else {
            if pos + 4 > self.data.len() {
                return Err(ElfErr::Truncated("sh_size"));
            }
            (self.data[pos..pos + 4]).copy_from_slice(&(new_size as u32).to_le_bytes());
        }
        self.sections[idx].size = ByteLen(new_size);
        Ok(true)
    }
}

// ─────────────────────────────────────────────────────────────────────
// 加密原语（与 so-section-lock.py 逐字节一致）
// ─────────────────────────────────────────────────────────────────────

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// RC4（size-preserving 流密码）。
pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s = [0u8; 256];
    for i in 0..256 {
        s[i] = i as u8;
    }
    let mut j: u8 = 0;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let mut out = Vec::with_capacity(data.len());
    let (mut i, mut j): (u8, u8) = (0, 0);
    for &b in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let k = s[(s[i as usize].wrapping_add(s[j as usize])) as usize];
        out.push(b ^ k);
    }
    out
}

/// HMAC-SHA256。
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC 接受任意长度 key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// HKDF-SHA256（RFC 5869）。
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let prk = hmac_sha256(salt, ikm);
    let mut okm: Vec<u8> = Vec::with_capacity(length + 32);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < length {
        let mut m = Vec::with_capacity(t.len() + info.len() + 1);
        m.extend_from_slice(&t);
        m.extend_from_slice(info);
        m.push(counter);
        t = hmac_sha256(&prk, &m);
        okm.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    okm.truncate(length);
    okm
}

/// SHA-256-CTR 密钥流：keystream[i] = SHA256(key || dom || LE32(counter))。
pub fn ctr_keystream(key: &[u8], dom: u8, n: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(n + 32);
    let mut ctr: u32 = 0;
    while out.len() < n {
        let mut m = Vec::with_capacity(key.len() + 5);
        m.extend_from_slice(key);
        m.push(dom);
        m.extend_from_slice(&ctr.to_le_bytes());
        out.extend_from_slice(&sha256(&m));
        ctr = ctr.wrapping_add(1);
    }
    out.truncate(n);
    out
}

/// 整段 SHA-256-CTR（与 Python `ctr_xor` 一致）。
pub fn ctr_xor(key: &[u8], dom: u8, data: &[u8]) -> Vec<u8> {
    let ks = ctr_keystream(key, dom, data.len());
    data.iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect()
}

/// 带段内偏移的 SHA-256-CTR（与 Python `ctr_xor_off` 一致）。
pub fn ctr_xor_off(key: &[u8], dom: u8, seg_off: u64, data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(data.len());
    let mut ctr: u32 = (seg_off / 32) as u32;
    let mut skip: usize = (seg_off % 32) as usize;
    let mut i = 0usize;
    while i < data.len() {
        let mut m = Vec::with_capacity(key.len() + 5);
        m.extend_from_slice(key);
        m.push(dom);
        m.extend_from_slice(&ctr.to_le_bytes());
        let ks = sha256(&m);
        for j in skip..32 {
            if i >= data.len() {
                break;
            }
            out.push(data[i] ^ ks[j]);
            i += 1;
        }
        skip = 0;
        ctr = ctr.wrapping_add(1);
    }
    out
}

/// 六把域密钥（label 规则与 so-section-lock.py 的 derive_app_keys 一致）。
pub fn derive_app_keys(master: &[u8], cert_sha256: &[u8], package: &str) -> Vec<(&'static str, Vec<u8>)> {
    let table = [
        ("nc-dex-v1", "dex"),
        ("nc-insn-v1", "insn"),
        ("nc-so-v1", "so"),
        ("nc-warm-v1", "warm"),
        ("nc-so-mac-v1", "mac"),
        ("nc-so-r-v1", "so_r"),
    ];
    let mut out = Vec::with_capacity(table.len());
    for (label, dom) in table {
        let mut info = Vec::with_capacity(label.len() + package.len());
        info.extend_from_slice(label.as_bytes());
        info.extend_from_slice(package.as_bytes());
        out.push((dom, hkdf_sha256(master, cert_sha256, &info, 16)));
    }
    out
}

/// boot_key 派生（与 Python `_derive_boot_key` 同规则，入参是 .text 的内容）。
///
/// ikm = CRC32(region)(4B BE) || region[0..16] || region[len-16..]
/// salt = NC_BOOT_SALT_INIT, info = NC_BOOT_INFO ("nc-boot-v1")
/// span = min(span_max, text.len())，span < span_min → 错（fail-closed）。
pub fn derive_boot_key(
    text: &[u8],
    span_max: u64,
    span_min: u64,
    salt: &[u8],
    info: &str,
) -> Result<Vec<u8>, ElfErr> {
    let span = std::cmp::min(span_max as usize, text.len());
    if (span as u64) < span_min {
        return Err(ElfErr::Truncated("boot_key span"));
    }
    let region = &text[..span];
    let crc = crc32fast::hash(region);
    let mut ikm = Vec::with_capacity(4 + 16 + 16);
    ikm.extend_from_slice(&crc.to_be_bytes());
    ikm.extend_from_slice(&region[..16]);
    ikm.extend_from_slice(&region[region.len() - 16..]);
    Ok(hkdf_sha256(&ikm, salt, info.as_bytes(), 16))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rc4_known_vector() {
        // RFC 6229 的经典样例：key="Key", "Plaintext" → BBF316E8D940AF0AD3
        let out = rc4(b"Key", b"Plaintext");
        assert_eq!(
            out,
            vec![0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]
        );
    }

    #[test]
    fn hmac_known_vector() {
        // RFC 4231 test case 2
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }

    #[test]
    fn hkdf_known_vector() {
        // RFC 5869 test case 1
        let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let okm = hkdf_sha256(&ikm, &salt, &info, 42);
        assert_eq!(
            okm,
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
    }

    #[test]
    fn ctr_xor_off_zero_equals_ctr_xor() {
        let key = b"0123456789abcdef";
        let data: Vec<u8> = (0..100u32).map(|x| x as u8).collect();
        assert_eq!(ctr_xor(key, 3, &data), ctr_xor_off(key, 3, 0, &data));
    }

    #[test]
    fn ctr_xor_off_arbitrary_offset_is_slice_of_stream() {
        let key = b"0123456789abcdef";
        let all: Vec<u8> = (0..200u32).map(|x| x as u8).collect();
        let full = ctr_xor(key, 3, &all);
        for off in [0usize, 1, 7, 31, 32, 33, 100] {
            let tail = ctr_xor_off(key, 3, off as u64, &all[off..]);
            assert_eq!(tail, full[off..]);
        }
    }

    #[test]
    fn elf_parses_self_test_fixture() {
        // 用一个真实 ELF：本 crate 编出来的 .so（若存在）；否则跳过
        let p = "/data/data/com.termux/files/home/noxlock-smoke/target/release/libnoxlock_smoke.so";
        if let Ok(d) = std::fs::read(p) {
            let e = Elf::parse(d).expect("parse");
            assert!(e.find(".text").is_some());
            assert!(e.find(".shstrtab").is_some());
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}


// ─────────────────────────────────────────────────────────────────────
// C ABI（给 so-section-lock.py 用 ctypes 调）
//
// 为什么不用 pyo3：pyo3 要 Python.h（交叉构建环境未必有）、产物绑定
// Python 具体版本。ctypes 只要一个普通 cdylib：任何 python3 都能加载，
// 且调用点仍留在 Python 侧（回落容易）。
//
// 约定：
//   · 输入指针 + 长度；长度 0 时指针可为 null
//   · 输出缓冲由调用方分配（ctypes 的 array/bytearray），Rust 不往 Python
//     返回 malloc 内存（避免「谁释放」的坑）
//   · 返回 i32：0/-1 或语义值（见每个函数的文档）
// ─────────────────────────────────────────────────────────────────────

#[inline]
unsafe fn in_slice<'a>(p: *const u8, n: usize) -> Option<&'a [u8]> {
    if n == 0 {
        Some(&[])
    } else if p.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts(p, n))
    }
}

#[inline]
unsafe fn out_slice<'a>(p: *mut u8, n: usize) -> Option<&'a mut [u8]> {
    if n == 0 {
        Some(&mut [])
    } else if p.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts_mut(p, n))
    }
}

/// rc4。out 至少 dlen 字节。返回 0 / -1（指针空或 key 空）。
#[no_mangle]
pub unsafe extern "C" fn noxlock_rc4(
    key: *const u8,
    keylen: usize,
    data: *const u8,
    dlen: usize,
    out: *mut u8,
) -> i32 {
    if keylen == 0 {
        return -1; // Python 侧 key[i % len(key)] 会 ZeroDivisionError
    }
    let (Some(k), Some(d), Some(o)) = (
        in_slice(key, keylen),
        in_slice(data, dlen),
        out_slice(out, dlen),
    ) else {
        return -1;
    };
    o.copy_from_slice(&rc4(k, d));
    0
}

/// hmac_sha256。out 32 字节。返回 0 / -1。
#[no_mangle]
pub unsafe extern "C" fn noxlock_hmac_sha256(
    key: *const u8,
    keylen: usize,
    msg: *const u8,
    mlen: usize,
    out: *mut u8,
) -> i32 {
    let (Some(k), Some(m), Some(o)) = (
        in_slice(key, keylen),
        in_slice(msg, mlen),
        out_slice(out, 32),
    ) else {
        return -1;
    };
    o.copy_from_slice(&hmac_sha256(k, m));
    0
}

/// hkdf_sha256。out 至少 length 字节。返回 0 / -1。
#[no_mangle]
pub unsafe extern "C" fn noxlock_hkdf_sha256(
    ikm: *const u8,
    ikmlen: usize,
    salt: *const u8,
    saltlen: usize,
    info: *const u8,
    infolen: usize,
    length: usize,
    out: *mut u8,
) -> i32 {
    let (Some(a), Some(s), Some(i), Some(o)) = (
        in_slice(ikm, ikmlen),
        in_slice(salt, saltlen),
        in_slice(info, infolen),
        out_slice(out, length),
    ) else {
        return -1;
    };
    o.copy_from_slice(&hkdf_sha256(a, s, i, length));
    0
}

/// ctr_xor（整段从 0 起）。返回 0 / -1。
#[no_mangle]
pub unsafe extern "C" fn noxlock_ctr_xor(
    key: *const u8,
    keylen: usize,
    dom: u8,
    data: *const u8,
    dlen: usize,
    out: *mut u8,
) -> i32 {
    if keylen == 0 {
        return -1;
    }
    let (Some(k), Some(d), Some(o)) = (
        in_slice(key, keylen),
        in_slice(data, dlen),
        out_slice(out, dlen),
    ) else {
        return -1;
    };
    o.copy_from_slice(&ctr_xor(k, dom, d));
    0
}

/// ctr_xor_off（带段内偏移）。返回 0 / -1。
#[no_mangle]
pub unsafe extern "C" fn noxlock_ctr_xor_off(
    key: *const u8,
    keylen: usize,
    dom: u8,
    seg_off: u64,
    data: *const u8,
    dlen: usize,
    out: *mut u8,
) -> i32 {
    if keylen == 0 {
        return -1;
    }
    let (Some(k), Some(d), Some(o)) = (
        in_slice(key, keylen),
        in_slice(data, dlen),
        out_slice(out, dlen),
    ) else {
        return -1;
    };
    o.copy_from_slice(&ctr_xor_off(k, dom, seg_off, d));
    0
}

/// 六把域密钥：out 96 字节，顺序 = APP_KEY_DOMS（dex,insn,so,warm,mac,so_r）。
/// master/cert 各 32 字节。返回 0 / -1。
#[no_mangle]
pub unsafe extern "C" fn noxlock_derive_app_keys(
    master: *const u8,
    cert_sha256: *const u8,
    pkg: *const u8,
    pkglen: usize,
    out: *mut u8,
) -> i32 {
    if master.is_null() || cert_sha256.is_null() {
        return -1;
    }
    let (Some(m), Some(c), Some(p), Some(o)) = (
        in_slice(master, 32),
        in_slice(cert_sha256, 32),
        in_slice(pkg, pkglen),
        out_slice(out, 96),
    ) else {
        return -1;
    };
    let Ok(pkg_s) = std::str::from_utf8(p) else {
        return -1;
    };
    for (i, (_dom, v)) in derive_app_keys(m, c, pkg_s).iter().enumerate() {
        o[i * 16..(i + 1) * 16].copy_from_slice(v);
    }
    0
}

/// 与 `noxlock_derive_app_keys` 的 out 布局一致的域顺序。
pub const APP_KEY_DOMS: [&str; 6] = ["dex", "insn", "so", "warm", "mac", "so_r"];

/// boot_key 派生：out 16 字节。span 不足（<span_min）返回 -1。
#[no_mangle]
pub unsafe extern "C" fn noxlock_derive_boot_key(
    text: *const u8,
    textlen: usize,
    span_max: u64,
    span_min: u64,
    salt: *const u8,
    saltlen: usize,
    info: *const u8,
    infolen: usize,
    out: *mut u8,
) -> i32 {
    let (Some(t), Some(s), Some(i), Some(o)) = (
        in_slice(text, textlen),
        in_slice(salt, saltlen),
        in_slice(info, infolen),
        out_slice(out, 16),
    ) else {
        return -1;
    };
    let Ok(info_s) = std::str::from_utf8(i) else {
        return -1;
    };
    match derive_boot_key(t, span_max, span_min, s, info_s) {
        Ok(v) => {
            o.copy_from_slice(&v);
            0
        }
        Err(_) => -1,
    }
}

// ── ELF 句柄 API ─────────────────────────────────────────────────────

/// 不透明句柄（Python 侧只持有指针，不读结构）。
pub struct ElfHandle {
    elf: Elf,
}

/// 解析 ELF，返回句柄；失败返回 null（错误原因用 noxlock_elf_errmsg 取）。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_open(data: *const u8, len: usize) -> *mut ElfHandle {
    let Some(d) = in_slice(data, len) else {
        return std::ptr::null_mut();
    };
    match Elf::parse(d.to_vec()) {
        Ok(elf) => Box::into_raw(Box::new(ElfHandle { elf })),
        Err(_) => std::ptr::null_mut(),
    }
}

/// 释放句柄。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_free(h: *mut ElfHandle) {
    if !h.is_null() {
        drop(Box::from_raw(h));
    }
}

/// 段数。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_shnum(h: *const ElfHandle) -> u64 {
    if h.is_null() {
        0
    } else {
        (*h).elf.sections.len() as u64
    }
}

/// 整个文件长度。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_size(h: *const ElfHandle) -> u64 {
    if h.is_null() {
        0
    } else {
        (*h).elf.data.len() as u64
    }
}

/// 复制整个文件进 out（cap 必须 >= size）。返回 0 / -1 / -2（cap 不够）。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_data(
    h: *const ElfHandle,
    out: *mut u8,
    cap: usize,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let d = &(*h).elf.data;
    if cap < d.len() {
        return -2;
    }
    let Some(o) = out_slice(out, d.len()) else {
        return -1;
    };
    o.copy_from_slice(d);
    0
}

/// 头 4 个 u64：[e_shoff, e_shentsize, e_shnum, e_shstrndx]。返回 0 / -1。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_header(h: *const ElfHandle, out: *mut u64) -> i32 {
    if h.is_null() || out.is_null() {
        return -1;
    }
    let e = &(*h).elf;
    let o = std::slice::from_raw_parts_mut(out, 4);
    o[0] = e.e_shoff;
    o[1] = e.e_shentsize as u64;
    o[2] = e.e_shnum as u64;
    o[3] = e.e_shstrndx as u64;
    0
}

/// 第 idx 段的 6 个 u64：[name_off, sh_type, flags, addr, offset, size]。
/// 返回 0 / -1（越界或空指针）。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_section(
    h: *const ElfHandle,
    idx: u64,
    out: *mut u64,
) -> i32 {
    if h.is_null() || out.is_null() {
        return -1;
    }
    let Some(s) = (&(*h).elf.sections).get(idx as usize) else {
        return -1;
    };
    let o = std::slice::from_raw_parts_mut(out, 6);
    o[0] = s.name_off as u64;
    o[1] = s.sh_type as u64;
    o[2] = s.flags;
    o[3] = s.addr.0;
    o[4] = s.offset.0;
    o[5] = s.size.0;
    0
}

/// 取第 idx 个段的段名（写入 out，cap 含结尾 NUL）。返回名字长度 / -1。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_secname(
    h: *const ElfHandle,
    idx: u64,
    out: *mut u8,
    cap: usize,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let Some(s) = (&(*h).elf.sections).get(idx as usize) else {
        return -1;
    };
    let nb = s.name.as_bytes();
    if nb.len() + 1 > cap {
        return -1;
    }
    let Some(o) = out_slice(out, cap) else {
        return -1;
    };
    o[..nb.len()].copy_from_slice(nb);
    o[nb.len()] = 0;
    nb.len() as i32
}

/// 按名查段：返回 idx / -1（不存在）。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_find(
    h: *const ElfHandle,
    name: *const u8,
    namelen: usize,
) -> i64 {
    if h.is_null() {
        return -1;
    }
    let Some(nb) = in_slice(name, namelen) else {
        return -1;
    };
    let Ok(ns) = std::str::from_utf8(nb) else {
        return -1;
    };
    match (*h).elf.sections.iter().position(|s| s.name == ns) {
        Some(i) => i as i64,
        None => -1,
    }
}

/// 原地改段名：1 成功 / 0 名字太长 / -1 出错。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_rename(
    h: *mut ElfHandle,
    old: *const u8,
    oldlen: usize,
    new: *const u8,
    newlen: usize,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let (Some(ob), Some(nb)) = (in_slice(old, oldlen), in_slice(new, newlen)) else {
        return -1;
    };
    let (Ok(os), Ok(ns)) = (std::str::from_utf8(ob), std::str::from_utf8(nb)) else {
        return -1;
    };
    match (*h).elf.rename_inplace(os, ns) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => -1,
    }
}

/// 改 sh_size（只缩小）：1 成功 / 0 不能放大 / -1 出错。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_resize(
    h: *mut ElfHandle,
    name: *const u8,
    namelen: usize,
    new_size: u64,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let Some(nb) = in_slice(name, namelen) else {
        return -1;
    };
    let Ok(ns) = std::str::from_utf8(nb) else {
        return -1;
    };
    match (*h).elf.set_size(ns, new_size) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => -1,
    }
}

/// 有界读：从 off 读 n 字节进 out。返回 0 / -1（越界）。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_read(
    h: *const ElfHandle,
    off: u64,
    n: u64,
    out: *mut u8,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let Some(o) = out_slice(out, n as usize) else {
        return -1;
    };
    match (*h).elf.read(FileOff(off), ByteLen(n)) {
        Ok(b) => {
            o.copy_from_slice(b);
            0
        }
        Err(_) => -1,
    }
}

/// 有界写（覆盖式）：把 data 写到 off。返回 0 / -1（越界）。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_write(
    h: *mut ElfHandle,
    off: u64,
    data: *const u8,
    dlen: usize,
) -> i32 {
    if h.is_null() {
        return -1;
    }
    let Some(d) = in_slice(data, dlen) else {
        return -1;
    };
    match (*h).elf.write(FileOff(off), d) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// 取「解析失败原因」：out 写入 NUL 结尾字符串。返回 0（无错）/ -1（有错，已写入）。
#[no_mangle]
pub unsafe extern "C" fn noxlock_elf_errmsg(
    data: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let (Some(d), Some(o)) = (in_slice(data, len), out_slice(out, cap)) else {
        return -1;
    };
    let msg = match Elf::parse(d.to_vec()) {
        Ok(_) => return 0,
        Err(e) => e.to_string(),
    };
    let nb = msg.as_bytes();
    let m = std::cmp::min(nb.len(), cap.saturating_sub(1));
    o[..m].copy_from_slice(&nb[..m]);
    o[m] = 0;
    -1
}
