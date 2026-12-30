//! 崩溃/重启安全的持久化单调 Nonce 水位守卫（R411 / #388，纯安全 Rust `#![forbid(unsafe_code)]`）。
//!
//! 解决的核心安全问题：
//! 即使在静态或持久化会话密钥下发生进程崩溃（`SIGKILL` / 断电）并重启，
//! 也不会复发此前已发出的 AEAD Nonce。
//!
//! 持久化协议（56 字节定长，大端序）：
//! - `[0..8]`：魔数 `b"NXNONCE1"`
//! - `[8..16]`：`epoch: u64`（从 1 起，每次重启打开严格递增）
//! - `[16..24]`：`next_safe_floor: u64`（所有 `< next_safe_floor` 的计数器均视为上次运行可能已发出）
//! - `[24..56]`：`SHA-256(bytes[0..24])`
//!
//! 热路径设计：
//! - 启动时预先落盘 `initial_floor + stride` 作为持久化上限 `reserved_ceiling`；
//! - 99.9999% 稳态热路径仅执行一次无锁 `AtomicU64::load(Acquire)` 比较（0 锁、0 系统调用、0 堆分配）；
//! - 仅当计数器触达 `reserved_ceiling` 时走冷路径持锁扩展步长并原子落盘（临时文件 + `fsync` + `rename` + 父目录 `fsync`）；
//! - 文件损坏、截断、校验和不匹配、计数器耗尽或落盘失败一律 **fail-closed** 拒绝发包，绝不静默归零。

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use ring::digest::{digest, SHA256};

const FILE_MAGIC: [u8; 8] = *b"NXNONCE1";
const FILE_LEN: usize = 56;

/// 默认每次持久化预留步长（1,048,576 个 Nonce 才触发一次冷路径刷盘）。
pub const DEFAULT_NONCE_STRIDE: u64 = 1 << 20;

/// 跨重启单调 Nonce 水位守卫。
pub struct RestartSafeNonceGuard {
    path: Option<PathBuf>,
    stride: u64,
    epoch: u64,
    initial_floor: u64,
    /// 热路径无锁上限：任何 `counter < reserved_ceiling` 均已由磁盘水位安全覆盖。
    reserved_ceiling: AtomicU64,
    persist_lock: Mutex<()>,
    tmp_seq: AtomicU64,
}

impl RestartSafeNonceGuard {
    /// 使用默认步长（[`DEFAULT_NONCE_STRIDE`]）打开或初始化持久化 Nonce 水位文件。
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with_stride(path, DEFAULT_NONCE_STRIDE)
    }

    /// 使用自定义步长打开或初始化持久化 Nonce 水位文件。
    ///
    /// - 文件不存在：初始化 `epoch = 1`、`initial_floor = 1`，并在返回前先落盘 `next_safe_floor = 1 + stride`；
    /// - 文件存在：校验长度、魔数、SHA-256 完整性及边界；任何异常直接 fail-closed 返回 `InvalidData`；
    ///   校验通过后递增 `epoch`、以旧 `next_safe_floor` 作为本次运行 `initial_floor`，并在返回前先落盘新上限。
    pub fn open_with_stride(path: impl AsRef<Path>, stride: u64) -> io::Result<Self> {
        if stride == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "nonce guard stride must be >= 1",
            ));
        }
        let path = path.as_ref().to_path_buf();
        let tmp_seq = AtomicU64::new(0);

        let (epoch, initial_floor, ceiling) = match fs::read(&path) {
            Ok(bytes) => {
                let (prev_epoch, prev_floor) = decode_and_verify(&bytes)?;
                let new_epoch = prev_epoch.checked_add(1).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "nonce guard epoch exhausted")
                })?;
                if prev_floor == 0 || prev_floor == u64::MAX {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "nonce guard floor exhausted (u64::MAX)",
                    ));
                }
                let new_ceiling = prev_floor.saturating_add(stride);
                (new_epoch, prev_floor, new_ceiling)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let initial_floor = 1u64;
                let ceiling = initial_floor.saturating_add(stride);
                (1u64, initial_floor, ceiling)
            }
            Err(e) => return Err(e),
        };

        // 必须先将本次预留上限原子刷盘，之后才允许返回给数据面发射任何包。
        persist_atomic(&path, epoch, ceiling, &tmp_seq)?;

        Ok(Self {
            path: Some(path),
            stride,
            epoch,
            initial_floor,
            reserved_ceiling: AtomicU64::new(ceiling),
            persist_lock: Mutex::new(()),
            tmp_seq,
        })
    }

    /// 构造仅内存态临时守卫（适用于每次启动都派生全新随机 Noise 会话密钥或纯内存测试）。
    pub fn in_memory_ephemeral() -> Self {
        Self {
            path: None,
            stride: DEFAULT_NONCE_STRIDE,
            epoch: 1,
            initial_floor: 1,
            reserved_ceiling: AtomicU64::new(u64::MAX),
            persist_lock: Mutex::new(()),
            tmp_seq: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    #[inline]
    pub fn initial_floor(&self) -> u64 {
        self.initial_floor
    }

    #[inline]
    pub fn reserved_ceiling(&self) -> u64 {
        self.reserved_ceiling.load(Ordering::Acquire)
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// 确认待发射的 `counter` 已被持久化水位安全覆盖。
    ///
    /// - 热路径（`counter < reserved_ceiling`）：仅 1 次 `Acquire` 原子读（0 锁、0 系统调用、0 堆分配）。
    /// - 边界路径：持锁将持久化水位向后推进至少 `stride` 并原子落盘，失败时 fail-closed 返回 `false`。
    #[inline]
    pub fn ensure_counter_safe(&self, counter: u64) -> bool {
        if counter == 0 || counter == u64::MAX {
            return false;
        }
        if counter < self.reserved_ceiling.load(Ordering::Acquire) {
            return true;
        }
        self.extend_reservation(counter)
    }

    #[cold]
    fn extend_reservation(&self, counter: u64) -> bool {
        let Ok(_guard) = self.persist_lock.lock() else {
            // 锁中毒时 fail-closed，宁可停发绝不冒 Nonce 复用风险。
            return false;
        };
        if counter < self.reserved_ceiling.load(Ordering::Acquire) {
            return true;
        }
        let next_ceiling = counter.saturating_add(1).saturating_add(self.stride);
        if next_ceiling <= counter {
            return false;
        }
        if let Some(ref path) = self.path {
            if persist_atomic(path, self.epoch, next_ceiling, &self.tmp_seq).is_err() {
                return false;
            }
        }
        self.reserved_ceiling.store(next_ceiling, Ordering::Release);
        true
    }
}

fn encode_record(epoch: u64, next_safe_floor: u64) -> [u8; FILE_LEN] {
    let mut buf = [0u8; FILE_LEN];
    buf[0..8].copy_from_slice(&FILE_MAGIC);
    buf[8..16].copy_from_slice(&epoch.to_be_bytes());
    buf[16..24].copy_from_slice(&next_safe_floor.to_be_bytes());
    let sum = digest(&SHA256, &buf[0..24]);
    buf[24..56].copy_from_slice(sum.as_ref());
    buf
}

fn decode_and_verify(bytes: &[u8]) -> io::Result<(u64, u64)> {
    if bytes.len() != FILE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "corrupted nonce state file: expected {FILE_LEN} bytes, got {}",
                bytes.len()
            ),
        ));
    }
    if bytes[0..8] != FILE_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupted nonce state file: invalid magic",
        ));
    }
    let expected = digest(&SHA256, &bytes[0..24]);
    if expected.as_ref() != &bytes[24..56] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupted nonce state file: SHA-256 checksum mismatch",
        ));
    }
    let mut epoch_bytes = [0u8; 8];
    epoch_bytes.copy_from_slice(&bytes[8..16]);
    let epoch = u64::from_be_bytes(epoch_bytes);
    let mut floor_bytes = [0u8; 8];
    floor_bytes.copy_from_slice(&bytes[16..24]);
    let next_safe_floor = u64::from_be_bytes(floor_bytes);
    if epoch == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupted nonce state file: epoch == 0",
        ));
    }
    Ok((epoch, next_safe_floor))
}

fn persist_atomic(
    path: &Path,
    epoch: u64,
    next_safe_floor: u64,
    tmp_seq: &AtomicU64,
) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "nonce state parent directory does not exist: {}",
                parent.display()
            ),
        ));
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid nonce state filename")
    })?;

    let seq = tmp_seq.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));
    let record = encode_record(epoch, next_safe_floor);

    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&record)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        sync_parent_dir(parent)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) -> io::Result<()> {
    let dir = File::open(parent)?;
    dir.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_dir(_parent: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_open_creates_56_byte_checksummed_file_and_advances_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nonce.state");

        // Run 1: fresh creation
        let g1 = RestartSafeNonceGuard::open_with_stride(&path, 1024).unwrap();
        assert_eq!(g1.epoch(), 1);
        assert_eq!(g1.initial_floor(), 1);
        assert_eq!(g1.reserved_ceiling(), 1025);
        assert_eq!(fs::metadata(&path).unwrap().len(), FILE_LEN as u64);
        assert!(g1.ensure_counter_safe(1));
        assert!(g1.ensure_counter_safe(1024));
        // Abrupt crash simulation (drop without graceful flush)
        drop(g1);

        // Run 2: floor MUST exceed max counter emitted in Run 1
        let g2 = RestartSafeNonceGuard::open_with_stride(&path, 1024).unwrap();
        assert_eq!(g2.epoch(), 2);
        assert_eq!(g2.initial_floor(), 1025);
        assert_eq!(g2.reserved_ceiling(), 2049);
        assert!(g2.initial_floor() > 1024);
        drop(g2);

        // Run 3: strictly monotonic again
        let g3 = RestartSafeNonceGuard::open_with_stride(&path, 1024).unwrap();
        assert_eq!(g3.epoch(), 3);
        assert_eq!(g3.initial_floor(), 2049);
        assert_eq!(g3.reserved_ceiling(), 3073);
    }

    #[test]
    fn crossing_reserved_ceiling_persists_extended_stride_before_returning_true() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nonce_stride.state");

        let g1 = RestartSafeNonceGuard::open_with_stride(&path, 8).unwrap();
        assert_eq!(g1.initial_floor(), 1);
        assert_eq!(g1.reserved_ceiling(), 9);
        // Crossing ceiling (9 >= 9) triggers atomic disk extension
        assert!(g1.ensure_counter_safe(9));
        let extended = g1.reserved_ceiling();
        assert_eq!(extended, 18); // 9 + 1 + 8
        assert!(g1.ensure_counter_safe(17));
        drop(g1);

        // Next restart MUST begin at or above extended ceiling
        let g2 = RestartSafeNonceGuard::open_with_stride(&path, 8).unwrap();
        assert_eq!(g2.epoch(), 2);
        assert_eq!(g2.initial_floor(), 18);
        assert!(g2.initial_floor() > 17);
    }

    #[test]
    fn corrupted_or_exhausted_state_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("corrupt.state");
        let _g = RestartSafeNonceGuard::open_with_stride(&path, 64).unwrap();
        let valid = fs::read(&path).unwrap();

        // 1. Truncated
        fs::write(&path, &valid[..20]).unwrap();
        assert_eq!(
            RestartSafeNonceGuard::open(&path).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );

        // 2. Wrong magic
        let mut bad_magic = valid.clone();
        bad_magic[0] ^= 0xff;
        fs::write(&path, &bad_magic).unwrap();
        assert_eq!(
            RestartSafeNonceGuard::open(&path).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );

        // 3. Flipped payload bit (SHA mismatch)
        let mut bad_payload = valid.clone();
        bad_payload[15] ^= 0x01;
        fs::write(&path, &bad_payload).unwrap();
        assert_eq!(
            RestartSafeNonceGuard::open(&path).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );

        // 4. Flipped checksum bit
        let mut bad_sha = valid.clone();
        bad_sha[40] ^= 0x80;
        fs::write(&path, &bad_sha).unwrap();
        assert_eq!(
            RestartSafeNonceGuard::open(&path).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );

        // 5. Zeroed file
        fs::write(&path, [0u8; FILE_LEN]).unwrap();
        assert_eq!(
            RestartSafeNonceGuard::open(&path).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );

        // 6. Exhausted floor (u64::MAX) with valid checksum
        let exhausted = encode_record(5, u64::MAX);
        fs::write(&path, exhausted).unwrap();
        assert_eq!(
            RestartSafeNonceGuard::open(&path).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );
    }

    #[test]
    fn reject_zero_and_max_counter_and_fail_closed_when_extension_cannot_persist() {
        let dir = tempfile::tempdir().unwrap();
        let subdir = dir.path().join("ephemeral_dir");
        fs::create_dir(&subdir).unwrap();
        let path = subdir.join("nonce.state");

        let g = RestartSafeNonceGuard::open_with_stride(&path, 4).unwrap();
        assert!(!g.ensure_counter_safe(0));
        assert!(!g.ensure_counter_safe(u64::MAX));
        assert!(g.ensure_counter_safe(4));

        // Remove parent directory so next stride extension cannot persist
        fs::remove_dir_all(&subdir).unwrap();
        assert!(!g.ensure_counter_safe(5));
        assert_eq!(g.reserved_ceiling(), 5);
    }
}
