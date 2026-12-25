//! 2048-bit O(1) 滑动防重放窗口（R401 / F401-2）。
//!
//! 安全不变量：
//! - 拆分为 `check(counter)`（解密前只读预检）与 `accept(counter)`（AEAD 验签通过后再推进窗口），
//!   防止未认证伪造高序号包将窗口推飞造成 DoS。

/// 窗口大小：32 × 64 = 2048 个连续报文序号。
pub const WINDOW_BITS: u64 = 2048;
const WORDS: usize = 32;

/// 重放检验失败原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayError {
    /// 序号落后于当前窗口左边界（过旧）。
    TooOld,
    /// 序号已在窗口内被接收过（重放）。
    Duplicate,
}

/// 2048-bit 滑动防重放窗口（无堆分配、无锁、O(1) 常数时间更新）。
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    initialized: bool,
    highest: u64,
    bitmap: [u64; WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub const fn new() -> Self {
        Self {
            initialized: false,
            highest: 0,
            bitmap: [0u64; WORDS],
        }
    }

    /// 返回当前已接收的最大合法序号（尚未收到过任何包时返回 `None`）。
    pub const fn highest(&self) -> Option<u64> {
        if self.initialized {
            Some(self.highest)
        } else {
            None
        }
    }

    /// 只读预检：可在 AEAD 解密前调用以快速丢弃明显重放/过旧报文，绝不修改状态。
    pub fn check(&self, counter: u64) -> Result<(), ReplayError> {
        if !self.initialized {
            return Ok(());
        }
        if counter > self.highest {
            return Ok(());
        }
        let diff = self.highest - counter;
        if diff >= WINDOW_BITS {
            return Err(ReplayError::TooOld);
        }
        let idx = (counter as usize) & (WINDOW_BITS as usize - 1);
        let word = idx >> 6;
        let bit = idx & 63;
        if (self.bitmap[word] & (1u64 << bit)) != 0 {
            return Err(ReplayError::Duplicate);
        }
        Ok(())
    }

    /// 仅在 AEAD/MAC 认证通过后调用，将序号记入窗口并推进上界。
    pub fn accept(&mut self, counter: u64) -> Result<(), ReplayError> {
        self.check(counter)?;
        if !self.initialized {
            self.initialized = true;
            self.highest = counter;
            self.set_bit(counter);
            return Ok(());
        }
        if counter > self.highest {
            let shift = counter - self.highest;
            if shift >= WINDOW_BITS {
                self.bitmap = [0u64; WORDS];
            } else {
                // 清零跨越区间 (highest, counter] 对应的环形位槽。
                let mut cur = self.highest + 1;
                while cur <= counter {
                    self.clear_bit(cur);
                    cur += 1;
                }
            }
            self.highest = counter;
        }
        self.set_bit(counter);
        Ok(())
    }

    #[inline]
    fn set_bit(&mut self, counter: u64) {
        let idx = (counter as usize) & (WINDOW_BITS as usize - 1);
        self.bitmap[idx >> 6] |= 1u64 << (idx & 63);
    }

    #[inline]
    fn clear_bit(&mut self, counter: u64) {
        let idx = (counter as usize) & (WINDOW_BITS as usize - 1);
        self.bitmap[idx >> 6] &= !(1u64 << (idx & 63));
    }
}
