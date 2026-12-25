//! 移动端内存预算守卫（目标 `< 25 MiB` 软红线，严守 iOS `NEPacketTunnelProvider` 50 MiB 硬上限，R410）。

use serde::{Deserialize, Serialize};

pub const MOBILE_RSS_SOFT_LIMIT_BYTES: usize = 25 * 1024 * 1024;
pub const IOS_NE_HARD_LIMIT_BYTES: usize = 50 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryFootprint {
    pub base_runtime_bytes: usize,
    pub fakeip_pool_bytes: usize,
    pub uid_cache_bytes: usize,
    pub push_inbox_bytes: usize,
    pub session_tables_bytes: usize,
    /// 只读 mmap 规则集（如 `MrsIndex`）不计入私有可写堆，但单独记录便于观测。
    pub mmap_readonly_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetVerdict {
    WithinSoftBudget { private_bytes: usize },
    OverSoftBudgetTrimRecommended { private_bytes: usize },
    ExceedsIosHardLimit { private_bytes: usize },
}

impl MemoryFootprint {
    pub fn private_heap_bytes(&self) -> usize {
        self.base_runtime_bytes
            .saturating_add(self.fakeip_pool_bytes)
            .saturating_add(self.uid_cache_bytes)
            .saturating_add(self.push_inbox_bytes)
            .saturating_add(self.session_tables_bytes)
    }

    pub fn evaluate(&self) -> BudgetVerdict {
        let p = self.private_heap_bytes();
        if p >= IOS_NE_HARD_LIMIT_BYTES {
            BudgetVerdict::ExceedsIosHardLimit { private_bytes: p }
        } else if p > MOBILE_RSS_SOFT_LIMIT_BYTES {
            BudgetVerdict::OverSoftBudgetTrimRecommended { private_bytes: p }
        } else {
            BudgetVerdict::WithinSoftBudget { private_bytes: p }
        }
    }
}
