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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BudgetVerdict {
    WithinSoftBudget { private_bytes: usize },
    OverSoftBudgetTrimRecommended { private_bytes: usize },
    ExceedsIosHardLimit { private_bytes: usize },
}

impl BudgetVerdict {
    pub fn label(&self) -> &'static str {
        match self {
            Self::WithinSoftBudget { .. } => "within_soft_budget",
            Self::OverSoftBudgetTrimRecommended { .. } => "over_soft_budget_trim_recommended",
            Self::ExceedsIosHardLimit { .. } => "exceeds_ios_hard_limit",
        }
    }

    pub fn private_bytes(&self) -> usize {
        match self {
            Self::WithinSoftBudget { private_bytes }
            | Self::OverSoftBudgetTrimRecommended { private_bytes }
            | Self::ExceedsIosHardLimit { private_bytes } => *private_bytes,
        }
    }

    pub fn trim_recommended(&self) -> bool {
        !matches!(self, Self::WithinSoftBudget { .. })
    }
}

/// 响应系统 `onTrimMemory` 或 25 MiB 预算告警时的确定性裁剪动作（纯逻辑）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrimAction {
    None,
    PurgeExpired,
    TrimModerate {
        uid_cache_target: usize,
        push_seen_target: usize,
    },
    TrimCritical,
}

impl TrimAction {
    pub fn label(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::PurgeExpired => "purge_expired",
            Self::TrimModerate { .. } => "trim_moderate",
            Self::TrimCritical => "trim_critical",
        }
    }
}

impl MemoryFootprint {
    pub fn private_heap_bytes(&self) -> usize {
        self.base_runtime_bytes
            .saturating_add(self.fakeip_pool_bytes)
            .saturating_add(self.uid_cache_bytes)
            .saturating_add(self.push_inbox_bytes)
            .saturating_add(self.session_tables_bytes)
    }

    pub fn private_mib(&self) -> f64 {
        self.private_heap_bytes() as f64 / (1024.0 * 1024.0)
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

    /// 结合当前私有内存评估与 Android `ComponentCallbacks2.TRIM_MEMORY_*` 级别给出裁剪建议。
    pub fn recommended_trim_action(&self, android_trim_level: Option<i32>) -> TrimAction {
        let verdict = self.evaluate();
        let level_critical =
            android_trim_level.is_some_and(|level| (15..=19).contains(&level) || level >= 60);
        if matches!(verdict, BudgetVerdict::ExceedsIosHardLimit { .. }) || level_critical {
            return TrimAction::TrimCritical;
        }
        let level_moderate = android_trim_level
            .is_some_and(|level| (10..=14).contains(&level) || (20..=59).contains(&level));
        if matches!(verdict, BudgetVerdict::OverSoftBudgetTrimRecommended { .. }) || level_moderate
        {
            return TrimAction::TrimModerate {
                uid_cache_target: 64,
                push_seen_target: 128,
            };
        }
        if android_trim_level.is_some_and(|level| level >= 5) {
            return TrimAction::PurgeExpired;
        }
        TrimAction::None
    }
}
