//! 启动期预分配定长 Slab 包缓冲池（稳态转发 0 heap allocs/pkt，R411 / F411-2）。

/// 默认单槽位字节数（足以容纳完整 1500B MTU 帧 + 24B 帧头 + 16B AEAD 标签）。
pub const DEFAULT_SLOT_BYTES: usize = 2048;

/// 预分配连续内存 Slab 包缓冲池（单 worker 独占，零锁、零堆分配）。
pub struct SlabPool {
    storage: Box<[u8]>,
    slot_bytes: usize,
    capacity: usize,
    free: Vec<usize>,
}

impl SlabPool {
    /// 启动时一次性分配 `capacity * slot_bytes` 连续内存与空闲索引栈。
    pub fn new(capacity: usize, slot_bytes: usize) -> Self {
        let storage = vec![0u8; capacity.saturating_mul(slot_bytes)].into_boxed_slice();
        let mut free = Vec::with_capacity(capacity);
        for idx in (0..capacity).rev() {
            free.push(idx);
        }
        Self {
            storage,
            slot_bytes,
            capacity,
            free,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn slot_bytes(&self) -> usize {
        self.slot_bytes
    }

    pub fn available(&self) -> usize {
        self.free.len()
    }

    /// 借出一个空闲槽位下标（O(1)，零堆分配）。
    #[inline]
    pub fn acquire(&mut self) -> Option<usize> {
        self.free.pop()
    }

    /// 归还槽位下标（O(1)，零堆分配）。
    #[inline]
    pub fn release(&mut self, slot: usize) {
        debug_assert!(slot < self.capacity);
        self.free.push(slot);
    }

    /// 获取指定槽位的可变切片（零拷贝原地读写）。
    #[inline]
    pub fn slot_mut(&mut self, slot: usize) -> &mut [u8] {
        let start = slot * self.slot_bytes;
        &mut self.storage[start..start + self.slot_bytes]
    }

    /// 获取指定槽位的只读切片。
    #[inline]
    pub fn slot(&self, slot: usize) -> &[u8] {
        let start = slot * self.slot_bytes;
        &self.storage[start..start + self.slot_bytes]
    }

    /// 借出前 `count` 个互不重叠的可变槽位切片（供 `recvmmsg` 零堆分配批量收包与原地解密重封）。
    #[inline]
    pub fn chunks_mut(&mut self, count: usize) -> impl Iterator<Item = &mut [u8]> {
        self.storage.chunks_exact_mut(self.slot_bytes).take(count)
    }

    /// 借出前 `count` 个互不重叠的只读槽位切片（供 `sendmmsg` 批量发送）。
    #[inline]
    pub fn chunks(&self, count: usize) -> impl Iterator<Item = &[u8]> {
        self.storage.chunks_exact(self.slot_bytes).take(count)
    }
}
