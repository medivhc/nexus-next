---- MODULE ctl_tcp ----
\* R279：本机控制入口（flock 实例锁 + marker 生命周期）的有界模型。
\* 两个实例竞争同一数据目录：锁持有者才能 bind/marker；外部可删除或覆盖 marker；
\* 活实例的 accept 循环会自愈 marker。检查单实例、marker 归属与最终自愈。
EXTENDS Naturals, TLC, FiniteSets

CONSTANTS Instances
ASSUME Instances = {1, 2}

Own(i) == [tag |-> i, port |-> i, key |-> i]
NoMarker == [tag |-> 0, port |-> 0, key |-> 0]
Overwritten == [tag |-> 0, port |-> 999, key |-> 999]

VARIABLES owner, alive, marker

vars == <<owner, alive, marker>>

Init ==
    /\ owner = 0
    /\ alive = {}
    /\ marker = NoMarker

\* 只有锁空闲时实例才能取得实例锁；取得锁是 bind 前的第一步。
Acquire(i) ==
    /\ owner = 0
    /\ owner' = i
    /\ UNCHANGED <<alive, marker>>

\* 锁持有者启动监听并写入自己的 marker（create_new 语义由单实例锁保证）。
Bind(i) ==
    /\ owner = i
    /\ i \notin alive
    /\ alive' = alive \cup {i}
    /\ marker' = Own(i)
    /\ UNCHANGED <<owner>>

\* 外部脚本 rm marker。
DeleteMarker ==
    /\ marker /= NoMarker
    /\ marker' = NoMarker
    /\ UNCHANGED <<owner, alive>>

\* marker 被其他残留覆盖（端口/key 不属于活实例）。
OverwriteMarker ==
    /\ marker /= Overwritten
    /\ marker' = Overwritten
    /\ UNCHANGED <<owner, alive>>

\* accept 循环 500ms 定时器：活实例把 marker 原子替换回自己的。
Heal(i) ==
    /\ owner = i
    /\ i \in alive
    /\ marker /= Own(i)
    /\ marker' = Own(i)
    /\ UNCHANGED <<owner, alive>>

\* 正常退出或崩溃：只删除属于自己 tag 的 marker，释放实例锁。
Drop(i) ==
    /\ owner = i
    /\ owner' = 0
    /\ alive' = alive \ {i}
    /\ marker' = IF marker.tag = i THEN NoMarker ELSE marker

HealAny ==
    \E i \in Instances : Heal(i)

Next ==
    \/ \E i \in Instances : Acquire(i) \/ Bind(i) \/ Heal(i) \/ Drop(i)
    \/ DeleteMarker
    \/ OverwriteMarker

Spec == Init /\ [][Next]_vars /\ WF_vars(HealAny)

TypeOK ==
    /\ owner \in 0..2
    /\ alive \subseteq Instances
    /\ \E i \in 0..2 : marker = Own(i) \/ marker = NoMarker \/ marker = Overwritten

\* 任意时刻最多一个实例存活，且存活者必持有实例锁。
SingleOwner ==
    /\ Cardinality(alive) <= 1
    /\ alive /= {} => owner \in alive

\* 超出临时异常窗口后，marker 要么无主，要么指向活实例自己的 (port, key)。
MarkerPointsToLiveOwner ==
    marker.tag /= 0 => (marker.tag \in alive /\ marker = Own(marker.tag))

\* 注：最终自愈的 liveness 依赖公平环境（外部不会无限次覆盖 marker）；TLC 配置只检查上面的安全不变量。
====
