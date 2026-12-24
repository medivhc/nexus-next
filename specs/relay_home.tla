---- MODULE relay_home ----
\* R252/R254/R269：relay home 优先档选择与隔离判定契约的有界模型。
\* 节点 1 = loopback（prio 0），2 = 外部（prio 0），3 = 外部（prio 1）。
EXTENDS Naturals, TLC, FiniteSets

Nodes == {1, 2, 3}
IsLoopback(i) == i = 1
Priority == [i \in Nodes |-> IF i = 3 THEN 1 ELSE 0]

VARIABLES q

vars == <<q>>

Init == q = {}

\* 隔离一个候选（到期恢复或重新启用）。
Quarantine(i) ==
    /\ i \notin q
    /\ q' = q \cup {i}

Recover(i) ==
    /\ i \in q
    /\ q' = q \ {i}

Next == \E i \in Nodes : Quarantine(i) \/ Recover(i)
Spec == Init /\ [][Next]_vars

Unquarantined == Nodes \ q
ExternalAvailable == \E i \in Unquarantined : ~IsLoopback(i)
Eligible == {i \in Unquarantined : ~ExternalAvailable \/ ~IsLoopback(i)}
HasPriorityZero == 0 \in {Priority[i] : i \in Eligible}
Tier == IF Eligible = {} THEN 99 ELSE IF HasPriorityZero THEN 0 ELSE 1
Preferred == {i \in Eligible : Priority[i] = Tier}

TypeOK == q \subseteq Nodes

\* R269：只要存在未隔离的非 loopback 候选，loopback 不得进入优先集。
NoLoopbackPreferredWithExternal ==
    ExternalAvailable => 1 \notin Preferred

\* 有可用候选时优先集非空（区间缩小到最小档而非清空）。
PreferredNonEmptyWhenEligible ==
    Eligible /= {} => Preferred /= {}

\* R254：should_quarantine 的布尔契约——已连接且经代理（或已连接且 ping 未死）不得隔离。
Status == [connected : BOOLEAN, proxied : BOOLEAN, ping_dead : BOOLEAN,
           has_error : BOOLEAN, flap_dead : BOOLEAN, failing_enough : BOOLEAN,
           alternatives : 0..2]
ShouldQuarantine(s) ==
    /\ ~(s.connected /\ s.proxied)
    /\ ~(s.connected /\ ~s.ping_dead)
    /\ (s.ping_dead \/ s.has_error \/ s.flap_dead)
    /\ s.failing_enough
    /\ s.alternatives > 0

QuarantineContract ==
    \A s \in Status : ShouldQuarantine(s) => ~(s.connected /\ s.proxied)

ASSUME QuarantineContract

====
