//! 流量分类（M3.5）：每条流按它承载的请求分成交互、数据报、普通、批量四类，发送时交互优先。
// covers: R102

use nexus_wire::{ExecSpec, Request, TrafficClass};

#[test]
fn terminals_and_control_are_interactive_services_and_exits_are_bulk() {
    use TrafficClass::*;
    let size = nexus_wire::Size { cols: 80, rows: 24 };
    assert_eq!(Request::SessionAttach { name: "main".into(), create: true, size }.class(), Interactive);
    assert_eq!(Request::NodeInfo.class(), Interactive);
    assert_eq!(Request::RosterSync.class(), Interactive);
    assert_eq!(Request::SessionList.class(), Interactive);
    assert_eq!(Request::SvcList.class(), Interactive);
    let spec = ExecSpec { program: "true".into(), args: vec![], cwd: None, env: vec![], timeout_ms: None, max_output: 1 };
    assert_eq!(Request::Exec(spec).class(), Normal, "命令的输出可能很大，但通常短：介于两者之间");
    assert_eq!(Request::SvcConnect { name: "web".into() }.class(), Bulk);
    assert_eq!(
        Request::ExitConnect {
            target: "a:1".into()
        }
        .class(),
        Bulk
    );
    assert_eq!(
        Request::ExitDatagram {
            target: "a:1".into()
        }
        .class(),
        Datagram,
        "UDP 多是实时流量（DNS、游戏、QUIC），和 SvcDatagram 一样：实时调度，但不进交互冗余"
    );
    assert_eq!(
        Request::SvcDatagram {
            name: "dns".into()
        }
        .class(),
        Datagram
    );
    assert_eq!(
        Request::SvcGroupDatagram {
            name: "dns".into(),
            port: 53
        }
        .class(),
        Datagram,
        "端口组 UDP 数据报与 SvcDatagram 同类，不进交互冗余"
    );
}

#[test]
fn classes_are_ordered_by_priority() {
    assert!(TrafficClass::Interactive.priority() > TrafficClass::Datagram.priority());
    assert!(TrafficClass::Datagram.priority() > TrafficClass::Normal.priority());
    assert!(TrafficClass::Normal.priority() > TrafficClass::Bulk.priority());
}

#[test]
fn datagram_priority_stays_below_interactive_redundancy_threshold() {
    // 阈值常量 NEXUS_REDUNDANT_PRIORITY=8 在
    // vendor/noq-proto/src/connection/streams/state.rs，与 TrafficClass::priority 耦合：
    // 改任一处须同步另一处。达到阈值的流数据每段再多发一份副本（原发+1 副本）；
    // 数据报流低于阈值，消除这份链路层多路放大（接收端本就按 offset 去重，
    // 不宣称出口重复已修复）。QUIC/WebRTC 的合法重传是新数据报，不受影响。
    assert!(TrafficClass::Datagram.priority() < 8);
    assert_eq!(TrafficClass::Interactive.priority(), 8);
}
