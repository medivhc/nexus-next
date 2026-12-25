// covers: R300 F300-3
use nexus_core_proto::NodeId;
use nexus_wire::{CtlRequest, CtlResponse, LocalServiceRegistrationV2, WIRE_MINOR};

#[test]
fn wire_minor_is_34_and_v2_ctl_variants_roundtrip() {
    assert_eq!(WIRE_MINOR, 34);
    let req = CtlRequest::LocalServiceRegistrationsV2;
    let bytes = postcard::to_allocvec(&req).unwrap();
    assert_eq!(postcard::from_bytes::<CtlRequest>(&bytes).unwrap(), req);
    // 旧请求/回应仍可编码解码
    let old_req = CtlRequest::LocalServiceRegistrations;
    let old_bytes = postcard::to_allocvec(&old_req).unwrap();
    assert_eq!(postcard::from_bytes::<CtlRequest>(&old_bytes).unwrap(), old_req);
    let row = LocalServiceRegistrationV2 {
        name: "adb-pair".into(),
        protocol: "tcp".into(),
        host: "192.168.1.23".parse().unwrap(),
        port: 37099,
        revision: NodeId([7u8; 32]),
    };
    let resp = CtlResponse::LocalServiceRegistrationsV2(vec![row.clone()]);
    let bytes = postcard::to_allocvec(&resp).unwrap();
    assert_eq!(postcard::from_bytes::<CtlResponse>(&bytes).unwrap(), resp);
    let old_resp = CtlResponse::LocalServiceRegistrations(vec![]);
    let old_bytes = postcard::to_allocvec(&old_resp).unwrap();
    assert_eq!(postcard::from_bytes::<CtlResponse>(&old_bytes).unwrap(), old_resp);
}
