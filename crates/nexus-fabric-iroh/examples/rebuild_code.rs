use iroh::{EndpointAddr, RelayUrl};
use nexus_wire::{JoinCode, hex_encode};

fn main() {
    let id_hex = "ce04202b93629dfc176edb37152124bfcd4b765b710fe4221b202926ada95e4c";
    let mut id = [0u8; 32];
    for i in 0..32 {
        id[i] = u8::from_str_radix(&id_hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    let node_id = nexus_core_proto::NodeId(id);
    let nonce_hex = "3e54d98f2d6206cb9e06aafb6d8394be";
    let mut nonce = [0u8; 16];
    for i in 0..16 {
        nonce[i] = u8::from_str_radix(&nonce_hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    let relay: RelayUrl = "https://euc1-1.relay.n0.iroh.link/".parse().unwrap();
    let ep_id = iroh::EndpointId::from_bytes(&id).unwrap();
    let addr = EndpointAddr::new(ep_id).with_relay_url(relay);
    let addr_hex = hex_encode(&postcard::to_allocvec(&addr).unwrap());
    let code = JoinCode { node_id, nonce, name: "sandbox".to_string(), addr: addr_hex };
    println!("{}", code.encode());
}
