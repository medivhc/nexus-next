//! Quarantined standalone prototype: no policy/UID integration or trustworthy DNS path.
//! Do not start a listener before those product boundaries are validated.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h") {
        println!("nexus_proxy is quarantined: standalone native proxy/DNS is not available");
        return Ok(());
    }
    Err("experimental standalone proxy/DNS quarantined".into())
}
