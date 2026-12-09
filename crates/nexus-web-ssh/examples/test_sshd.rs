//! 测试用的 SSH 服务端（tools/web-e2e 第 6 步，R164）：只监听回环地址。
//! 用法：test_sshd <端口> <用户名> <密码>；启动后输出一行 JSON：`{"port":…,"fingerprint":"SHA256:…"}`。

use nexus_web_ssh::test_server::TestSshd;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, port, user, password] = args.as_slice() else {
        eprintln!("用法：test_sshd <端口> <用户名> <密码>");
        std::process::exit(2);
    };
    let sshd = TestSshd { host_seed: [42; 32], user: user.clone(), password: password.clone(), authorized_key: None };
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port.parse::<u16>().expect("端口"))).await.expect("监听");
    println!("{{\"port\":{},\"fingerprint\":\"{}\"}}", listener.local_addr().unwrap().port(), sshd.fingerprint());
    loop {
        let Ok((stream, _)) = listener.accept().await else { continue };
        let sshd = sshd.clone();
        tokio::spawn(async move { sshd.serve(stream).await });
    }
}
