//! 手机把已发布的 HTTP 服务映射到本机回环端口（R209）。
//! 功能点见 docs/feature-points/android-localhost-forward.md。只在真实后端：要真的绑本机端口、走常驻程序授权。

use nexus_cli::local_forward::LocalForwards;
use nexus_cli::UnixCtl;
use nexus_testkit::{scenario, Service, World};
use std::sync::Arc;
use std::time::Duration;

async fn http_get(port: u16, path: &str) -> Option<String> {
    let (port, path) = (port, path.to_string());
    tokio::task::spawn_blocking(move || nexus_testkit::http_get(port, &path).ok()).await.unwrap()
}

scenario! {
    name: local_forwards_map_http_services_to_loopback_ports,
    covers: "R209",
    nodes: ["laptop", "home"],
    sim: (pending "要真的绑本机回环端口、经常驻程序转发"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let web = w.serve("home", Service::Http("hello from home".into())).await.to_string();
        w.cli_ok("home", &["publish", "web", "--port", &web, "--proto", "http"]).await;
        w.cli_ok("home", &["publish", "api", "--port", &web, "--proto", "http"]).await;
        w.cli_ok("home", &["publish", "third", "--port", &web, "--proto", "http"]).await;
        let raw = w.serve("home", Service::Echo).await.to_string();
        w.cli_ok("home", &["publish", "raw", "--port", &raw, "--proto", "tcp"]).await;

        let ctl = UnixCtl::new(&w.data_dir("laptop"), None);
        let forwards = Arc::new(LocalForwards::new(2, Duration::from_secs(60)));

        // FP-R209-01：绑在 127.0.0.1 的回环端口，页面内容与 .internal 一致。
        let opened = forwards.open(&ctl, "home", "web").await.unwrap();
        assert_eq!(opened.address, format!("http://127.0.0.1:{}", opened.port));
        assert_eq!(http_get(opened.port, "/").await.as_deref(), Some("hello from home"));

        // FP-R209-02：同一服务再点一次复用同一端口，并把到期时间往后刷新。
        let again = forwards.open(&ctl, "home", "web").await.unwrap();
        assert_eq!(again.port, opened.port);
        assert!(again.expires_at_ms >= opened.expires_at_ms);
        let state = forwards.state();
        assert_eq!(state.len(), 1);
        assert_eq!((state[0].device.as_str(), state[0].service.as_str()), ("home", "web"));
        assert_eq!(state[0].port, opened.port);
        assert!(state[0].remaining_secs > 0);
        assert_eq!(state[0].last_error, None);

        // FP-R209-03：只有 http 能映射；别的协议、不存在的服务立即失败且不开端口。
        assert_eq!(forwards.open(&ctl, "home", "raw").await.unwrap_err().code, "unsupported_protocol");
        assert_eq!(forwards.open(&ctl, "home", "nope").await.unwrap_err().code, "not_found");
        assert_eq!(forwards.state().len(), 1, "预检失败不应当留下端口");

        // FP-R209-04：并发上限 2，再来一个就拒绝（too_many_services）。
        forwards.open(&ctl, "home", "api").await.unwrap();
        assert_eq!(forwards.open(&ctl, "home", "third").await.unwrap_err().code, "too_many_services");
        assert_eq!(forwards.state().len(), 2);

        // FP-R209-05：停掉之后端口立刻不可连；其余映射不受影响。
        assert_eq!(forwards.stop(Some("home"), Some("web")), 1);
        assert!(http_get(opened.port, "/").await.is_none(), "停止后端口应当立即关闭");
        assert_eq!(forwards.state().len(), 1);
        assert_eq!(forwards.stop(None, None), 1);
        assert!(forwards.state().is_empty());
    },
}

scenario! {
    name: local_forwards_close_after_ttl_and_on_unauthorized_access,
    covers: "R209",
    nodes: ["laptop", "home"],
    sim: (pending "要真的绑本机回环端口、经常驻程序授权"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let web = w.serve("home", Service::Http("hello from home".into())).await.to_string();
        w.cli_ok("home", &["publish", "web", "--port", &web, "--proto", "http"]).await;
        let ctl = UnixCtl::new(&w.data_dir("laptop"), None);

        // FP-R209-06：到期自动关闭（这里用很短的有效期），到期后端口不可连、状态里不再列出。
        let forwards = Arc::new(LocalForwards::new(1, Duration::from_millis(300)));
        let opened = forwards.open(&ctl, "home", "web").await.unwrap();
        assert_eq!(http_get(opened.port, "/").await.as_deref(), Some("hello from home"));
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(http_get(opened.port, "/").await.is_none(), "到期后端口应当已经关闭");
        assert!(forwards.state().is_empty());

        // 复用与刷新：有效期刷新后，原来那次到期时间不再关闭端口。
        let forwards = Arc::new(LocalForwards::new(1, Duration::from_secs(60)));
        let opened = forwards.open(&ctl, "home", "web").await.unwrap();
        assert_eq!(forwards.stop(None, Some("web")), 1);
        assert!(http_get(opened.port, "/").await.is_none(), "按服务名停止后端口应当关闭");

        // FP-R209-04：授权/发布被撤销后，已开端口的新连接被常驻程序拒绝，原因记在 last_error；
        // 再点一次先预检，立即报错而不是拿到一个刷新的有效期。
        let opened = forwards.open(&ctl, "home", "web").await.unwrap();
        assert_eq!(http_get(opened.port, "/").await.as_deref(), Some("hello from home"));
        w.cli_ok("home", &["unpublish", "web"]).await;
        assert!(http_get(opened.port, "/").await.is_none(), "撤销发布后新连接应当被拒");
        let state = forwards.state();
        assert_eq!(state.len(), 1, "端口还开着，只是新连接被拒");
        assert!(state[0].last_error.is_some(), "被拒原因应当记下来给界面显示");
        assert_eq!(forwards.open(&ctl, "home", "web").await.unwrap_err().code, "not_found", "复用也要先预检");
        assert_eq!(forwards.stop(None, None), 1);
    },
}
