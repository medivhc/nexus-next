#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use nexus_cli::management::{default_data_dir, open_desktop_service, query_in_dir, Error, OpenedService, Request};
use nexus_cli::UnixCtl;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use tauri::{Manager, State, WebviewUrl, WebviewWindowBuilder};
use tokio::sync::Semaphore;

struct LocalControl {
    data_dir: PathBuf,
    forwards: Arc<Semaphore>,
}

#[tauri::command]
async fn management_query(state: State<'_, LocalControl>, request: Request) -> Result<Value, Error> {
    query_in_dir(&state.data_dir, &UnixCtl::new(&state.data_dir, None), request).await
}

#[tauri::command]
async fn management_open_service(
    state: State<'_, LocalControl>,
    device: String,
    service: String,
) -> Result<OpenedService, Error> {
    let permit = state.forwards.clone().try_acquire_owned()
        .map_err(|_| Error::new("too_many_services", "已打开的服务太多，请稍后重试"))?;
    open_desktop_service(UnixCtl::new(&state.data_dir, None), device, service, permit).await
}

fn local_origin(url: &tauri::Url) -> bool {
    matches!(
        (url.scheme(), url.host_str(), url.port()),
        ("tauri", Some("localhost"), None) | ("http" | "https", Some("tauri.localhost"), None)
    ) || (cfg!(debug_assertions)
        && (url.scheme(), url.host_str(), url.port()) == ("http", Some("127.0.0.1"), Some(1420)))
}

fn main() {
    tauri::Builder::default()
        .manage(LocalControl { data_dir: default_data_dir(), forwards: Arc::new(Semaphore::new(12)) })
        .setup(|app| {
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("Nexus 管理")
                .inner_size(1080.0, 760.0)
                .min_inner_size(360.0, 480.0)
                .on_navigation(local_origin)
                .build()?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![management_query, management_open_service])
        .run(tauri::generate_context!())
        .expect("无法启动 Nexus 管理窗口");
}
