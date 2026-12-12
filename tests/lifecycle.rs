mod common;

use common::server;

/// Dropping the AuthServer shuts it down: new connections are refused
#[tokio::test(flavor = "multi_thread")]
async fn drop_stops_server() {
    let server = server().await;
    let url = server
        .base_url()
        .join("/.well-known/openid-configuration")
        .unwrap();
    assert!(
        reqwest::get(url.clone())
            .await
            .unwrap()
            .status()
            .is_success()
    );

    drop(server);
    // abort is async: the listener closes once the runtime cancels the task
    for _ in 0..100 {
        match reqwest::get(url.clone()).await {
            Err(err) if err.is_connect() => return,
            _ => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    panic!("server still accepts connections after drop");
}
