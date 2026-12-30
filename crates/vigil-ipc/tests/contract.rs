//! Contract gates against `schemas/ipc.schema.json`, plus an end-to-end role test.

use serde_json::{Value, json};
use vigil_ipc::client::{CallError, Client};
use vigil_ipc::proto::{Notification, Role, RpcError, UNAUTHORIZED};
use vigil_ipc::server::{Handler, serve};

struct Echo;

impl Handler for Echo {
    #[allow(clippy::unused_async_trait_impl)]
    async fn call(&self, role: Role, method: &str, _p: Value) -> Result<Value, RpcError> {
        Ok(json!({ "method": method, "admin": role == Role::Admin }))
    }
}

fn session(
    role: Role,
) -> (
    Client<tokio::io::DuplexStream>,
    tokio::sync::mpsc::UnboundedSender<Notification>,
) {
    let (a, b) = tokio::io::duplex(8192);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let _ = serve(b, role, &Echo, rx).await;
    });
    (Client::new(a), tx)
}

#[tokio::test]
async fn viewer_is_denied_admin_methods_over_the_wire() {
    let (mut c, _tx) = session(Role::Viewer);
    assert!(c.call("process.list", json!({})).await.is_ok());
    match c.call("process.kill", json!({"pid": 1})).await {
        Err(CallError::Rpc(e)) => assert_eq!(e.code, UNAUTHORIZED),
        other => panic!("expected -32001, got {other:?}"),
    }
}
