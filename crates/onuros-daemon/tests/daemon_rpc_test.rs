use axum::body::Body;
use axum::http::{Request, StatusCode};
use onuros_daemon::{create_router, AppState};
use onuros_node::Mempool;
use onuros_storage::WormholeStore;
use std::sync::Arc;
use tower::ServiceExt;

#[tokio::test]
async fn daemon_exposes_read_only_chain_status_and_fails_closed_unsafe_routes() {
    let store = WormholeStore::open_ephemeral().expect("store");
    let state = AppState::new_test(store, Arc::new(Mempool::new()));
    let app = create_router(state);

    let tip = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/chain/tip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tip.status(), StatusCode::OK);

    let submit = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tx/submit")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(submit.status(), StatusCode::NOT_FOUND);

    let checkpoint = onuros_protocol::CheckpointProof::create(0, 10, [0; 32], [1; 32], [2; 32], 50);
    let checkpoint_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chain/checkpoint/verify")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&checkpoint).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(checkpoint_response.status(), StatusCode::BAD_REQUEST);

    let fuzzy_scan = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/wallet/notes/fuzzy-scan")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fuzzy_scan.status(), StatusCode::NOT_FOUND);
}
