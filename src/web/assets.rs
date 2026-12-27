use axum::body::Body;
use axum::http::{header, Response};
use axum::routing::get;
use axum::Router;

pub(super) fn routes<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route(
            "/assets/logo.svg",
            get(|| async { asset("image/svg+xml", include_str!("assets/logo.svg")) }),
        )
        .route(
            "/",
            get(|| async { asset("text/html", include_str!("assets/index.html")) }),
        )
        .route(
            "/assets/app.css",
            get(|| async { asset("text/css", include_str!("assets/app.css")) }),
        )
        .route(
            "/assets/app.js",
            get(|| async { asset("text/javascript", include_str!("assets/app.js")) }),
        )
}

fn asset(mime: &'static str, body: &'static str) -> Response<Body> {
    Response::builder()
        .header(header::CONTENT_TYPE, format!("{mime}; charset=utf-8"))
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'")
        .body(Body::from(body))
        .expect("static response headers")
}
