//! Events have fixed fields. Never pass a wire string, credentials, IP or
//! address into this module.
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static NEXT: AtomicU64 = AtomicU64::new(1);

pub(crate) fn event(level: &'static str, component: &'static str, state: &'static str) {
    eprintln!(
        "{}",
        json!({"time":chrono::Utc::now().to_rfc3339(),"level":level,"component":component,"state":state})
    );
}
pub(crate) fn connection(component: &'static str, started: Instant, ok: bool) {
    eprintln!(
        "{}",
        json!({"time":chrono::Utc::now().to_rfc3339(),"level":if ok{"info"}else{"warn"},
    "component":component,"connection_id":NEXT.fetch_add(1,Ordering::Relaxed),
    "state":if ok{"closed"}else{"interrupted"},"duration_ms":started.elapsed().as_millis()})
    );
}
pub(crate) fn transfer(
    component: &'static str,
    id: i64,
    state: &'static str,
    bytes: i64,
    started: Instant,
) {
    eprintln!(
        "{}",
        json!({"time":chrono::Utc::now().to_rfc3339(),"level":"info","component":component,
      "transaction_id":id,"state":state,"bytes":bytes,"duration_ms":started.elapsed().as_millis()})
    );
}
