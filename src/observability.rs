use std::sync::atomic::{AtomicU64, Ordering};

use oath::observability::{LogFormat, resolve_log_format};
use tracing_subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Default)]
pub struct Metrics {
    pub http_requests_total: AtomicU64,
    pub tickets_created_total: AtomicU64,
    pub tickets_moved_total: AtomicU64,
    pub webhooks_received_total: AtomicU64,
    pub sse_connections_active: AtomicU64,
}

impl Metrics {
    pub fn render_prometheus(&self) -> String {
        format!(
            concat!(
                "# HELP desk_http_requests_total Total HTTP requests handled by desk.\n",
                "# TYPE desk_http_requests_total counter\n",
                "desk_http_requests_total {}\n",
                "# HELP desk_tickets_created_total Total tickets created.\n",
                "# TYPE desk_tickets_created_total counter\n",
                "desk_tickets_created_total {}\n",
                "# HELP desk_tickets_moved_total Total ticket board moves.\n",
                "# TYPE desk_tickets_moved_total counter\n",
                "desk_tickets_moved_total {}\n",
                "# HELP desk_webhooks_received_total Total inbound webhooks accepted.\n",
                "# TYPE desk_webhooks_received_total counter\n",
                "desk_webhooks_received_total {}\n",
                "# HELP desk_sse_connections_active Current active SSE subscribers.\n",
                "# TYPE desk_sse_connections_active gauge\n",
                "desk_sse_connections_active {}\n",
            ),
            self.http_requests_total.load(Ordering::Relaxed),
            self.tickets_created_total.load(Ordering::Relaxed),
            self.tickets_moved_total.load(Ordering::Relaxed),
            self.webhooks_received_total.load(Ordering::Relaxed),
            self.sse_connections_active.load(Ordering::Relaxed),
        )
    }
}

pub fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("desk=info,tower_http=info,warn"));
    match resolve_log_format("DESK") {
        LogFormat::Json => {
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(fmt::layer().json())
                .try_init();
        }
        LogFormat::Pretty => {
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(fmt::layer().compact())
                .try_init();
        }
    }
}
