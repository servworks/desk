use chrono::Utc;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::broadcast;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
pub struct DeskEvent {
    pub id: String,
    pub event: String,
    pub project_key: Option<String>,
    pub ticket_key: Option<String>,
    pub actor: String,
    pub timestamp: String,
    pub data: Value,
}

#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<DeskEvent>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(1024);
        Self { tx }
    }

    pub fn publish(
        &self,
        event: impl Into<String>,
        project_key: Option<String>,
        ticket_key: Option<String>,
        actor: impl Into<String>,
        data: Value,
    ) -> DeskEvent {
        let ev = DeskEvent {
            id: Uuid::now_v7().to_string(),
            event: event.into(),
            project_key,
            ticket_key,
            actor: actor.into(),
            timestamp: Utc::now().to_rfc3339(),
            data,
        };
        let _ = self.tx.send(ev.clone());
        ev
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DeskEvent> {
        self.tx.subscribe()
    }
}
