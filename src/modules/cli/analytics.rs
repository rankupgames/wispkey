use super::shared::{json_output, print_json};
use crate::{core::Vault, usage};

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum AnalyticsAction {
    On,
    Off,
    Status,
}

pub fn handle_analytics(action: AnalyticsAction) {
    let change = match action {
        AnalyticsAction::On => Some(true),
        AnalyticsAction::Off => Some(false),
        AnalyticsAction::Status => None,
    };
    let available = usage::enabled_for_build();
    if change == Some(true) && !available {
        eprintln!("Analytics are unavailable in this build or environment.");
        super::exit(1);
    }
    let consent = usage::configure(&Vault::vault_dir(), change).unwrap_or_else(|err| {
        eprintln!("Cannot read or update analytics consent: {err}");
        super::exit(1);
    });
    if json_output() {
        print_json(serde_json::json!({"consent": consent, "enabled": available && consent}));
    } else if consent && available {
        println!(
            "Analytics on. PostHog receives a random installation ID, vault creation and daily credential use. Run 'wispkey analytics off' to remove the ID."
        );
    } else if consent {
        println!("Analytics paused in this build or environment.");
    } else {
        println!("Analytics off.");
    }
}
