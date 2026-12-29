//! The probe report. It holds only values that are safe to print: no user
//! name, no token, no UID and no certificate.

use std::fmt::Write;

use velia_api::Verdict;

/// One step of the probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRecord {
    pub name: &'static str,
    pub http_status: Option<u16>,
    pub code: Option<u32>,
    pub ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    pub verdict: Verdict,
    pub app_version: String,
    pub user_agent: String,
    pub steps: Vec<StepRecord>,
    pub max_tier: Option<u8>,
    pub cert_expiration_time: Option<i64>,
    pub cert_refresh_time: Option<i64>,
    pub fingerprint_match: Option<bool>,
}

impl ProbeReport {
    /// The human-readable report, ending with the `VERDICT:` line.
    pub fn to_text(&self) -> String {
        let mut text = String::new();
        let _ = writeln!(text, "x-pm-appversion: {}", self.app_version);
        let _ = writeln!(text, "User-Agent: {}", self.user_agent);
        let _ = writeln!(text, "Steps:");
        for step in &self.steps {
            let _ = write!(
                text,
                "  {:<18} {}",
                step.name,
                if step.ok { "ok" } else { "FAILED" }
            );
            if let Some(status) = step.http_status {
                let _ = write!(text, " (HTTP {status}");
                if let Some(code) = step.code {
                    let _ = write!(text, ", code {code}");
                }
                let _ = write!(text, ")");
            } else if let Some(code) = step.code {
                let _ = write!(text, " (code {code})");
            }
            let _ = writeln!(text);
        }
        if let Some(tier) = self.max_tier {
            let _ = writeln!(text, "VPN max tier: {tier}");
        }
        if let Some(time) = self.cert_expiration_time {
            let _ = writeln!(text, "Certificate expiration time: {time}");
        }
        if let Some(time) = self.cert_refresh_time {
            let _ = writeln!(text, "Certificate refresh time: {time}");
        }
        if let Some(matched) = self.fingerprint_match {
            let _ = writeln!(
                text,
                "Certificate key fingerprint matches: {}",
                if matched { "yes" } else { "no" }
            );
        }
        let _ = match &self.verdict {
            Verdict::Accepted => writeln!(text, "VERDICT: ACCEPTED"),
            Verdict::Rejected { reason } => writeln!(text, "VERDICT: REJECTED: {reason}"),
            Verdict::Undecided { reason } => writeln!(text, "VERDICT: UNDECIDED: {reason}"),
        };
        text
    }
}
