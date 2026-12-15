//! Default values used in net_report.

/// Contains all timeouts that we use in `iroh-net-report`.
pub(crate) mod timeouts {
    use n0_future::time::Duration;

    // Timeouts for net_report

    /// The maximum amount of time, in seconds, the net_report will spend gathering a single report.
    // This is separated from `OVERALL_REPORT_TIMEOUT` to use as a reference
    // in documentation outside of this crate. `OVERALL_REPORT_TIMEOUT` is a
    // duration and rustdoc cannot calculate it at runtime, and so cannot be
    // used directly for documentation purposes.
    // NEXUS: raised from the upstream 5s so the overall report budget stays
    // above the raised 5s direct probe budget below (plus probe stagger).
    pub const TIMEOUT: u64 = 8;

    /// The maximum amount of time net_report will spend gathering a single report.
    pub(crate) const OVERALL_REPORT_TIMEOUT: Duration = Duration::from_secs(TIMEOUT);

    /// The total time we wait for all the probes.
    ///
    /// This includes the QAD and HTTPS probes, which will all
    /// start at different times based on the ProbePlan.
    // NEXUS: raised from the upstream 3s; slow links and self-hosted relays
    // need more than 3s for CONNECT + TLS + first byte even without a proxy.
    pub(crate) const PROBES_TIMEOUT: Duration = Duration::from_secs(5);

    // NEXUS: when the HTTPS probes go through an explicitly configured proxy
    // (endpoint `proxy_from_env`, opt-in via `NEXUS_RELAY_PROXY_FROM_ENV=1`),
    // proxy CONNECT + TLS setup alone can take several seconds (measured
    // 6.41s for a relay `/ping` through the sandbox proxy), so even the
    // raised 5s direct probe budget can expire and no preferred relay is
    // ever selected. Give proxied probes a longer budget still.
    pub(crate) const PROBES_TIMEOUT_PROXY: Duration = Duration::from_secs(15);
    pub(crate) const OVERALL_REPORT_TIMEOUT_PROXY: Duration = Duration::from_secs(20);

    /// Probe budget for one report: longer only when probes are proxied.
    pub(crate) fn probes_timeout(proxied: bool) -> Duration {
        if proxied {
            PROBES_TIMEOUT_PROXY
        } else {
            PROBES_TIMEOUT
        }
    }

    /// Overall report budget, matching [`probes_timeout`].
    pub(crate) fn overall_report_timeout(proxied: bool) -> Duration {
        if proxied {
            OVERALL_REPORT_TIMEOUT_PROXY
        } else {
            OVERALL_REPORT_TIMEOUT
        }
    }

    /// How long to await for a captive-portal result.
    ///
    /// This delay is chosen so it starts after good-working QAD probes
    /// would have finished, but not too long so the delay is bearable if
    /// UDP/QAD is blocked.
    pub(crate) const CAPTIVE_PORTAL_DELAY: Duration = Duration::from_millis(200);

    /// Timeout for captive portal checks
    ///
    /// Must be lower than [`OVERALL_REPORT_TIMEOUT`] minus
    /// [`CAPTIVE_PORTAL_DELAY`].
    pub(crate) const CAPTIVE_PORTAL_TIMEOUT: Duration = Duration::from_secs(2);

    pub(crate) const DNS_TIMEOUT: Duration = Duration::from_secs(3);
}

#[cfg(test)]
mod tests {
    use super::timeouts::*;
    use crate::defaults::timeouts::net_report_timeout;
    use n0_future::time::Duration;

    // covers: R180
    #[test]
    fn proxied_probe_budget_exceeds_direct() {
        // Direct budgets: probe 5s, overall report 8s.
        assert_eq!(probes_timeout(false), PROBES_TIMEOUT);
        assert_eq!(overall_report_timeout(false), OVERALL_REPORT_TIMEOUT);
        assert!(overall_report_timeout(false) > probes_timeout(false));
        // Proxied probing gets a longer budget, and the overall report
        // budget must stay above the probe budget or it would cut probes off.
        assert!(probes_timeout(true) > probes_timeout(false));
        assert!(overall_report_timeout(true) > probes_timeout(true));
        // Absolute floors: direct probing at least 5s, proxied at least 8s
        // (measured proxy CONNECT + TLS alone took 6.41s).
        assert!(probes_timeout(false) >= Duration::from_secs(5));
        assert!(probes_timeout(true) >= Duration::from_secs(8));
        // Third layer: the socket waiting for the report must outlast the
        // overall report budget in both modes.
        assert!(net_report_timeout(false) > overall_report_timeout(false));
        assert!(net_report_timeout(true) > overall_report_timeout(true));
    }
}
