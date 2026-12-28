//! Unpaid, single-snapshot local selection. No Book, wallet, URL or work dispatch.
use super::*;
use ailee_verify::{crypto::sha256_hex as hash, files::read_bounded};
use std::path::PathBuf;

mod costs;

#[derive(clap::Args)]
pub struct LocalSelection {
    #[arg(long)]
    feed: PathBuf,
    #[arg(long)]
    trust: PathBuf,
    #[arg(long)]
    agreement: PathBuf,
    /// Operator's private approval of these exact agreement bytes (SHA-256).
    #[arg(long)]
    operator_pin: String,
    /// Optional private cost estimates and minimum margin for this snapshot only.
    #[arg(long)]
    cost_policy: Option<PathBuf>,
    /// Caller-supplied reference time in seconds, not a trusted clock.
    #[arg(long)]
    at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    sha256: String,
    input_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Agreement {
    version: String,
    network: String,
    scope: String,
    requester_key: String,
    provider_id: String,
    driver: Driver,
    slots: Vec<Evidence>,
    valid_from: u64,
    expires_at: u64,
    max_jobs: u16,
    max_input_bytes: u64,
    timeout_ms: u64,
    min_quote_sat: u64,
    max_quote_sat: u64,
    quote_budget_sat: u64,
    operator_spend_sat: u64,
}

impl Agreement {
    fn validate(&self) -> Result<()> {
        check(
            self.version == "ailee-local-agreement/1"
                && self.scope == "unpaid-offline-rehearsal"
                && self.network == "regtest"
                && self.operator_spend_sat == 0
                && digest(&self.requester_key)
                && digest(&self.provider_id)
                && self.requester_key != self.provider_id,
            "local rehearsal scope or roles",
        )?;
        check(
            self.valid_from < self.expires_at
                && self.expires_at - self.valid_from <= 120 * 86400
                && (1..=16).contains(&self.slots.len())
                && (1..=self.slots.len()).contains(&usize::from(self.max_jobs))
                && (1..=1_048_576).contains(&self.max_input_bytes)
                && (1..=10_000).contains(&self.timeout_ms)
                && self.min_quote_sat <= self.max_quote_sat
                && self.max_quote_sat <= MAX_PRICE
                && self.quote_budget_sat <= MAX_PRICE
                && self
                    .slots
                    .iter()
                    .all(|s| digest(&s.sha256) && s.input_bytes > 0),
            "local agreement bounds",
        )
    }

    fn select(&self, mut feed: Authenticated, pin: &str, at: u64) -> Result<Value> {
        self.validate()?;
        check(feed.network == self.network, "local network")?;
        let mut ids = BTreeSet::new();
        check(
            feed.requests.len() <= MAX_ITEMS
                && feed.providers.len() <= MAX_ITEMS
                && feed.providers.iter().all(|p| ids.insert(&p.provider_id)),
            "catalog bounds or duplicate provider",
        )?;
        let total = feed.requests.len() + feed.providers.len();
        // The ordinary requester signature covers this agreement and slot via request_id.
        let slots: BTreeMap<_, _> = self
            .slots
            .iter()
            .enumerate()
            .map(|(i, slot)| {
                (
                    hash(format!("ailee-local-slot/1\n{pin}\n{i}\n").as_bytes()),
                    slot,
                )
            })
            .collect();
        let finish = at
            .checked_add(self.timeout_ms.div_ceil(1000))
            .ok_or("time overflow")?;
        let active = self.valid_from <= at && finish <= self.expires_at;
        // Filter before matching. An outside request must not consume approved capacity.
        feed.requests.retain(|r| {
            active
                && finish <= r.expires_at
                && r.driver == self.driver
                && feed.request_sources.get(&r.request_id) == Some(&self.requester_key)
                && slots.get(&r.request_id).is_some_and(|s| {
                    s.sha256 == r.evidence_sha256 && s.input_bytes <= self.max_input_bytes
                })
        });
        feed.providers
            .retain(|p| p.provider_id == self.provider_id && finish <= p.expires_at);
        for p in &mut feed.providers {
            p.offers.retain(|o| {
                o.driver == self.driver
                    && (self.min_quote_sat..=self.max_quote_sat).contains(&o.quote_sat)
            });
            p.capacity = p.capacity.min(self.max_jobs);
            // One fixed provider/driver price, so this also bounds the snapshot total.
            if let Some(count) = p
                .offers
                .first()
                .and_then(|o| self.quote_budget_sat.checked_div(o.quote_sat))
            {
                p.capacity = u64::from(p.capacity).min(count) as u16;
            }
        }
        let plan = match_catalogs(
            Requests {
                version: "ailee-request-catalog/1".into(),
                requests: feed.requests,
            },
            Providers {
                version: "ailee-provider-catalog/1".into(),
                providers: feed.providers,
            },
            at,
        )?;
        let mut selected = plan["matches"].as_array().ok_or("matches")?.clone();
        let mut quoted = 0u64;
        for item in &mut selected {
            let id = item["request_id"].as_str().ok_or("request")?;
            let size = slots.get(id).ok_or("slot")?.input_bytes;
            let expiry = item["expires_at"].as_u64().ok_or("expiry")?;
            quoted += item["proposed_quote_sat"].as_u64().ok_or("quote")?;
            item["expires_at"] = json!(expiry.min(self.expires_at));
            item["requester_key"] = json!(self.requester_key);
            item["declared_input_bytes"] = json!(size);
        }
        check(quoted <= self.quote_budget_sat, "quote budget")?;
        Ok(json!({
            "version":"ailee-local-selection/1", "network":self.network, "as_of":at,
            "scope":self.scope, "agreement_sha256":pin, "agreement_window_fits":active,
            "authenticated_listing_count":total, "operator_pin_matched":true,
            "selected":selected, "modeled_quote_total_sat":quoted, "timeout_ms":self.timeout_ms,
            "max_input_bytes":self.max_input_bytes, "persistent_reservation":false,
            "evidence_verified":false, "independent_administration_verified":false,
            "operational_authority":false, "work_authorized":false, "funding_verified":false,
            "operator_spend_sat":0, "earned_sat":0
        }))
    }
}

impl LocalSelection {
    pub fn evaluate(self) -> Result<Value> {
        let data = read_bounded(&self.agreement, 16_384, false)?;
        check(hash(&data) == self.operator_pin, "operator approval pin")?;
        let terms: Agreement = serde_json::from_slice(&data)?;
        let listings = serde_json::from_slice(&read_bounded(&self.feed, 1_048_576, false)?)?;
        let catalog = authenticate(listings, recipient_trust(&self.trust)?, self.at)?;
        let mut result = terms.select(catalog, &self.operator_pin, self.at)?;
        if let Some(path) = self.cost_policy {
            let policy: costs::Policy = serde_json::from_slice(&read_bounded(&path, 4096, false)?)?;
            policy.filter(&mut result)?;
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exercise admission after authentication. The local demo uses real signed listings.
    fn scenario() -> (Agreement, Authenticated) {
        let key = "11".repeat(32);
        let op = "22".repeat(32);
        let terms = Agreement {
            version: "ailee-local-agreement/1".into(),
            network: "regtest".into(),
            scope: "unpaid-offline-rehearsal".into(),
            requester_key: key.clone(),
            provider_id: op.clone(),
            driver: Driver::Web,
            slots: (0..2)
                .map(|_| Evidence {
                    sha256: "33".repeat(32),
                    input_bytes: 70,
                })
                .collect(),
            valid_from: 10,
            expires_at: 30,
            max_jobs: 2,
            max_input_bytes: 70,
            timeout_ms: 1500,
            min_quote_sat: 5,
            max_quote_sat: 10,
            quote_budget_sat: 12,
            operator_spend_sat: 0,
        };
        let mut sources = BTreeMap::new();
        let requests = (0..2)
            .map(|i| {
                let request_id = hash(format!("ailee-local-slot/1\npin\n{i}\n").as_bytes());
                sources.insert(request_id.clone(), key.clone());
                Request {
                    request_id,
                    opt_in: true,
                    evidence_sha256: "33".repeat(32),
                    driver: Driver::Web,
                    max_quote_sat: 9,
                    expires_at: 26 - i,
                }
            })
            .collect();
        let providers = vec![Provider {
            provider_id: op,
            capacity: 2,
            expires_at: 35,
            opt_in: true,
            offers: vec![Offer {
                driver: Driver::Web,
                quote_sat: 6,
            }],
        }];
        (
            terms,
            Authenticated {
                network: "regtest".into(),
                requests,
                providers,
                request_sources: sources,
            },
        )
    }

    fn count(edit: impl FnOnce(&mut Agreement, &mut Authenticated), at: u64) -> usize {
        let (mut t, mut f) = scenario();
        edit(&mut t, &mut f);
        let r = t.select(f, "pin", at).unwrap();
        assert_eq!(r["earned_sat"], 0);
        assert_eq!(r["funding_verified"], false);
        assert_eq!(r["work_authorized"], false);
        r["selected"].as_array().unwrap().len()
    }

    #[test]
    fn price_and_capacity_limits() {
        assert_eq!(count(|_, _| {}, 10), 2);
        assert_eq!(count(|t, _| t.max_jobs = 1, 10), 1);
        assert_eq!(count(|_, f| f.providers[0].capacity = 1, 10), 1);
        assert_eq!(count(|t, _| t.quote_budget_sat = 11, 10), 1);
        assert_eq!(count(|t, _| t.quote_budget_sat = 5, 10), 0);
        assert_eq!(count(|t, _| t.min_quote_sat = 7, 10), 0);
        assert_eq!(count(|t, _| t.max_quote_sat = 5, 10), 0);
        assert_eq!(count(|_, f| f.requests[0].max_quote_sat = 5, 10), 1);
        assert_eq!(
            count(
                |t, f| {
                    t.min_quote_sat = 0;
                    t.quote_budget_sat = 0;
                    f.providers[0].offers[0].quote_sat = 0;
                },
                10
            ),
            2
        );
    }

    #[test]
    fn input_scope_and_both_parties() {
        assert_eq!(count(|t, _| t.max_input_bytes = 69, 10), 0);
        assert_eq!(count(|_, f| f.requests[0].driver = Driver::History, 10), 1);
        assert_eq!(
            count(|_, f| f.requests[0].evidence_sha256 = "44".repeat(32), 10),
            1
        );
        assert_eq!(count(|_, f| f.providers[0].opt_in = false, 10), 0);
        assert_eq!(count(|_, f| f.requests[0].opt_in = false, 10), 1);
        assert_eq!(count(|t, _| t.provider_id = "55".repeat(32), 10), 0);
        assert_eq!(count(|t, _| t.requester_key = "55".repeat(32), 10), 0);
        let (t, f) = scenario();
        assert_eq!(t.select(f, "other", 10).unwrap()["selected"], json!([]));
    }

    #[test]
    fn complete_time_window_required() {
        assert_eq!(count(|_, _| {}, 9), 0);
        assert_eq!(count(|_, _| {}, 23), 2);
        assert_eq!(count(|_, _| {}, 24), 1);
        assert_eq!(count(|_, _| {}, 25), 0);
        assert_eq!(count(|t, _| t.expires_at = 11, 10), 0);
        assert_eq!(count(|_, f| f.providers[0].expires_at = 11, 10), 0);
    }

    #[test]
    fn unpaid_regtest_only() {
        let (mut t, _) = scenario();
        t.operator_spend_sat = 1;
        assert!(t.validate().is_err());
        t.operator_spend_sat = 0;
        t.network = "mainnet".into();
        assert!(t.validate().is_err());
        t.network = "regtest".into();
        t.scope = "paid".into();
        assert!(t.validate().is_err());
    }
}
