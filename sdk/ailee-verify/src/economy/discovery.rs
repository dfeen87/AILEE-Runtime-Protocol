//! Offline, opt-in discovery. A match is a proposal, never work or payment authority.
use super::{check, digest, load, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::Path};

const MAX_ITEMS: usize = 128;
const MAX_PRICE: u64 = 21_000_000 * 100_000_000;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Driver {
    History,
    Custody,
    Web,
    Reuse,
    Collective,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Requests {
    version: String,
    requests: Vec<Request>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    request_id: String,
    driver: Driver,
    evidence_sha256: String,
    max_quote_sat: u64,
    expires_at: u64,
    opt_in: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Providers {
    version: String,
    providers: Vec<Provider>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provider {
    provider_id: String,
    opt_in: bool,
    expires_at: u64,
    capacity: u16,
    offers: Vec<Offer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    driver: Driver,
    quote_sat: u64,
}

pub fn plan(requests: &Path, providers: &Path, at: u64) -> Result<Value> {
    let mut r: Requests = load(requests)?;
    let mut p: Providers = load(providers)?;
    check(
        r.version == "ailee-request-catalog/1" && p.version == "ailee-provider-catalog/1",
        "catalog version",
    )?;
    check(
        r.requests.len() <= MAX_ITEMS && p.providers.len() <= MAX_ITEMS,
        "catalog size",
    )?;
    let mut ids = BTreeSet::new();
    for x in &r.requests {
        check(
            digest(&x.request_id)
                && digest(&x.evidence_sha256)
                && ids.insert(x.request_id.clone())
                && x.max_quote_sat <= MAX_PRICE,
            "invalid or duplicate request",
        )?;
    }
    ids.clear();
    for x in &p.providers {
        check(
            digest(&x.provider_id)
                && ids.insert(x.provider_id.clone())
                && x.capacity <= MAX_ITEMS as u16
                && x.offers.len() <= 5,
            "invalid or duplicate provider",
        )?;
        let mut drivers = BTreeSet::new();
        for o in &x.offers {
            check(
                drivers.insert(o.driver) && o.quote_sat <= MAX_PRICE,
                "invalid or duplicate offer",
            )?;
        }
    }
    // Earliest deadline first; stable request ID and lowest quoted price as tie-breakers.
    r.requests
        .sort_by(|a, b| (a.expires_at, &a.request_id).cmp(&(b.expires_at, &b.request_id)));
    p.providers
        .sort_by(|a, b| a.provider_id.cmp(&b.provider_id));
    let mut matches = Vec::new();
    let mut unmatched = Vec::new();
    for req in r.requests {
        if !req.opt_in || req.expires_at <= at {
            unmatched.push(json!({"request_id":req.request_id,
                "reason":if !req.opt_in {"not_opted_in"} else {"expired"}}));
            continue;
        }
        let mut best: Option<(u64, usize)> = None;
        for (i, provider) in p.providers.iter().enumerate() {
            if !provider.opt_in || provider.expires_at <= at || provider.capacity == 0 {
                continue;
            }
            if let Some(o) = provider
                .offers
                .iter()
                .find(|o| o.driver == req.driver && o.quote_sat <= req.max_quote_sat)
            {
                let candidate = (o.quote_sat, i);
                if best.is_none_or(|b| candidate < b) {
                    best = Some(candidate);
                }
            }
        }
        if let Some((quote, i)) = best {
            let provider = &mut p.providers[i];
            provider.capacity -= 1;
            matches.push(
                json!({"request_id":req.request_id,"provider_id":provider.provider_id,
                "driver":req.driver,"evidence_sha256":req.evidence_sha256,
                "proposed_quote_sat":quote,"expires_at":req.expires_at.min(provider.expires_at),
                "funding_verified":false,"work_authorized":false,"earned_sat":0}),
            );
        } else {
            unmatched.push(json!({"request_id":req.request_id,"reason":"no_eligible_offer"}));
        }
    }
    Ok(
        json!({"version":"ailee-discovery-plan/1","as_of":at,"matches":matches,
        "unmatched":unmatched,"rank":"deadline_then_lowest_quote_then_provider_id",
        "catalog_authenticity_verified":false,"independent_administration_verified":false,
        "funding_verified":false,"work_authorized":false,"operational_authority":false,
        "earned_sat":0}),
    )
}
