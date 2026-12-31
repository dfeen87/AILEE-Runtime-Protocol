//! Offline, opt-in discovery. A match is a proposal, never work or payment authority.
use super::{check, digest, load, net, value, verify, Book, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

mod standing;
pub use standing::LocalSelection;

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

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Requests {
    version: String,
    requests: Vec<Request>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    request_id: String,
    driver: Driver,
    evidence_sha256: String,
    max_quote_sat: u64,
    expires_at: u64,
    opt_in: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Providers {
    version: String,
    providers: Vec<Provider>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Provider {
    provider_id: String,
    opt_in: bool,
    expires_at: u64,
    capacity: u16,
    offers: Vec<Offer>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    driver: Driver,
    quote_sat: u64,
}

pub fn plan(requests: &Path, providers: &Path, at: u64) -> Result<Value> {
    let r: Requests = load(requests)?;
    let p: Providers = load(providers)?;
    match_catalogs(r, p, at)
}
fn match_catalogs(mut r: Requests, mut p: Providers, at: u64) -> Result<Value> {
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

// The signature authenticates a listing only. The supplied recipient trust file
// is separate from the portable feed; neither authorizes payment nor work.
#[derive(Deserialize, Serialize)]
#[serde(
    tag = "kind",
    content = "entry",
    rename_all = "lowercase",
    deny_unknown_fields
)]
enum Listing {
    Request(Request),
    Provider(Provider),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ListingBody {
    version: String,
    network: String,
    issuer_key: String,
    issued_at: u64,
    listing: Listing,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedListing {
    body: ListingBody,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedKeys {
    version: String,
    network: String,
    requesters: Vec<String>,
    providers: Vec<String>,
}

const LISTING_LABEL: &str = "discovery-listing/1";
const MAX_LIFETIME: u64 = 7 * 24 * 60 * 60;

fn validate_body(body: &ListingBody) -> Result<()> {
    check(
        body.version == "ailee-service-listing/1" && digest(&body.issuer_key),
        "listing version or issuer",
    )?;
    net(&body.network)?;
    let expiry = match &body.listing {
        Listing::Request(r) => {
            check(
                digest(&r.request_id) && digest(&r.evidence_sha256) && r.max_quote_sat <= MAX_PRICE,
                "request fields",
            )?;
            r.expires_at
        }
        Listing::Provider(p) => {
            check(
                p.provider_id == body.issuer_key
                    && p.capacity <= MAX_ITEMS as u16
                    && p.offers.len() <= 5,
                "provider fields",
            )?;
            let mut drivers = BTreeSet::new();
            for o in &p.offers {
                check(
                    drivers.insert(o.driver) && o.quote_sat <= MAX_PRICE,
                    "offer fields",
                )?;
            }
            p.expires_at
        }
    };
    check(
        expiry > body.issued_at && expiry - body.issued_at <= MAX_LIFETIME,
        "listing lifetime",
    )
}

pub(super) fn sign_listing(book: &Book, path: &Path, issued_at: u64) -> Result<Value> {
    sign_body(book, load(path)?, issued_at)
}

// The wizard shares the exact signed wire format and validation with sign-listing.
pub(super) fn sign_provider(
    book: &Book,
    offers: Vec<(String, u64)>,
    capacity: u16,
    expires_at: u64,
    issued_at: u64,
) -> Result<Value> {
    let offers = offers
        .into_iter()
        .map(|(driver, quote_sat)| {
            Ok(Offer {
                driver: serde_json::from_value(json!(driver))?,
                quote_sat,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    check(
        capacity > 0 && !offers.is_empty(),
        "positive capacity and at least one offer required",
    )?;
    let listing = Listing::Provider(Provider {
        provider_id: book.me.key.clone(),
        opt_in: true,
        expires_at,
        capacity,
        offers,
    });
    sign_body(book, listing, issued_at)
}

fn sign_body(book: &Book, listing: Listing, issued_at: u64) -> Result<Value> {
    let body = ListingBody {
        version: "ailee-service-listing/1".into(),
        network: book.me.network.clone(),
        issuer_key: book.me.key.clone(),
        issued_at,
        listing,
    };
    validate_body(&body)?;
    let signature = book.sign(LISTING_LABEL, &body)?;
    value(&SignedListing { body, signature })
}

pub fn plan_signed(feed: &Path, trusted: &Path, at: u64) -> Result<Value> {
    plan_signed_listings(load(feed)?, recipient_trust(trusted)?, at, false)
}

/// One explicitly selected HTTPS feed; the existing web observation profile
/// supplies the bounded response and never follows links in the feed.
pub fn plan_url(url: &str, trusted: &Path, at: u64) -> Result<Value> {
    // Validate one local snapshot before any network I/O. Never reload the
    // role pins from disk (or from the response) after the observation.
    let keys = recipient_trust(trusted)?;
    let capture = crate::web_observation::capture_url(url)?;
    plan_capture(&capture, keys, at, false)
}

pub fn plan_snapshot(snapshot: &Path, pin: &str, trusted: &Path, at: u64) -> Result<Value> {
    check(digest(pin), "invalid expected content digest")?;
    let capture = crate::web_observation::load_snapshot(snapshot, Some(pin))?;
    plan_capture(&capture, recipient_trust(trusted)?, at, false)
}

// Retain authenticated provider metadata for the local dashboard only.
// Neither the discovery CLI nor the signed format gains any fields.
pub(super) fn dashboard_plan(
    feed: Option<&Path>,
    url: &str,
    trusted: &Path,
    at: u64,
) -> Result<Value> {
    let keys = recipient_trust(trusted)?;
    if let Some(path) = feed {
        plan_signed_listings(load(path)?, keys, at, true)
    } else {
        let capture = crate::web_observation::capture_url(url)?;
        plan_capture(&capture, keys, at, true)
    }
}

fn plan_capture(
    capture: &crate::web_observation::WebCapture,
    keys: RecipientTrust,
    at: u64,
    dashboard: bool,
) -> Result<Value> {
    let observation = &capture.report()["observation"];
    check(
        observation["status_code"] == 200
            && observation["media_type"].as_str().is_some_and(|s| {
                s.split(';')
                    .next()
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
            }),
        "expected a successful JSON feed",
    )?;
    let (bytes, digest) = capture.content();
    let listings: Vec<SignedListing> = serde_json::from_slice(bytes)?;
    let mut report = plan_signed_listings(listings, keys, at, dashboard)?;
    report["feed_source"] = json!(capture.source());
    report["feed_body_sha256"] = json!(digest);
    report["feed_observation"] = capture.report().clone();
    Ok(report)
}

struct Authenticated {
    network: String,
    requests: Vec<Request>,
    providers: Vec<Provider>,
    request_sources: BTreeMap<String, String>,
}

struct RecipientTrust {
    network: String,
    requesters: BTreeSet<String>,
    providers: BTreeSet<String>,
}

// Prompt preflight only. The actual check still validates its own input.
pub(super) fn valid_trust_file(path: &Path) -> bool {
    recipient_trust(path).is_ok()
}

fn recipient_trust(path: &Path) -> Result<RecipientTrust> {
    let keys: TrustedKeys = load(path)?;
    check(
        keys.version == "ailee-discovery-trust/1"
            && keys.requesters.len() <= MAX_ITEMS
            && keys.providers.len() <= MAX_ITEMS,
        "trust or feed bounds",
    )?;
    net(&keys.network)?;
    let counts = (keys.requesters.len(), keys.providers.len());
    let requesters: BTreeSet<_> = keys.requesters.into_iter().collect();
    let providers: BTreeSet<_> = keys.providers.into_iter().collect();
    check(
        (requesters.len(), providers.len()) == counts
            && requesters.is_disjoint(&providers)
            && requesters.iter().chain(&providers).all(|x| digest(x)),
        "invalid or overlapping recipient trust roles",
    )?;
    Ok(RecipientTrust {
        network: keys.network,
        requesters,
        providers,
    })
}

fn authenticate(
    listings: Vec<SignedListing>,
    keys: RecipientTrust,
    at: u64,
) -> Result<Authenticated> {
    check(listings.len() <= MAX_ITEMS * 2, "trust or feed bounds")?;
    let mut requests = Vec::new();
    let mut providers = Vec::new();
    let mut request_sources = BTreeMap::new();
    for signed in listings {
        validate_body(&signed.body)?;
        let b = signed.body;
        check(
            b.network == keys.network && b.issued_at <= at,
            "listing network or time",
        )?;
        verify(&b.issuer_key, LISTING_LABEL, &b, &signed.signature)?;
        match b.listing {
            Listing::Request(r) => {
                check(
                    keys.requesters.contains(&b.issuer_key),
                    "untrusted requester",
                )?;
                check(
                    request_sources
                        .insert(r.request_id.clone(), b.issuer_key)
                        .is_none(),
                    "duplicate request",
                )?;
                requests.push(r);
            }
            Listing::Provider(p) => {
                check(keys.providers.contains(&b.issuer_key), "untrusted provider")?;
                providers.push(p);
            }
        }
    }
    Ok(Authenticated {
        network: keys.network,
        requests,
        providers,
        request_sources,
    })
}

/// Narrow public-directory profile. Only a recipient-selected provider may
/// sign the single active Web listing. Feed keys never populate trust.
pub(crate) fn verify_directory_provider(
    raw: &[u8],
    approved: &str,
    generated: u64,
) -> Result<(u64, u64)> {
    let [listing]: [SignedListing; 1] =
        crate::web_io::named(raw).ok_or("expected one signed listing")?;
    let issued = listing.body.issued_at;
    let keys = RecipientTrust {
        network: "mainnet".into(),
        requesters: BTreeSet::new(),
        providers: BTreeSet::from([approved.to_owned()]),
    };
    let catalog = authenticate(vec![listing], keys, generated)?;
    let entry = catalog.providers.first().ok_or("provider required")?;
    check(
        issued > 0
            && entry.opt_in
            && entry.expires_at > generated
            && entry.capacity > 0
            && entry.offers.iter().any(|offer| offer.driver == Driver::Web),
        "inactive Web provider",
    )?;
    Ok((issued, entry.expires_at))
}

fn plan_signed_listings(
    listings: Vec<SignedListing>,
    keys: RecipientTrust,
    at: u64,
    dashboard: bool,
) -> Result<Value> {
    let n = listings.len();
    let Authenticated {
        network,
        requests,
        providers,
        request_sources,
    } = authenticate(listings, keys, at)?;
    let snapshot = dashboard.then(|| json!(&providers));
    let mut report = match_catalogs(
        Requests {
            version: "ailee-request-catalog/1".into(),
            requests,
        },
        Providers {
            version: "ailee-provider-catalog/1".into(),
            providers,
        },
        at,
    )?;
    report["catalog_authenticity_verified"] = json!(true);
    if let Some(snapshot) = snapshot {
        report["dashboard_providers"] = snapshot;
    }
    report["authenticated_listing_count"] = json!(n);
    report["network"] = json!(network);
    report["pin_source_independence_verified"] = json!(false);
    report["listing_freshness_independently_verified"] = json!(false);
    for m in report["matches"].as_array_mut().ok_or("matches")? {
        let id = m["request_id"].as_str().ok_or("request id")?;
        let requester = request_sources.get(id).ok_or("request source")?;
        m["requester_key"] = json!(requester);
    }
    Ok(report)
}

// The order builder consumes one explicit pair, reusing discovery authentication
// and matching. A signed request alone cannot select or authorize an operator.
pub(super) struct Pair {
    pub requester: String,
    pub provider: String,
    pub request_id: String,
    pub quote: u64,
    pub ceiling: u64,
    pub expiry: u64,
}

pub(super) fn exchange_pair(
    path: &Path,
    trust: &Path,
    at: u64,
    driver: &str,
    commitment: &str,
) -> Result<Pair> {
    let data = ailee_verify::files::read_bounded(path, 16384, false)?;
    let listings = crate::web_io::named(&data).ok_or("expected signed listing pair")?;
    let feed = authenticate(listings, recipient_trust(trust)?, at)?;
    check(
        feed.network == "regtest" && feed.requests.len() == 1 && feed.providers.len() == 1,
        "one regtest requester and provider required",
    )?;
    let req = &feed.requests[0];
    let ceiling = req.max_quote_sat;
    check(
        json!(req.driver) == driver && req.evidence_sha256 == commitment,
        "different driver or manifest",
    )?;
    let request_id = req.request_id.clone();
    let requester = feed.request_sources[&request_id].clone();
    let provider = feed.providers[0].provider_id.clone();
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
    let selected = &plan["matches"][0];
    Ok(Pair {
        requester,
        provider,
        request_id,
        ceiling,
        quote: selected["proposed_quote_sat"]
            .as_u64()
            .ok_or("no eligible proposal")?,
        expiry: selected["expires_at"].as_u64().ok_or("no expiry")?,
    })
}

pub(super) fn exchange_roles(trust: &Path, requester: &str, provider: &str) -> Result<()> {
    let keys = recipient_trust(trust)?;
    check(
        keys.network == "regtest"
            && keys.requesters.contains(requester)
            && keys.providers.contains(provider),
        "untrusted exchange roles",
    )
}

/// Check one locally chosen ad before the customer's quote and deadline prompts.
/// Reuse the exact authenticated envelope when building the two-listing feed.
pub(super) fn publication_ad(
    path: &Path,
    trust: &Path,
    at: u64,
) -> Result<(Value, String, u64, u64)> {
    let data = ailee_verify::files::read_bounded(path, 16384, false)?;
    let ad: SignedListing = crate::web_io::named(&data).ok_or("signed ad")?;
    let envelope = value(&ad)?;
    let mut feed = authenticate(vec![ad], recipient_trust(trust)?, at)?;
    let provider = feed.providers.pop().ok_or("provider listing required")?;
    check(
        feed.network == "regtest"
            && provider.opt_in
            && provider.capacity > 0
            && provider.expires_at > at,
        "inactive provider",
    )?;
    let offer = provider
        .offers
        .iter()
        .find(|o| o.driver == Driver::Web)
        .ok_or("no web offer")?;
    Ok((
        envelope,
        provider.provider_id,
        offer.quote_sat,
        provider.expires_at,
    ))
}

// Countersign only the existing private introduction and the exact approved ad.
// This never signs payloads, orders, evidence, offers or work authorizations.
#[derive(clap::Args)]
pub struct PairListing {
    #[arg(long)]
    introduction: std::path::PathBuf,
    /// Independently checked service key, never sourced from the responding peer.
    #[arg(long)]
    provider: String,
    #[arg(long, conflicts_with_all=["signature","published","feed"])]
    sign: bool,
    #[arg(long, required_unless_present = "sign")]
    signature: Option<String>,
    /// Compare to this issuer's current GitHub Pages feed over HTTPS.
    #[arg(long, conflicts_with = "feed")]
    published: bool,
    /// Compare to a saved issuer feed. This cannot establish live publication.
    #[arg(long)]
    feed: Option<std::path::PathBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Card {
    service: String,
    transport: String,
    enc: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Introduction {
    profile: String,
    session: String,
    operator: Card,
    until: u64,
    listing: SignedListing,
}

impl PairListing {
    pub(super) fn evaluate(self) -> Result<Value> {
        let intro: Introduction =
            serde_json::from_slice(&super::read_bounded(&self.introduction, 32768, false)?)?;
        let b = &intro.listing.body;
        let now = super::onboarding::unix_now()?;
        validate_body(b)?;
        let Listing::Provider(p) = &b.listing else {
            return Err("provider listing required".into());
        };
        check(
            b.issuer_key == self.provider
                && b.issued_at <= now
                && p.opt_in
                && p.capacity > 0
                && !p.offers.is_empty()
                && p.offers.iter().all(|o| o.quote_sat == 0),
            "expected pinned, opted-in, free provider",
        )?;
        verify(&self.provider, LISTING_LABEL, b, &intro.listing.signature)?;
        let card = &intro.operator;
        let mut keys = BTreeSet::new();
        check(
            intro.profile == "calintio/private-free-pair/1"
                && digest(&intro.session)
                && [&card.service, &card.transport, &card.enc, &self.provider]
                    .into_iter()
                    .all(|k| digest(k) && keys.insert(k))
                && now < intro.until
                && intro.until <= p.expires_at
                && intro.until <= now + 7320,
            "invalid pairing keys, profile or lifetime",
        )?;
        const LABEL: &str = "private-free-pair/1/listing";
        if self.sign {
            return Book::inspect(|book| {
                check(
                    book.me.key == self.provider && book.me.network == b.network,
                    "wrong listing identity",
                )?;
                Ok(json!({"signature":book.sign(LABEL,&intro)?}))
            });
        }
        verify(
            &self.provider,
            LABEL,
            &intro,
            self.signature.as_deref().ok_or("missing signature")?,
        )?;
        let compare = |bytes: &[u8]| -> Result<()> {
            let [record]: [SignedListing; 1] = serde_json::from_slice(bytes)?;
            check(
                value(&record)? == value(&intro.listing)?,
                "issuer feed differs from pairing",
            )
        };
        let source = if self.published {
            check(
                b.network == "mainnet",
                "public directory namespace required",
            )?;
            let url = format!(
                "https://dfeen87.github.io/AILEE-Service-Directory/issuers/{}.json",
                self.provider
            );
            let capture = crate::web_observation::capture_url(&url)?;
            let report = capture.report();
            let obs = &report["observation"];
            check(
                obs["status_code"] == 200
                    && obs["media_type"].as_str().is_some_and(|s| {
                        s.split(';')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .eq_ignore_ascii_case("application/json")
                    }),
                "issuer feed unavailable",
            )?;
            compare(capture.content().0)?;
            "published issuer feed"
        } else if let Some(path) = self.feed {
            compare(&super::read_bounded(&path, 32768, false)?)?;
            "saved issuer feed"
        } else {
            "private listing"
        };
        check(super::onboarding::unix_now()? < intro.until, "pair expired")?;
        Ok(
            json!({"provider":self.provider,"source":source,"network":b.network,"expires_at":p.expires_at,
                  "drivers":p.offers.iter().map(|o|o.driver).collect::<Vec<_>>(),
                  "fee_sat":0,"work_authorized":false}),
        )
    }
}
