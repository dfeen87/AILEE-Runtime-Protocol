//! Fold authenticated service events using the same transition checks as writes.
//! Event sequence and predecessor hashes belong to Book. Reference seconds are
//! scoped to an order and never substitute for either journal ticks or chain data.
use super::*;

#[derive(Args, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Local admission floor for the illustrative quote.
    #[arg(long)]
    pub min_quote_sat: u64,
    /// Total bytes across approved evidence files (1 through 67108864).
    #[arg(long)]
    pub max_input_bytes: u64,
}

#[derive(Serialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(in crate::economy) enum State {
    Proposed,
    Admitted,
    Agreed,
    Authorized,
    Accepted,
    Indeterminate,
    Completed,
    Reviewed,
    Cancelled,
    Expired,
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "state",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(in crate::economy) enum Change {
    Proposed(Packet),
    Admitted {
        proposal: Packet,
        policy: Policy,
    },
    Agreed(Seal),
    Authorized {
        agreement: Seal,
        authorization: Seal,
    },
    Accepted(Seal),
    Indeterminate,
    Completed(Receipt),
    Reviewed(Receipt),
    Cancelled,
    Expired,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::economy) struct Record {
    pub(super) at: u64,
    pub(in crate::economy) change: Change,
}

#[derive(Clone)]
pub(in crate::economy) struct Job {
    pub packet: Packet,
    pub state: State,
    pub policy: Option<Policy>,
    at: u64,
    tick: usize,
    attempt_head: Option<String>,
}

#[derive(Default)]
pub(in crate::economy) struct Jobs {
    orders: BTreeMap<String, Job>,
    requests: BTreeSet<(String, String)>,
}

impl Jobs {
    pub fn load(b: &Book) -> Result<Self> {
        Self::replay(&b.me, &b.log)
    }
    pub fn replay(me: &Identity, log: &[book::Signed]) -> Result<Self> {
        let mut jobs = Jobs::default();
        for s in log.iter().filter(|s| s.event.kind == EVENT) {
            let e = &s.event;
            check(e.tip.is_none(), "chain data on local exchange event")?;
            let record: Record = serde_json::from_value(e.payload.clone())?;
            check(e.payload == value(&record)?, "invalid exchange event")?;
            jobs.apply(me, &e.scope, e.seq, record)?;
            let j = jobs.orders.get_mut(&e.scope).ok_or("unknown job")?;
            if j.state == State::Indeterminate {
                j.attempt_head = Some(id("link", s)?);
            }
        }
        Ok(jobs)
    }
    pub fn get(&self, pin: &str) -> Result<&Job> {
        self.orders
            .get(pin)
            .ok_or_else(|| "order not admitted here".into())
    }

    fn open(
        &mut self,
        me: &Identity,
        pin: &str,
        at: u64,
        tick: usize,
        p: Packet,
        policy: Option<Policy>,
    ) -> Result<()> {
        p.authenticate()?;
        let o = &p.order;
        check(
            me.network == o.network
                && p.pin == pin
                && p.stage() == State::Proposed
                && (o.issued_at..o.expires_at).contains(&at),
            "invalid proposal or admission time",
        )?;
        let state = if let Some(limits) = &policy {
            check(
                o.provider_id == me.key
                    && o.quote_sat >= limits.min_quote_sat
                    && (1..=64 * 1024 * 1024).contains(&limits.max_input_bytes),
                "provider or local policy mismatch",
            )?;
            State::Admitted
        } else {
            check(
                o.requester_key == me.key && at == o.issued_at,
                "wrong requester",
            )?;
            State::Proposed
        };
        check(self.orders.len() < 64, "research book order limit")?;
        check(
            self.requests
                .insert((o.requester_key.clone(), o.request_id.clone()))
                && !self.orders.contains_key(pin),
            "duplicate or conflicting request",
        )?;
        self.orders.insert(
            pin.to_owned(),
            Job {
                packet: p,
                state,
                at,
                tick,
                policy,
                attempt_head: None,
            },
        );
        Ok(())
    }

    fn apply(&mut self, me: &Identity, pin: &str, tick: usize, r: Record) -> Result<()> {
        use State::*;
        let at = r.at;
        match r.change {
            Change::Proposed(p) => return self.open(me, pin, at, tick, p, None),
            Change::Admitted { proposal, policy } => {
                return self.open(me, pin, at, tick, proposal, Some(policy))
            }
            _ => {}
        }
        let j = self.orders.get_mut(pin).ok_or("unknown order")?;
        check(at >= j.at && tick > j.tick, "order time regression")?;
        let p = &mut j.packet;
        let elapsed = at >= p.order.expires_at;
        j.state = match (j.state, r.change) {
            (Proposed | Admitted | Agreed | Accepted, Change::Expired) if elapsed => Expired,
            (Proposed | Admitted | Agreed | Accepted, Change::Cancelled) if !elapsed => Cancelled,
            (Admitted, Change::Agreed(a)) if a.at == at && !elapsed => {
                p.agreement = Some(a);
                Agreed
            }
            (
                Proposed,
                Change::Authorized {
                    agreement,
                    authorization,
                },
            ) if authorization.at == at && !elapsed => {
                p.agreement = Some(agreement);
                p.authorization = Some(authorization);
                Authorized
            }
            (Agreed, Change::Accepted(a)) if a.at <= at && !elapsed => {
                p.authorization = Some(a);
                Accepted
            }
            (Accepted, Change::Indeterminate) if !elapsed => Indeterminate,
            (Indeterminate, Change::Completed(receipt)) if at == j.at => {
                check(
                    receipt.claim.dispatch_at == at
                        && receipt.claim.attempt_tick == j.tick as u64
                        && Some(&receipt.claim.attempt_head) == j.attempt_head.as_ref(),
                    "wrong attempt link",
                )?;
                p.delivery = Some(receipt);
                Completed
            }
            (Authorized, Change::Reviewed(receipt)) if receipt.claim.dispatch_at <= at => {
                p.delivery = Some(receipt);
                Reviewed
            }
            _ => {
                return Err(
                    "invalid, expired or duplicate transition. Check the local inbox".into(),
                )
            }
        };
        p.authenticate()?;
        j.tick = tick;
        j.at = at;
        Ok(())
    }

    pub fn commit(mut self, b: &mut Book, pin: &str, at: u64, change: Change) -> Result<Value> {
        let r = Record { at, change };
        let payload = value(&r)?;
        self.apply(&b.me, pin, b.log.len() + 1, r)?;
        let j = self.get(pin)?;
        b.append(EVENT, pin, &payload, None)?;
        match j.state {
            State::Proposed | State::Agreed | State::Authorized | State::Completed => {
                value(&j.packet)
            }
            _ => Ok(
                json!({"state":j.state,"pin":pin,"tick":j.tick,"head":b.head,"report":j.packet.delivery.as_ref().map(|d|&d.claim.report),
                "funding_verified":false,"earned_sat":0}),
            ),
        }
    }
    pub fn inbox(&self, b: &Book) -> Result<Value> {
        let mut orders: Vec<_> = self.orders.values().map(|j| {
            let o = &j.packet.order;
            json!({"pin":j.packet.pin,"state":j.state,"driver":o.manifest.driver,"tick":j.tick,
                "as_of":j.at,"expires_at":o.expires_at,"request_id":o.request_id,"quote_sat":o.quote_sat,
                "requester_key":o.requester_key,"provider_id":o.provider_id,"evidence_sha256":o.evidence_sha256,
                "report":j.packet.delivery.as_ref().map(|d|&d.claim.report),"local_policy":j.policy})
        }).collect();
        orders.sort_by_key(|j| std::cmp::Reverse(j["tick"].as_u64()));
        // Show observations separately. Do not sum old positions, expose wallet
        // destinations, or infer a relationship from matching quote amounts.
        let settlements: Vec<_> = b.log.iter().rev().filter_map(|s| {
            let e = &s.event;
            match e.kind.as_str() {
                "position" => Some(json!({"tick":e.seq,"batch":e.scope,"kind":"position","state":e.payload["state"],
                    "net_sat":e.payload["net_sat"],"txid":e.payload["txid"]})),
                "claim" => Some(json!({"tick":e.seq,"batch":e.scope,"kind":"claim","state":"claim_signed"})),
                _ => None
            }
        }).collect();
        let observation = b.log.iter().rev().find_map(|s| {
            s.event
                .tip
                .as_ref()
                .map(|t| json!({"tick":s.event.seq,"height":t["blocks"],"hash":t["bestblockhash"]}))
        });
        Ok(
            json!({"head":b.head,"tick":b.log.len(),"operator":b.me.key,"network":b.me.network,
            "orders":orders,"funding_status":"unfunded_rehearsal","funding_verified":false,"earned_sat":0,"last_bitcoin_observation":observation,
            "native_settlement_records":settlements,"live_settlement_checked":false}),
        )
    }
}
