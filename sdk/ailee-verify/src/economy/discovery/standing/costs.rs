//! Operator-local estimates, never feed data, an invoice or settlement inputs.
use super::{check, json, Deserialize, Result, Value, MAX_PRICE};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    version: String,
    time_sat_per_job: u64,
    compute_sat_per_job: u64,
    support_sat_per_job: u64,
    allocated_overhead_sat_per_job: u64,
    operator_network_sat_per_job: u64,
    fixed_batch_sat: u64,
    min_margin_sat_per_job: u64,
}

impl Policy {
    // The caller has already applied agreement, signature, capacity and budget gates.
    // One provider and one driver give a uniform price. Removing any subset cannot
    // improve its average contribution when the fixed cost is nonnegative.
    pub(super) fn filter(&self, plan: &mut Value) -> Result<()> {
        let per_job = [
            self.time_sat_per_job,
            self.compute_sat_per_job,
            self.support_sat_per_job,
            self.allocated_overhead_sat_per_job,
            self.operator_network_sat_per_job,
        ];
        let n = plan["selected"].as_array().ok_or("selection")?.len() as u64;
        let quote = plan["modeled_quote_total_sat"].as_u64().ok_or("quote")?;
        check(
            self.version == "ailee-local-costs/1"
                && n <= 16
                && quote <= MAX_PRICE
                && per_job.iter().all(|&v| v <= MAX_PRICE)
                && self.fixed_batch_sat <= MAX_PRICE
                && self.min_margin_sat_per_job <= MAX_PRICE,
            "local cost policy bounds",
        )?;
        // Even the intermediate sum is at most (16 * 6 + 1) * MAX_PRICE < i64::MAX.
        let variable = per_job.iter().sum::<u64>();
        let fixed = if n == 0 { 0 } else { self.fixed_batch_sat };
        let cost = n * variable + fixed;
        let margin = n * self.min_margin_sat_per_job;
        let required = cost + margin;
        check(
            required <= MAX_PRICE,
            "required quote exceeds monetary bound",
        )?;
        let floor = (n != 0).then(|| required.div_ceil(n));
        let decision = if n == 0 {
            "no_candidates"
        } else if quote < required {
            plan["selected"] = json!([]);
            plan["modeled_quote_total_sat"] = json!(0);
            "below_floor"
        } else {
            "meets_floor"
        };
        plan["cost_assessment"] = json!({
            "basis": "caller_estimates_assuming_full_collection",
            "costs_verified": false,
            "decision": decision,
            "candidate_count": n,
            "candidate_quote_sat": quote,
            "variable_sat_per_job": variable,
            "active_fixed_sat": fixed,
            "estimated_cost_sat": cost,
            "projected_contribution_sat": quote as i64 - cost as i64,
            "minimum_margin_sat": margin,
            "required_total_sat": required,
            "cost_floor_sat_per_job": floor
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy {
            version: "ailee-local-costs/1".into(),
            time_sat_per_job: 800,
            compute_sat_per_job: 20,
            support_sat_per_job: 50,
            allocated_overhead_sat_per_job: 100,
            operator_network_sat_per_job: 0,
            fixed_batch_sat: 360,
            min_margin_sat_per_job: 100,
        }
    }

    fn plan(n: usize, price: u64) -> Value {
        json!({"selected":vec![json!({"proposed_quote_sat":price}); n],
               "modeled_quote_total_sat":price * n as u64, "earned_sat":0,
               "work_authorized":false, "operational_authority":false, "funding_verified":false})
    }

    #[test]
    fn snapshot_size_changes_the_floor() {
        for (n, floor, contribution, kept) in [
            (0, None, 0, 0),
            (1, Some(1430), -80, 0),
            (2, Some(1250), 200, 2),
            (4, Some(1160), 760, 4),
        ] {
            let mut r = plan(n, 1250);
            policy().filter(&mut r).unwrap();
            let a = &r["cost_assessment"];
            assert_eq!(a["cost_floor_sat_per_job"], json!(floor));
            assert_eq!(a["projected_contribution_sat"], contribution);
            assert_eq!(r["selected"].as_array().unwrap().len(), kept);
            assert_eq!(r["modeled_quote_total_sat"], kept * 1250);
            assert_eq!(r["earned_sat"], 0);
            for field in [
                "work_authorized",
                "operational_authority",
                "funding_verified",
            ] {
                assert_eq!(r[field], false);
            }
        }
    }

    #[test]
    fn operator_fee_and_rounding_affect_positive_margin() {
        let mut p = policy();
        p.operator_network_sat_per_job = 25;
        p.fixed_batch_sat = 361;
        for (price, verdict) in [(1275, "below_floor"), (1276, "meets_floor")] {
            let mut r = plan(2, price);
            p.filter(&mut r).unwrap();
            assert_eq!(r["cost_assessment"]["decision"], verdict);
            assert_eq!(r["cost_assessment"]["cost_floor_sat_per_job"], 1276);
            assert_eq!(r["cost_assessment"]["estimated_cost_sat"], 2351);
        }
    }

    #[test]
    fn break_even_requires_zero_target_margin() {
        let mut p = policy();
        let mut r = plan(1, 1330);
        p.filter(&mut r).unwrap();
        assert_eq!(r["cost_assessment"]["decision"], "below_floor");
        p.min_margin_sat_per_job = 0;
        let mut r = plan(1, 1330);
        p.filter(&mut r).unwrap();
        assert_eq!(r["cost_assessment"]["decision"], "meets_floor");
    }
}
