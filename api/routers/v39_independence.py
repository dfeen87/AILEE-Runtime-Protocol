"""
Phase 39D Structural Independence and Minimum Compromise Cuts (/v39/independence).

Represents overlapping trust dependencies across administrators, signing systems,
key stores, infrastructure, recovery authorities, policy controls, and crypto-math
assumptions as an explicit bipartite hypergraph with directed R_math reductions,
WITHOUT assuming shared dependencies form disjoint equivalence classes.

Implements two independently formulated exact cut oracles (forward ID search and
dual minimal hitting-set B&B), re-derives Theorem T3 honest quorum intersection
under graph-amplified structural compromise, and explicitly models unknown
dependencies (UNKNOWN_OR_NOT_ESTABLISHED) and research caveats from:
  - Cryptographic Resilience Validation (CSTRAT / Appendix B-D)
  - Two-Strand Ledger-Wallet Pairing (Zenodo V4.2)
"""

from __future__ import annotations

import itertools
from collections import deque
from enum import Enum
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field

router = APIRouter(prefix="/v39/independence", tags=["v39-independence"])


class TrustStratumEnum(str, Enum):
    ADMINISTRATOR = "ADMINISTRATOR"
    SIGNING_SYSTEM = "SIGNING_SYSTEM"
    KEY_STORE = "KEY_STORE"
    INFRASTRUCTURE = "INFRASTRUCTURE"
    RECOVERY_AUTHORITY = "RECOVERY_AUTHORITY"
    POLICY_CONTROL = "POLICY_CONTROL"
    CRYPTO_MATH = "CRYPTO_MATH"


class TrustRootModel(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)
    root_id: str = Field(..., min_length=1, max_length=128)
    stratum: TrustStratumEnum
    description: str = ""
    assumed_always_compromised: bool = False


class DependentComponentModel(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)
    component_id: str = Field(..., min_length=1, max_length=128)
    role: str = "VALIDATOR"
    declared_algorithm: str = "ED25519"
    direct_roots: List[str] = Field(..., min_length=1)
    available: bool = True
    has_unknown_dependencies: bool = False
    unknown_dependency_note: str = ""


class MathReductionModel(BaseModel):
    from_math_root: str
    to_math_root: str
    justification: str = ""


class IndependenceAnalyzeRequest(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)
    scenario_name: str = "custom"
    roots: List[TrustRootModel]
    components: List[DependentComponentModel]
    math_reductions: List[MathReductionModel] = Field(default_factory=list)
    normal_targets: List[List[str]]
    recovery_targets: List[List[str]] = Field(default_factory=list)
    quorum_signers: List[str]
    configured_quorum_q: int = Field(..., ge=1)
    adversary_root_budget: int = Field(default=1, ge=0)
    prior_compromised_roots: List[str] = Field(default_factory=list)
    admissible_roots: List[str] = Field(default_factory=list)
    max_exact_k: int = Field(default=10, ge=1, le=20)


class PythonHypergraph:
    def __init__(
        self,
        roots: List[TrustRootModel],
        components: List[DependentComponentModel],
        reductions: List[MathReductionModel],
    ) -> None:
        self.roots: Dict[str, TrustRootModel] = {}
        for r in roots:
            if r.root_id in self.roots:
                raise ValueError(f"Duplicate root_id: {r.root_id}")
            self.roots[r.root_id] = r
        self.components: Dict[str, DependentComponentModel] = {}
        for c in components:
            if c.component_id in self.components:
                raise ValueError(f"Duplicate component_id: {c.component_id}")
            for rid in c.direct_roots:
                if rid not in self.roots:
                    raise ValueError(f"Component {c.component_id} references unknown root {rid}")
            self.components[c.component_id] = c
        self.reductions: List[Tuple[str, str]] = []
        for red in reductions:
            if red.from_math_root not in self.roots or red.to_math_root not in self.roots:
                raise ValueError("Math reduction references unknown root")
            if (
                self.roots[red.from_math_root].stratum != TrustStratumEnum.CRYPTO_MATH
                or self.roots[red.to_math_root].stratum != TrustStratumEnum.CRYPTO_MATH
            ):
                raise ValueError("Math reductions must connect CRYPTO_MATH stratum roots only")
            self.reductions.append((red.from_math_root, red.to_math_root))

    def closure(self, initiating: Set[str]) -> FrozenSet[str]:
        seen: Set[str] = {r for r in initiating if r in self.roots}
        q = deque(sorted(seen))
        while q:
            cur = q.popleft()
            for src, dst in self.reductions:
                if src == cur and dst not in seen:
                    seen.add(dst)
                    q.append(dst)
        return frozenset(seen)

    def compromised_components(self, initiating: Set[str]) -> FrozenSet[str]:
        cl = self.closure(initiating)
        return frozenset(
            cid for cid, comp in self.components.items() if any(r in cl for r in comp.direct_roots)
        )

    def shared_dependency_is_intransitive(self) -> bool:
        cids = list(self.components.keys())
        roots_map = {cid: set(self.components[cid].direct_roots) for cid in cids}
        for a in cids:
            for b in cids:
                if a == b or not (roots_map[a] & roots_map[b]):
                    continue
                for c in cids:
                    if c in (a, b):
                        continue
                    if (roots_map[b] & roots_map[c]) and not (roots_map[a] & roots_map[c]):
                        return True
        return False


def solve_forward_exact(
    g: PythonHypergraph,
    targets: List[Set[str]],
    prior: Set[str],
    admissible: List[str],
    max_exact_k: int,
    max_witnesses: int = 32,
) -> Dict[str, object]:
    if not targets:
        return {"status": "UNREACHABLE", "min_cut": None, "lower_bound": None, "witnesses": []}

    prior_blast = g.compromised_components(prior)
    for t in targets:
        if t and t.issubset(prior_blast):
            return {"status": "EXACT", "min_cut": 0, "lower_bound": 0, "witnesses": [[]], "already_compromised": True}

    limit_k = min(max_exact_k, len(admissible))
    for k in range(1, limit_k + 1):
        witnesses: List[List[str]] = []
        for comb in itertools.combinations(admissible, k):
            blast = g.compromised_components(prior | set(comb))
            if any(t and t.issubset(blast) for t in targets):
                witnesses.append(list(comb))
                if len(witnesses) >= max_witnesses:
                    break
        if witnesses:
            return {
                "status": "EXACT",
                "min_cut": k,
                "lower_bound": k,
                "witnesses": witnesses,
                "already_compromised": False,
            }

    if limit_k < len(admissible):
        return {"status": "BOUNDED_INTERVAL", "min_cut": len(admissible), "lower_bound": limit_k + 1, "witnesses": []}
    return {"status": "UNREACHABLE", "min_cut": None, "lower_bound": None, "witnesses": []}


def solve_dual_mhs_exact(
    g: PythonHypergraph,
    targets: List[Set[str]],
    prior: Set[str],
    admissible: List[str],
    max_exact_k: int,
    max_witnesses: int = 32,
) -> Dict[str, object]:
    if not targets:
        return {"status": "UNREACHABLE", "min_cut": None, "lower_bound": None, "witnesses": []}

    prior_blast = g.compromised_components(prior)
    hit_map: Dict[str, FrozenSet[str]] = {}
    for cid in g.components:
        if cid in prior_blast:
            continue
        hit_map[cid] = frozenset(r for r in admissible if cid in g.compromised_components({r}))

    best_k: Optional[int] = None
    best_witnesses: List[Tuple[str, ...]] = []
    any_reachable = False

    def search_mhs(clauses: List[FrozenSet[str]], target_k: int, chosen: Set[str], out: List[Tuple[str, ...]]) -> None:
        if len(out) >= max_witnesses:
            return
        smallest = None
        for cl in clauses:
            if not (cl & chosen):
                if smallest is None or len(cl) < len(smallest):
                    smallest = cl
        if smallest is None:
            if len(chosen) == target_k:
                tup = tuple(sorted(chosen))
                if tup not in out:
                    out.append(tup)
            return
        if len(chosen) >= target_k:
            return
        for r in sorted(smallest):
            if r in chosen:
                continue
            chosen.add(r)
            search_mhs(clauses, target_k, chosen, out)
            chosen.remove(r)
            if len(out) >= max_witnesses:
                return

    for t in targets:
        clauses: List[FrozenSet[str]] = []
        impossible = False
        for c in t:
            if c in prior_blast:
                continue
            hs = hit_map.get(c, frozenset())
            if not hs:
                impossible = True
                break
            clauses.append(hs)
        if impossible:
            continue
        any_reachable = True
        if not clauses:
            return {"status": "EXACT", "min_cut": 0, "lower_bound": 0, "witnesses": [[]], "already_compromised": True}

        clauses.sort(key=len)
        reduced: List[FrozenSet[str]] = []
        for cl in clauses:
            if not any(kept.issubset(cl) for kept in reduced):
                reduced.append(cl)

        cap_k = min(max_exact_k, len(admissible)) if best_k is None else min(max_exact_k, len(admissible), best_k)
        for k in range(1, cap_k + 1):
            found: List[Tuple[str, ...]] = []
            search_mhs(reduced, k, set(), found)
            if found:
                if best_k is None or k < best_k:
                    best_k = k
                    best_witnesses = list(found)
                elif k == best_k:
                    for w in found:
                        if len(best_witnesses) >= max_witnesses:
                            break
                        if w not in best_witnesses:
                            best_witnesses.append(w)
                break

    if best_k is not None:
        return {
            "status": "EXACT",
            "min_cut": best_k,
            "lower_bound": best_k,
            "witnesses": [list(w) for w in best_witnesses],
            "already_compromised": False,
        }
    if not any_reachable:
        return {"status": "UNREACHABLE", "min_cut": None, "lower_bound": None, "witnesses": []}
    limit_k = min(max_exact_k, len(admissible))
    if limit_k < len(admissible):
        return {"status": "BOUNDED_INTERVAL", "min_cut": len(admissible), "lower_bound": limit_k + 1, "witnesses": []}
    return {"status": "UNREACHABLE", "min_cut": None, "lower_bound": None, "witnesses": []}


def evaluate_request(req: IndependenceAnalyzeRequest) -> Dict[str, object]:
    g = PythonHypergraph(req.roots, req.components, req.math_reductions)
    prior = set(req.prior_compromised_roots) | {
        r.root_id for r in req.roots if r.assumed_always_compromised
    }
    admissible = sorted(
        (set(req.admissible_roots) & set(g.roots.keys())) - prior
        if req.admissible_roots
        else set(g.roots.keys()) - prior
    )
    norm_targets = [set(t) for t in req.normal_targets if t]
    rec_targets = [set(t) for t in req.recovery_targets if t]

    fwd_n = solve_forward_exact(g, norm_targets, prior, admissible, req.max_exact_k)
    dual_n = solve_dual_mhs_exact(g, norm_targets, prior, admissible, req.max_exact_k)
    norm_agree = (fwd_n["status"] == dual_n["status"] and fwd_n["min_cut"] == dual_n["min_cut"])

    if rec_targets:
        fwd_r = solve_forward_exact(g, rec_targets, prior, admissible, req.max_exact_k)
        dual_r = solve_dual_mhs_exact(g, rec_targets, prior, admissible, req.max_exact_k)
        rec_agree = (fwd_r["status"] == dual_r["status"] and fwd_r["min_cut"] == dual_r["min_cut"])
    else:
        fwd_r = {"status": "UNREACHABLE", "min_cut": None, "witnesses": []}
        rec_agree = True

    oracles_agree = norm_agree and rec_agree

    signer_set = set(req.quorum_signers)
    unavail_set = {s for s in req.quorum_signers if not g.components[s].available}
    all_cands = sorted(set(g.roots.keys()) - prior)

    def score_blast(blast: FrozenSet[str]) -> Tuple[int, int, int, Set[str]]:
        hit = blast & signer_set
        c_hit = len(hit)
        f_rem = len(unavail_set - hit)
        return (3 * c_hit + 2 * f_rem, c_hit, f_rem, set(hit))

    best_score, max_c, best_f_rem, best_hit = score_blast(g.compromised_components(prior))
    best_roots = set(prior)
    if req.adversary_root_budget > 0 and all_cands:
        k = min(req.adversary_root_budget, len(all_cands))
        for idx_comb, comb in enumerate(itertools.combinations(all_cands, k)):
            if idx_comb >= 16384:
                break
            u = prior | set(comb)
            sc, c_hit, f_rem, hit = score_blast(g.compromised_components(u))
            if sc > best_score or (sc == best_score and c_hit > max_c):
                best_score, max_c, best_f_rem, best_hit = sc, c_hit, f_rem, hit
                best_roots = u

    n = len(req.quorum_signers)
    q = req.configured_quorum_q
    c_nom = req.adversary_root_budget + (1 if prior else 0)
    f_raw = len(unavail_set)
    nom_3c2f = (3 * c_nom + 2 * f_raw) < n
    struct_3c2f = (3 * max_c + 2 * best_f_rem) < n
    exclusion_ok = max_c < q
    liveness_ok = (q + max_c + best_f_rem) <= n
    intersection_ok = (n + max_c) < (2 * q)

    unknown_count = sum(1 for c in req.components if c.has_unknown_dependencies)
    aug_cut = fwd_n["min_cut"]
    if unknown_count > 0:
        aug_roots = list(req.roots) + [TrustRootModel(root_id="d_unknown_shared", stratum=TrustStratumEnum.INFRASTRUCTURE)]
        aug_comps = [
            c.model_copy(update={"direct_roots": list(c.direct_roots) + ["d_unknown_shared"]})
            if c.has_unknown_dependencies
            else c
            for c in req.components
        ]
        aug_g = PythonHypergraph(aug_roots, aug_comps, req.math_reductions)
        aug_adm = sorted(set(admissible) | {"d_unknown_shared"})
        aug_norm = solve_dual_mhs_exact(aug_g, norm_targets, prior, aug_adm, req.max_exact_k)
        aug_cut = aug_norm["min_cut"]
        if rec_targets:
            aug_rec = solve_dual_mhs_exact(aug_g, rec_targets, prior, aug_adm, req.max_exact_k)
            if aug_rec["min_cut"] is not None:
                aug_cut = min(aug_cut, aug_rec["min_cut"]) if aug_cut is not None else aug_rec["min_cut"]

    eff_cut = fwd_n["min_cut"]
    if fwd_r["min_cut"] is not None and eff_cut is not None:
        eff_cut = min(eff_cut, fwd_r["min_cut"])

    distinct_algs = len({g.components[s].declared_algorithm for s in req.quorum_signers})
    algs_illusion = distinct_algs >= q and (fwd_n["min_cut"] or 0) < q

    classification = (
        "UNKNOWN_OR_NOT_ESTABLISHED"
        if unknown_count > 0
        else ("BOUNDED_INTERVAL" if not oracles_agree or fwd_n["status"] == "BOUNDED_INTERVAL" else fwd_n["status"])
    )
    verified = (
        classification == "EXACT"
        and eff_cut is not None
        and eff_cut >= q
        and struct_3c2f
        and intersection_ok
        and liveness_ok
        and exclusion_ok
    )

    return {
        "scenario_name": req.scenario_name,
        "classification": classification,
        "oracles_agree": oracles_agree,
        "nominal_signers": n,
        "distinct_algorithms": distinct_algs,
        "normal_min_cut": fwd_n["min_cut"],
        "recovery_min_cut": fwd_r["min_cut"],
        "effective_min_cut": eff_cut,
        "unknown_augmented_lower_cut": aug_cut,
        "unknown_component_count": unknown_count,
        "shared_dependency_intransitive": g.shared_dependency_is_intransitive(),
        "independent_domains_verified": verified,
        "min_witnesses": fwd_r["witnesses"]
        if (fwd_r["min_cut"] is not None and fwd_n["min_cut"] is not None and fwd_r["min_cut"] < fwd_n["min_cut"])
        else fwd_n["witnesses"],
        "quorum_audit": {
            "n": n,
            "q": q,
            "f_honest_unavail": best_f_rem,
            "nominal_compromised_c": c_nom,
            "structural_compromised_c": max_c,
            "nominal_satisfies_3c2f_lt_n": nom_3c2f,
            "structural_satisfies_3c2f_lt_n": struct_3c2f,
            "structural_exclusion_ok": exclusion_ok,
            "structural_liveness_ok": liveness_ok,
            "structural_honest_intersection_ok": intersection_ok,
            "recommended_q_star": (n - max_c - best_f_rem) if struct_3c2f else 0,
            "algorithm_diversity_illusion": algs_illusion,
            "worst_case_roots": sorted(best_roots),
            "worst_case_compromised_signers": sorted(best_hit),
        },
    }


@router.get("/theorems")
async def get_research_theorems():
    """Map CSTRAT and Two-Strand Ledger-Wallet Pairing conditions to AILEE runtime assumptions."""
    return {
        "sources": [
            "Cryptographic Resilience Validation (CSTRAT, Appendix B-D, DOI 10.5281/zenodo.25134613)",
            "Two-Strand Ledger-Wallet Pairing V4.2 (Phase 17C)",
        ],
        "derived_conditions": [
            {
                "id": "AILEE-IND-T1",
                "derived_from": "Two-Strand T1 (Conjunctive Type-2 Soundness vs Classical Bypass)",
                "ailee_condition": "Context-bound governance gate is effective only if advisory/classical fallback gates are disabled for qualified state transitions.",
                "unsupported_counterexample": "Leaving /v37 legacy approval or unmodified classical fallback open gives min_cut = 1 regardless of PQ/multisig strength.",
            },
            {
                "id": "AILEE-IND-T2",
                "derived_from": "Two-Strand T2 & CSTRAT THM-001 (Transitive Root Disjointness)",
                "ailee_condition": "Minimum compromise cut kappa_T(F; A) equals dual minimal hitting-set size over cl_D(F union X) without clustering into equivalence classes.",
                "unsupported_counterexample": "5 distinct algorithms on 1 shared host or cloud controller yields nominal=5, structural kappa=1.",
            },
            {
                "id": "AILEE-IND-T3",
                "derived_from": "Two-Strand T3 (3c + 2f < n, q* = n - c - f)",
                "ailee_condition": "Honest quorum intersection and withholding liveness hold simultaneously iff 3*c_struct + 2*f_unavail < n using hypergraph-induced c_struct.",
                "unsupported_counterexample": "n=5, c=1, f=1 satisfies nominal availability or intersection alone, never both.",
            },
            {
                "id": "AILEE-IND-T7",
                "derived_from": "Two-Strand T7 (K_eff = min(K_norm, K_rec))",
                "ailee_condition": "Effective authorization cut across normal and break-glass recovery paths equals the minimum across all paths.",
                "unsupported_counterexample": "Independent normal quorum (K_norm=3) + shared solo recovery admin (K_rec=1) -> K_eff=1.",
            },
            {
                "id": "AILEE-IND-C10",
                "derived_from": "CSTRAT Eq. (C.10a) (Open-World Unknown Dependency Completion)",
                "ailee_condition": "Any component with unverified dependencies prevents reporting structural independence -> UNKNOWN_OR_NOT_ESTABLISHED.",
                "unsupported_counterexample": "3/5 components with unverified cloud firmware yields exact modeled cut 3 yet augmented lower cut kappa_under = 1.",
            },
        ],
    }


@router.post("/analyze")
async def analyze_hypergraph(req: IndependenceAnalyzeRequest):
    try:
        return evaluate_request(req)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
