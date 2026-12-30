//! Closed per-driver deterministic report builders for the five AILEE Verify drivers.
//! Every prose sentence is selected from static templates; peer or untrusted text is never
//! interpreted as claims, verdicts, or active markup.

use super::*;
use serde_json::json;

pub fn template_catalog() -> Value {
    json!({
        "version": TEMPLATE_ID,
        "drivers": ["web", "history", "custody", "reuse", "collective"],
        "sections": [
            "what_was_checked",
            "verified_finding",
            "what_this_means",
            "what_this_cannot_establish",
            "how_to_replay"
        ],
        "statuses": ["pass", "failure", "indeterminate"],
        "redaction_profiles": ["shareable-redacted", "full-local"],
        "policies": ["standard", "prefix-only", "require-equal-bodies"]
    })
}

fn gen_meta() -> Result<Generator> {
    Ok(Generator {
        tool: "ailee-verify".into(),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        template_id: TEMPLATE_ID.into(),
        template_sha256: template_sha256()?,
        locale: LOCALE_TAG.into(),
    })
}

fn req_str<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::new(ERR_SCHEMA, format!("missing string field {key}")))
}

fn req_bool(v: &Value, key: &str) -> Result<bool> {
    v.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| VerifyError::new(ERR_SCHEMA, format!("missing boolean field {key}")))
}

fn req_u64(v: &Value, key: &str) -> Result<u64> {
    v.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| VerifyError::new(ERR_SCHEMA, format!("missing integer field {key}")))
}

fn req_hex(v: &Value, key: &str, len: usize) -> Result<String> {
    let s = req_str(v, key)?;
    need(
        is_lower_hex(s, len),
        ERR_SCHEMA,
        format!("field {key} must be {len} lowercase hex characters"),
    )?;
    Ok(s.to_owned())
}

fn push_opt_commitment(out: &mut Vec<CommitmentItem>, label: &str, val: Option<&str>, kind: &str) {
    if let Some(v) = val {
        out.push(CommitmentItem {
            label: label.into(),
            value: v.into(),
            kind: kind.into(),
        });
    }
}

fn base_omitted(ctx: &RenderContext) -> Vec<String> {
    let mut omitted = vec![
        "raw_evidence_bytes".into(),
        "local_paths".into(),
        "session_tokens".into(),
        "tip_destination".into(),
    ];
    if !ctx.show_url_paths() && matches!(ctx.driver, Driver::Web | Driver::Reuse) {
        omitted.push("url_paths_and_query_strings".into());
    }
    if !ctx.show_io_values() && ctx.driver == Driver::History {
        omitted.push("history_io_values".into());
        omitted.push("history_nonces".into());
    }
    if ctx.driver == Driver::Reuse && ctx.redaction == RedactionProfile::ShareableRedacted {
        omitted.push("byte_histogram".into());
        omitted.push("remote_ip".into());
        omitted.push("tls_leaf_certificate_sha256".into());
    }
    if ctx.driver == Driver::Custody {
        omitted.push("custody_endpoints_and_routes".into());
        omitted.push("tls_and_bearer_credentials".into());
        omitted.push("raw_state_snapshots".into());
    }
    omitted
}

fn make_redaction(ctx: &RenderContext) -> Redaction {
    Redaction {
        profile: ctx.redaction.as_str().into(),
        include_url_paths: ctx.show_url_paths(),
        include_io_values: ctx.show_io_values(),
        omitted_fields: base_omitted(ctx),
        contains_unverified_external_notes: false,
    }
}

fn make_provenance(
    ctx: &RenderContext,
    source_profile: &str,
    native_predicate_value: Option<bool>,
    native_error_code: Option<String>,
    lifecycle_stage: Option<String>,
    commitment: Option<String>,
) -> Provenance {
    Provenance {
        driver: ctx.driver.as_str().into(),
        source_profile: source_profile.into(),
        execution_mode: ctx.mode.as_str().into(),
        replayed_this_action: ctx.mode == ExecutionMode::LocallyReplayed && commitment.is_some(),
        native_exit_code: ctx.native_exit_code,
        native_predicate: ctx.driver.predicate().into(),
        native_predicate_value,
        native_error_code,
        lifecycle_stage,
        native_report_commitment: commitment,
        receipt_envelope_version: ctx.receipt_format.clone(),
        request_pin: ctx.request_pin.clone(),
        manifest_sha256: ctx.manifest_sha256.clone(),
        evaluation_policy: ctx.policy.as_str().into(),
        reduced_policy: ctx.policy.is_reduced(),
    }
}

pub fn from_native(native: &Value, ctx: &RenderContext) -> Result<EvidenceReport> {
    need(
        native.is_object(),
        ERR_SCHEMA,
        "native report must be a JSON object",
    )?;
    // Fail closed if caller invokes a wrong report shape for the selected driver.
    match ctx.driver {
        Driver::Web => build_web(native, ctx),
        Driver::History => build_history(native, ctx),
        Driver::Custody => build_custody(native, ctx),
        Driver::Reuse => build_reuse(native, ctx),
        Driver::Collective => build_collective(native, ctx),
    }
}

fn build_web(n: &Value, ctx: &RenderContext) -> Result<EvidenceReport> {
    let version = req_str(n, "version")?;
    need(
        version == "ailee-web-graph/1",
        ERR_SCHEMA,
        "expected ailee-web-graph/1 native report for web driver",
    )?;
    let graph_sha = req_hex(n, "graph_sha256", 64)?;
    let graph_commit_ok = req_bool(n, "graph_commitment_matched")?;
    let graph_verified = req_bool(n, "graph_verified")?;
    let assessment = req_str(n, "assessment")?;
    need(
        matches!(
            assessment,
            "verified_comparison_graph" | "incomplete_graph_diagnostic"
        ),
        ERR_SCHEMA,
        "unexpected web graph assessment",
    )?;
    let nodes = n
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or_else(|| VerifyError::new(ERR_SCHEMA, "missing nodes array"))?;
    let links = n
        .get("links")
        .and_then(Value::as_array)
        .ok_or_else(|| VerifyError::new(ERR_SCHEMA, "missing links array"))?;
    need(
        (2..=16).contains(&nodes.len()) && (1..=32).contains(&links.len()),
        ERR_SCHEMA,
        "web graph node/link count out of bounds",
    )?;

    need(
        graph_verified == (assessment == "verified_comparison_graph")
            && req_u64(n, "verified_node_count")?
                == nodes
                    .iter()
                    .filter(|v| v["package_verified"] == true)
                    .count() as u64
            && req_u64(n, "verified_link_count")?
                == links.iter().filter(|v| v["link_verified"] == true).count() as u64,
        ERR_SCHEMA,
        "inconsistent graph assessment or counts",
    )?;
    let commitment = native_report_commitment(n)?;
    let mut checks = vec![ClaimCheck {
        id: "graph_commitment".into(),
        label: "Graph commitment matched".into(),
        status: if graph_commit_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Failure
        },
        detail: if graph_commit_ok {
            "Supplied graph matched expected_graph_sha256.".into()
        } else {
            "Supplied graph did not match expected_graph_sha256.".into()
        },
    }];

    let mut refs = Vec::new();
    let mut commitments = vec![
        CommitmentItem {
            label: "Native report commitment".into(),
            value: commitment.clone(),
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Graph commitment (expected_graph_sha256)".into(),
            value: graph_sha.clone(),
            kind: "sha256".into(),
        },
    ];
    push_opt_commitment(
        &mut commitments,
        "Manifest SHA-256",
        ctx.manifest_sha256.as_deref(),
        "sha256",
    );
    push_opt_commitment(
        &mut commitments,
        "Request or order pin",
        ctx.request_pin.as_deref(),
        "sha256",
    );

    let mut pkg_args = Vec::new();
    let mut required_files = vec!["graph".to_owned(), "policies".to_owned()];
    let mut rejected_nodes = 0usize;
    let mut node_sizes: BTreeMap<String, u64> = BTreeMap::new();
    let mut any_anchor_verified = false;

    for node in nodes {
        let id = req_str(node, "id")?;
        need(is_safe_ascii_id(id, 32), ERR_SCHEMA, "invalid node id")?;
        let expected_pkg = req_hex(node, "expected_package_sha256", 64)?;
        let ok = req_bool(node, "package_verified")?;
        pkg_args.push(format!("--package {id}=./{id}"));
        required_files.push(id.to_owned());
        commitments.push(CommitmentItem {
            label: format!("Expected package SHA-256 ({id})"),
            value: expected_pkg,
            kind: "sha256".into(),
        });
        if ok {
            need(
                req_bool(node, "receipt_replay_verified")?
                    && node["package_sha256"] == node["expected_package_sha256"]
                    && !node_sizes.contains_key(id)
                    && node["operational_authority"] == false,
                ERR_SCHEMA,
                "inconsistent verified node",
            )?;
            let body_bytes = req_u64(node, "body_bytes")?;
            let body_sha = req_hex(node, "body_sha256", 64)?;
            let receipt_sha = req_hex(node, "receipt_sha256", 64)?;
            let raw_url = req_str(node, "url")?;
            let (display_url, _) = redact_url(raw_url, ctx.show_url_paths());
            let ind_body = req_bool(node, "independent_content_digest_matched")?;
            node_sizes.insert(id.to_owned(), body_bytes);
            if node.get("digest_binding_verified") == Some(&Value::Bool(true)) {
                any_anchor_verified = true;
            }
            commitments.push(CommitmentItem {
                label: format!("Body SHA-256 ({id})"),
                value: body_sha,
                kind: "sha256".into(),
            });
            commitments.push(CommitmentItem {
                label: format!("Computation receipt SHA-256 ({id})"),
                value: receipt_sha,
                kind: "sha256".into(),
            });
            refs.push(ReferenceItem {
                label: if ctx.show_url_paths() {
                    format!("Recorded URL ({id}, literal text)")
                } else {
                    format!("Recorded hostname ({id}, path/query omitted)")
                },
                value: display_url,
                literal_text: true,
            });
            refs.push(ReferenceItem {
                label: format!("Recorded body size ({id})"),
                value: format!("{} bytes", fmt_u64(body_bytes)),
                literal_text: true,
            });
            checks.push(ClaimCheck {
                id: format!("node.{id}"),
                label: format!("Package {id} & byte-profile receipt"),
                status: if ind_body {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Indeterminate
                },
                detail: if ind_body {
                    format!("Verified {} bytes; receipt replayed.", fmt_u64(body_bytes))
                } else {
                    "Package replayed without an independent content digest pin.".into()
                },
            });
        } else {
            rejected_nodes += 1;
            let code = node
                .get("error_code")
                .and_then(Value::as_str)
                .unwrap_or("ERR_WEB_PACKAGE");
            need(
                is_valid_error_code(code),
                ERR_SCHEMA,
                "invalid node error_code",
            )?;
            checks.push(ClaimCheck {
                id: format!("node.{id}"),
                label: format!("Package {id}"),
                status: CheckStatus::Failure,
                detail: format!("Rejected by verifier with native code {code}."),
            });
        }
    }

    let mut equal_rule_failed = false;
    let mut link_summaries = Vec::new();
    let mut any_link_unverified = false;
    for link in links {
        let left = req_str(link, "left_id")?;
        let right = req_str(link, "right_id")?;
        need(
            is_safe_ascii_id(left, 32) && is_safe_ascii_id(right, 32),
            ERR_SCHEMA,
            "invalid link endpoint id",
        )?;
        let link_sha = req_hex(link, "link_sha256", 64)?;
        let link_ok = req_bool(link, "link_verified")?;
        commitments.push(CommitmentItem {
            label: format!("Comparison link SHA-256 ({left} <-> {right})"),
            value: link_sha,
            kind: "sha256".into(),
        });
        if link_ok {
            need(
                left != right && node_sizes.contains_key(left) && node_sizes.contains_key(right),
                ERR_SCHEMA,
                "missing verified endpoint",
            )?;
            let same_body = req_bool(link, "same_body")?;
            let a = nodes.iter().find(|v| v["id"] == left).unwrap();
            let b = nodes.iter().find(|v| v["id"] == right).unwrap();
            need(
                same_body == (a["body_sha256"] == b["body_sha256"])
                    && link["left_package_sha256"] == a["package_sha256"]
                    && link["right_package_sha256"] == b["package_sha256"],
                ERR_SCHEMA,
                "contradictory comparison",
            )?;
            let same_url = req_bool(link, "same_url")?;
            let same_obs = req_bool(link, "same_observation")?;
            let same_receipt = req_bool(link, "same_receipt")?;
            if ctx.policy == EvaluationPolicy::RequireEqualBodies && !same_body {
                equal_rule_failed = true;
            }
            let body_word = if same_body {
                "match byte for byte"
            } else {
                "differ"
            };
            let url_word = if same_url { "match" } else { "differ" };
            let obs_word = if same_obs { "match" } else { "differ" };
            let rec_word = if same_receipt { "match" } else { "differ" };
            link_summaries.push((same_body, same_url, left.to_owned(), right.to_owned()));
            checks.push(ClaimCheck {
                id: format!("link.{left}_{right}"),
                label: if ctx.policy == EvaluationPolicy::RequireEqualBodies {
                    format!("Required byte equality ({left} vs {right})")
                } else {
                    format!("Comparison link ({left} vs {right})")
                },
                status: if ctx.policy == EvaluationPolicy::RequireEqualBodies && !same_body {
                    CheckStatus::Failure
                } else {
                    CheckStatus::Pass
                },
                detail: format!(
                    "Archived bodies {body_word}; recorded URLs {url_word}; observation metadata {obs_word}; receipts {rec_word}."
                ),
            });
        } else {
            any_link_unverified = true;
            checks.push(ClaimCheck {
                id: format!("link.{left}_{right}"),
                label: format!("Comparison link ({left} vs {right})"),
                status: CheckStatus::NotChecked,
                detail: "Endpoint verification incomplete; body comparison was not evaluated."
                    .into(),
            });
        }
    }

    need(
        graph_verified == (rejected_nodes == 0 && !any_link_unverified && graph_commit_ok),
        ERR_SCHEMA,
        "graph verdict contradicts endpoints",
    )?;
    checks.push(ClaimCheck {
        id: "live_freshness".into(),
        label: "Live website freshness".into(),
        status: CheckStatus::NotChecked,
        detail: "No network request was made.".into(),
    });
    checks.push(ClaimCheck {
        id: "bitcoin_anchor".into(),
        label: "Separate digest binding only".into(),
        status: if any_anchor_verified {
            CheckStatus::Pass
        } else {
            CheckStatus::NotChecked
        },
        detail: if any_anchor_verified {
            "At least one node has a verified digest binding. This does not verify graph anchoring, chain consensus or finality.".into()
        } else {
            "No Bitcoin anchor proof was verified for this graph.".into()
        },
    });

    let (status, headline_id, headline, meaning, finding_summary) = if !graph_commit_ok {
        (
                Status::Failure,
                "web.failure.graph_pin",
                "Graph commitment did not match caller pin.".into(),
                "The supplied graph file disagrees with the caller-selected graph pin, so no comparison claims are accepted.".into(),
                "Graph commitment check failed.".into(),
            )
    } else if !graph_verified || any_link_unverified || rejected_nodes > 0 {
        (
                Status::Indeterminate,
                "web.indeterminate.incomplete_graph",
                format!(
                    "Only {} of {} packages verified. The full comparison is incomplete.",
                    nodes.len().saturating_sub(rejected_nodes),
                    nodes.len()
                ),
                "You can compare only the verified pairs. A missing result for a pair tells you nothing about whether its pages match.".into(),
                format!(
                    "Graph stayed incomplete ({rejected_nodes} rejected package(s)). Only verified links can support a comparison. Exit code 3 indicates an incomplete diagnostic."
                ),
            )
    } else if equal_rule_failed {
        (
                Status::Failure,
                "web.failure.require_equal_bodies",
                "The comparison succeeded. The saved pages differ, so the exact-match requirement was not met.".into(),
                "Do not substitute one copy for the other where every byte must match. The comparison cannot tell you which version is correct.".into(),
                "The native result covers the comparison. The separate equality check found different response bytes.".into(),
            )
    } else {
        let (same_body, same_url, _, _) =
            link_summaries
                .first()
                .cloned()
                .unwrap_or((false, false, String::new(), String::new()));
        let body_phrase = if same_body {
            "The two archived pages contain exactly the same bytes"
        } else {
            "The two archived pages contain different bytes"
        };
        let url_phrase = if same_url {
            "recorded URLs match"
        } else {
            "recorded URLs differ"
        };
        let single_link = links.len() == 1;
        let headline = if single_link {
            format!("{body_phrase}. The {url_phrase}.")
        } else {
            format!(
                "All {} packages and {} comparison links verified.",
                nodes.len(),
                links.len()
            )
        };
        let meaning = if single_link && same_body {
            "You can use either saved copy when you need those exact response bytes. The live pages may have changed.".into()
        } else if single_link {
            "The comparison establishes that the copies differ. It cannot tell you which copy is correct or newer.".into()
        } else {
            "You can use the individual comparisons to see which saved copies match. A completed comparison can also find differences.".into()
        };
        (
            Status::Pass,
            if single_link && same_body {
                "web.pass.bodies_match"
            } else if single_link {
                "web.pass.bodies_differ"
            } else {
                "web.pass.graph_verified"
            },
            headline,
            meaning,
            format!(
                "Verified {} of {} packages and {} of {} links under policy {}.",
                nodes.len(),
                nodes.len(),
                links.len(),
                links.len(),
                ctx.policy.as_str()
            ),
        )
    };

    let mut flags = base_epistemic_flags();
    flags.insert("original_remote_execution_verified".into(), false);
    flags.insert("physical_execution_verified".into(), false);

    let limits = vec![
        LimitItem {
            id: "limit.web.live_freshness".into(),
            topic: "Live freshness".into(),
            text: "Does not check whether any listed host serves these bytes today or remains reachable.".into(),
        },
        LimitItem {
            id: "limit.web.publisher_truth".into(),
            topic: "Publisher identity & factual truth".into(),
            text: "Identical archived copies can both be wrong or originate from the same source; publisher identity and content accuracy are unverified.".into(),
        },
        LimitItem {
            id: "limit.web.historical_capture".into(),
            topic: "Historical capture & time".into(),
            text: "Offline snapshots do not authenticate the original HTTPS/TLS session or when the capture occurred.".into(),
        },
        LimitItem {
            id: "limit.web.independence".into(),
            topic: "Provenance, execution & independent administration".into(),
            text: "Does not establish who created the snapshots, whether pins came from independent sources, or any remote/physical execution.".into(),
        },
        LimitItem {
            id: "limit.web.bitcoin".into(),
            topic: "Bitcoin anchoring & finality".into(),
            text: "No Bitcoin anchor, best-chain selection, or finality is established by this comparison graph.".into(),
        },
    ];

    required_files.push("expected_graph_sha256 (retained separately)".into());
    let mut scope_items = vec![
        LabelValue {
            label: "Driver".into(),
            value: "Web comparison (web)".into(),
        },
        LabelValue {
            label: "Package count".into(),
            value: format!(
                "Packages {} · Links {}",
                fmt_u64(nodes.len() as u64),
                fmt_u64(links.len() as u64)
            ),
        },
        LabelValue {
            label: "Evaluation policy".into(),
            value: ctx.policy.as_str().into(),
        },
        LabelValue {
            label: "Network access".into(),
            value: "None (offline verification)".into(),
        },
    ];
    if let Some(sz) = ctx.declared_input_bytes {
        scope_items.push(LabelValue {
            label: "Declared input size".into(),
            value: format!("{} bytes", fmt_u64(sz)),
        });
    }
    if node_sizes.len() == 2
        && node_sizes.contains_key("origin")
        && node_sizes.contains_key("mirror")
    {
        scope_items.push(LabelValue {
            label: "Archived body sizes".into(),
            value: format!(
                "origin {} B; mirror {} B",
                fmt_u64(node_sizes["origin"]),
                fmt_u64(node_sizes["mirror"])
            ),
        });
    }

    let policy_notice = ctx.policy.is_reduced().then(|| {
        "REDUCED POLICY: prefix-only selected; review the individual checks.".into()
    });

    Ok(EvidenceReport {
        version: REPORT_VERSION.into(),
        derived_only: true,
        authoritative: false,
        generator: gen_meta()?,
        redaction: make_redaction(ctx),
        provenance: make_provenance(
            ctx,
            version,
            Some(graph_verified),
            None,
            None,
            Some(commitment),
        ),
        verdict: Verdict {
            outcome: String::new(), evidence_basis: String::new(), boundary: String::new(),
            status,
            headline_id: headline_id.into(),
            headline,
            policy_notice,
            result_issued: status == Status::Pass,
            retry_permitted: false,
        },
        sections: Sections {
            what_was_checked: ScopeSection {
                summary_id: "web.scope.graph".into(),
                summary: "The verifier checked the saved packages against the supplied fingerprints and compared the bytes of verified copies.".into(),
                items: scope_items,
            },
            verified_finding: FindingSection {
                status,
                summary: finding_summary,
                checks,
            },
            what_this_means: MeaningSection {
                summary_id: headline_id.into(),
                summary: meaning,
            },
            what_this_cannot_establish: LimitsSection {
                epistemic_flags: flags,
                limits,
            },
            how_to_replay: ReplaySection {
                commitments,
                reference_values: refs,
                replay_command: format!(
                    "ailee-verify verify-web-graph --graph ./graph --pins ./policies {} --expected-graph-sha256 {}{}",
                    pkg_args.join(" "),
                    graph_sha, if graph_verified { "" } else { " --diagnose" }
                ),
                required_offline_artifacts: required_files,
                replay_note: "Replace placeholder paths with your retained local files. Obtain expected_graph_sha256 separately from the graph itself.".into(),
            },
        },
        report_sha256: String::new(),
    })
}

fn build_history(n: &Value, ctx: &RenderContext) -> Result<EvidenceReport> {
    let format = req_str(n, "interchange_format")?;
    need(
        format == "ailee-history-interchange/1",
        ERR_SCHEMA,
        "expected ailee-history-interchange/1 native report for history driver",
    )?;
    let history_id = req_hex(n, "history_id", 32)?;
    let pkg_sha = req_hex(n, "package_sha256", 64)?;
    let trust_sha = req_hex(n, "trust_sha256", 64)?;
    let policy_digest = req_hex(n, "policy_digest", 64)?;
    let manifest_digest = req_hex(n, "manifest_digest", 64)?;
    let head = req_hex(n, "head", 64)?;
    let checkpoint_digest = req_hex(n, "checkpoint_digest", 64)?;
    let profile = req_str(n, "profile")?;
    let network = req_str(n, "network")?;
    let epoch = req_u64(n, "epoch")?;
    let count = req_u64(n, "count")?;
    let prefix_linked = req_bool(n, "prefix_linked")?;
    let replay_verified = req_bool(n, "replay_verified")?;
    let witness_ev = req_str(n, "witness_evidence")?;
    let bitcoin_ev = req_str(n, "bitcoin_evidence")?;
    let retained_rel = req_str(n, "retained_relation")?;
    let time_ev = req_str(n, "time_evidence")?;
    let omitted_suffix = req_str(n, "omitted_suffix")?;
    let assertions = n
        .get("assertions")
        .and_then(Value::as_array)
        .ok_or_else(|| VerifyError::new(ERR_SCHEMA, "missing assertions array"))?;

    let commitment = native_report_commitment(n)?;
    let witness_key_opt = n
        .get("witness_key")
        .and_then(Value::as_str)
        .filter(|s| is_lower_hex(s, 64));

    need(
        matches!(
            witness_ev,
            "pinned_signature_matched" | "unpinned_evidence_not_trusted" | "missing"
        ) && matches!(
            bitcoin_ev,
            "conditional_on_pinned_tip" | "missing" | "unpinned_tip_not_verified"
        ) && matches!(retained_rel, "equal" | "extension" | "unpinned")
            && (witness_ev == "pinned_signature_matched") == witness_key_opt.is_some()
            && (!replay_verified
                || (count == assertions.len() as u64
                    && assertions.iter().all(|a| {
                        a["reported_output_hex"].is_string()
                            && a["reported_output_hex"] == a["replayed_output_hex"]
                    }))),
        ERR_SCHEMA,
        "inconsistent history or unsupported evidence status",
    )?;
    let witness_status = match witness_ev {
        "pinned_signature_matched" => CheckStatus::Pass,
        "unpinned_evidence_not_trusted" => CheckStatus::Indeterminate,
        "missing" => CheckStatus::NotChecked,
        _ => CheckStatus::Indeterminate,
    };
    let bitcoin_status = match bitcoin_ev {
        "missing" => CheckStatus::NotChecked,
        "unpinned_tip_not_verified" => CheckStatus::Indeterminate,
        "conditional_on_pinned_tip" => CheckStatus::Pass,
        _ => CheckStatus::Indeterminate,
    };
    let retained_status = match retained_rel {
        "unpinned" => CheckStatus::NotChecked,
        "equal" | "extension" => CheckStatus::Pass,
        _ => CheckStatus::Indeterminate,
    };

    let checks = vec![
        ClaimCheck {
            id: "prefix_linked".into(),
            label: "Signed hash chain linkage".into(),
            status: if prefix_linked {
                CheckStatus::Pass
            } else {
                CheckStatus::Failure
            },
            detail: if prefix_linked {
                format!("{} event(s) linked sequentially under pinned policy.", fmt_u64(count))
            } else {
                "Event hash chain failed linkage.".into()
            },
        },
        ClaimCheck {
            id: "deterministic_replay".into(),
            label: "Deterministic event replay".into(),
            status: if replay_verified {
                CheckStatus::Pass
            } else {
                CheckStatus::Failure
            },
            detail: if replay_verified {
                format!("{} of {} assertion output(s) matched local replay.", fmt_u64(assertions.len() as u64), fmt_u64(count))
            } else {
                "Local deterministic replay did not match reported outputs.".into()
            },
        },
        ClaimCheck {
            id: "witness_signature".into(),
            label: "Witness checkpoint signature".into(),
            status: witness_status,
            detail: match witness_ev {
                "pinned_signature_matched" => "Embedded witness signature matched caller-supplied witness key.".into(),
                "unpinned_evidence_not_trusted" => "Embedded witness is present but ignored because no independent --witness-key was supplied.".into(),
                "missing" => "No witness attachment was present.".into(),
                _ => "Witness status requires independent review.".into(),
            },
        },
        ClaimCheck {
            id: "retained_head_relation".into(),
            label: "Continuity with retained prior checkpoint".into(),
            status: retained_status,
            detail: format!("Native retained_relation: {}.", sanitize_literal(retained_rel, 48)),
        },
        ClaimCheck {
            id: "bitcoin_anchor".into(),
            label: "Bitcoin checkpoint anchor".into(),
            status: bitcoin_status,
            detail: match bitcoin_ev {
                "missing" => "No Bitcoin anchor proof was supplied.".into(),
                "unpinned_tip_not_verified" => "Embedded anchor is present but ignored because no independent tip was supplied.".into(),
                _ => "The checkpoint was included relative to the supplied Bitcoin tip. This bounds checkpoint existence only. Chain freshness and execution time remain unknown.".into(),
            },
        },
        ClaimCheck {
            id: "completeness".into(),
            label: "Complete history / omitted suffix".into(),
            status: CheckStatus::NotChecked,
            detail: format!("omitted_suffix={}; time_evidence={}.", sanitize_literal(omitted_suffix, 32), sanitize_literal(time_ev, 32)),
        },
    ];

    let mut status = if !prefix_linked || !replay_verified {
        Status::Failure
    } else if witness_status != CheckStatus::Pass && !ctx.policy.is_reduced() {
        Status::Indeterminate
    } else {
        Status::Pass
    };
    if status == Status::Pass && bitcoin_status == CheckStatus::Indeterminate {
        status = if ctx.policy.is_reduced() {
            Status::Pass
        } else {
            Status::Indeterminate
        };
    }

    let policy_notice = if ctx.policy.is_reduced() {
        Some("REDUCED POLICY: prefix-only selected; witness, retained-head, and Bitcoin checks may be omitted.".into())
    } else if witness_status != CheckStatus::Pass {
        Some("Native checks completed for prefix replay, but witness verification was NOT completed. Standard policy marks this INDETERMINATE.".into())
    } else {
        None
    };

    let (headline_id, headline, meaning) = match status {
        Status::Failure => (
            "history.failure.replay",
            "History chain or deterministic replay failed.".into(),
            "The supplied package did not pass signed prefix linkage or deterministic replay under the caller-selected trust file.".into(),
        ),
        Status::Indeterminate if witness_status == CheckStatus::Pass => (
            "history.indeterminate.unpinned_attachment",
            "The events replayed and the witness signature matched. The Bitcoin anchor remains unverified.".into(),
            "An independent Bitcoin tip is needed to check the attached proof.".into(),
        ),
        Status::Indeterminate => (
            "history.indeterminate.unpinned_attachment",
            "The events replayed successfully. The witness signature remains unverified.".into(),
            "The calculations can be repeated. Without a verified witness signature, the checkpoint lacks that separate confirmation.".into(),
        ),
        Status::Pass if ctx.policy.is_reduced() => (
            "history.pass.prefix_only",
            "The supplied sequence of signed events replayed successfully. This result covers that sequence only.".into(),
            "This narrower check does not require a witness or a Bitcoin anchor. It cannot establish whether later events are missing.".into(),
        ),
        Status::Pass => (
            "history.pass.replayed_with_witness",
            format!(
                "Replay matched all {} supplied events. The witness signature matched the supplied key.",
                fmt_u64(count)
            ),
            "You can reproduce the listed results and tie the checkpoint to the supplied witness key. Later events may exist.".into(),
        ),
    };

    let mut commitments = vec![
        CommitmentItem {
            label: "Native report commitment".into(),
            value: commitment.clone(),
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Package SHA-256".into(),
            value: pkg_sha,
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Trust file SHA-256".into(),
            value: trust_sha.clone(),
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Policy digest".into(),
            value: policy_digest,
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Manifest digest".into(),
            value: manifest_digest,
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Head event digest".into(),
            value: head,
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Checkpoint digest".into(),
            value: checkpoint_digest,
            kind: "sha256".into(),
        },
    ];
    for role_key in ["root_kid", "issuer_kid", "executor_kid"] {
        if let Some(kid) = n.get(role_key).and_then(Value::as_str) {
            if is_lower_hex(kid, 64) {
                commitments.push(CommitmentItem {
                    label: format!("Role key ID ({role_key})"),
                    value: kid.into(),
                    kind: "sha256".into(),
                });
            }
        }
    }
    if let Some(wk) = witness_key_opt {
        commitments.push(CommitmentItem {
            label: "Pinned witness public key".into(),
            value: wk.into(),
            kind: "ed25519_pub".into(),
        });
    }
    push_opt_commitment(
        &mut commitments,
        "Manifest SHA-256",
        ctx.manifest_sha256.as_deref(),
        "sha256",
    );
    push_opt_commitment(
        &mut commitments,
        "Request or order pin",
        ctx.request_pin.as_deref(),
        "sha256",
    );

    let mut refs = vec![
        ReferenceItem {
            label: "History ID".into(),
            value: history_id.clone(),
            literal_text: true,
        },
        ReferenceItem {
            label: "Profile".into(),
            value: sanitize_literal(profile, 80),
            literal_text: true,
        },
        ReferenceItem {
            label: "Network label".into(),
            value: sanitize_literal(network, 48),
            literal_text: true,
        },
        ReferenceItem {
            label: "Epoch".into(),
            value: fmt_u64(epoch),
            literal_text: true,
        },
    ];
    for a in assertions {
        let seq = a.get("sequence").and_then(Value::as_u64).unwrap_or(0);
        let op = a
            .get("operation")
            .and_then(Value::as_str)
            .unwrap_or("module");
        let node_v = a
            .get("node_version")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        refs.push(ReferenceItem {
            label: format!("Event {seq} operation"),
            value: format!(
                "{} (declared node {})",
                sanitize_literal(op, 24),
                sanitize_literal(node_v, 16)
            ),
            literal_text: true,
        });
        if ctx.show_io_values() {
            if let Some(inp) = a.get("input_hex").and_then(Value::as_str) {
                refs.push(ReferenceItem {
                    label: format!("Event {seq} input_hex (local opt-in)"),
                    value: sanitize_literal(inp, 128),
                    literal_text: true,
                });
            }
            if let Some(outp) = a.get("replayed_output_hex").and_then(Value::as_str) {
                refs.push(ReferenceItem {
                    label: format!("Event {seq} replayed_output_hex (local opt-in)"),
                    value: sanitize_literal(outp, 128),
                    literal_text: true,
                });
            }
        }
        if let Some(msha) = a.get("module_sha256").and_then(Value::as_str) {
            if is_lower_hex(msha, 64) {
                commitments.push(CommitmentItem {
                    label: format!("Event {seq} module SHA-256"),
                    value: msha.into(),
                    kind: "sha256".into(),
                });
            }
        }
    }

    let mut witness_arg = witness_key_opt
        .map(|wk| format!(" --witness-key {wk}"))
        .unwrap_or_default();
    if bitcoin_ev == "conditional_on_pinned_tip" {
        let a = &n["bitcoin_anchor"];
        let tip = req_hex(a, "trusted_tip_hash", 64)?;
        need(
            req_hex(a, "commitment_hex", 64)? == req_hex(n, "checkpoint_digest", 64)?
                && req_u64(a, "confirmations")? >= req_u64(a, "required_confirmations")?
                && a["consensus_or_freshness_independently_verified"] == false,
            ERR_SCHEMA,
            "inconsistent checkpoint anchor",
        )?;
        let depth = req_u64(a, "required_confirmations")?;
        witness_arg.push_str(&format!(
            " --trusted-mainnet-tip {tip} --minimum-confirmations {depth}"
        ));
    }
    if n["event_inclusion"] == "matched" {
        let index = req_u64(n, "included_event_index")?;
        let digest = req_hex(n, "included_event_digest", 64)?;
        witness_arg.push_str(&format!(" --event-index {index} --event-digest {digest}"));
    }
    if retained_rel != "unpinned" {
        let digest = req_hex(n, "retained_digest", 64)?;
        witness_arg.push_str(&format!(
            " --previous ./previous --previous-digest {digest}"
        ));
    }

    let mut flags = base_epistemic_flags();
    flags.insert("history_complete".into(), false);
    flags.insert("global_non_equivocation".into(), false);
    flags.insert("historical_execution_verified".into(), false);
    flags.insert("execution_verified".into(), false);
    flags.insert("local_execution_authorized".into(), false);
    flags.insert("complete_through_retained_head".into(), false);
    flags.insert("independence_proven".into(), false);

    let limits = vec![
        LimitItem {
            id: "limit.history.completeness".into(),
            topic: "Completeness & omission".into(),
            text: "Does not prove this package contains every event; later or omitted events remain unknown.".into(),
        },
        LimitItem {
            id: "limit.history.equivocation".into(),
            topic: "Global non-equivocation".into(),
            text: "A valid witness signature here cannot rule out a conflicting checkpoint signed for another recipient.".into(),
        },
        LimitItem {
            id: "limit.history.execution".into(),
            topic: "Historical & physical execution".into(),
            text: "Local deterministic replay confirms byte math only, not where, when, or on what runtime the event originally ran.".into(),
        },
        LimitItem {
            id: "limit.history.anchor_authority".into(),
            topic: "Bitcoin anchor, authority & independence".into(),
            text: "Does not authorize local execution, prove independent administration, or verify a Bitcoin anchor unless separately pinned.".into(),
        },
    ];

    let mut scope_items = vec![
        LabelValue {
            label: "Driver".into(),
            value: "History replay (history)".into(),
        },
        LabelValue {
            label: "Events checked".into(),
            value: fmt_u64(count),
        },
        LabelValue {
            label: "Profile / network label".into(),
            value: format!(
                "{} / {}",
                sanitize_literal(profile, 64),
                sanitize_literal(network, 32)
            ),
        },
        LabelValue {
            label: "Evaluation policy".into(),
            value: ctx.policy.as_str().into(),
        },
        LabelValue {
            label: "Witness pin supplied".into(),
            value: if witness_key_opt.is_some() {
                "Yes (pinned key)"
            } else {
                "No (omitted)"
            }
            .into(),
        },
        LabelValue {
            label: "Raw input/output hex".into(),
            value: if ctx.show_io_values() {
                "Shown (explicit local opt-in)"
            } else {
                "Omitted (shareable-redacted)"
            }
            .into(),
        },
    ];
    if let Some(sz) = ctx.declared_input_bytes {
        scope_items.push(LabelValue {
            label: "Declared input size".into(),
            value: format!("{} bytes", fmt_u64(sz)),
        });
    }

    // Ensure non-required checks note omission clearly.
    let _ = checks.len();

    Ok(EvidenceReport {
        version: REPORT_VERSION.into(),
        derived_only: true,
        authoritative: false,
        generator: gen_meta()?,
        redaction: make_redaction(ctx),
        provenance: make_provenance(ctx, format, Some(replay_verified), None, None, Some(commitment)),
        verdict: Verdict {
            outcome: String::new(), evidence_basis: String::new(), boundary: String::new(),
            status,
            headline_id: headline_id.into(),
            headline,
            policy_notice,
            result_issued: status == Status::Pass,
            retry_permitted: false,
        },
        sections: Sections {
            what_was_checked: ScopeSection {
                summary_id: "history.scope.interchange".into(),
                summary: "The verifier checked the signed event sequence against the supplied trust file and replayed the recorded calculations.".into(),
                items: scope_items,
            },
            verified_finding: FindingSection {
                status,
                summary: if replay_verified && prefix_linked {format!("All {} supplied events linked and reproduced their reported outputs.",fmt_u64(count))} else {"Linkage or replay did not match.".into()},
                checks,
            },
            what_this_means: MeaningSection {
                summary_id: headline_id.into(),
                summary: meaning,
            },
            what_this_cannot_establish: LimitsSection {
                epistemic_flags: flags,
                limits,
            },
            how_to_replay: ReplaySection {
                commitments,
                reference_values: refs,
                replay_command: format!(
                    "ailee-verify verify-history-interchange --package ./history --history-id {history_id} --trust ./trust --trust-sha256 {trust_sha}{witness_arg}"
                ),
                required_offline_artifacts: vec![
                    "history".into(),
                    "trust".into(),
                    "history_id (retained separately)".into(),
                    "trust_sha256 (retained separately)".into(),
                    "witness key, prior checkpoint and Bitcoin tip only if shown in the command".into(),
                ],
                replay_note: "Confirm the trust digest and any witness, prior checkpoint or tip pins separately. Changing pins changes the scope.".into(),
            },
        },
        report_sha256: String::new(),
    })
}

fn build_custody(n: &Value, ctx: &RenderContext) -> Result<EvidenceReport> {
    let format = req_str(n, "receipt_format")?;
    need(
        format == "ailee-continuity-receipt/1",
        ERR_SCHEMA,
        "expected ailee-continuity-receipt/1 native report for custody driver",
    )?;
    let chain_ok = req_bool(n, "custody_chain_verified")?;
    let anchor_ok = req_bool(n, "retained_anchor_matched")?;
    let expected_head_matched = req_bool(n, "expected_head_matched")?;
    let transition_ok = req_bool(n, "transition_semantics_verified")?;
    let retained_seq = req_u64(n, "retained_seq")?;
    let head_seq = req_u64(n, "head_seq")?;
    let receipts_verified = req_u64(n, "receipts_verified")?;
    let extension_steps = req_u64(n, "extension_steps")?;
    let retained_digest = req_hex(n, "retained_record_digest", 64)?;
    let head_digest = req_hex(n, "head_record_digest", 64)?;
    let enrollment_digest = req_hex(n, "enrollment_digest", 64)?;
    let run_id = req_hex(n, "run_id", 64)?;
    let history_id = req_hex(n, "history_id", 32)?;
    need(
        !transition_ok
            && head_seq.checked_sub(retained_seq) == Some(extension_steps)
            && extension_steps.checked_add(1) == Some(receipts_verified),
        ERR_SCHEMA,
        "unexpected custody chain scope or length",
    )?;
    let custodian_id = req_str(n, "custodian_id")?;
    let peer_id = req_str(n, "peer_id")?;
    need(
        is_safe_ascii_id(custodian_id, 32) && is_safe_ascii_id(peer_id, 32),
        ERR_SCHEMA,
        "invalid custodian or peer id",
    )?;

    let commitment = native_report_commitment(n)?;
    let checks = vec![
        ClaimCheck {
            id: "retained_anchor".into(),
            label: "Retained anchor receipt matched".into(),
            status: if anchor_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Failure
            },
            detail: format!(
                "Sequence {} anchored to retained digest.",
                fmt_u64(retained_seq)
            ),
        },
        ClaimCheck {
            id: "chain_linkage".into(),
            label: "Signed consecutive chain linkage".into(),
            status: if chain_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Failure
            },
            detail: format!(
                "{} receipt(s) verified ({} extension step(s)).",
                fmt_u64(receipts_verified),
                fmt_u64(extension_steps)
            ),
        },
        ClaimCheck {
            id: "expected_head".into(),
            label: "Expected terminal head pin".into(),
            status: if expected_head_matched {
                CheckStatus::Pass
            } else {
                CheckStatus::NotChecked
            },
            detail: if expected_head_matched {
                format!(
                    "Sequence {} matched expected_head_digest.",
                    fmt_u64(head_seq)
                )
            } else {
                "No expected terminal head pin was supplied; tail truncation after head_seq is unchecked.".into()
            },
        },
        ClaimCheck {
            id: "transition_semantics".into(),
            label: "State-byte transition semantics replay".into(),
            status: if transition_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::NotChecked
            },
            detail: if transition_ok {
                "Closed v1 state-byte transition trace replayed.".into()
            } else {
                "Chain check verifies signed linkage only; underlying state bytes were not replayed.".into()
            },
        },
        ClaimCheck {
            id: "latest_head_live".into(),
            label: "Live custodian latest head".into(),
            status: CheckStatus::NotChecked,
            detail: "Offline check cannot confirm newer receipts do not exist.".into(),
        },
    ];

    let status = if !chain_ok || !anchor_ok {
        Status::Failure
    } else if !expected_head_matched && !ctx.policy.is_reduced() {
        Status::Indeterminate
    } else {
        Status::Pass
    };

    let policy_notice = if ctx.policy.is_reduced() {
        Some("REDUCED POLICY: prefix-only selected; expected terminal head pin omitted.".into())
    } else if !expected_head_matched {
        Some("Native checks completed for chain linkage, but no expected terminal head pin was supplied. Standard policy marks this INDETERMINATE.".into())
    } else {
        None
    };

    let (headline_id, headline, meaning) = match status {
        Status::Failure => (
            "custody.failure.chain",
            "Custody receipt chain failed verification.".into(),
            "The supplied receipts did not match the retained anchor or failed signature/monotonicity checks.".into(),
        ),
        Status::Indeterminate => (
            "custody.indeterminate.unpinned_head",
            format!(
                "Records {} through {} link correctly. The expected final record is unknown.",
                fmt_u64(retained_seq),
                fmt_u64(head_seq)
            ),
            "You can follow the signed chain from your retained record. An independently recorded endpoint is needed to check where it should end.".into(),
        ),
        Status::Pass if ctx.policy.is_reduced() => (
            "custody.pass.prefix_only",
            format!(
                "The signed records link correctly from {} to {}. This check covers only that sequence.",
                fmt_u64(retained_seq),
                fmt_u64(head_seq)
            ),
            "Under an explicitly reduced prefix-only policy, receipts linked monotonically from the retained anchor. Terminal completeness, transition semantics, and physical custody remain unverified.".into(),
        ),
        Status::Pass => (
            "custody.pass.anchored_to_head",
            format!(
                "The signed chain links record {} to the expected record {}.",
                fmt_u64(retained_seq),
                fmt_u64(head_seq)
            ),
            "You can trace the signed records from your saved starting point to the expected endpoint without a break in the chain.".into(),
        ),
    };

    let mut commitments = vec![
        CommitmentItem {
            label: "Native report commitment".into(),
            value: commitment.clone(),
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Enrollment digest".into(),
            value: enrollment_digest.clone(),
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: format!("Retained record digest (seq {})", fmt_u64(retained_seq)),
            value: retained_digest.clone(),
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: format!("Head record digest (seq {})", fmt_u64(head_seq)),
            value: head_digest.clone(),
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Run ID".into(),
            value: run_id.clone(),
            kind: "sha256".into(),
        },
    ];
    push_opt_commitment(
        &mut commitments,
        "Manifest SHA-256",
        ctx.manifest_sha256.as_deref(),
        "sha256",
    );
    push_opt_commitment(
        &mut commitments,
        "Request or order pin",
        ctx.request_pin.as_deref(),
        "sha256",
    );

    let witness_count = n
        .get("witness_head")
        .and_then(|w| w.get("count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let accepted_ver = n
        .get("accepted_head")
        .and_then(|a| a.get("version"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let refs = vec![
        ReferenceItem {
            label: "Custodian ID".into(),
            value: custodian_id.into(),
            literal_text: true,
        },
        ReferenceItem {
            label: "Peer ID".into(),
            value: peer_id.into(),
            literal_text: true,
        },
        ReferenceItem {
            label: "History ID".into(),
            value: history_id,
            literal_text: true,
        },
        ReferenceItem {
            label: "Terminal witness head count".into(),
            value: fmt_u64(witness_count),
            literal_text: true,
        },
        ReferenceItem {
            label: "Terminal accepted head version".into(),
            value: fmt_u64(accepted_ver),
            literal_text: true,
        },
    ];

    let mut flags = base_epistemic_flags();
    flags.insert("latest_head_proven".into(), false);
    flags.insert("transition_semantics_verified".into(), transition_ok);
    flags.insert("rollback_against_joint_compromise".into(), false);
    flags.insert("global_non_equivocation".into(), false);
    flags.insert("execution_verified".into(), false);
    flags.insert("historical_execution_verified".into(), false);
    flags.insert("exact_execution_time_verified".into(), false);
    flags.insert("history_complete".into(), false);
    flags.insert("local_execution_authorized".into(), false);
    flags.insert("independence_proven".into(), false);

    let limits = vec![
        LimitItem {
            id: "limit.custody.physical_live".into(),
            topic: "Physical custody & live head".into(),
            text: "Cannot prove which device holds the signing key today or whether head_seq is still the latest receipt.".into(),
        },
        LimitItem {
            id: "limit.custody.semantics".into(),
            topic: "Transition semantics".into(),
            text: "Checks signed chain linkage only; underlying state bytes were not replayed by verify-custody-chain.".into(),
        },
        LimitItem {
            id: "limit.custody.rollback".into(),
            topic: "Joint compromise & equivocation".into(),
            text: "Cannot detect rollback or conflicting forks if signing roles collude or are jointly compromised.".into(),
        },
        LimitItem {
            id: "limit.custody.execution_bitcoin".into(),
            topic: "Execution, timing & Bitcoin finality".into(),
            text: "Does not verify execution, exact timing, complete history, independent administration, or Bitcoin finality.".into(),
        },
    ];

    let head_args = if expected_head_matched {
        format!(" --expected-head-seq {head_seq} --expected-head-digest {head_digest}")
    } else {
        String::new()
    };

    let mut scope_items = vec![
        LabelValue {
            label: "Driver".into(),
            value: "Custody chain (custody)".into(),
        },
        LabelValue {
            label: "Sequence span".into(),
            value: format!(
                "seq {} to seq {} ({} receipts)",
                fmt_u64(retained_seq),
                fmt_u64(head_seq),
                fmt_u64(receipts_verified)
            ),
        },
        LabelValue {
            label: "Evaluation policy".into(),
            value: ctx.policy.as_str().into(),
        },
        LabelValue {
            label: "Expected head pin supplied".into(),
            value: if expected_head_matched {
                "Yes"
            } else {
                "No (omitted)"
            }
            .into(),
        },
    ];
    if let Some(sz) = ctx.declared_input_bytes {
        scope_items.push(LabelValue {
            label: "Declared input size".into(),
            value: format!("{} bytes", fmt_u64(sz)),
        });
    }

    Ok(EvidenceReport {
        version: REPORT_VERSION.into(),
        derived_only: true,
        authoritative: false,
        generator: gen_meta()?,
        redaction: make_redaction(ctx),
        provenance: make_provenance(ctx, format, Some(chain_ok), None, None, Some(commitment)),
        verdict: Verdict {
            outcome: String::new(), evidence_basis: String::new(), boundary: String::new(),
            status,
            headline_id: headline_id.into(),
            headline,
            policy_notice,
            result_issued: status == Status::Pass,
            retry_permitted: false,
        },
        sections: Sections {
            what_was_checked: ScopeSection {
                summary_id: "custody.scope.chain".into(),
                summary: "The verifier checked signatures, sequence numbers and links between receipts starting at the retained record.".into(),
                items: scope_items,
            },
            verified_finding: FindingSection {
                status,
                summary: if chain_ok && anchor_ok { format!("{} signed receipts link the retained record to the supplied end of the chain.",fmt_u64(receipts_verified)) } else {"The receipt chain did not match the retained record.".into()},
                checks,
            },
            what_this_means: MeaningSection {
                summary_id: headline_id.into(),
                summary: meaning,
            },
            what_this_cannot_establish: LimitsSection {
                epistemic_flags: flags,
                limits,
            },
            how_to_replay: ReplaySection {
                commitments,
                reference_values: refs,
                replay_command: format!(
                    "ailee-verify verify-custody-chain --receipts ./chain --custodian-key \"$CUSTODIAN_KEY\" --custodian-id {custodian_id} --run-id {run_id} --peer-id {peer_id} --enrollment-digest {enrollment_digest} --retained-seq {retained_seq} --retained-digest {retained_digest}{head_args}"
                ),
                required_offline_artifacts: vec![
                    "chain".into(),
                    "custodian_key (retained separately)".into(),
                    "enrollment_digest & retained anchor pins".into(),
                    "expected_head_seq & expected_head_digest (if checking terminal head)".into(),
                ],
                replay_note: "Set CUSTODIAN_KEY to the independently retained 64-character hexadecimal public key. Check the anchor and any expected head against your separate records.".into(),
            },
        },
        report_sha256: String::new(),
    })
}

fn build_reuse(n: &Value, ctx: &RenderContext) -> Result<EvidenceReport> {
    let version = req_str(n, "version")?;
    need(
        version == "ailee-web-computation-assessment/1",
        ERR_SCHEMA,
        "expected ailee-web-computation-assessment/1 native report for reuse driver",
    )?;
    let matched = req_bool(n, "local_deterministic_output_matched")?;
    let replayed_here = req_bool(n, "independent_replay_performed_this_action")?;
    let receipt = n
        .get("receipt")
        .ok_or_else(|| VerifyError::new(ERR_SCHEMA, "missing receipt object"))?;
    let req_obj = receipt
        .get("request")
        .ok_or_else(|| VerifyError::new(ERR_SCHEMA, "missing receipt.request"))?;
    let res_obj = receipt
        .get("result")
        .ok_or_else(|| VerifyError::new(ERR_SCHEMA, "missing receipt.result"))?;
    let obs_rep = n
        .get("input_observation_report")
        .ok_or_else(|| VerifyError::new(ERR_SCHEMA, "missing input_observation_report"))?;
    let obs = obs_rep.get("observation").ok_or_else(|| {
        VerifyError::new(ERR_SCHEMA, "missing input_observation_report.observation")
    })?;

    let body_sha = req_hex(req_obj, "body_sha256", 64)?;
    let policy_sha = req_hex(req_obj, "policy_sha256", 64)?;
    let request_sha = req_hex(receipt, "request_sha256", 64)?;
    let result_sha = req_hex(receipt, "result_sha256", 64)?;
    let receipt_sha = req_hex(receipt, "receipt_sha256", 64)?;
    let chunk_root = req_hex(res_obj, "chunk_root_sha256", 64)?;
    let obs_sha = req_hex(obs_rep, "observation_sha256", 64)?;
    let workload = req_str(req_obj, "workload")?;
    let body_bytes = req_u64(req_obj, "body_bytes")?;
    let chunk_bytes = req_u64(req_obj, "chunk_bytes")?;
    let chunk_count = req_u64(res_obj, "chunk_count")?;
    let distinct_bytes = req_u64(res_obj, "distinct_byte_values")?;
    let utf8_valid = req_bool(res_obj, "utf8_valid")?;
    let body_digest_ok = req_bool(obs_rep, "body_digest_matched")?;
    // 2.5.0 emits an explicit null when --expected-sha256 was omitted.
    let ind_body_pin = match obs_rep.get("independent_content_digest_matched") {
        Some(Value::Null) => false,
        Some(Value::Bool(true)) => true,
        _ => {
            return Err(VerifyError::new(
                ERR_SCHEMA,
                "invalid independent digest result",
            ))
        }
    };
    need(
        replayed_here
            && req_hex(obs, "body_sha256", 64)? == body_sha
            && req_u64(obs, "body_bytes")? == body_bytes
            && req_u64(res_obj, "byte_count")? == body_bytes
            && chunk_bytes > 0
            && body_bytes.div_ceil(chunk_bytes) == chunk_count,
        ERR_SCHEMA,
        "inconsistent computation input or replay",
    )?;
    let raw_url = req_str(obs, "url")?;
    let (display_url, _) = redact_url(raw_url, ctx.show_url_paths());
    let observed_at = req_u64(obs, "observed_at_unix_seconds")?;

    let commitment = native_report_commitment(n)?;

    let checks = vec![
        ClaimCheck {
            id: "snapshot_body_digest".into(),
            label: "Snapshot body digest consistency".into(),
            status: if body_digest_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Failure
            },
            detail: format!("{} bytes rehashed internally.", fmt_u64(body_bytes)),
        },
        ClaimCheck {
            id: "independent_body_pin".into(),
            label: "Independent expected body SHA-256 pin".into(),
            status: if ind_body_pin {
                CheckStatus::Pass
            } else {
                CheckStatus::NotChecked
            },
            detail: if ind_body_pin {
                "Snapshot body matched caller-supplied expected-sha256.".into()
            } else {
                "No independent expected-sha256 pin was supplied.".into()
            },
        },
        ClaimCheck {
            id: "deterministic_replay".into(),
            label: "Deterministic byte-profile reproduction".into(),
            status: if matched {
                CheckStatus::Pass
            } else {
                CheckStatus::Failure
            },
            detail: if matched {
                format!(
                    "{} chunks of up to {} bytes. Valid UTF-8 = {utf8_valid}. Distinct byte values = {distinct_bytes}.",
                    fmt_u64(chunk_count),
                    fmt_u64(chunk_bytes)
                )
            } else {
                "Local recomputation differed from receipt.".into()
            },
        },
        ClaimCheck {
            id: "remote_executor".into(),
            label: "Original remote executor identity".into(),
            status: CheckStatus::NotChecked,
            detail: "Local replay never verifies who originally computed the receipt.".into(),
        },
        ClaimCheck {
            id: "energy_effect".into(),
            label: "Energy or hardware cost savings".into(),
            status: CheckStatus::NotChecked,
            detail: "No power measurement was performed.".into(),
        },
    ];

    let status = if !matched || !body_digest_ok {
        Status::Failure
    } else if !ind_body_pin && !ctx.policy.is_reduced() {
        Status::Indeterminate
    } else {
        Status::Pass
    };

    let policy_notice = if ctx.policy.is_reduced() {
        Some(
            "REDUCED POLICY: prefix-only selected; external expected-sha256 body pin omitted."
                .into(),
        )
    } else if !ind_body_pin {
        Some("An expected digest is required to confirm the intended input.".into())
    } else {
        None
    };

    let (headline_id, headline, meaning) = match status {
        Status::Failure => (
            "reuse.failure.mismatch",
            "Computation receipt did not match local deterministic replay.".into(),
            "Recomputing the byte profile over the supplied snapshot did not match the imported receipt or digest.".into(),
        ),
        Status::Indeterminate => (
            "reuse.indeterminate.unpinned_body",
            "The calculation matched the receipt. The input still needs independent confirmation.".into(),
            "To confirm you used the intended page, compare its fingerprint with one you saved separately.".into(),
        ),
        Status::Pass if ctx.policy.is_reduced() => (
            "reuse.pass.unpinned_reduced",
            "The calculation matched the receipt for the supplied bytes only.".into(),
            "Under a reduced policy without an independent body pin, recomputing the byte profile matched the receipt for the supplied bytes.".into(),
        ),
        Status::Pass => (
            "reuse.pass.replayed",
            format!(
                "The calculation matched the receipt for all {} bytes across {} chunks.",
                fmt_u64(body_bytes),
                fmt_u64(chunk_count)
            ),
            "You can reproduce the recorded result using the saved bytes that match the expected fingerprint.".into(),
        ),
    };

    let mut commitments = vec![
        CommitmentItem {
            label: "Native report commitment".into(),
            value: commitment.clone(),
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Expected body SHA-256".into(),
            value: body_sha.clone(),
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Observation SHA-256".into(),
            value: obs_sha,
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Policy SHA-256".into(),
            value: policy_sha,
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Request SHA-256".into(),
            value: request_sha,
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Result SHA-256".into(),
            value: result_sha,
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Receipt SHA-256".into(),
            value: receipt_sha,
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Chunk root SHA-256".into(),
            value: chunk_root,
            kind: "sha256".into(),
        },
    ];
    push_opt_commitment(
        &mut commitments,
        "Manifest SHA-256",
        ctx.manifest_sha256.as_deref(),
        "sha256",
    );
    push_opt_commitment(
        &mut commitments,
        "Request or order pin",
        ctx.request_pin.as_deref(),
        "sha256",
    );

    let mut refs = vec![
        ReferenceItem {
            label: if ctx.show_url_paths() {
                "Recorded URL (literal text)".into()
            } else {
                "Recorded hostname (path/query omitted)".into()
            },
            value: display_url,
            literal_text: true,
        },
        ReferenceItem {
            label: "Claimed snapshot time (unverified UTC)".into(),
            value: format_unix_utc(observed_at),
            literal_text: true,
        },
        ReferenceItem {
            label: "Workload".into(),
            value: sanitize_literal(workload, 64),
            literal_text: true,
        },
        ReferenceItem {
            label: "Body bytes".into(),
            value: fmt_u64(body_bytes),
            literal_text: true,
        },
        ReferenceItem {
            label: "Chunk bytes / count".into(),
            value: format!(
                "{} B / {} chunks",
                fmt_u64(chunk_bytes),
                fmt_u64(chunk_count)
            ),
            literal_text: true,
        },
        ReferenceItem {
            label: "Valid UTF-8".into(),
            value: utf8_valid.to_string(),
            literal_text: true,
        },
    ];
    if ctx.redaction == RedactionProfile::FullLocal {
        if let Some(ip) = obs.get("remote_ip").and_then(Value::as_str) {
            refs.push(ReferenceItem {
                label: "Recorded remote IP (local opt-in, unverified)".into(),
                value: sanitize_literal(ip, 64),
                literal_text: true,
            });
        }
        if let Some(tls) = obs
            .get("tls_leaf_certificate_sha256")
            .and_then(Value::as_str)
        {
            if is_lower_hex(tls, 64) {
                commitments.push(CommitmentItem {
                    label: "Recorded TLS leaf cert SHA-256 (local opt-in, unverified)".into(),
                    value: tls.into(),
                    kind: "sha256".into(),
                });
            }
        }
        refs.push(ReferenceItem {
            label: "Distinct byte values (local opt-in)".into(),
            value: fmt_u64(distinct_bytes),
            literal_text: true,
        });
        if let Some(printable) = res_obj.get("ascii_printable_bytes").and_then(Value::as_u64) {
            refs.push(ReferenceItem {
                label: "ASCII printable bytes (local opt-in)".into(),
                value: fmt_u64(printable),
                literal_text: true,
            });
        }
    }

    let mut flags = base_epistemic_flags();
    flags.insert("original_remote_execution_verified".into(), false);
    flags.insert("energy_effect_measured".into(), false);
    flags.insert("dual_clock_execution_history_verified".into(), false);

    let limits = vec![
        LimitItem {
            id: "limit.reuse.executor".into(),
            topic: "Original remote executor".into(),
            text: "Reproducing the output locally proves byte consistency only, not who originally executed the calculation.".into(),
        },
        LimitItem {
            id: "limit.reuse.energy".into(),
            topic: "Energy & compute claims".into(),
            text: "Does not measure power, joules, hardware cost, or net energy savings.".into(),
        },
        LimitItem {
            id: "limit.reuse.snapshot".into(),
            topic: "Snapshot provenance, freshness & truth".into(),
            text: "Snapshot hostname, timestamp, TLS claim, and content accuracy are unauthenticated offline metadata.".into(),
        },
        LimitItem {
            id: "limit.reuse.history".into(),
            topic: "Execution history & Bitcoin anchor".into(),
            text: "No dual-clock execution history, independent administration, or Bitcoin anchor is verified here.".into(),
        },
    ];

    let mut scope_items = vec![
        LabelValue {
            label: "Driver".into(),
            value: "Computation replay (reuse)".into(),
        },
        LabelValue {
            label: "Workload".into(),
            value: sanitize_literal(workload, 64),
        },
        LabelValue {
            label: "Input snapshot body".into(),
            value: format!(
                "{} bytes (chunk {} B)",
                fmt_u64(body_bytes),
                fmt_u64(chunk_bytes)
            ),
        },
        LabelValue {
            label: "Evaluation policy".into(),
            value: ctx.policy.as_str().into(),
        },
        LabelValue {
            label: "Replayed this action (native)".into(),
            value: replayed_here.to_string(),
        },
        LabelValue {
            label: "Byte histogram".into(),
            value: if ctx.redaction == RedactionProfile::FullLocal {
                "Committed by result_sha256 (see replay details)".into()
            } else {
                "Omitted (shareable-redacted; committed by result_sha256)".into()
            },
        },
    ];
    if let Some(sz) = ctx.declared_input_bytes {
        scope_items.push(LabelValue {
            label: "Declared input size".into(),
            value: format!("{} bytes", fmt_u64(sz)),
        });
    }

    Ok(EvidenceReport {
        version: REPORT_VERSION.into(),
        derived_only: true,
        authoritative: false,
        generator: gen_meta()?,
        redaction: make_redaction(ctx),
        provenance: make_provenance(ctx, version, Some(matched), None, None, Some(commitment)),
        verdict: Verdict {
            outcome: String::new(), evidence_basis: String::new(), boundary: String::new(),
            status,
            headline_id: headline_id.into(),
            headline,
            policy_notice,
            result_issued: status == Status::Pass,
            retry_permitted: false,
        },
        sections: Sections {
            what_was_checked: ScopeSection {
                summary_id: "reuse.scope.byte_profile".into(),
                summary: "The verifier recalculated the byte statistics and fingerprints of a saved page and compared them with the receipt.".into(),
                items: scope_items,
            },
            verified_finding: FindingSection {
                status,
                summary: if matched && body_digest_ok { format!("The byte profile for {} bytes matched the saved receipt.",fmt_u64(body_bytes)) } else {"The data or computed result did not match.".into()},
                checks,
            },
            what_this_means: MeaningSection {
                summary_id: headline_id.into(),
                summary: meaning,
            },
            what_this_cannot_establish: LimitsSection {
                epistemic_flags: flags,
                limits,
            },
            how_to_replay: ReplaySection {
                commitments,
                reference_values: refs,
                replay_command: format!(
                    "ailee-verify verify-web-computation --snapshot ./snapshot --receipt ./receipt{} --chunk-bytes {chunk_bytes}", if ind_body_pin { format!(" --expected-sha256 {body_sha}") } else { String::new() }
                ),
                required_offline_artifacts: vec![
                    "snapshot".into(),
                    "receipt".into(),
                    "expected-sha256 (retained separately)".into(),
                    "chunk-bytes".into(),
                ],
                replay_note: "The 256-entry byte histogram is never expanded into shareable text; verify result_sha256 by replaying locally.".into(),
            },
        },
        report_sha256: String::new(),
    })
}

fn build_collective(n: &Value, ctx: &RenderContext) -> Result<EvidenceReport> {
    let profile = req_str(n, "profile")?;
    need(
        profile == "collective-interchange/1",
        ERR_SCHEMA,
        "expected collective-interchange/1 native report for collective driver",
    )?;
    let sig_ok = req_bool(n, "signature_consent_verified")?;
    let replay_ok = req_bool(n, "immutable_prefix_replay_verified")?;
    let inc_ok = req_bool(n, "bitcoin_inclusion_verified")?;
    let broadcast = req_bool(n, "broadcast")?;
    let policy_pin = req_hex(n, "policy_pin", 64)?;
    let commitment_pin = req_hex(n, "commitment", 64)?;
    let review_pin = req_hex(n, "review_pin", 64)?;
    let scoped_records = req_u64(n, "scoped_records")?;
    let unique_payloads = req_u64(n, "unique_payloads")?;
    let vbytes = req_u64(n, "estimated_carrier_vbytes")?;
    let rate_msat = req_u64(n, "modeled_rate_msat_per_vbyte")?;
    let modeled_total = req_u64(n, "modeled_total_sat")?;
    let modeled_ceiling = req_u64(n, "modeled_fee_ceiling_sat")?;
    let modeled_separate = req_u64(n, "modeled_separate_sat")?;
    let modeled_savings = req_u64(n, "modeled_savings_sat")?;
    let member_count = n
        .get("modeled_shares_sat")
        .and_then(Value::as_object)
        .map_or(0, Map::len);

    let report_commit = native_report_commitment(n)?;
    let regtest = n.get("regtest").filter(|v| v.is_object());
    need(
        !broadcast
            && inc_ok == regtest.is_some()
            && (inc_ok || n["regtest"].is_null())
            && member_count > 0,
        ERR_SCHEMA,
        "inconsistent inclusion or broadcast flag",
    )?;
    if let Some(rt) = regtest {
        need(
            req_bool(rt, "verified")?
                && req_hex(rt, "commitment_hex", 64)? == commitment_pin
                && req_u64(rt, "confirmations")? >= req_u64(rt, "required_confirmations")?
                && req_u64(rt, "required_confirmations")? > 0
                && req_bool(rt, "mainnet_anchored")? == false
                && !req_bool(rt, "consensus_or_freshness_independently_verified")?,
            ERR_EPISTEMIC,
            "unsupported regtest claim",
        )?;
        for h in ["trusted_regtest_tip", "txid", "anchor_block_hash"] {
            req_hex(rt, h, 64)?;
        }
    }

    let checks = vec![
        ClaimCheck {
            id: "signature_consent".into(),
            label: "Member P-256 signatures & consent limits".into(),
            status: if sig_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Failure
            },
            detail: format!(
                "{} roster member(s) checked against policy and review pins.",
                fmt_u64(member_count as u64)
            ),
        },
        ClaimCheck {
            id: "prefix_replay".into(),
            label: "Immutable transcript prefix replay".into(),
            status: if replay_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Failure
            },
            detail: format!(
                "{} scoped records across {} unique payloads.",
                fmt_u64(scoped_records),
                fmt_u64(unique_payloads)
            ),
        },
        ClaimCheck {
            id: "regtest_inclusion".into(),
            label: "Bitcoin regtest inclusion proof".into(),
            status: if inc_ok && regtest.is_some() {
                CheckStatus::Pass
            } else if regtest.is_none() {
                CheckStatus::NotChecked
            } else {
                CheckStatus::Failure
            },
            detail: if let Some(rt) = regtest {
                let confs = rt.get("confirmations").and_then(Value::as_u64).unwrap_or(0);
                let req_c = rt
                    .get("required_confirmations")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                format!("Regtest test proof: {confs} of {req_c} confirmations at caller-supplied regtest tip (NOT mainnet).")
            } else {
                "No --regtest-proof or --trusted-regtest-tip was supplied.".into()
            },
        },
        ClaimCheck {
            id: "mainnet_anchor".into(),
            label: "Bitcoin mainnet anchor / real settlement".into(),
            status: CheckStatus::NotChecked,
            detail:
                "mainnet_anchored=false; broadcast=false; modeled fees are simulation figures only."
                    .into(),
        },
    ];

    let status = if !sig_ok || !replay_ok {
        Status::Failure
    } else if !inc_ok && !ctx.policy.is_reduced() {
        Status::Indeterminate
    } else {
        Status::Pass
    };

    let policy_notice = if ctx.policy.is_reduced() {
        Some(
            "REDUCED POLICY: prefix-only selected; Bitcoin regtest inclusion proof omitted.".into(),
        )
    } else if !inc_ok {
        Some("Native checks completed for package checks, but bitcoin_inclusion_verified is false because no regtest proof was supplied. Standard policy marks this INDETERMINATE.".into())
    } else {
        None
    };

    let (headline_id, headline, meaning) = match status {
        Status::Failure => (
            "collective.failure.invalid",
            "Collective package or inclusion verification failed.".into(),
            "One or more required signature, transcript replay, or inclusion checks failed.".into(),
        ),
        Status::Indeterminate => (
            "collective.indeterminate.no_inclusion_proof",
            "Collective package checks passed, but Bitcoin inclusion was not verified.".into(),
            "You can check the signed group record. Without an inclusion proof, you cannot place its fingerprint in a Bitcoin block.".into(),
        ),
        Status::Pass if ctx.policy.is_reduced() => (
            "collective.pass.prefix_only",
            "The signatures and group replay checked out. This result covers the package only.".into(),
            "Under an explicitly reduced package-only policy, member signatures and simulated history replay passed. No Bitcoin or regtest inclusion was checked.".into(),
        ),
        Status::Pass => (
            "collective.pass.regtest_included",
            "The signed group record replayed successfully. Its fingerprint appears in the supplied Bitcoin test chain.".into(),
            "You can trace the group record to the supplied regtest tip. The agreed fee limits apply only to the simulation.".into(),
        ),
    };

    let mut commitments = vec![
        CommitmentItem {
            label: "Native report commitment".into(),
            value: report_commit.clone(),
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Policy pin".into(),
            value: policy_pin.clone(),
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Commitment pin".into(),
            value: commitment_pin.clone(),
            kind: "sha256".into(),
        },
        CommitmentItem {
            label: "Review pin".into(),
            value: review_pin.clone(),
            kind: "sha256".into(),
        },
    ];
    let tip_arg = if let Some(rt) = regtest {
        let mut s = " --regtest-proof ./inclusion".to_owned();
        if let Some(tip) = rt.get("trusted_regtest_tip").and_then(Value::as_str) {
            if is_lower_hex(tip, 64) {
                commitments.push(CommitmentItem {
                    label: "Caller-supplied regtest tip".into(),
                    value: tip.into(),
                    kind: "block_hash".into(),
                });
                s.push_str(&format!(" --trusted-regtest-tip {tip}"));
            }
        }
        if let Some(txid) = rt.get("txid").and_then(Value::as_str) {
            if is_lower_hex(txid, 64) {
                commitments.push(CommitmentItem {
                    label: "Regtest txid (test network only)".into(),
                    value: txid.into(),
                    kind: "txid".into(),
                });
            }
        }
        if let Some(bh) = rt.get("anchor_block_hash").and_then(Value::as_str) {
            if is_lower_hex(bh, 64) {
                commitments.push(CommitmentItem {
                    label: "Regtest anchor block hash".into(),
                    value: bh.into(),
                    kind: "block_hash".into(),
                });
            }
        }
        s
    } else {
        String::new()
    };
    push_opt_commitment(
        &mut commitments,
        "Manifest SHA-256",
        ctx.manifest_sha256.as_deref(),
        "sha256",
    );
    push_opt_commitment(
        &mut commitments,
        "Request or order pin",
        ctx.request_pin.as_deref(),
        "sha256",
    );

    let refs = vec![
        ReferenceItem {
            label: "Broadcast flag".into(),
            value: broadcast.to_string(),
            literal_text: true,
        },
        ReferenceItem {
            label: "Modeled fee (simulation only, not real payment)".into(),
            value: format!(
                "{} vB at {} msat/vB. Modeled fee {} sat (ceiling {} sat)",
                fmt_u64(vbytes),
                fmt_u64(rate_msat),
                fmt_u64(modeled_total),
                fmt_u64(modeled_ceiling)
            ),
            literal_text: true,
        },
        ReferenceItem {
            label: "Modeled comparison (simulation only, not savings)".into(),
            value: format!(
                "separate {} modeled sat vs shared {} modeled sat (difference {} modeled sat)",
                fmt_u64(modeled_separate),
                fmt_u64(modeled_total),
                fmt_u64(modeled_savings)
            ),
            literal_text: true,
        },
    ];

    let mut flags = base_epistemic_flags();
    flags.insert("mainnet_anchored".into(), false);
    flags.insert("freshness_verified".into(), false);
    flags.insert("execution_verified".into(), false);
    flags.insert("broadcast".into(), broadcast);

    let limits = vec![
        LimitItem {
            id: "limit.collective.regtest_only".into(),
            topic: "Regtest simulation & modeled fees".into(),
            text: "Regtest inclusion is isolated test evidence only (mainnet_anchored=false). Modeled fee numbers are not real fees paid, savings, or earnings.".into(),
        },
        LimitItem {
            id: "limit.collective.chain_selection".into(),
            topic: "Chain selection & finality".into(),
            text: "Checking headers against a caller-supplied regtest tip does not verify global best-chain selection, consensus validity, or irreversible finality.".into(),
        },
        LimitItem {
            id: "limit.collective.freshness_exec".into(),
            topic: "Freshness, execution & independence".into(),
            text: "Does not verify live freshness, external execution, independent administration, or operational authority.".into(),
        },
    ];

    let mut scope_items = vec![
        LabelValue {
            label: "Driver".into(),
            value: "Collective inclusion (collective)".into(),
        },
        LabelValue {
            label: "Roster & records".into(),
            value: format!(
                "{} members, {} scoped records, {} unique payloads",
                fmt_u64(member_count as u64),
                fmt_u64(scoped_records),
                fmt_u64(unique_payloads)
            ),
        },
        LabelValue {
            label: "Evaluation policy".into(),
            value: ctx.policy.as_str().into(),
        },
        LabelValue {
            label: "Regtest proof supplied".into(),
            value: if regtest.is_some() {
                "Yes (isolated regtest)"
            } else {
                "No (omitted)"
            }
            .into(),
        },
    ];
    if let Some(sz) = ctx.declared_input_bytes {
        scope_items.push(LabelValue {
            label: "Declared input size".into(),
            value: format!("{} bytes", fmt_u64(sz)),
        });
    }

    let _ = checks.len();

    Ok(EvidenceReport {
        version: REPORT_VERSION.into(),
        derived_only: true,
        authoritative: false,
        generator: gen_meta()?,
        redaction: make_redaction(ctx),
        provenance: make_provenance(ctx, profile, Some(inc_ok), None, None, Some(report_commit)),
        verdict: Verdict {
            outcome: String::new(), evidence_basis: String::new(), boundary: String::new(),
            status,
            headline_id: headline_id.into(),
            headline,
            policy_notice,
            result_issued: status == Status::Pass,
            retry_permitted: false,
        },
        sections: Sections {
            what_was_checked: ScopeSection {
                summary_id: "collective.scope.package".into(),
                summary: "The verifier checked member signatures and agreed fee limits, then replayed the simulated group records.".into(),
                items: scope_items,
            },
            verified_finding: FindingSection {
                status,
                summary: if sig_ok && replay_ok { format!("{} members signed the plan. Replay covered {} records and {} distinct payloads.",member_count,scoped_records,unique_payloads) } else {"The signed plan or replay did not match.".into()},
                checks,
            },
            what_this_means: MeaningSection {
                summary_id: headline_id.into(),
                summary: meaning,
            },
            what_this_cannot_establish: LimitsSection {
                epistemic_flags: flags,
                limits,
            },
            how_to_replay: ReplaySection {
                commitments,
                reference_values: refs,
                replay_command: format!(
                    "ailee-verify verify-collective-package --plan ./plan --package ./package --policy-pin {policy_pin} --commitment-pin {commitment_pin} --review-pin {review_pin}{tip_arg}"
                ),
                required_offline_artifacts: vec![
                    "plan".into(),
                    "package".into(),
                    "policy_pin, commitment_pin, review_pin (retained separately)".into(),
                    "inclusion & trusted_regtest_tip (for regtest inclusion check)".into(),
                ],
                replay_note: "Obtain policy, commitment, review and any regtest tip pins independently of the package.".into(),
            },
        },
        report_sha256: String::new(),
    })
}

/// Faithful closed refusal description: preserves exact native error code verbatim and
/// NEVER guesses a specific internal failure cause from a generic error code.
fn refusal_explanation(code: &str) -> (&'static str, &'static str) {
    match code {
        "ERR_WEB_GRAPH" => (
            "The verifier could not compare the archived pages.",
            "There is no comparison to rely on. The error alone cannot identify which input or link caused the refusal.",
        ),
        "ERR_WEB_PACKAGE" => (
            "Web package verification was refused.",
            "The native verifier rejected an offline web package. No claims from the rejected package were admitted.",
        ),
        "ERR_WEB_COMPUTATION" => (
            "The verifier could not confirm the calculation.",
            "The error does not identify the failed check. It cannot tell you whether repeating the calculation would produce a different answer.",
        ),
        "ERR_CUSTODY_PIN" => (
            "The custody records did not match the supplied references.",
            "A record or endpoint disagreed with an independently supplied reference. Check your saved references before relying on this chain.",
        ),
        "ERR_CUSTODY_CHAIN" => (
            "Custody chain continuity check was refused.",
            "A custody receipt failed predecessor linkage, scope stability, uniqueness, or monotonic counter checks. No retained state was modified.",
        ),
        "ERR_CUSTODY_SIGNATURE" => (
            "Custody receipt signature check was refused.",
            "The Ed25519 signature on a custody receipt did not verify under the independently supplied custodian key.",
        ),
        "ERR_CUSTODY_RECEIPT" | "ERR_CUSTODY_INPUT" => (
            "Custody receipt format or input read was refused.",
            "The supplied custody chain file could not be read or failed closed schema validation.",
        ),
        "ERR_SIGNATURE_INVALID" => (
            "Cryptographic signature verification failed.",
            "A required signature did not match the supplied key. Do not rely on this record as authenticated.",
        ),
        "ERR_INTERCHANGE_TRUST_MISMATCH" => (
            "History package trust digest disagreed with caller pin.",
            "The package's declared trust digest did not match the independently supplied --trust-sha256 pin.",
        ),
        "ERR_INTERCHANGE_HISTORY_MISMATCH" => (
            "History identifier disagreed with caller pin.",
            "The package's history_id did not match the independently supplied --history-id pin.",
        ),
        "ERR_INTERCHANGE_WITNESS_REQUIRED" => (
            "Required witness attachment was absent.",
            "The caller supplied --witness-key, requiring a witness attachment, and the package contained none.",
        ),
        "ERR_INTERCHANGE_BITCOIN_REQUIRED" => (
            "Required Bitcoin anchor attachment was absent.",
            "The caller supplied --trusted-mainnet-tip, requiring a Bitcoin anchor attachment, and the package contained none.",
        ),
        "ERR_REPLAY_OUTPUT_MISMATCH" => (
            "Replayed output differed from signed reported output.",
            "Local deterministic execution produced a different output than the signed assertion recorded in the history package.",
        ),
        "ERR_COLLECTIVE" => (
            "The verifier could not confirm the group record.",
            "The error alone cannot identify which check failed. It gives no assurance about the group signatures or Bitcoin inclusion.",
        ),
        _ => (
            "Verification was refused by the native verifier.",
            "The native verifier exited with the exact error code shown above. Because no structured native report was emitted, no further refusal reason is inferred.",
        ),
    }
}

pub fn from_refusal(error_code: &str, ctx: &RenderContext) -> Result<EvidenceReport> {
    let (headline_base, meaning) = refusal_explanation(error_code);
    let mut commitments = Vec::new();
    push_opt_commitment(
        &mut commitments,
        "Manifest SHA-256",
        ctx.manifest_sha256.as_deref(),
        "sha256",
    );
    push_opt_commitment(
        &mut commitments,
        "Request or order pin",
        ctx.request_pin.as_deref(),
        "sha256",
    );
    commitments.push(CommitmentItem {
        label: "Native report commitment".into(),
        value: "none (refused before report emission)".into(),
        kind: "status".into(),
    });

    let flags = base_epistemic_flags();
    let limits = vec![
        LimitItem {
            id: "limit.refusal.no_intent".into(),
            topic: "Cause vs. intent".into(),
            text: "A refusal establishes only that the verifier rejected the supplied input and pins; it cannot prove whether a mismatch was accidental or adversarial.".into(),
        },
        LimitItem {
            id: "limit.refusal.no_subreason_guess".into(),
            topic: "No inferred sub-reason".into(),
            text: "Only the exact native error code is recorded; no unverified specific failure cause is guessed from a generic error.".into(),
        },
    ];

    let mut scope_items = vec![
        LabelValue {
            label: "Driver".into(),
            value: format!("{} ({})", ctx.driver.display_name(), ctx.driver.as_str()),
        },
        LabelValue {
            label: "Native command".into(),
            value: ctx.driver.command_name().into(),
        },
        LabelValue {
            label: "Native error code".into(),
            value: error_code.into(),
        },
        LabelValue {
            label: "Evaluation policy".into(),
            value: ctx.policy.as_str().into(),
        },
    ];
    if let Some(rc) = ctx.native_exit_code {
        scope_items.push(LabelValue {
            label: "Native exit code".into(),
            value: rc.to_string(),
        });
    }
    if let Some(sz) = ctx.declared_input_bytes {
        scope_items.push(LabelValue {
            label: "Declared input size".into(),
            value: format!("{} bytes", fmt_u64(sz)),
        });
    }

    Ok(EvidenceReport {
        version: REPORT_VERSION.into(),
        derived_only: true,
        authoritative: false,
        generator: gen_meta()?,
        redaction: make_redaction(ctx),
        provenance: make_provenance(
            ctx,
            "native-refusal",
            None,
            Some(error_code.into()),
            None,
            None,
        ),
        verdict: Verdict {
            outcome: String::new(), evidence_basis: String::new(), boundary: String::new(),
            status: Status::Failure,
            headline_id: format!("refusal.{error_code}"),
            headline: headline_base.into(),
            policy_notice: None,
            result_issued: false,
            retry_permitted: false,
        },
        sections: Sections {
            what_was_checked: ScopeSection {
                summary_id: "refusal.scope".into(),
                summary: format!(
                    "The verifier attempted the {} check and stopped before it could return a result.",
                    ctx.driver.display_name().to_lowercase()
                ),
                items: scope_items,
            },
            verified_finding: FindingSection {
                status: Status::Failure,
                summary: format!("Refused with exact native code {error_code}. No verified result was issued."),
                checks: vec![ClaimCheck {
                    id: "native_verification".into(),
                    label: ctx.driver.predicate().into(),
                    status: CheckStatus::NotChecked,
                    detail: format!("Native verifier refused with {error_code}."),
                }],
            },
            what_this_means: MeaningSection {
                summary_id: format!("refusal.meaning.{error_code}"),
                summary: meaning.into(),
            },
            what_this_cannot_establish: LimitsSection {
                epistemic_flags: flags,
                limits,
            },
            how_to_replay: ReplaySection {
                commitments,
                reference_values: vec![],
                replay_command: format!(
                    "ailee-verify {} --help",
                    ctx.driver.command_name()
                ),
                required_offline_artifacts: vec![
                    "Original evidence files (retained separately)".into(),
                    "Independently obtained caller pins".into(),
                ],
                replay_note: "Help lists the options only. Reuse the exact refused input, original arguments and independent pins offline. Compare the exit status and error code. The code alone cannot reconstruct those inputs.".into(),
            },
        },
        report_sha256: String::new(),
    })
}

pub fn from_lifecycle(stage: LifecycleStage, ctx: &RenderContext) -> Result<EvidenceReport> {
    let (status, headline, summary, meaning, retry_note): (Status, String, &str, &str, &str) = match stage {
        LifecycleStage::Declined => (
            Status::Indeterminate,
            "Request declined before verification.".into(),
            "The operator closed the request. No verified result is available.",
            "Check the original case for the stage at closure and whether files had already been released.",
            "Consult the original request log before taking further action.",
        ),
        LifecycleStage::Refused => (
            Status::Indeterminate,
            "Request outside session limits.".into(),
            "Request was refused due to session limits, pause state, or duplicate ID; evidence was not evaluated.",
            "This reflects workspace admission limits, not a cryptographic failure of the evidence files.",
            "Consult the original request log before taking further action.",
        ),
        LifecycleStage::Cancelled => (
            Status::Indeterminate,
            "Check cancelled before completion.".into(),
            "The case records a cancellation without a verified result.",
            "The cancellation says nothing about the validity of the evidence.",
            "Do not treat cancellation as a pass or failure.",
        ),
        LifecycleStage::Expired => (
            Status::Indeterminate,
            "Request or session window expired.".into(),
            "The dispatch deadline elapsed before a signed delivery completed.",
            "No new verification result was issued. Previously delivered receipts remain replayable offline.",
            "Historical replay applies only to already-delivered receipts.",
        ),
        LifecycleStage::Interrupted => (
            Status::Indeterminate,
            "Check interrupted after attempt reservation.".into(),
            "Execution stopped or timed out before a signed delivery was completed.",
            "The attempt slot remains consumed and no pass or failure verdict exists for the evidence files.",
            "Never automatically retry a consumed or interrupted attempt.",
        ),
        LifecycleStage::Indeterminate => (
            Status::Indeterminate,
            "Order or check is indeterminate.".into(),
            "The attempt marker was recorded before execution completed, leaving an indeterminate state.",
            "Cannot distinguish a host crash or timeout from invalid evidence. No verified result exists.",
            "Never automatically retry an indeterminate job.",
        ),
        LifecycleStage::Failed => (
            Status::Indeterminate,
            "Verification or protocol message check failed.".into(),
            "The request ended in stage failed without issuing a verified receipt.",
            "There is no accepted verification result here. Inspect native error logs locally if present without disclosing private evidence.",
            "Do not retry automatically.",
        ),
    };

    let mut commitments = Vec::new();
    push_opt_commitment(
        &mut commitments,
        "Manifest SHA-256",
        ctx.manifest_sha256.as_deref(),
        "sha256",
    );
    push_opt_commitment(
        &mut commitments,
        "Request or order pin",
        ctx.request_pin.as_deref(),
        "sha256",
    );
    commitments.push(CommitmentItem {
        label: "Native report commitment".into(),
        value: "none (no signed delivery completed)".into(),
        kind: "status".into(),
    });

    let flags = base_epistemic_flags();
    let limits = vec![
        LimitItem {
            id: "limit.lifecycle.no_verdict".into(),
            topic: "No evidence verdict".into(),
            text: "A lifecycle stop does not prove the underlying evidence files are valid, invalid, authentic, or fraudulent.".into(),
        },
        LimitItem {
            id: "limit.lifecycle.reservation".into(),
            topic: "Slot reservation vs. work completed".into(),
            text: "Using an attempt slot does not establish that the check finished.".into(),
        },
    ];

    let mut scope_items = vec![
        LabelValue {
            label: "Driver".into(),
            value: format!("{} ({})", ctx.driver.display_name(), ctx.driver.as_str()),
        },
        LabelValue {
            label: "Lifecycle stage".into(),
            value: stage.as_str().into(),
        },
        LabelValue {
            label: "Retry permitted".into(),
            value: "false".into(),
        },
    ];
    if let Some(sz) = ctx.declared_input_bytes {
        scope_items.push(LabelValue {
            label: "Declared input size".into(),
            value: format!("{} bytes", fmt_u64(sz)),
        });
    }

    Ok(EvidenceReport {
        version: REPORT_VERSION.into(),
        derived_only: true,
        authoritative: false,
        generator: gen_meta()?,
        redaction: make_redaction(ctx),
        provenance: make_provenance(
            ctx,
            "lifecycle-status",
            None,
            None,
            Some(stage.as_str().into()),
            None,
        ),
        verdict: Verdict {
            outcome: String::new(), evidence_basis: String::new(), boundary: String::new(),
            status,
            headline_id: format!("lifecycle.{}", stage.as_str()),
            headline,
            policy_notice: Some(retry_note.into()),
            result_issued: false,
            retry_permitted: false,
        },
        sections: Sections {
            what_was_checked: ScopeSection {
                summary_id: "lifecycle.scope".into(),
                summary: summary.into(),
                items: scope_items,
            },
            verified_finding: FindingSection {
                status,
                summary: summary.into(),
                checks: vec![ClaimCheck {
                    id: "native_verification".into(),
                    label: ctx.driver.predicate().into(),
                    status: if status == Status::Failure {
                        CheckStatus::Failure
                    } else {
                        CheckStatus::NotChecked
                    },
                    detail: format!("Ended in lifecycle stage '{}'.", stage.as_str()),
                }],
            },
            what_this_means: MeaningSection {
                summary_id: format!("lifecycle.meaning.{}", stage.as_str()),
                summary: meaning.into(),
            },
            what_this_cannot_establish: LimitsSection {
                epistemic_flags: flags,
                limits,
            },
            how_to_replay: ReplaySection {
                commitments,
                reference_values: vec![],
                replay_command: format!(
                    "ailee-verify {} --help",
                    ctx.driver.command_name()
                ),
                required_offline_artifacts: vec![
                    "Retained private case directory".into(),
                    "Original evidence files and separate pins".into(),
                ],
                replay_note: format!("Inspect the saved case for this status. There is no result to replay. Help only describes a separate offline check. {retry_note}"),
            },
        },
        report_sha256: String::new(),
    })
}
