use super::*;

fn prepared() -> (Lab, String, Value) {
    let l = Lab::new();
    let (pin, tick, head) = l.web_reviewed(10_000);
    l.write("log", l.ok("buyer", &["service", "journal"]));
    let review = [
        "service",
        "single-receipt",
        "check-review",
        "--delivery",
        "delivery",
        "--pin",
        &pin,
        "--trust",
        "trust",
        "--at",
        "120",
        "--evidence",
        ".",
        "--customer-journal",
        "log",
        "--customer-journal-head",
        &head,
    ];
    assert_eq!(l.ok("none", &review)["customer_review_tick"], tick);
    let mut wrong = review;
    wrong[16] = "bad";
    l.refuse("none", &wrong);
    let inv = l.ok(
        "worker",
        &[
            "service",
            "single-receipt",
            "invoice",
            "--delivery",
            "delivery",
            "--pin",
            &pin,
            "--trust",
            "trust",
            "--at",
            "120",
            "--evidence",
            ".",
            "--customer-reg",
            "buyer-reg",
            "--customer-review-tick",
            &tick.to_string(),
            "--customer-review-head",
            &head,
            "--fee-rate",
            "2",
            "--issued-at",
            "120",
            "--expires-at",
            "400",
            "--nonce",
            &"ee".repeat(32),
        ],
    );
    l.write("invoice", inv.clone());
    (l, pin, inv)
}

#[test]
fn invoice_preview_is_read_only_and_requires_review_payee_depth_and_window() {
    let (l, pin, inv) = prepared();
    let payee = p2wpkh(2);
    let view = [
        "service",
        "single-receipt",
        "inspect-invoice",
        "--invoice",
        "invoice",
        "--delivery",
        "delivery",
        "--pin",
        &pin,
        "--trust",
        "trust",
        "--at",
        "121",
        "--evidence",
        ".",
        "--payee",
        &payee,
        "--minimum-confirmations",
        "2",
    ];
    let before = l.ok("buyer", &["service", "journal"]);
    assert_eq!(l.ok("buyer", &view)["terms"], inv["body"]);
    for (key, value) in [
        ("--pin", "bad"),
        ("--payee", "bad"),
        ("--at", "400"),
        ("--minimum-confirmations", "3"),
    ] {
        let mut bad = view;
        bad[view.iter().position(|s| *s == key).unwrap() + 1] = value;
        l.refuse("buyer", &bad);
    }
    l.refuse("worker", &view);
    assert_eq!(l.ok("buyer", &["service", "journal"]), before);
    let saved = l.ok(
        "worker",
        &["service", "single-receipt", "recover", "--pin", &pin],
    );
    assert_eq!(saved["invoice"], inv);
}

#[test]
fn lost_acceptance_rebuilds_exact_psbt_and_checks_independent_policy() {
    let (l, pin, inv) = prepared();
    let (fund, change, payee) = (format!("{}:0", "aa".repeat(32)), p2wpkh(3), p2wpkh(2));
    let args = [
        "service",
        "single-receipt",
        "accept",
        "--invoice",
        "invoice",
        "--delivery",
        "delivery",
        "--pin",
        &pin,
        "--trust",
        "trust",
        "--at",
        "122",
        "--evidence",
        ".",
        "--funding-outpoint",
        &fund,
        "--funding-sat",
        "20000",
        "--change-address",
        &change,
        "--fee-rate",
        "2",
        "--max-fee-sat",
        "500",
        "--max-rate",
        "3",
        "--accepted-at",
        "122",
    ];
    let a = l.ok("buyer", &args);
    l.refuse("buyer", &args);
    let saved = l.ok(
        "buyer",
        &["service", "single-receipt", "recover", "--pin", &pin],
    );
    assert_eq!(saved["invoice"], inv);
    assert_eq!(saved["acceptance"], a["acceptance"]);
    assert_eq!(saved["plan"], a["plan"]);
    assert_eq!(saved["observe_only"], false);
    l.write("acc", saved["acceptance"].clone());
    let psbt = saved["plan"]["psbt"].as_str().unwrap();
    fs::write(l.path("psbt"), psbt).unwrap();
    let check = [
        "service",
        "single-receipt",
        "check-plan",
        "--invoice",
        "invoice",
        "--acceptance",
        "acc",
        "--psbt",
        "psbt",
        "--pin",
        &pin,
        "--payee",
        &payee,
        "--amount-sat",
        "10000",
        "--funding-outpoint",
        &fund,
        "--funding-sat",
        "20000",
        "--change-address",
        &change,
        "--max-fee-sat",
        "500",
        "--max-rate",
        "3",
        "--at",
        "123",
    ];
    let view = l.ok("none", &check);
    assert_eq!(view["receipt_commitment"], a["plan"]["receipt_commitment"]);
    assert_eq!(view["wallet_ownership_verified"], false);
    for (key, value) in [
        ("--pin", "bad"),
        ("--payee", &change[..]),
        ("--funding-outpoint", "bad"),
        ("--amount-sat", "9999"),
        ("--funding-sat", "20001"),
        ("--change-address", &payee[..]),
        ("--max-fee-sat", "499"),
        ("--max-rate", "2"),
        ("--at", "121"),
        ("--at", "400"),
    ] {
        let mut bad = check;
        bad[check.iter().position(|s| *s == key).unwrap() + 1] = value;
        l.refuse("none", &bad);
    }
    for bad in [format!("{psbt}AA"), psbt[1..].to_owned()] {
        fs::write(l.path("psbt"), bad).unwrap();
        l.refuse("none", &check);
    }
}
