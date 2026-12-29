"""Count real journey controls independently from journey_26.cjs counter increments."""

import json, sys
from pathlib import Path
from collections import Counter


def read(p):
    return json.loads(p.read_bytes())


def paid(folder, width):
    path = folder / (str(width) + ".jsonl")
    rows = [json.loads(x) for x in path.read_text().splitlines()]
    counts = Counter(row["scope"] for row in rows if row["role"] == "customer")
    memo = sum(row["control"] == "req-question" for row in rows)
    signer = sum(row["scope"] == "sign-form" and row["role"] == "signer" for row in rows)
    to_result = (
        counts["screen1-request-form"] - memo + counts["screen2-quote-form"] + counts["screen2-evidence-form"]
    )
    receipt = (
        counts["screen3-review-form"]
        + counts["screen3-accept-form"]
        + counts["screen3-submit-form"]
        + sum(row["control"] == "screen3-confirm-btn" for row in rows)
    )
    prefs = counts["screen3-wallet-prefs"] + counts["s3-wallet-prefs-form"]
    refusal = counts["revise-estimate"] + counts["screen3-revise-form"]
    assert (to_result, receipt, signer, prefs, refusal, memo, sum(counts.values())) == (6, 7, 2, 8, 4, 1, 26)
    return dict(
        to_verified_result=to_result,
        after_result_to_paid_receipt=receipt,
        full_customer=to_result + receipt,
        signer_decisions=signer,
        combined=to_result + receipt + signer,
        memo=memo,
        preferences_exercise=prefs,
        fee_refusal_exercise=refusal,
        excluded_lab_mining=sum(r["scope"] == "lab-box" for r in rows),
        all_customer_test_events=sum(counts.values()),
    )


def compare(gates, baseline=None):
    result = {}
    for width, device in [(1360, "desktop"), (375, "mobile")]:
        p = paid(gates / "paid", width)
        if baseline:
            assert p == paid(baseline, width)
        free = read(gates / "free" / device / "browser.json")
        tip = read(gates / "free" / ("tip-" + device) / "browser.json")
        actions = [x["eventsToResult"] for x in free["receipts"]]
        assert actions == [4, 5, 5, 5, 5]
        seq = [v for _, v in tip["actions"]]
        assert seq[seq.index("optional") : seq.index("again")] == ["optional", "skip"]
        seq = seq[seq.index("optional", seq.index("again")) : seq.index("back")]
        assert seq == ["optional", "amount", "tip", "amount", "tip"]
        result[device] = dict(
            paid=p,
            baseline_matches=bool(baseline),
            free_default=actions[0],
            free_with_service_change=actions[1],
            free_wallet_calls=free["walletCalls"],
            optional_decline_after_open=1,
            optional_tip_review=len(seq) - 2,
            excluded_invalid_amount_test=2,
            external_wallet_actions_counted=False,
            external_signer_reload_excluded=True,
        )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    assert __debug__
    compare(Path(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv) > 2 else None)
