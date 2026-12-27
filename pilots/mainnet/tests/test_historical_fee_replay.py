"""Archive adapter unit tests do not need or fetch external data."""
import csv,io,json
import pytest
from pilots.mainnet import chain_view as cv,historical_fee_replay as h,federated_shadow as s

def csv_text(fields,rows):
    buf=io.StringIO();w=csv.DictWriter(buf,fieldnames=fields);w.writeheader();w.writerows(rows)
    return buf.getvalue()

def provider(t,r,who="AUGUR"):
    return {"ESTIMATED_AT":t,"PROVIDER":who,"BLOCK_TARGET":json.dumps([{"block_target":3,"fee_rate":r}]),
            "TIME_TARGET":"[]","CONFIDENCE":"80"}

def test_timestamp_cannot_truncate_a_future_submillisecond():
    with pytest.raises(cv.ViewRefused):h.timestamp("2025-01-01 00:30:00.000001")
    assert h.timestamp("2025-01-01 00:30:00.001")==h.START+s.HORIZON_MS+1

def test_latest_invalid_quote_does_not_reuse_old_valid_rate():
    rows=[provider("2025-01-01 00:23:00",2000),provider("2025-01-01 00:29:59",999999),
          provider("2025-01-01 00:30:00.001",1234),provider("2025-01-03 15:30:01",2000)]
    q,n,amb=h.load_quotes(csv_text(rows[0].keys(),rows))
    assert h.START+s.HORIZON_MS not in q["AUGUR"] and n==4 and amb==0

def test_same_timestamp_conflict_excludes_the_entire_slot():
    rows=[provider("2025-01-01 00:29:00",2000),provider("2025-01-01 00:29:00",3000),
          provider("2025-01-03 15:30:01",2000)]
    q,_,amb=h.load_quotes(csv_text(rows[0].keys(),rows))
    assert h.START+s.HORIZON_MS not in q["AUGUR"] and amb==1

def test_archive_range_can_not_be_replaced(tmp_path):
    file=tmp_path/"range";file.write_bytes(b"not an archive")
    with pytest.raises(cv.ViewRefused):h.decode_member(file,h.PROVIDER_RANGE_PIN,"fee_provider_estimates.csv",False)


@pytest.mark.parametrize("stamp", ["2025-01-01 00:30:00.0000001", "2025-01-01 00:30:00.0010009"])
def test_iso_parser_must_not_truncate_beyond_microseconds(stamp):
    with pytest.raises(cv.ViewRefused):
        h.timestamp(stamp)


def test_fixed_holdout_must_not_silently_shrink_at_edges(monkeypatch):
    from pilots.mainnet.tests import qualify_federated_shadow as gate
    import sys
    from pilots.mainnet.tests.test_federated_shadow import example
    rows = [example(t=h.TEST_START+s.HORIZON_MS), example(t=h.TEST_END)]
    monkeypatch.setattr(sys, "argv", ["gate", "--archive-dir", "unused"])
    monkeypatch.setattr(h, "extract", lambda *_: ({"AUGUR": rows}, {}))
    monkeypatch.setattr(gate, "train", lambda *_: pytest.fail("incomplete fixed interval reached training"))
    with pytest.raises(cv.ViewRefused):
        gate.main()
