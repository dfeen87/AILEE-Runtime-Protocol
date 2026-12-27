"""Bounded read-only excerpt of Block's public historical fee benchmark.

No third-party executable code, no whole 167 MB/3.8 GB archive extraction.
Exact range pins qualify a narrow historical replay only.
"""
from bisect import bisect_right
from collections import defaultdict
import csv
from datetime import datetime,timezone
import io
import json
from pathlib import Path
import re
import struct
import zlib

from . import chain_view as cv, federated_shadow as s

ARCHIVE_URL="https://pricing.bitcoin.block.xyz/benchmark_data_2025_jan_jun.zip"
ARCHIVE_ETAG="efe875f68071b0b9650ec1dfd80c1cb4-10"
BLOCK_RANGE_PIN="1de3caeba48737acee643eb22240336ab2daa24a2711b1ad2f5f3f09c19dccb7"
PROVIDER_RANGE_PIN="10a0c3e1e0656967567ce1495406bc61def29a7f6549f52082d6933e074ea90e"
PROVIDERS=("AUGUR","WHAT_THE_FEE","BLOCKSTREAM","BITCOINER_LIVE")
MAX_DECOMPRESSED=80_000_000

def need(ok,code):cv.require(ok,code)

def timestamp(text):
    # Source timestamps have no timezone suffix. Qualification interprets
    # them as UTC; millisecond precision prevents accepting future quotes.
    try:
        # fromisoformat silently truncates after six fractional digits.
        need(type(text) is str and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,3}0*)?", text),
            "ERR_HISTORICAL_TIMESTAMP")
        d=datetime.fromisoformat(text)
        need(d.tzinfo is None and d.microsecond%1000==0,"ERR_HISTORICAL_TIMESTAMP")
        d=d.replace(tzinfo=timezone.utc)
        epoch=datetime(1970,1,1,tzinfo=timezone.utc)
        delta=d-epoch
        return delta.days*86_400_000+delta.seconds*1000+delta.microseconds//1000
    except (ValueError,TypeError,AttributeError):
        raise cv.ViewRefused("ERR_HISTORICAL_TIMESTAMP") from None

START=timestamp("2025-01-01 00:00:00")
TRAIN_END=timestamp("2025-01-03 00:00:00")
# The final synthetic admission round closes at TRAIN_END + 60 seconds.
# Freeze the first subsequent 30-minute boundary before training.
TEST_START=TRAIN_END+s.HORIZON_MS
TEST_END=timestamp("2025-01-03 15:30:00")

def decode_member(path,pin,expected_name,complete):
    raw=cv.read_bounded(Path(path),3_000_000)
    need(cv.sha(raw)==pin and len(raw)>=30,"ERR_HISTORICAL_ARCHIVE_PIN")
    h=struct.unpack_from("<4s5H3L2H",raw)
    need(h[0]==b"PK\x03\x04" and h[2]==0 and h[3]==8 and h[9]<=128 and h[10]<=256,"ERR_HISTORICAL_ARCHIVE_HEADER")
    offset=30+h[9]+h[10]
    need(raw[30:30+h[9]]==expected_name.encode("ascii") and offset<len(raw),"ERR_HISTORICAL_ARCHIVE_MEMBER")
    try:
        z=zlib.decompressobj(-15);out=z.decompress(raw[offset:offset+h[7]],MAX_DECOMPRESSED+1)
    except zlib.error:raise cv.ViewRefused("ERR_HISTORICAL_ARCHIVE_COMPRESSION") from None
    need(0<len(out)<=MAX_DECOMPRESSED and not z.unconsumed_tail,"ERR_HISTORICAL_ARCHIVE_BOUND")
    if complete:
        need(z.eof and len(out)==h[8] and zlib.crc32(out)&0xffffffff==h[6],"ERR_HISTORICAL_ARCHIVE_CRC")
    else:
        # This source is a pinned compressed-prefix excerpt, not the full
        # member. Its full-member CRC cannot be claimed.
        need(not z.eof,"ERR_HISTORICAL_ARCHIVE_PREFIX")
        out=out[:out.rfind(b"\n")+1]
    return out.decode("utf-8","strict")

SKIP=object()

def extract_rate(row):
    name=row["PROVIDER"]
    if name not in PROVIDERS:return SKIP
    if name!="BLOCKSTREAM" and row["CONFIDENCE"]!="80":return SKIP
    if name=="BITCOINER_LIVE":
        hits=[v["fee_rate"] for v in json.loads(row["TIME_TARGET"]) if v.get("minutes_target")==30]
    else:
        hits=[v["fee_rate"] for v in json.loads(row["BLOCK_TARGET"]) if v.get("block_target")==3]
    if not hits:return SKIP
    if len(hits)!=1 or not cv.strict_int(hits[0],1,s.RATE_NORM_MSAT_VB):return None
    # Archive source stores sat/kB (numerically equal to msat/vB).
    return hits[0]

def load_quotes(text):
    quote_grid={p:{} for p in PROVIDERS};ambiguous=set();last=START-1;records=0
    reader=csv.DictReader(io.StringIO(text),strict=True)
    need(reader.fieldnames==["ESTIMATED_AT","PROVIDER","BLOCK_TARGET","TIME_TARGET","CONFIDENCE"],"ERR_HISTORICAL_PROVIDER_SCHEMA")
    try:
        for row in reader:
            t=timestamp(row["ESTIMATED_AT"])
            need(t>=last,"ERR_HISTORICAL_PROVIDER_ORDER");last=t;records+=1
            if t>TEST_END:break
            grid=((t+s.HORIZON_MS-1)//s.HORIZON_MS)*s.HORIZON_MS
            if grid>TEST_END or grid-t>s.MAX_QUOTE_LAG_MS:continue
            rate=extract_rate(row)
            if rate is SKIP:continue
            name=row["PROVIDER"];old=quote_grid[name].get(grid)
            if old is None or t>old.observed_ms:
                quote_grid[name][grid]=s.Quote(t,rate);ambiguous.discard((name,grid))
            elif t==old.observed_ms and rate!=old.rate_msat:
                ambiguous.add((name,grid))
    except (ValueError,csv.Error,KeyError,TypeError):
        # Fixed decision horizon stops well before the end of this archive
        # prefix, so a parse failure inside the selected interval is fatal.
        raise cv.ViewRefused("ERR_HISTORICAL_PROVIDER_PARSE") from None
    need(last>TEST_END,"ERR_HISTORICAL_PROVIDER_COVERAGE")
    for name,grid in ambiguous:quote_grid[name].pop(grid,None)
    for name,slots in quote_grid.items():quote_grid[name]={g:q for g,q in slots.items() if q.rate_msat is not None}
    return quote_grid,records,len(ambiguous)

def load_blocks(text):
    reader=csv.DictReader(io.StringIO(text),strict=True)
    need(reader.fieldnames==["HASH","_OCCURRED_AT","HEIGHT","PERCENTILE_FEE_RATES"],"ERR_HISTORICAL_BLOCK_SCHEMA")
    seen=set();labels=[];last=START-1
    try:
        for row in reader:
            t=timestamp(row["_OCCURRED_AT"])
            need(t>=last,"ERR_HISTORICAL_BLOCK_ORDER");last=t
            if t>TEST_END+s.HORIZON_MS:break
            height=int(row["HEIGHT"])
            if height in seen:continue
            seen.add(height)
            rates=[p["fee_rate"] for p in json.loads(row["PERCENTILE_FEE_RATES"]) if p.get("percentile")==50]
            if len(rates)==1 and cv.strict_int(rates[0],1,s.RATE_NORM_MSAT_VB):
                labels.append((t,rates[0]))
            else:
                # Preserve the first observation even when its label is
                # unusable; never skip to a favorable later block.
                labels.append((t,None))
    except (ValueError,csv.Error,KeyError,TypeError):raise cv.ViewRefused("ERR_HISTORICAL_BLOCK_PARSE") from None
    need(last>TEST_END+s.HORIZON_MS,"ERR_HISTORICAL_BLOCK_COVERAGE")
    return labels

def extract(directory):
    directory=Path(directory)
    q,records,ambiguous=load_quotes(decode_member(directory/"provider-range",PROVIDER_RANGE_PIN,"fee_provider_estimates.csv",False))
    labels=load_blocks(decode_member(directory/"block-range",BLOCK_RANGE_PIN,"block_fees.csv",True))
    times=[x[0] for x in labels]
    result={p:[] for p in PROVIDERS}
    for t in range(START+s.HORIZON_MS,TEST_END+1,s.HORIZON_MS):
        i=bisect_right(times,t)
        label=labels[i] if i<len(labels) and labels[i][0]<=t+s.HORIZON_MS else (None,None)
        if label[1] is None:label=(None,None)
        for p in PROVIDERS:
            current,prior=q[p].get(t),q[p].get(t-s.HORIZON_MS)
            if current is None or prior is None:continue
            s.features(current,prior,t)
            result[p].append(s.Example(t,current,prior,*label))
    return result,{"archive_url":ARCHIVE_URL,"archive_etag":ARCHIVE_ETAG,
        "block_range_sha256":BLOCK_RANGE_PIN,"provider_range_sha256":PROVIDER_RANGE_PIN,
        "provider_rows_scanned":records,"ambiguous_quote_slots_excluded":ambiguous,
        "first_label_profile":"first archived height observation p50; not inclusion proof",
        "source_units":"sat/kB numerically equal to msat/vB","timestamp_assumption":"UTC",
        "provider_quote_target":"3 blocks or 30-minute proxy, not exact live Mempool hourFee",
        "train_start_ms":START,"train_end_exclusive_ms":TRAIN_END,"test_start_inclusive_ms":TEST_START,"test_end_inclusive_ms":TEST_END,
        "providers":list(PROVIDERS),"rows_by_provider":{p:len(v) for p,v in result.items()}}
