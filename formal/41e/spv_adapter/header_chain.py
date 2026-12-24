"""Optional offline Bitcoin header-continuity evidence; no full-node semantics."""
from dataclasses import dataclass
import hashlib
import struct
from typing import Optional

GENESIS='000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f'
POW_LIMIT=(1<<224)-1  # Bitcoin Core mainnet powLimit, not its rounded compact encoding.
def need(ok,reason):
    if not ok:raise ValueError(reason)
def dsha(b):return hashlib.sha256(hashlib.sha256(b).digest()).digest()
def compact_target(bits,pow_limit):
    need(type(bits) is int and 0<=bits<=0xffffffff,'BITS_RANGE')
    size=bits>>24;word=bits&0x007fffff
    if size<=3:word>>=8*(3-size);target=word
    else:target=word<<(8*(size-3))
    negative=word!=0 and bool(bits&0x00800000)
    overflow=word!=0 and (size>34 or (word>0xff and size>33) or (word>0xffff and size>32))
    need(not negative,'NEGATIVE_TARGET');need(not overflow,'OVERFLOW_TARGET')
    need(target!=0,'ZERO_TARGET');need(target<=pow_limit,'ABOVE_POW_LIMIT')
    return target
def target_compact(target):
    need(type(target) is int and 0<target<1<<256,'TARGET_RANGE')
    size=(target.bit_length()+7)//8
    mantissa=target<<(8*(3-size)) if size<=3 else target>>(8*(size-3))
    if mantissa&0x00800000:mantissa>>=8;size+=1
    return (size<<24)|mantissa
def work(target):return (1<<256)//(target+1)
@dataclass(frozen=True)
class Params:
    name:str;genesis_hash:str;pow_limit:int;genesis_bits:int;interval:int;timespan:int;no_retarget:bool=False
MAINNET=Params('MAINNET_GENESIS_ANCHORED',GENESIS,POW_LIMIT,0x1d00ffff,2016,1209600)
@dataclass(frozen=True)
class Header:
    raw:bytes
    hash:bytes
    previous:bytes
    merkle:bytes
    timestamp:int
    bits:int
    @property
    def display_hash(self):return self.hash[::-1].hex()
def parse(raw):
    need(type(raw) is bytes and len(raw)==80,'HEADER_LENGTH')
    return Header(raw,dsha(raw),raw[4:36],raw[36:68],int.from_bytes(raw[68:72],'little'),int.from_bytes(raw[72:76],'little'))
def next_bits(headers,params):
    height=len(headers);last=headers[-1]
    if params.no_retarget or height%params.interval:return last.bits
    actual=last.timestamp-headers[height-params.interval].timestamp
    span=min(params.timespan*4,max(params.timespan//4,actual))
    target=compact_target(last.bits,params.pow_limit)
    return target_compact(min(params.pow_limit,target*span//params.timespan))
def verify_chain(data:bytes,now:int,params:Params=MAINNET):
    need(type(data) is bytes and 80<=len(data)<=80*100000 and len(data)%80==0,'CHAIN_LENGTH')
    need(type(now) is int and now>=0,'TRUSTED_CLOCK')
    if params.name=='MAINNET_GENESIS_ANCHORED':need(params==MAINNET,'MAINNET_PARAMS_CHANGED')
    headers=[];chainwork=0;retargets=[]
    for offset in range(0,len(data),80):
        h=parse(data[offset:offset+80]);height=len(headers)
        target=compact_target(h.bits,params.pow_limit)
        if height==0:
            need(h.display_hash==params.genesis_hash and h.previous==b'\0'*32 and h.bits==params.genesis_bits,'ANCHOR_MISMATCH')
        else:
            need(h.previous==headers[-1].hash,'PREVIOUS_HASH_MISMATCH')
            times=sorted(x.timestamp for x in headers[-11:]);need(h.timestamp>times[len(times)//2],'MEDIAN_TIME_PAST')
            expected=next_bits(headers,params);need(h.bits==expected,'UNEXPECTED_DIFFICULTY')
            if height%params.interval==0 and not params.no_retarget:
                retargets.append(dict(height=height,bits=f'{h.bits:08x}',span=headers[-1].timestamp-headers[height-params.interval].timestamp))
        need(h.timestamp<=now+7200,'FUTURE_TIMESTAMP')
        need(int.from_bytes(h.hash,'little')<=target,'INSUFFICIENT_POW')
        chainwork+=work(target);headers.append(h)
    return headers,chainwork,retargets

def observe(candidates,now,target_height,min_confirmations,min_work,max_age,params=MAINNET):
    """Conservative admission for the declared set of two local evidence reports.
    Never confers full block validity, mainnet finality, or execution authority.
    """
    need(type(now) is int and type(target_height) is int and target_height>=0 and
         type(min_confirmations) is int and min_confirmations>=1 and type(min_work) is int and min_work>0 and type(max_age) is int and max_age>=0,'POLICY_CONTEXT')
    boundary=dict(external_execution_authorized=False,full_node_validated=False,bitcoin_settlement=False,
                  header_continuity_only=True,eclipse_resistance_established=False,network_profile=params.name)
    verified=[];reasons={}
    need(type(candidates) is list and len(candidates)==2 and len({x['provider'] for x in candidates})==2,'DISTINCT_PROVIDER_INVENTORY')
    for x in candidates:
        try:
            need(type(x['observed_at']) is int and 0<=now-x['observed_at']<=max_age,'STALE_OR_FUTURE_OBSERVATION')
            headers,cw,_=verify_chain(x['headers'],now,params)
            need(type(x['claimed_height']) is int and x['claimed_height']==len(headers)-1 and x['claimed_hash']==headers[-1].display_hash,'UNVERIFIED_TIP_CLAIM')
            need(cw>=min_work and len(headers)-1-target_height>=min_confirmations,'WORK_OR_DEPTH_FLOOR')
            verified.append((x['provider'],headers,cw))
            reasons[x['provider']]='HEADER_CHAIN_VERIFIED'
        except (ValueError,TypeError,KeyError) as e:reasons[x['provider']]=str(e)
    if len(verified)!=2:return dict(verdict='HOLD_PROVIDER_EVIDENCE',provider_status=reasons,boundary=boundary)
    best=sorted(verified,key=lambda x:x[2],reverse=True)[0];other=next(x for x in verified if x[0]!=best[0])
    a,b=best[1],other[1]
    common=-1
    for i,(x,y) in enumerate(zip(a,b)):
        if x.hash!=y.hash:break
        common=i
    fork=common<min(len(a),len(b))-1
    if fork and (len(a)-1-common<=min_confirmations or a[target_height].hash!=b[target_height].hash or best[2]==other[2]):
        return dict(verdict='HOLD_COMPETING_POW_FORK',common_height=common,provider_status=reasons,boundary=boundary)
    return dict(verdict='OBSERVED_VALID_HEADER_CHAIN_ONLY',best_provider=best[0],best_tip_height=len(a)-1,best_tip_hash=a[-1].display_hash,
                target_hash=a[target_height].display_hash,chainwork_hex=f'{best[2]:064x}',provider_status=reasons,boundary=boundary)
