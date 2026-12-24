"""Actual archived historical mainnet headers, independent replay and synthetic fork controls."""
import argparse
import copy
import datetime
import hashlib
import json
import struct
from pathlib import Path
import header_chain as h
import merkle_spv as m
import independent as oracle
HERE=Path(__file__).resolve().parent
P=HERE/'test_vectors'
DATA_PIN='fab7806edc2d4482f4cb225a4f90bd11db9d3aee525c76754c31e9f6217c7b77'
TARGET_HASH='000000004f2886a170adb7204cb0c7a824217dd24d11a74423d564c4e0904967'
WORK_FLOOR=138576143207614
def need(x,msg):
    if not x:raise ValueError(msg)
def raw(x):return json.dumps(x,sort_keys=True,separators=(',',':'))+'\n'
def reject(name,fn,reason,results):
    try:fn()
    except ValueError as e:need(str(e)==reason,name+' wrong rejection: '+str(e));results[name]=reason
    else:raise ValueError(name+' accepted')
def candidate(label,data,clock,params=h.MAINNET):
    hh,_,_=h.verify_chain(data,clock,params)
    return dict(provider=label,headers=data,observed_at=clock,claimed_height=len(hh)-1,claimed_hash=hh[-1].display_hash)
def mutate(data,i,off,value):
    at=i*80+off;return data[:at]+value+data[at+len(value):]
def mine(prev,root,t,bits,limit):
    target=h.compact_target(bits,limit)
    for nonce in range(10000):
        header=struct.pack('<I32s32sIII',1,prev,root,t,bits,nonce)
        if int.from_bytes(h.dsha(header),'little')<=target:return header
    raise ValueError('synthetic easy-work bound')
def synthetic_chain():
    limit=(1<<255)-1;bits=0x207fffff
    genesis=mine(bytes(32),hashlib.sha256(b'synthetic genesis').digest(),1000,bits,limit)
    p=h.Params('SYNTHETIC_EASY_POW_NOT_MAINNET',h.parse(genesis).display_hash,limit,bits,4,40)
    def branch(label,times):
        chain=[h.parse(genesis)]
        for i,t in enumerate(times,1):
            nb=h.next_bits(chain,p)
            block=mine(chain[-1].hash,hashlib.sha256(f'{label}:{i}'.encode()).digest(),t,nb,limit)
            chain.append(h.parse(block))
        return b''.join(x.raw for x in chain)
    hard=branch('hard',[1001,1002,1003,1004,1005])
    easy=branch('easy',[1010,1100,1200,1201,1202,1203,1204])
    ha,cwa,_=h.verify_chain(hard,2000,p);hb,cwb,_=h.verify_chain(easy,2000,p)
    need(len(ha)<len(hb) and cwa>cwb,'fixture does not distinguish work from height')
    ca=candidate('shorter_higher_work',hard,2000,p);cb=candidate('longer_lower_work',easy,2000,p)
    selected=h.observe([ca,cb],2000,0,1,1,10,p)
    need(selected['verdict']=='OBSERVED_VALID_HEADER_CHAIN_ONLY' and selected['best_provider']=='shorter_higher_work','height selected instead of work')
    held=h.observe([ca,cb],2000,0,5,1,10,p)
    need(held['verdict']=='HOLD_COMPETING_POW_FORK','valid competing fork not held')
    return dict(profile=p.name,shorter_height=len(ha)-1,shorter_work=cwa,longer_height=len(hb)-1,longer_work=cwb,
                best_by_work=selected['best_provider'],competing_fork_verdict=held['verdict'],common_height=held['common_height'])
def execute():
    sourcebytes=(P/'mainnet-source.json').read_bytes();need(hashlib.sha256(sourcebytes).hexdigest()=='fd4692082b29c2ce15f0a0839cadf5e11e4041223af37fe53485f646cae838d9','source metadata pin');source=json.loads(sourcebytes);data=(P/'mainnet-headers-0-32262.bin').read_bytes()
    need(hashlib.sha256(data).hexdigest()==DATA_PIN==source['header_bytes_sha256'],'historical byte pin')
    clock=int(datetime.datetime.fromisoformat(source['retrieved_at']).timestamp())
    headers,cw,ret=h.verify_chain(data,clock);hashes,other_cw,other_ret=oracle.check(data,clock)
    need(len(headers)==32263 and hashes==[x.hash for x in headers] and cw==other_cw==WORK_FLOOR and ret==other_ret,'independent header replay')
    need(headers[32256].display_hash==source['target_hash']==TARGET_HASH and headers[-1].display_hash==source['tip_hash'] and
         set(source['cross_provider_height_reports'].values())=={TARGET_HASH},'archived target reports')
    need(ret[-1]==dict(height=32256,bits='1d00d86a',span=1022578),'nontrivial retarget changed')
    results={}
    reject('negative_compact',lambda:h.compact_target(0x1d80ffff,h.POW_LIMIT),'NEGATIVE_TARGET',results)
    reject('zero_compact',lambda:h.compact_target(0x1d000000,h.POW_LIMIT),'ZERO_TARGET',results)
    reject('overflow_compact',lambda:h.compact_target(0x23010000,h.POW_LIMIT),'OVERFLOW_TARGET',results)
    reject('above_pow_limit',lambda:h.compact_target(0x1d010000,h.POW_LIMIT),'ABOVE_POW_LIMIT',results)
    reject('truncated_header',lambda:h.verify_chain(data[:-1],clock),'CHAIN_LENGTH',results)
    reject('floating_checkpoint',lambda:h.verify_chain(data[80:],clock),'ANCHOR_MISMATCH',results)
    reject('wrong_previous',lambda:h.verify_chain(mutate(data,10,4,bytes(32)),clock),'PREVIOUS_HASH_MISMATCH',results)
    median=sorted(x.timestamp for x in headers[89:100])[5]
    reject('equal_mtp',lambda:h.verify_chain(mutate(data,100,68,struct.pack('<I',median)),clock),'MEDIAN_TIME_PAST',results)
    reject('future_header',lambda:h.verify_chain(mutate(data,100,68,struct.pack('<I',clock+7201)),clock),'FUTURE_TIMESTAMP',results)
    reject('wrong_retarget',lambda:h.verify_chain(mutate(data,32256,72,struct.pack('<I',0x1d00ffff)),clock),'UNEXPECTED_DIFFICULTY',results)
    nonce=int.from_bytes(headers[1].raw[76:80],'little')^1
    reject('invalid_pow',lambda:h.verify_chain(mutate(data,1,76,struct.pack('<I',nonce)),clock),'INSUFFICIENT_POW',results)
    # Historical off-by-one span differs by 3 seconds but rounds to same bits.
    # Separate explicit arithmetic witness makes off-by-one bit drift observable.
    wrong_span=headers[32255].timestamp-headers[30241].timestamp
    wrong_bits=h.target_compact(h.compact_target(0x1d00ffff,h.POW_LIMIT)*wrong_span//1209600)
    synthetic_t=[1000,2000]+[2000]*2013+[1000000]
    class HeaderTime:
        def __init__(self,t,b):self.timestamp=t;self.bits=b
    vv=[HeaderTime(t,0x1d00ffff) for t in synthetic_t]
    expected=h.next_bits(vv,h.MAINNET)
    wrong=h.target_compact(h.compact_target(0x1d00ffff,h.POW_LIMIT)*(synthetic_t[-1]-synthetic_t[1])//1209600)
    need(expected!=wrong,'off-by-one arithmetic control ineffective')
    # Two transport labels replay identical archived header bytes as a gate
    # control; not a claim of two independent full-header source downloads.
    a=candidate('archive_replay_A',data,clock);b=candidate('archive_replay_B',data,clock)
    good=h.observe([a,b],clock,32256,6,WORK_FLOOR,60)
    need(good['verdict']=='OBSERVED_VALID_HEADER_CHAIN_ONLY' and good['target_hash']==TARGET_HASH,'header evidence control')
    gate={}
    for name,bad,now,floor,k in [
      ('unvalidated_tip',dict(b,claimed_height=32267),clock,WORK_FLOOR,6),
      ('stale_observation',dict(b,observed_at=clock-61),clock,WORK_FLOOR,6),
      ('future_observation',dict(b,observed_at=clock+1),clock,WORK_FLOOR,6),
      ('insufficient_work',b,clock,WORK_FLOOR+1,6),
      ('insufficient_confirmations',b,clock,WORK_FLOOR,7)]:
        r=h.observe([a,bad],now,32256,k,floor,60);need(r['verdict']=='HOLD_PROVIDER_EVIDENCE',name+' escaped');gate[name]=r
    # Actual historic block 170 inclusion, known raw legacy transaction and
    # pinned tx-count from the archived source metadata.
    need(headers[170].display_hash==source['block170_hash'] and source['transaction_index']==1 and len(source['txids'])==2,'block170 source')
    tx=bytes.fromhex(source['transaction_hex']);txid=m.legacy_tx(tx)
    need(txid[::-1].hex()==source['txids'][1],'raw txid')
    proof=[bytes.fromhex(source['txids'][0])[::-1]]
    need(m.inclusion(tx,proof,1,2,headers[170].merkle),'historical inclusion')
    need(oracle.sha2(proof[0]+oracle.sha2(tx))==headers[170].merkle,'independent Merkle root')
    reject('merkle_wrong_sibling',lambda:m.inclusion(tx,[bytes(32)],1,2,headers[170].merkle),'MERKLE_ROOT_OR_LENGTH',results)
    reject('merkle_real_duplicate',lambda:m.inclusion(tx,[txid],1,2,headers[170].merkle),'DUPLICATE_REAL_MERKLE_PAIR',results)
    reject('merkle_wrong_count',lambda:m.inclusion(tx,proof,1,1,headers[170].merkle),'MERKLE_INDEX_COUNT',results)
    reject('64_byte_ambiguity',lambda:m.legacy_tx(bytes(64)),'TX_LENGTH_OR_64_BYTE_AMBIGUITY',results)
    reject('witness_marker_or_zero_inputs',lambda:m.legacy_tx(tx[:4]+b'\0'+tx[5:]),'LEGACY_INPUT_COUNT_OR_WITNESS_MARKER',results)
    reject('merkle_extra_sibling',lambda:m.inclusion(tx,proof+[bytes(32)],1,2,headers[170].merkle),'MERKLE_ROOT_OR_LENGTH',results)
    # True odd-width padding is allowed; an arbitrary wrong duplicate is not.
    left=h.dsha(bytes(32)+bytes([1])*32);oddroot=h.dsha(left+h.dsha(txid+txid))
    need(m.inclusion(tx,[txid,left],2,3,oddroot),'legitimate odd-leaf padding')
    reject('odd_padding_wrong_hash',lambda:m.inclusion(tx,[bytes(32),left],2,3,oddroot),'INVALID_ODD_PADDING',results)
    return dict(schema='ailee-41e-anchored-header-lab-v1',scope='HISTORICAL_HEADER_CONTINUITY_NOT_FULL_NODE',
         mainnet_headers=len(headers),independent_exact_hashes=True,genesis=headers[0].display_hash,target_height=32256,target_hash=TARGET_HASH,
         tip_height=32262,tip_hash=headers[-1].display_hash,confirmations_above_target=6,chainwork_hex=f'{cw:064x}',retargets=ret,
         first_changed_bits='1d00d86a',historical_wrong_span=wrong_span,historical_wrong_bits=f'{wrong_bits:08x}',
         synthetic_correct_bits=f'{expected:08x}',synthetic_off_by_one_bits=f'{wrong:08x}',historical_tx_inclusion=dict(block_height=170,tx_index=1,tx_count=2,txid=txid[::-1].hex()),
         synthetic_forks=synthetic_chain(),rejected_mutations=results,provider_gate_holds=gate,provider_replay_control=good,
         external_execution_authorized=False,full_node_validated=False,bitcoin_settlement=False)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--check',action='store_true');a=ap.parse_args()
    data=raw(execute());target=HERE/'qualification.json'
    if a.check:need(target.read_text()==data,'historical reproduction changed')
    else:target.write_text(data)
    print(data,end='')
if __name__=='__main__':main()
