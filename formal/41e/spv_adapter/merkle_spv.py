"""Restricted pre-SegWit structurally parseable raw transaction hash inclusion."""
from header_chain import dsha,need
def legacy_tx(data):
    need(type(data) is bytes and 65<=len(data)<=100000,'TX_LENGTH_OR_64_BYTE_AMBIGUITY')
    p=0
    def take(n):
        nonlocal p
        need(0<=n<=len(data)-p,'TX_TRUNCATED');x=data[p:p+n];p+=n;return x
    def var():
        tag=take(1)[0]
        if tag<253:return tag
        n={253:2,254:4,255:8}[tag];v=int.from_bytes(take(n),'little')
        need(v>= {253:253,254:65536,255:4294967296}[tag],'NONCANONICAL_COMPACT_SIZE');return v
    take(4);ni=var();need(0<ni<=1000,'LEGACY_INPUT_COUNT_OR_WITNESS_MARKER')
    for _ in range(ni):take(36);take(var());take(4)
    no=var();need(0<no<=1000,'LEGACY_OUTPUT_COUNT')
    for _ in range(no):take(8);take(var())
    take(4);need(p==len(data),'TX_TRAILING_BYTES')
    return dsha(data)

def inclusion(raw_transaction,proof,index,tx_count,expected_root):
    """tx_count is supplied by a separately pinned context, not by the header."""
    need(type(tx_count) is int and 1<=tx_count<=100000 and type(index) is int and 0<=index<tx_count,'MERKLE_INDEX_COUNT')
    need(type(proof) is list and len(proof)<=32 and all(type(x) is bytes and len(x)==32 for x in proof),'MERKLE_PROOF_SHAPE')
    current=legacy_tx(raw_transaction);i=index;width=tx_count;step=0
    while width>1:
        need(step<len(proof),'MERKLE_PROOF_TRUNCATED')
        sibling=proof[step];step+=1
        padded=(i%2==0 and i+1>=width)
        if padded:need(sibling==current,'INVALID_ODD_PADDING')
        else:need(sibling!=current,'DUPLICATE_REAL_MERKLE_PAIR')
        current=dsha(current+sibling) if i%2==0 else dsha(sibling+current)
        i//=2;width=(width+1)//2
    need(step==len(proof) and current==expected_root,'MERKLE_ROOT_OR_LENGTH')
    return True
