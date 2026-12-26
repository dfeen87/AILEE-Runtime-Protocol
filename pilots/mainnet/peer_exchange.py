"""V50F test-first signed peer exchange scaffold."""
def pack_exchange(records,envelopes):
    raise NotImplementedError("V50F contract first")

def verify_exchange(package,contexts,expected_peer,expected_head,trust,trust_sha256,
                    raw_intent,commitment,bridge,admin,binaries,**pins):
    raise NotImplementedError("V50F contract first")

def reconcile(a_package,a_contexts,a_head,b_package,b_contexts,b_head,trust,trust_sha256,
              raw_intent,commitment,bridge,admin,binaries,**pins):
    raise NotImplementedError("V50F contract first")

def detect_equivocation(first,second,trust,trust_sha256):
    raise NotImplementedError("V50F contract first")

def frame(package):
    raise NotImplementedError("V50F contract first")

def read_frame(sock,deadline):
    raise NotImplementedError("V50F contract first")
