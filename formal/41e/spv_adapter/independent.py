"""Second offline mainnet header arithmetic oracle. No adapter imports."""
import hashlib
import struct
GENESIS='000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f'
LIMIT=int('00000000'+'ff'*28,16)
def sha2(x):return hashlib.sha256(hashlib.sha256(x).digest()).digest()
def require(p,why):
    if not p:raise ValueError(why)
def check(data,clock):
    require(len(data)%80==0,"oracle length")
    count=len(data)//80;hashes=[];bits=[];times=[];works=0;ret=[]
    for i in range(count):
        b=data[80*i:80*(i+1)];version,prev,root,t,nb,nonce=struct.unpack('<I32s32sIII',b);hh=sha2(b)
        require(hh[::-1].hex()==GENESIS if i==0 else prev==hashes[-1],"oracle genesis/linkage")
        if i==0:require(prev==bytes(32) and nb==0x1d00ffff,"oracle genesis fields")
        require(t<=clock+7200,"oracle future time")
        if i:
            previous_times=sorted(times[max(0,i-11):i]);require(t>previous_times[len(previous_times)//2],"oracle median time")
            if i%2016:require(nb==bits[-1],"oracle unchanged bits")
            else:
                span=times[-1]-times[i-2016];clamped=max(302400,min(4838400,span));old=bits[-1]
                old_value=(old&0x7fffff)*256**((old>>24)-3)
                expected=min(LIMIT,old_value*clamped//1209600)
                buf=expected.to_bytes(32,'big').lstrip(b'\0')
                if buf[0]>=128:buf=b'\0'+buf
                expectedbits=len(buf)*2**24+int.from_bytes(buf[:3].ljust(3,b'\0'),'big')
                require(nb==expectedbits,"oracle retarget")
                ret.append(dict(height=i,bits=f'{nb:08x}',span=span))
        exp=nb>>24;mantissa=nb&0x7fffff
        require(not nb&0x800000 and exp>=3,"oracle target encoding")
        target=mantissa*256**(exp-3)
        require(0<target<=LIMIT and int.from_bytes(hh[::-1],'big')<=target,"oracle work")
        works+=((1<<256)-1-target)//(target+1)+1
        hashes.append(hh);bits.append(nb);times.append(t)
    return hashes,works,ret
