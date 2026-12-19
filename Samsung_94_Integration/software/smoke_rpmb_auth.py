"""Focused counter authentication checks with synthetic frames and USB mocks."""
import hashlib
import io
import json
from types import SimpleNamespace
from unittest.mock import patch
from modes.emmc.rpmb_auth import verify_counter_response
from modes.emmc import rpmb

KEY=bytes(range(32))
NONCE=bytes(range(16))


def signed_frame(counter=37, result=0):
    frame=bytearray(512)
    frame[484:500]=NONCE
    frame[500:504]=counter.to_bytes(4,"big")
    frame[508:510]=result.to_bytes(2,"big")
    frame[510:512]=b"\x02\x00"
    # Independent explicit SHA-256 ipad/opad construction for the fixture.
    padded=KEY+bytes(32)
    inner=hashlib.sha256(bytes(x^0x36 for x in padded)+frame[228:512]).digest()
    frame[196:228]=hashlib.sha256(bytes(x^0x5c for x in padded)+inner).digest()
    return bytes(frame)


def rejected(call):
    try:call()
    except (RuntimeError,ValueError):return
    raise AssertionError("Invalid response was accepted")


class Device:
    def __init__(self,frame):self.frame=frame;self.writes=[]
    def write_pipe(self,ep,data):self.writes.append((ep,data));return len(data)
    def read_pipe(self,ep,size):
        assert ep==0x82
        return bytes(16)+self.frame[:496] if size==512 else self.frame[496:]


def service(frame):
    partitions=[]
    return SimpleNamespace(session=SimpleNamespace(dev=Device(frame),select_partition=partitions.append),
        partitions=partitions,result={},journal=io.StringIO(),save=lambda:None)


def main():
    for value in (0,37,0xffffffff):assert verify_counter_response(signed_frame(value),NONCE,KEY)==value
    for offset in (196,228,484,500,504,506,508,510):
        bad=bytearray(signed_frame());bad[offset]^=1
        rejected(lambda:verify_counter_response(bytes(bad),NONCE,KEY))
    rejected(lambda:verify_counter_response(signed_frame(),NONCE,bytes(32)))
    rejected(lambda:verify_counter_response(signed_frame(result=7),NONCE,KEY))
    rejected(lambda:verify_counter_response(signed_frame(),NONCE,KEY[:-1]))
    rejected(lambda:verify_counter_response(signed_frame()[:-1],NONCE,KEY))
    with patch.object(rpmb.secrets,"token_bytes",return_value=NONCE):
        good=service(signed_frame(0))
        item=rpmb.counter(good,"verified",auth_key=KEY)
        assert item["hmac_verified"] and item["counter"]==0
        assert good.partitions==["RPMB","USER"]
        assert KEY.hex() not in json.dumps(good.result) and KEY.hex() not in good.journal.getvalue()
        bad=service(signed_frame())
        rejected(lambda:rpmb.counter(bad,"wrong_key",auth_key=bytes(32)))
        assert bad.partitions==["RPMB","USER"]
        assert bad.result["rpmb_probes"][-1]["hmac_verified"] is False
        absent=service(signed_frame(result=7))
        rejected(lambda:rpmb.counter(absent,"key_absent",auth_key=KEY))
        assert absent.partitions==["RPMB","USER"]
        legacy=service(signed_frame(result=7))
        assert rpmb.counter(legacy,"legacy")["result"]==7
        invalid=service(signed_frame())
        rejected(lambda:rpmb.exchange(invalid,2,"invalid",auth_key=b"short"))
        assert invalid.session.dev.writes==[]
    print("PASS: authenticated counters, tampering, wrong/absent key, partition cleanup, legacy API; no USB")


if __name__=="__main__":main()
