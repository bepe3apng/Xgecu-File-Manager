"""SHA-bound comparison of archived low-address readback and archived stock firmware."""
from pathlib import Path
import json,hashlib
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix(".json");assert not OUT.exists()
P=ROOT.parent/"emmc_continue/hardware_reports/emmc_service_1794207082261521000_b92f89fb102b45f88e69d51fe576e457.rom.bin"
S=P.with_name(P.name.removesuffix(".rom.bin")+".stock.bin")
r=P.read_bytes();s=S.read_bytes()
assert hashlib.sha256(r).hexdigest()=="c4e87024025c83df52c0b1b2a724381ce9621ca1926071430be4533fff92e7e5"
assert hashlib.sha256(s).hexdigest()=="b572098ec98848d4580f52ccaba975fbe2f6fd1653967e1b9b24485994c4c2fa"
runs={}
for a in (0,0x4700,0x8a26,0xbd06,0xcbfc,0xcc20,0x113ec,0x17f90,0x181ac,0x1f000):
 needle=r[a:a+64];f=s.find(needle)
 assert f>=0 and s.find(needle,f+1)<0,(hex(a),"nonunique or missing")
 lo=a;fl=f;hi=a+64;fh=f+64
 while lo>0 and fl>0 and r[lo-1]==s[fl-1]:lo-=1;fl-=1
 while hi<len(r) and fh<len(s) and r[hi]==s[fh]:hi+=1;fh+=1
 key=(lo,hi,fl,fh)
 runs.setdefault(key,[]).append(hex(a))
ranges=[{"readback_start":hex(lo),"readback_end_exclusive":hex(hi),"stock_file_start":hex(fl),"stock_file_end_exclusive":hex(fh),"exact_bytes":hi-lo,"seed_addresses":seeds} for (lo,hi,fl,fh),seeds in sorted(runs.items())]
assert any(int(x["readback_start"],16)<=0xcbfc and 0xcc44<=int(x["readback_end_exclusive"],16) for x in ranges)
report={"readback":{"path":str(P),"sha256":hashlib.sha256(r).hexdigest(),"bytes":len(r)},"stock":{"path":str(S),"sha256":hashlib.sha256(s).hexdigest(),"bytes":len(s)},"maximal_exact_ranges":ranges,"conclusion":"Captured low-address bytes include exact archived stock firmware ranges; filename .rom.bin does not establish immutable Boot ROM provenance or independent explanation of044 startup.","limitations":["Exact byte identity does not alone determine silicon ROM versus loaded/aliased firmware mapping.","Both sources came from a different chip; neither supplies exact044 missing tail or pre-reset buffer.","The previously audited copy routine is present in the stock firmware and must not be treated as independent Boot ROM evidence."],"hardware_enabled":False,"persistence_verified":False}
OUT.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(report,indent=2))
