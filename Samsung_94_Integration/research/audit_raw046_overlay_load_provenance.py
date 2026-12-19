"""Static SHA-bound046 overwrite/loader dependencies. No runtime reachability claim."""
from pathlib import Path
import json,hashlib,struct
from capstone import *
from capstone.arm import *
ROOT=Path(__file__).resolve().parents[1];OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
row=next(x for x in json.loads((ROOT/'catalog.json').read_text())['images'] if x['id']=='046')
b=(ROOT/row['file']).read_bytes();assert hashlib.sha256(b).hexdigest()==row['sha256']
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);cs.detail=True
windows=[]
for lo,hi in [(0x4132c,0x41374),(0x413c0,0x41416),(0x4dfe2,0x4e024),(0x4e024,0x4e0a2),(0x42792,0x42798),(0x4b0ec,0x4b0f4),(0x5a480,0x5a48c),(0x5b16c,0x5b178)]:
 insns=[]
 for i in cs.disasm(b[lo-0x40000:hi-0x40000],lo):
  literals=[]
  for o in i.operands:
   if o.type==ARM_OP_MEM and o.mem.base==ARM_REG_PC:
    a=((i.address+4)&~3)+o.mem.disp;off=a-0x40000
    if 0<=off<=len(b)-4:literals.append(dict(address=hex(a),value=hex(struct.unpack_from('<I',b,off)[0])))
  insns.append(dict(pc=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str,literals=literals))
 windows.append(dict(start=hex(lo),end=hex(hi),instructions=insns))
report=dict(id='046',source_sha256=row['sha256'],coordinate_space='original image explicitly placed at0x40000',windows=windows,findings=['0x4e040 loads destination0x5a480 into r6.','0x4e088 calls0x4c3b4 with r3=r6 for full chunks; final chunk uses0x20030000 then native memcpy0x4e072 with r0=r6.','Destination advances by0x3800 for each successful full chunk (r8=14, shift10).','Descriptor selection uses r0+r1*12 with fields+0x38,+0x3c,+0x40; caller0x413e4 selects index4.','0x4dfe2 calls0x5b170 and then0x5a480 before initializing CID pointer through0x42792. Those target bytes may depend on loaded code.','Native isolated initializer0x42792 writes pointer0x60d30 through0x4b0ec, but this does not complete prerequisites or prove startup reachability.'],limitations=['Halfword/window disassembly is static evidence, not validated CFG or a full runtime map.','Loading backend0x4c3b4, selected metadata descriptor, source blocks and loaded extent are not established.','Do not equate original bytes at0x5a480/0x5b170 with runtime contents after loader execution.','CID dispatch diagnostic from audit_raw046_cid_native_context.json validates the original-file suffix only; it does not prove that loaded firmware executes that suffix.','No storage controller completion, permanent RPMB reset or cold reload established.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps({k:v for k,v in report.items() if k!='windows'},indent=2))
print('CALLER_DESCRIPTOR_LITERALS',[(i['pc'],i['literals']) for w in windows[:2] for i in w['instructions'] if i['literals']])
