"""Read-only exact string/absolute xref audit of archived x86 sections."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
ROOT=Path(__file__).resolve().parents[1]
SRC=Path(r"F:\XGecu_prog\reverse\samsung_fw_research\runtime_14040_1793978164495631100")
OUT=Path(__file__).with_suffix('.json')
assert not OUT.exists(),'Preserve existing evidence'
meta=json.loads((SRC/'sections.json').read_text())
sections={}
for s in meta['sections']:
 p=SRC/(s['section'][1:]+'.bin');b=p.read_bytes()
 assert len(b)==s['size'] and hashlib.sha256(b).hexdigest()==s['sha256']
 sections[s['section']]=(int(s['va'],16),b)
base,code=sections['.text']
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
terms=['[MMC] RPMB OK response= %x, expected %x','Write counter has expired','MAC error on block #%d','Cannot read RPMB write counter','New CID','Setting Service Mode','eMMC Final Operation Done','FastMMCCore::mmc_init']
rows=[]
for term in terms:
 for enc in ('ascii','utf-16le'):
  needle=term.encode(enc)
  for sec,(va,b) in sections.items():
   pos=0
   while True:
    off=b.find(needle,pos)
    if off<0:break
    pos=off+1;addr=va+off;refs=[];at=0;packed=struct.pack('<I',addr)
    while True:
     hit=code.find(packed,at)
     if hit<0:break
     at=hit+1;candidates=[]
     for start in range(max(0,hit-12),hit+1):
      i=next(md.disasm(code[start:hit+20],base+start,count=1),None)
      if not i or not (start<=hit and start+i.size>=hit+4):continue
      if not any(o.type in (1,2,3) and ((o.type==2 and o.imm & 0xffffffff==addr) or (o.type==3 and o.mem.disp & 0xffffffff==addr)) for o in i.operands):continue
      candidates.append(dict(pc=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str))
     # Windows from candidate boundary are local decode, not established function CFG.
     likely=next((x for x in candidates if x['mnemonic']=='push'),None)
     start=int(likely['pc'],16)-base if likely else hit
     window=[dict(pc=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str) for i in md.disasm(code[start:start+128],base+start)]
     refs.append(dict(operand_offset=hex(hit),candidates=candidates,forward_window=window))
    rows.append(dict(term=term,encoding=enc,section=sec,offset=hex(off),va=hex(addr),absolute_text_refs=refs))
report=dict(source_sections=meta['sections'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),strings=rows,limitations=['Absolute operand occurrences and local x86 decoding are candidate xrefs, not established function reachability.','Archived runtime sections are read only; no library or device is executed.','No persistence, vendor reset, or firmware transfer is established by strings.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'output':str(OUT),'strings':[{'term':r['term'],'va':r['va'],'refs':[x['candidates'] for x in r['absolute_text_refs']]} for r in rows]},ensure_ascii=False))
