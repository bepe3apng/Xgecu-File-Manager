"""Recover GCC RTTI-linked FastMMCCore vtable candidates from archived sections."""
from pathlib import Path
import json,hashlib,struct,re
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT.parent/'reverse/samsung_fw_research/runtime_14040_1793978164495631100'
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
meta=json.loads((SRC/'sections.json').read_text());sections={}
for s in meta['sections']:
 b=(SRC/(s['section'][1:]+'.bin')).read_bytes()
 assert len(b)==s['size'] and hashlib.sha256(b).hexdigest()==s['sha256']
 sections[s['section']]=(int(s['va'],16),b)
def refs(val,code=False):
 needle=struct.pack('<I',val);out=[]
 for name,(va,b) in sections.items():
  if not code and name=='.text':continue
  at=0
  while True:
   at=b.find(needle,at)
   if at<0:break
   out.append((name,va+at));at+=1
 return out
def read(va,n):
 for base,b in sections.values():
  if base<=va and va+n<=base+len(b):return b[va-base:va-base+n]
 return b''
rows=[]
for sec,(va,b) in sections.items():
 if sec=='.text':continue
 for m in re.finditer(rb'[0-9]{2}FastMMCCore(?:_[A-Za-z0-9]+)?\x00',b):
  name=m.group()[:-1].decode();nameva=va+m.start();tis=[]
  for refsec,refva in refs(nameva):
   ti=refva-4;tables=[]
   for tablesec,table_ref in refs(ti):
    top=read(table_ref-4,4)
    if top!=b'\x00'*4:continue
    vptr=table_ref+4;raw=read(vptr,0x60)
    if len(raw)!=0x60:continue
    words=struct.unpack('<24I',raw)
    if sum(0x401000<=x<0x2029000 for x in words[:18])<12:continue
    code_refs=[hex(a) for s,a in refs(vptr,True) if s=='.text']
    tables.append(dict(vptr=hex(vptr),section=tablesec,methods={hex(i*4):hex(x) for i,x in enumerate(words)},text_operand_occurrences=code_refs))
   tis.append(dict(address=hex(ti),section=refsec,vtables=tables))
  rows.append(dict(name=name,name_va=hex(nameva),typeinfo_candidates=tis))
r=dict(source_sections=meta['sections'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),classes=rows,limitations=['RTTI layout, zero offset-to-top and executable pointer checks identify candidate primary vtables. Runtime object selection and constructor reachability require code verification.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(r,indent=2))
