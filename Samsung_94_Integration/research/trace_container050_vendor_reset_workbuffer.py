"""Extend vendor diagnostic with write-only workbuffer; retain strict external read guard."""
from pathlib import Path
import hashlib,json
from unicorn import UC_PROT_WRITE
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
p=Path(__file__).with_name('trace_container050_vendor_reset_save_boundary.py')
source=p.read_text(encoding='utf-8').split('\nr=dict(')[0]
old="ns['phase'][0]='diagnostic_vendor_reset'"
assert source.count(old)==1
source=source.replace(old,old+"\n u.mem_map(0x2001c000,0x1000,UC_PROT_WRITE)")
old="after=bytes(u.mem_read(context,len(marker)))"
assert source.count(old)==1
source=source.replace(old,old+"\n workbuffer=bytes(u.mem_read(0x2001c000,0x80))")
old="key_bytes_unchanged=True,"
assert source.count(old)==1
source=source.replace(old,"workbuffer_prefix=workbuffer.hex(),"+old)
ns={'__file__':str(Path(__file__)),'UC_PROT_WRITE':UC_PROT_WRITE}
exec(compile(source,str(p)+'[write-only workbuffer]','exec'),ns)
cases=ns['cases']
for c in cases:
 assert c['error'] is None,c
 if c['gate']=='0x40' and c['argument']=='0xfac0051':
  assert c['stop_pc']!='0x45fd4'
  assert c['events'],c
  assert c['events'][0]['kind']=='unsupplied_read_stopped_before_instruction',c
r=dict(id='050',source_sha256=ns['ns']['ns']['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),parent_script_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),cases=cases,limitations=['Parent vendor diagnostic retained: explicit staged parts, synthetic context and BOOT gate, native context/metadata initializers.','Only workbuffer page 0x2001c000 is additionally mapped write-only. No external read response is provided.','CPU external reads retain original strict code guard; buffer snapshot is host inspection only.','No NVIC state, IRQ, helper success, controller completion or NAND ID supplied.','Buffer construction is not persistent storage. Continuous startup and independent cold read remain unverified.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),cases=[{k:c[k] for k in ('argument','gate','instructions','stop_pc','events','reached','error')} for c in cases]),indent=2))
