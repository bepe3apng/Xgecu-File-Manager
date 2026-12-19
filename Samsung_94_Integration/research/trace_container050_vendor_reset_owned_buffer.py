"""Permit only source-checked native-produced 16-byte external scratch readback."""
from pathlib import Path
import hashlib,json
from unicorn import UC_PROT_READ,UC_PROT_WRITE
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
parent=Path(__file__).with_name('trace_container050_vendor_reset_save_boundary.py')
setup=Path(__file__).with_name('trace_container050_startup_dependencies.py')
setup_text=setup.read_text(encoding='utf-8').split('# Main transfer is explicitly staged')[0]
guard='if 0x20000000<=address<0x50000000 or 0xe0000000<=address:'
assert setup_text.count(guard)==1
setup_text=setup_text.replace(guard,'if (0x20000000<=address<0x50000000 or 0xe0000000<=address) and not (0x2001c06c<=address<=0x2001c078):')
source=parent.read_text(encoding='utf-8').split('\nr=dict(')[0]
old="setup.read_text(encoding='utf-8').split('# Main transfer is explicitly staged')[0]"
assert source.count(old)==1
source=source.replace(old,'setup_text')
old="ns['phase'][0]='diagnostic_vendor_reset'"
source=source.replace(old,old+"\n u.mem_map(0x2001c000,0x1000,UC_PROT_READ|UC_PROT_WRITE)\n owned=[]")
old="def mark(uc,pc,size,_):"
source=source.replace(old,old+"""
  if pc==0x45ffa:
   origin=uc.reg_read(UC_ARM_REG_R0)
   assert 0x40000<=origin and origin+16<=0x90000
   owned.append(dict(source=hex(origin),expected=bytes(uc.mem_read(origin,16)).hex()))
  if pc==0x46000:
   assert len(owned)==1
   assert bytes(uc.mem_read(0x2001c06c,16)).hex()==owned[0]['expected']
   owned[0]['native_copy_checked']=True
  if pc==0x4a504:
   assert owned and owned[0].get('native_copy_checked')
""")
source=source.replace("key_bytes_unchanged=True,","owned_buffer_provenance=list(owned),key_bytes_unchanged=True,")
ns={'__file__':str(Path(__file__)),'setup_text':setup_text,'UC_PROT_READ':UC_PROT_READ,'UC_PROT_WRITE':UC_PROT_WRITE}
exec(compile(source,str(parent)+'[native-owned scratch]','exec'),ns)
cases=ns['cases']
for c in cases:
 if c['argument']=='0xfac0051' and c['gate']=='0x40':
  assert c['owned_buffer_provenance'][0]['native_copy_checked']
  assert c['stop_pc']=='0x461cc' and len(c['events'])==1,c
  assert c['events'][0]['kind']=='unmodeled_access' and c['events'][0]['address']=='0x2001f09c',c
  assert c['error']=='Invalid memory write (UC_ERR_WRITE_UNMAPPED)',c
 else:
  assert c['error'] is None,c
r=dict(id='050',source_sha256=ns['ns']['ns']['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),parent_script_sha256=hashlib.sha256(parent.read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(setup.read_bytes()).hexdigest(),cases=cases,limitations=['Diagnostic vendor entries, staged parts and synthetic context/gate retained; native initializers do not prove cold BOOT loading.','Only external reads starting at 0x2001c06c..0x2001c078 are allowed; corresponding 16 bytes copied by native LDM/STM are checked before consumer.','No hardware response, NVIC enable state, IRQ, callback or completion supplied.','Scratch provenance proves RAM data flow only; no persistent backend or independent cold read verified.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),cases=[{k:c[k] for k in ('argument','gate','instructions','stop_pc','events','reached','owned_buffer_provenance','error')} for c in cases]),indent=2))
