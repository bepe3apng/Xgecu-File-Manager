"""Apply native OV04 BOOT initializer before staged reference backend."""
from pathlib import Path
wrapper=Path(__file__).with_name("audit_container044_descriptor_fields.py").read_text()
marker='exec(compile(source,str(Path(__file__)),"exec"))'
prefix,separator,suffix=wrapper.rpartition(marker)
assert separator and not suffix.strip()
exec(compile(prefix+suffix,str(Path(__file__)),"exec"))
needle="ctx=0x20030000"
assert source.count(needle)==1
source=source.replace(needle,'''
u.mem_protect(0x18000,0x7000,UC_PROT_ALL)
u.mem_write(0x18fe8,b[0x2c000:0x31b74])
u.mem_protect(0x18000,0x7000,UC_PROT_READ|UC_PROT_EXEC)
u.reg_write(UC_ARM_REG_SP,0x2007f000)
u.reg_write(UC_ARM_REG_LR,0x30001)
u.emu_start(0x1982f,0x30000,count=10000)
assert u.reg_read(UC_ARM_REG_PC)==0x30000
assert bytes(u.mem_read(0x20000000,4))==b'BOOT'
assert bytes(u.mem_read(0x2000002c,4))==bytes.fromhex('00ff0001')
'''+needle)
needle="  boundaries.append({'kind':'descriptor_guard' if a==0x6a78 else 'before_submit','pc':hex(a)})\n  uc.emu_stop()"
assert source.count(needle)==1
source=source.replace(needle,'''  boundaries.append({'kind':'descriptor_guard' if a==0x6a78 else 'before_submit','pc':hex(a)})
  if a==0xaa0:uc.emu_stop()
 if a==0x261c:
  boundaries.append({'kind':'diagnostic_entry','pc':hex(a)})
  uc.emu_stop()''')
needle="report={'id':'044','source_sha256':r['sha256'],"
assert source.count(needle)==1
source=source.replace(needle,needle+"""
 'native_metadata_initializer':{'entry':'0x1982e','cursor':bytes(u.mem_read(0x2000002c,4)).hex(),'geometry':bytes(u.mem_read(0x20007978,32)).hex(),'explicitly_staged_overlay':'OV04'},
""")
needle="'No persistent write, cold reload, full CID route or successful RPMB reset established.'"
assert source.count(needle)==1
source=source.replace(needle,"'Original OV04 BOOT initializer executed before handler; geometry remains zero and device query is not simulated.',"+needle)
exec(compile(source,str(Path(__file__)),"exec"))
