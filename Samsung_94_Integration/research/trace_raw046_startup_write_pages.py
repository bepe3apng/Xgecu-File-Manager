"""Continuous046 startup: record peripheral writes; never supply CPU read values."""
from pathlib import Path
source=Path(__file__).with_name('trace_raw046_native_startup.py').read_text(encoding='utf-8')
old="events.append(dict(kind='native_application_initializer_boundary',pc=hex(a)));uc.emu_stop()"
assert source.count(old)==1
source=source.replace(old,"events.append(dict(kind='native_application_initializer_entered',pc=hex(a)));phase[0]='application_initializer'")
old="def invalid(uc,access,address,size,value,data):\n events.append"
new="""write_pages=[]
def invalid(uc,access,address,size,value,data):
 if access==UC_MEM_WRITE_UNMAPPED and ((0x40000000<=address and address+size<=0x50000000) or (0xe000e000<=address and address+size<=0xe000f000)):
  page=address&~0xfff
  uc.mem_map(page,0x1000,UC_PROT_WRITE)
  write_pages.append(dict(page=hex(page),first_write_pc=hex(uc.reg_read(UC_ARM_REG_PC)),address=hex(address),size=size))
  return True
 events.append"""
assert source.count(old)==1
source=source.replace(old,new)
source=source.replace("phase=phase[0],instructions=","phase=phase[0],write_only_pages=write_pages,instructions=")
source=source.replace("'Bounded execution stops before application initializer0x41432 or at first absent dependency.'","'Continuous reset/scatter/application execution. Peripheral pages are allocated WRITE-only on first write; side effects unmodeled, all CPU reads forbidden. First missing read stops execution.'")
exec(compile(source,str(Path(__file__)),'exec'))
