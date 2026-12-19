"""Original descriptor-table setup; stop at first unmodeled descriptor MMIO."""
from pathlib import Path
wrapper=Path(__file__).with_name("trace_container044_queue_nvic.py").read_text()
marker='exec(compile(source,str(Path(__file__)),"exec"))'
prefix,separator,suffix=wrapper.rpartition(marker)
assert separator and not suffix.strip()
exec(compile(prefix+suffix,str(Path(__file__)),"exec"))
needle="ctx=0x20030000"
assert source.count(needle)==1
source=source.replace(needle,'''
setup_entries=[]
for entry in (0xa04,0xd24):
 u.reg_write(UC_ARM_REG_SP,0x2007f000)
 u.reg_write(UC_ARM_REG_LR,0x30001)
 u.emu_start(entry|1,0x30000,count=10000)
 assert u.reg_read(UC_ARM_REG_PC)==0x30000
 setup_entries.append(hex(entry))
descriptor_pointers=list(struct.unpack('<8I',bytes(u.mem_read(0x20014138,32))))
assert descriptor_pointers==[0x41200000+0x140*i for i in range(8)]
assert struct.unpack('<I',bytes(u.mem_read(0x20014130,4)))[0]==0xffffffff
# The boot/main instructions must not become scratch memory through a null pointer.
u.mem_protect(0,0x40000,UC_PROT_READ|UC_PROT_EXEC)
ctx=0x20030000
''')
needle="report={'id':'044','source_sha256':r['sha256'],"
assert source.count(needle)==1
source=source.replace(needle,needle+"""
 'descriptor_setup':{'original_entries':setup_entries,'pointers':[hex(x) for x in descriptor_pointers],'free_bitmap':'0xffffffff','low_code_write_protected':True},
""")
needle="'Only NVIC enable-register banks modeled. Initial interrupt enable state assumed zero; no IRQ delivered.',"
assert source.count(needle)==1
source=source.replace(needle,needle+"\n 'Original descriptor-table and bitmap initializers executed; descriptor MMIO remains unmapped; no controller behavior modeled.',")
exec(compile(source,str(Path(__file__)),"exec"))
