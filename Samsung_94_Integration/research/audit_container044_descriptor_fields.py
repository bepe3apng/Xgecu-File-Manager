"""Diagnostic descriptor-window storage hypothesis; stop before submit or rejection."""
from pathlib import Path
wrapper=Path(__file__).with_name("trace_container044_descriptor_setup.py").read_text()
marker='exec(compile(source,str(Path(__file__)),"exec"))'
prefix,separator,suffix=wrapper.rpartition(marker)
assert separator and not suffix.strip()
exec(compile(prefix+suffix,str(Path(__file__)),"exec"))
needle="ctx=0x20030000"
assert source.count(needle)==1
source=source.replace(needle,"u.mem_map(0x41200000,0x1000)\n"+needle)
needle="def ch(uc,a,size,data):"
assert source.count(needle)==1
source=source.replace(needle,"descriptor_observations=[]\n"+needle)
needle=" executed+=1;counts[a]+=1;tail.append(hex(a))"
assert source.count(needle)==1
source=source.replace(needle,needle+'''
 if a in (0x6a78,0xaa0):
  pointer=uc.reg_read(UC_ARM_REG_R8) if a==0x6a78 else uc.reg_read(UC_ARM_REG_R2)
  observation={'pc':hex(a),'descriptor_pointer':hex(pointer),'registers':{name:hex(uc.reg_read(reg)) for name,reg in [('r0',UC_ARM_REG_R0),('r1',UC_ARM_REG_R1),('r4',UC_ARM_REG_R4),('r7',UC_ARM_REG_R7),('r9',UC_ARM_REG_R9)]}}
  if 0x41200000<=pointer<0x41200a00:
   observation['descriptor_words']=[hex(x) for x in struct.unpack('<20I',bytes(uc.mem_read(pointer,80)))]
  descriptor_observations.append(observation)
  boundaries.append({'kind':'descriptor_guard' if a==0x6a78 else 'before_submit','pc':hex(a)})
  uc.emu_stop()
''')
needle="report={'id':'044','source_sha256':r['sha256'],"
assert source.count(needle)==1
source=source.replace(needle,needle+"\n 'descriptor_observations':descriptor_observations,")
source=source.replace("'Original descriptor-table and bitmap initializers executed; descriptor MMIO remains unmapped; no controller behavior modeled.',","'Descriptor window mapped as zero-initialized plain storage solely to inspect original field construction. Hardware register semantics unproven; no submit or completion simulated.',")
exec(compile(source,str(Path(__file__)),"exec"))
