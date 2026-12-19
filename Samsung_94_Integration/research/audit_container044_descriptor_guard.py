"""Capture the original descriptor guard before diagnostic handling; offline."""
from pathlib import Path
p=Path(__file__).with_name("trace_container044_queue_nvic.py")
wrapper=p.read_text()
marker='exec(compile(source,str(Path(__file__)),"exec"))'
prefix, separator, suffix=wrapper.rpartition(marker)
assert separator and not suffix.strip()
exec(compile(prefix+suffix,str(Path(__file__)),"exec"))
needle="def ch(uc,a,size,data):"
assert source.count(needle)==1
source=source.replace(needle,"guard_observations=[]\n"+needle)
needle=" executed+=1;counts[a]+=1;tail.append(hex(a))"
assert source.count(needle)==1
source=source.replace(needle,needle+'''
 if a==0x6a78:
  regs={name:uc.reg_read(reg) for name,reg in [('sp',UC_ARM_REG_SP),('descriptor',UC_ARM_REG_R8),('type',UC_ARM_REG_R7),('flags',UC_ARM_REG_R9),('field',UC_ARM_REG_R4)]}
  descriptor=bytes(uc.mem_read(regs['descriptor'],0x28))
  stack=bytes(uc.mem_read(regs['sp'],0x38))
  guard_observations.append({'pc':hex(a),'registers':{k:hex(v) for k,v in regs.items()},'descriptor_hex':descriptor.hex(),'stack_words':[hex(x) for x in struct.unpack('<14I',stack)]})
  boundaries.append({'kind':'original_descriptor_guard_rejected','pc':hex(a)})
  uc.emu_stop()
''')
needle="report={'id':'044','source_sha256':r['sha256'],"
assert source.count(needle)==1
source=source.replace(needle,needle+"\n 'descriptor_guard':guard_observations,")
exec(compile(source,str(Path(__file__)),"exec"))
