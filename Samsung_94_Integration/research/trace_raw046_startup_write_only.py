"""Native046 startup with write-only register backing; no peripheral read values."""
from pathlib import Path
wrapper=Path(__file__).with_name('trace_raw046_native_initializer.py').read_text(encoding='utf-8')
marker="exec(compile(source,str(Path(__file__)),'exec'))"
prefix,sep,suffix=wrapper.rpartition(marker);assert sep and not suffix.strip()
exec(compile(prefix,str(Path(__file__)),'exec'))
needle="u.reg_write(UC_ARM_REG_SP,struct.unpack_from('<I',image,0)[0])"
assert source.count(needle)==1
source=source.replace(needle,"u.mem_map(0x40000000,0x20000,UC_PROT_WRITE)\n"+needle)
source=source.replace("'No CID command, persistent RPMB reset or cold reload established.'","'Register window0x40000000..0x40020000 accepts writes only; all CPU reads forbidden. This does not model register side effects or hardware completion.','No CID command, persistent RPMB reset or cold reload established.'")
exec(compile(source,str(Path(__file__)),'exec'))
