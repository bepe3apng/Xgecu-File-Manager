"""Original initializer followed by bounded NVIC enable semantics; no IRQ delivery."""
from pathlib import Path
wrapper=Path(__file__).with_name("trace_container044_initialized_queue.py").read_text()
marker='exec(compile(source,str(Path(__file__)),"exec"))'
assert wrapper.count(marker)==1
exec(compile(wrapper.replace(marker,""),str(Path(__file__)),"exec"))
needle="u.hook_add(UC_HOOK_CODE,ch);u.hook_add(UC_HOOK_MEM_INVALID,invalid)"
assert source.count(needle)==1
addition="""
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm import ARM_OP_MEM
import unicorn.arm_const as arm_regs
nvic_enabled=[0]*8
nvic_events=[]
nd=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);nd.detail=True
u.mem_map(0xe000e000,0x1000)
def nr(uc, reg):
 name=nd.reg_name(reg)
 aliases={'sb':'R9','sl':'R10','fp':'R11','ip':'R12'}
 return uc.reg_read(getattr(arm_regs,'UC_ARM_REG_'+aliases.get(name,name.upper())))
def nh(uc,a,size,data):
 ins=next(nd.disasm(bytes(uc.mem_read(a,size)),a),None)
 if ins is None or ins.mnemonic not in ('ldr','ldr.w','str','str.w'):return
 if len(ins.operands)<2 or ins.operands[1].type!=ARM_OP_MEM:return
 op=ins.operands[1].mem
 if op.index:return
 addr=(nr(uc,op.base)+op.disp)&0xffffffff
 if not 0xe000e000<=addr<0xe000f000:return
 bank=None;clear=False
 if 0xe000e100<=addr<0xe000e120:bank=(addr-0xe000e100)//4
 if 0xe000e180<=addr<0xe000e1a0:bank=(addr-0xe000e180)//4;clear=True
 if bank is None or addr%4:
  boundaries.append({'kind':'unmodeled_core_register','address':hex(addr),'pc':hex(a)});uc.emu_stop();return
 if ins.mnemonic.startswith('ldr'):
  uc.mem_write(addr,struct.pack('<I',nvic_enabled[bank]))
  value=nvic_enabled[bank]
 else:
  value=nr(uc,ins.operands[0].reg)
  nvic_enabled[bank]=(nvic_enabled[bank]&~value if clear else nvic_enabled[bank]|value)&0xffffffff
 if len(nvic_events)<64:nvic_events.append({'pc':hex(a),'instruction':ins.mnemonic,'address':hex(addr),'value':hex(value)})
u.hook_add(UC_HOOK_CODE,nh)
"""
source=source.replace(needle,addition+"\n"+needle)
needle="report={'id':'044','source_sha256':r['sha256'],"
assert source.count(needle)==1
source=source.replace(needle,needle+"\n 'nvic_model':{'initial_enabled':'all zero; diagnostic assumption','semantics':'ISER sets bits; ICER clears bits; both read enable state; no IRQ delivery','events':nvic_events},")
needle="'No persistent write, cold reload, full CID route or successful RPMB reset established.'"
assert source.count(needle)==1
source=source.replace(needle,"'Only NVIC enable-register banks modeled. Initial interrupt enable state assumed zero; no IRQ delivered.',"+needle)
exec(compile(source,str(Path(__file__)),"exec"))
