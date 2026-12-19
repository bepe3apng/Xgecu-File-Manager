"""Diagnostic synthetic IRQ delivery; does not model a controller event or storage."""
from pathlib import Path
import contextlib,io,json,runpy,struct
from unicorn import UcError,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
# Reuse the actual partial startup and submission setup, preserving its evidence.
with contextlib.redirect_stdout(io.StringIO()):
 state=runpy.run_path(str(BASE/'research/trace_family_e_save019_runtime.py'))
u=state['u'];STOP=state['STOP']
pending_pc=u.reg_read(UC_ARM_REG_PC)
cpu=u.context_save()
handshake_before=struct.unpack('<I',u.mem_read(0x20070f14,4))[0]
completion_before=struct.unpack('<I',u.mem_read(0x706cc,4))[0]
vector=struct.unpack_from('<I',state['b'],46*4)[0]
assert vector==0x44375
assert struct.unpack('<I',u.mem_read(0x20070038,4))[0]==0x4c4d5
u.reg_write(UC_ARM_REG_SP,0x3001d000);u.reg_write(UC_ARM_REG_LR,STOP|1)
# Invoke the real vector as a function on a separate diagnostic stack.
u.emu_start(vector,0x4c4d4,count=20000)
assert u.reg_read(UC_ARM_REG_PC)==0x4c4d4
assert u.reg_read(UC_ARM_REG_R0)==0x20070000
assert u.reg_read(UC_ARM_REG_R1)==0
error=None
try:u.emu_start(0x4c4d5,STOP,count=30000)
except UcError as exc:error=str(exc)
irq_pc=u.reg_read(UC_ARM_REG_PC)
handshake_after=struct.unpack('<I',u.mem_read(0x20070f14,4))[0]
completion_after=struct.unpack('<I',u.mem_read(0x706cc,4))[0]
result=dict(id='019',source_sha256=state['row']['sha256'],status='DIAGNOSTIC_SYNTHETIC_IRQ',pending_submission_pc=hex(pending_pc),vector_index=46,vector_entry=hex(vector),dispatcher='0x55662',callback='0x4c4d4',callback_descriptor='0x20070000',callback_slot=0,irq_returned=irq_pc==STOP,irq_end_pc=hex(irq_pc),error=error,handshake_before=handshake_before,handshake_after=handshake_after,completion_address='0x706cc',completion_before=completion_before,completion_after=completion_after,controller_result_bytes_modified=False,hardware_operations=False,persistence_verified=False,limits=['IRQ delivery is synthetic and deliberately independent of controller execution.','No descriptor status, handshake or controller success response is injected.','The original submission CPU context is restored; its memory may reflect the diagnostic callback.','A callback reached by synthetic IRQ does not establish real completion or persistent storage.'])
u.context_restore(cpu)
(BASE/'research/family_e_irq019.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
print(json.dumps(result,indent=2))
