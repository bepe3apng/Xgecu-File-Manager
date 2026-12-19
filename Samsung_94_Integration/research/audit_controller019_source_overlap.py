"""Track candidate source bytes across original reset scatter, no alias assumption."""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/controller019_source_overlap.json'
assert not output.exists(),'Preserve prior evidence'
catalog=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
row=next(r for r in catalog['images'] if r['id']=='019')
raw=(BASE/row['file']).read_bytes()
assert hashlib.sha256(raw).hexdigest()==row['sha256']
count=4067;start=0x1e000;end=0x20200
original=raw[start:end]
bitmap_start=0x40000+start+2*count
bitmap_end=bitmap_start+2*((count+15)//16)
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
u.mem_map(0,0x100000);u.mem_write(0x40000,raw)
u.mem_map(0x20000000,0x80000);u.mem_map(0x30000000,0x20000)
u.mem_map(0xe000e000,0x1000);u.mem_map(0x40004000,0x1000)
stages=[]
def snapshot(label):
 data=bytes(u.mem_read(0x40000+start,len(original)))
 overlay=bytes(u.mem_read(0x60200,0x2000))
 stages.append(dict(stage=label,source_sha256=hashlib.sha256(data).hexdigest(),changed_source_bytes=sum(x!=y for x,y in zip(data,original)),overlay_sha256=hashlib.sha256(overlay).hexdigest(),overlay_nonzero_bytes=sum(bool(x) for x in overlay),overlay_magic=overlay[:4].hex()))
def code(uc,pc,size,user):
 if pc==0x401a6:
  snapshot('before_scatter_to_'+hex(uc.reg_read(UC_ARM_REG_R1)))
u.hook_add(UC_HOOK_CODE,code)
sp,entry=struct.unpack_from('<II',raw);u.reg_write(UC_ARM_REG_SP,sp)
u.emu_start(entry,0x4025c,count=100000)
assert u.reg_read(UC_ARM_REG_PC)==0x4025c
snapshot('after_full_scatter')
post=bytes(u.mem_read(0x5e000,0x2200))
assert post[:0x2000]==original[:0x2000]
assert post[0x2000:]==bytes(0x200)
assert bytes(u.mem_read(0x60200,0x2000))==bytes(0x2000)
def decode(p):
 return [struct.unpack_from('<H',p,2*i)[0]|(((p[2*count+i//8]>>(i%8))&1)<<16) for i in range(count)]
before_words=decode(original);after_words=decode(post)
changed_words=[i for i,(a,b) in enumerate(zip(before_words,after_words)) if a!=b]
assert changed_words and all((before_words[i]^after_words[i])==0x10000 for i in changed_words)
assert len(stages)==6 and stages[2]['changed_source_bytes']==0 and stages[3]['changed_source_bytes']>0
report=dict(id='019',source_sha256=row['sha256'],status='PASS_RESET_OVERWRITES_NATIVE_MAPPED_CANDIDATE_TAIL',scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),arm_load_base='0x40000',candidate_file_range=['0x1e000','0x20200'],candidate_native_range=['0x5e000','0x60200'],bitmap_native_range=[hex(bitmap_start),hex(bitmap_end)],overwritten_candidate_range=['0x60000','0x60200'],low16_words_preserved=True,decoded_words_changed=len(changed_words),changed_word_indices=changed_words,stages=stages,hardware_operations=False,persistence_verified=False,confirmed=['Original BSS clear record at 0x5bfc8 overwrites the last0x200 bytes of candidate controller source under native ARM mapping.','This destroys high bits of some decoded words while preserving all low16 data words.','The same BSS clear overwrites all8192 bytes of OVLY at native address0x60200.'],limits=['Assumes only the established ARM image load at0x40000; no hardware alias or external loader is modeled.','Does not exclude another initial mapping/copy established before reset, or a later reload from storage.','The source file remains intact; only emulated memory changes.','This establishes a missing loading precondition, not its provider, address map or timing.','No positive handshake, controller ISA execution, physical write, persistence or cold reload verified.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(output),bitmap=report['bitmap_native_range'],changed_bytes=stages[-1]['changed_source_bytes'],changed_decoded_words=len(changed_words),stages=stages)))
