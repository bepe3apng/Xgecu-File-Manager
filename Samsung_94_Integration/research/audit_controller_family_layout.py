"""Compare original 17-bit loader constants after real reset/scatter, without hardware."""
from pathlib import Path
import collections,hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from capstone.arm import ARM_OP_MEM,ARM_REG_PC
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_MEM_INVALID
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/controller_family_layout.json'
assert not output.exists(),'Preserve prior evidence'
catalog=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
reference=(BASE/next(r['file'] for r in catalog['images'] if r['id']=='019')).read_bytes()
signature=reference[0x1490a:0x14924]
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);cs.detail=True
rows=[]
def literal(instruction,raw):
 operands=[o for o in instruction.operands if o.type==ARM_OP_MEM and o.mem.base==ARM_REG_PC]
 assert len(operands)==1
 address=((instruction.address+4)&~3)+operands[0].mem.disp
 return struct.unpack_from('<I',raw,address-0x40000)[0]
for row in catalog['images']:
 raw=(BASE/row['file']).read_bytes()
 assert hashlib.sha256(raw).hexdigest()==row['sha256']
 found=raw.find(signature)
 if found<0:continue
 function=0x40000+found-26
 assert raw[found-26:found-24]==bytes.fromhex('70b5')
 instructions=list(cs.disasm(raw[found-26:found+230],function))
 count_pointer=literal(next(i for i in instructions if i.address==function+0x12),raw)
 bfi=next(i for i in instructions if i.mnemonic=='bfi' and i.op_str=='r0, r2, #0, #0xc')
 parameter_load=[i for i in instructions if i.address<bfi.address and i.mnemonic=='ldr' and i.op_str.startswith('r0, [pc')][-1]
 parameter_pointer=literal(parameter_load,raw)
 source=literal(next(i for i in instructions if i.address==function+4),raw)
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
 u.mem_map(0,0x100000);u.mem_write(0x40000,raw)
 u.mem_map(0x20000000,0x80000);u.mem_map(0x30000000,0x20000);u.mem_map(0xe000e000,0x1000)
 invalid=[]
 def bad(uc,access,address,size,value,user):
  invalid.append(dict(pc=hex(uc.reg_read(UC_ARM_REG_PC)),address=hex(address),access=access));return False
 u.hook_add(UC_HOOK_MEM_INVALID,bad)
 sp,entry=struct.unpack_from('<II',raw);assert entry==0x40181
 u.reg_write(UC_ARM_REG_SP,sp)
 try:u.emu_start(entry,0x80000,count=50000)
 except UcError:pass
 assert invalid and invalid[0]['address']=='0x40004000',(row['id'],invalid)
 count=int.from_bytes(u.mem_read(count_pointer,4),'little')
 parameter=int.from_bytes(u.mem_read(parameter_pointer,4),'little')
 assert 0<count<8192 and source==0x20030400
 meaningful=2*count+2*((count+15)//16)
 rounded=((meaningful+511)//512)*512
 # This adjacency-based candidate selection is explicit, not native loading.
 end=0x20200;start=end-rounded;packed=raw[start:end]
 assert raw[end:end+4]==b'OVLY' and len(packed)==rounded
 words=[struct.unpack_from('<H',packed,2*i)[0]|(((packed[2*count+i//8]>>(i%8))&1)<<16) for i in range(count)]
 assert parameter+44<count
 slots=words[parameter:parameter+44]
 rows.append(dict(id=row['id'],source_sha256=row['sha256'],loader=hex(function),count_pointer=hex(count_pointer),parameter_pointer=hex(parameter_pointer),word_count=count,parameter=hex(parameter),candidate_start=hex(start),candidate_end=hex(end),candidate_sha256=hashlib.sha256(packed).hexdigest(),source_buffer=hex(source),source_buffer_zero_after_partial_reset=not any(u.mem_read(source,rounded)),startup_boundary=invalid[0],slot_upper5=dict(collections.Counter(hex(v>>12) for v in slots)),slots=[hex(v) for v in slots],word_after_slots=hex(parameter+44),post_slots_prefix=[hex(v) for v in words[parameter+44:parameter+50]],candidate_type_targets={str(t):hex(slots[t]&0xfff) for t in (3,4,6)}))
assert len(rows)==11 and any(r['id']=='019' for r in rows)
groups=collections.defaultdict(list)
for r in rows:groups[r['candidate_sha256']].append(r['id'])
report=dict(status='PASS_ORIGINAL_RESET_CONSTANTS_CANDIDATE_LAYOUT_COMPARISON',scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),catalog_sha256=hashlib.sha256((BASE/'catalog.json').read_bytes()).hexdigest(),searched_images=94,matched_images=len(rows),signature_hex=signature.hex(),candidate_groups=dict(groups),images=rows,hardware_operations=False,persistence_verified=False,limits=['Exact instruction-byte signature covers eleven originals only; unmatched images are not claimed to lack controller code.','Only reset/scatter to first unmapped peripheral is executed; controller upload and program execution are not performed.','Candidate packed source inferred from rounded size before OVLY at raw 0x20200; transfer into RAM is unverified.','44-slot extent, type indexing, low12 targets and post-table entry are structural hypotheses, not proven ISA semantics.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(output),groups=dict(groups),images=[{k:r[k] for k in ('id','word_count','parameter','candidate_start','slot_upper5','candidate_type_targets','source_buffer_zero_after_partial_reset')} for r in rows])))
