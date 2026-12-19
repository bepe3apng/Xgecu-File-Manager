"""Independent byte decoder for original046 native scatter decompression."""
from pathlib import Path
import hashlib,json,struct
source=Path(__file__).with_name('trace_raw046_native_startup.py').read_text(encoding='utf-8').split('snapshots=[]')[0]
exec(compile(source,str(Path(__file__)),'exec'))
assert u.reg_read(UC_ARM_REG_PC)==0x41432
src=0x43fec-0x40000;start=src;out=bytearray();tokens=0;kinds={'literal_bytes':0,'zero_bytes':0,'backreference_bytes':0}
external_reads=[]
def prior_byte(index):
 if 0<=index<len(out):return out[index]
 address=0x66c00+index
 if 0x66800<=address<0x66c00:
  source_address=0x43bec+address-0x66800
  origin='preceding_native_copy'
 else:
  source_address=address;origin='initial_staged_image'
 assert 0x40000<=source_address<0x40000+len(image)
 external_reads.append(dict(destination_read=hex(address),source_address=hex(source_address),origin=origin,produced_bytes=len(out)))
 return image[source_address-0x40000]
def byte():
 global src
 assert start<=src<len(image)
 value=image[src];src+=1;return value
while len(out)<0x364:
 tokens+=1;assert tokens<=0x364
 tag=byte();literal=tag&7
 if literal==0:literal=byte()
 run=tag>>4
 if run==0:run=byte()
 assert literal>=1
 for _ in range(literal-1):out.append(byte());kinds['literal_bytes']+=1
 if tag&8:
  distance=byte();run+=2
  for _ in range(run):out.append(prior_byte(len(out)-distance));kinds['backreference_bytes']+=1
 else:
  out.extend(bytes(run));kinds['zero_bytes']+=run
 assert len(out)<=0x364+512
# Native routine tests the destination limit only after a whole token.
# Subsequent clear begins at0x66f64 and may erase the overrun.
produced_bytes=len(out);overrun=bytes(out[0x364:]);out=out[:0x364]
native=bytes(u.mem_read(0x66c00,0x364))
assert bytes(out)==native
assert struct.unpack_from('<I',out,0xfc)[0]==0x48484848
report=dict(id='046',source_sha256=row['sha256'],independent_decoder=dict(source_start='0x43fec',source_end=hex(src+0x40000),consumed_bytes=src-start,destination='0x66c00',compared_bytes=len(out),produced_bytes=produced_bytes,overrun_bytes=len(overrun),overrun_sha256=hashlib.sha256(overrun).hexdigest(),overrun_native_execution_checked=False,sha256=hashlib.sha256(out).hexdigest(),tokens=tokens,byte_kinds=kinds,all_bytes_match_native_scatter=True,reads_outside_produced_output=external_reads,self_contained_stream=not external_reads,dispatch_slot_0x66cfc='0x48484848'),decoder_instruction_range=dict(start='0x401bc',end='0x40216',sha256=hashlib.sha256(image[0x1bc:0x216]).hexdigest()),limitations=['Decoder implements literal/zero/backreference semantics from original Thumb routine, independent of Unicorn execution. Agreement validates this decompressed byte range, not physical loading or later initialization.','Original image is explicitly staged at0x40000. Native reset executes only to0x41432.','Slot0x66cfc differs from original-file pointer0x70c1d; later writer/registration remains unproved.','No full CID route, permanent RPMB reset or independent cold storage read established.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8');print(json.dumps(report,indent=2))
