"""Static SHA-bound route audit for raw046 CID and RPMB-like handlers."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix('.json'); assert not OUT.exists()
cat=json.loads((ROOT/'catalog.json').read_text(encoding='utf-8'))
row=next(x for x in cat['images'] if x['id']=='046')
image=(ROOT/row['file']).read_bytes(); assert hashlib.sha256(image).hexdigest()==row['sha256']
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)

def ins_at(addr):
    return next(md.disasm(image[addr-0x40000:addr-0x40000+4],addr,count=1),None)
def direct_callers(target):
    out=[]
    for off in range(0,len(image)-4,2):
        ins=ins_at(0x40000+off)
        if not ins or ins.mnemonic not in ('bl','b.w','blx'): continue
        try: dst=int(ins.op_str.lstrip('#'),16)
        except ValueError: continue
        if dst==target: out.append(hex(ins.address))
    return out

def window(start,end):
    return [dict(address=hex(i.address),mnemonic=i.mnemonic,op_str=i.op_str)
            for i in md.disasm(image[start-0x40000:end-0x40000],start)]
# The table is a runtime destination, not a literal file table. Record file literals
# that point at the table and the direct edges that are actually present in code.
targets=[0x42a14,0x432f0,0x44490,0x44604,0x44f72,0x4e024,0x598cc,0x5a858,0x70882]
report={
 'id':'046','source_sha256':row['sha256'],
 'static_edges':{hex(t):direct_callers(t) for t in targets},
 'cid_route':{
   'command_entry':'0x5a858','command26_call':'0x5a868','cid_handler':'0x42a14',
   'cid_handler_enabled_edges':['0x42a26→0x4b108','0x42a34→0x4b110','0x42a3c→0x4b1f0','0x42a56→0x40aca','0x42a5c→0x598cc'],
   'disabled_edge':'0x42a68→0x59938','diagnostic_enabled_flag':'0x41','normal_flag':'0x40'},
 'rpmb_route':{
   'candidate_handler':'0x432f0','counter_or_context_write':'0x43308..0x4331a',
   'save_wrapper':'0x4331c→0x44604','save_dispatch':'0x44604→0x44490',
   'save_entry_callers':direct_callers(0x44604),
   'counter_save_suffix':'0x44f72','counter_save_callers':direct_callers(0x44f72),
   'observed_payload_copy':'0x44f72→0x44972, 5120 bytes to prepared RAM'},
 'vendor_route':{'caller':'0x70c1c','unlock_call':'0x70c92→0x70882','cid_dispatch_table_literal':'0x66c04 at file 0x42660 and 0x70914'},
 'windows':{'cid_command':window(0x5a858,0x5a870),'cid_handler':window(0x42a14,0x42a70),'rpmb_candidate':window(0x432f0,0x43328),'vendor_caller':window(0x70c1c,0x70cf0)},
 'findings':[
   'The direct CID edge from command26 is present in the original bytes, but full command dispatch and the enabled flag remain unproved.',
   'Corrected by audit_raw046_rpmb_enclosing_dispatch.json: 0x432f0 is an internal branch of 0x432b8, reached by BEQ at 0x432e0 when r1=0 and request=1. Outer initialization remains unproved.',
   'The native save path serializes a 5120-byte GLOB payload into prepared RAM and reaches a controller-facing submit boundary, but no persistent medium write completion is observed.',
   'The vendor caller reads readiness/status before unlock; that MMIO-dependent prefix was not executed with real values.',
 ],
 'limitations':['Static disassembly does not establish runtime reachability, controller semantics, physical RPMB key state, storage completion, or cold reload.','No hardware, synthetic IRQ, substituted callback, or persistent backing store was used.'],
 'hardware_enabled':False,'persistence_verified':False}
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8'); print(json.dumps(report,indent=2))
