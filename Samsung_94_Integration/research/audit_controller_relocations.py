"""Compare controller variants without using class-D operand bits for alignment."""
from pathlib import Path
import collections,difflib,hashlib,json,struct
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/controller_relocations.json'
assert not output.exists(),'Preserve prior evidence'
layout_path=BASE/'research/controller_family_layout.json'
layout=json.loads(layout_path.read_text())
catalog=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
decoded={}
for members in layout['candidate_groups'].values():
 ident=members[0]
 info=next(r for r in layout['images'] if r['id']==ident)
 row=next(r for r in catalog['images'] if r['id']==ident)
 raw=(BASE/row['file']).read_bytes()
 assert hashlib.sha256(raw).hexdigest()==row['sha256']
 packed=raw[int(info['candidate_start'],16):int(info['candidate_end'],16)]
 assert hashlib.sha256(packed).hexdigest()==info['candidate_sha256']
 n=info['word_count']
 decoded[ident]=[struct.unpack_from('<H',packed,2*i)[0]|(((packed[2*n+i//8]>>(i%8))&1)<<16) for i in range(n)]
reference=decoded['018']
assert next(r['candidate_sha256'] for r in layout['images'] if r['id']=='018')==next(r['candidate_sha256'] for r in layout['images'] if r['id']=='019')
pairs=[]
for ident,other in decoded.items():
 if ident=='018':continue
 normalize=lambda w:0xd000 if w>>12==0xd else w
 blocks=difflib.SequenceMatcher(None,list(map(normalize,reference)),list(map(normalize,other)),autojunk=False).get_matching_blocks()
 mapping={x+k:y+k for x,y,n in blocks for k in range(n)}
 scores={mode:collections.Counter() for mode in ('absolute_word','relative_unsigned_pc1','relative_signed_pc1')}
 changed=collections.Counter();disagreements=[];examples=[]
 for x,y in mapping.items():
  if reference[x]>>12!=0xd or other[y]>>12!=0xd or x<0x63:continue
  ta=reference[x]&4095;tb=other[y]&4095
  for mode in scores:
   sa=ta if mode=='absolute_word' else x+1+(ta-4096 if mode=='relative_signed_pc1' and ta&2048 else ta)
   sb=tb if mode=='absolute_word' else y+1+(tb-4096 if mode=='relative_signed_pc1' and tb&2048 else tb)
   result='unmapped' if sa not in mapping else ('agree' if mapping[sa]==sb else 'disagree')
   scores[mode][result]+=1
   if mode=='absolute_word':
    if ta!=tb:changed[result]+=1
    record=dict(reference_pc=hex(x),other_pc=hex(y),reference_low12=hex(ta),other_low12=hex(tb),mapped_reference_target=hex(mapping[sa]) if sa in mapping else None)
    if result!='agree':disagreements.append(record)
    elif ta!=tb and len(examples)<12:examples.append(record)
 pairs.append(dict(other_id=ident,aligned_words=len(mapping),scores={k:dict(v) for k,v in scores.items()},changed_operands_absolute_score=dict(changed),absolute_disagreements=disagreements,relocation_examples=examples))
assert len(pairs)==4
assert pairs[0]['other_id']=='004' and pairs[0]['scores']['absolute_word']=={'agree':317}
report=dict(status='PASS_CROSS_VARIANT_RELOCATION_MEASUREMENTS',scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),layout_sha256=hashlib.sha256(layout_path.read_bytes()).hexdigest(),reference_id='018',identical_controller_ids=['018','019','034','035','084'],pairs=pairs,hardware_operations=False,persistence_verified=False,method=['SequenceMatcher with autojunk=False aligns word streams after replacing every class0xd word by 0x0d000.','Low12 bits of class0xd words are excluded from alignment; all other words remain exact.','Only aligned class0xd words outside candidate table and prefix (reference word index >=0x63) are scored.','Absolute low12 word index is compared with unsigned and signed low12 displacement from next word.','Changed-operand counts and all absolute disagreements/unmapped targets are retained.'],limits=['Static alignment is heuristic, particularly in repetitive instruction sequences; disagreement is not automatically a firmware difference or alignment error.','Normalization keeps class0xd positions as anchors; this is structural evidence, not independent execution.','Only three address interpretations were tested; other encodings remain possible.','Agreement supports an absolute word-index operand interpretation but does not prove branch/call conditions or side effects.','No controller ISA execution, RAM addressing, handshake, native loading, persistence or cold reload established.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(output),pairs=[{k:p[k] for k in ('other_id','aligned_words','scores','changed_operands_absolute_score')} for p in pairs])))
