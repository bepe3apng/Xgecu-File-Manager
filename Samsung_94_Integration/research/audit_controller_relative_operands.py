"""Compare candidate E/F displacement widths with one operand-blind alignment."""
from pathlib import Path
import collections,difflib,hashlib,json,struct
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/controller_relative_operands.json'
assert not output.exists(),'Preserve historical evidence'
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
# The same mapping is used by every tested width/bias: no candidate low12 retained.
def normalize(word):
 return word&0x1f000 if word>>12 in (0xd,0xe,0xf) else word
def displacement(word,width):
 value=word&((1<<width)-1)
 return value-(1<<width) if value&(1<<(width-1)) else value
pairs=[]
for ident,other in decoded.items():
 if ident=='018':continue
 blocks=difflib.SequenceMatcher(None,list(map(normalize,reference)),list(map(normalize,other)),autojunk=False).get_matching_blocks()
 mapping={x+k:y+k for x,y,n in blocks for k in range(n)}
 models=[]
 for width in range(4,13):
  for bias in (0,1):
   score=collections.Counter();changed=collections.Counter();exceptions=[];examples=[]
   for x,y in mapping.items():
    if reference[x]>>12 not in (0xe,0xf) or other[y]>>12!=reference[x]>>12:continue
    da=displacement(reference[x],width);db=displacement(other[y],width)
    ta=x+bias+da;tb=y+bias+db
    result='unmapped' if ta not in mapping else ('agree' if mapping[ta]==tb else 'disagree')
    score[result]+=1
    record=dict(reference_pc=hex(x),other_pc=hex(y),reference_word=hex(reference[x]),other_word=hex(other[y]),reference_target=hex(ta),other_target=hex(tb),mapped_reference_target=hex(mapping[ta]) if ta in mapping else None)
    if da!=db:changed[result]+=1
    if width==6 and bias==0:
     if result!='agree':exceptions.append(record)
     elif len(examples)<8:examples.append(record)
   models.append(dict(width=width,pc_bias=bias,score=dict(score),changed_displacement_score=dict(changed),exceptions=exceptions,examples=examples))
 pairs.append(dict(other_id=ident,aligned_words=len(mapping),models=models))
prefix=[]
for pc,word in enumerate(reference[:0x37]):
 if word>>12 in (0xe,0xf):
  target=pc+displacement(word,6)
  prefix.append(dict(pc=hex(pc),word=hex(word),candidate_signed6=displacement(word,6),candidate_target=hex(target),target_context=[hex(v) for v in reference[max(0,target):max(0,target)+4]]))
assert next(r for r in prefix if r['pc']=='0x4')['candidate_target']=='0x2'
assert next(r for r in prefix if r['pc']=='0x8')['candidate_target']=='0x2'
assert next(r for r in prefix if r['pc']=='0xb')['candidate_target']=='0xb'
assert next(r for r in prefix if r['pc']=='0x18')['candidate_target']=='0x16'
report=dict(id='019',source_sha256=next(r['sha256'] for r in catalog['images'] if r['id']=='019'),status='PARTIAL_STATIC_RELATIVE_OPERAND_COMPARISON',scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),layout_sha256=hashlib.sha256(layout_path.read_bytes()).hexdigest(),reference_id='018',reference_identical_to_019=True,pairs=pairs,prefix_candidate_edges=prefix,hardware_operations=False,persistence_verified=False,method=['One SequenceMatcher alignment per variant; low12 of every D/E/F-class word removed before alignment.','All widths 4..12 and PC biases 0/1 scored against that same mapping.','All aligned E/F-class words are measured; changed displacement counts reported separately.'],limits=['Heuristic static alignment, not instruction execution.','Most compared displacements are unchanged; agreement can follow local sequence alignment and is not independent proof.','Removing low12 also removes possible condition/register bits; class identity alone remains an alignment anchor.','Width or PC bias cannot be declared unique from these measurements.','No branch predicate, fallthrough, delay slot, memory access or controller state is established.','Prefix edges are conditional hypotheses; no execution path to handshake is claimed.','No native loading, positive handshake, persistent reset or cold reload established.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(output),signed6_pc0=[dict(id=p['other_id'],**next(m for m in p['models'] if m['width']==6 and m['pc_bias']==0)) for p in pairs],prefix=prefix)))
