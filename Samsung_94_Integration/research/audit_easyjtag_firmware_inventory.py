"""Read-only comparison of installed EASYJTAG files against research originals."""
from pathlib import Path
import hashlib,json,collections,pefile
BASE=Path(__file__).resolve().parents[1]
ROOT=Path(r'C:\Program Files\Z3X\EASYJTAG')
output=BASE/'research/easyjtag_firmware_inventory.json'
assert not output.exists(),'Preserve evidence'
sha=lambda b:hashlib.sha256(b).hexdigest()
catalog=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
known=[]
for row in catalog['images']:
 b=(BASE/row['file']).read_bytes()
 assert sha(b)==row['sha256']
 known.append((row['id'],b))
files=[]
for p in sorted((ROOT/'eMMC Firmware').iterdir()):
 if not p.is_file():continue
 b=p.read_bytes();exact=[i for i,a in known if a==b]
 entry=dict(name=p.name,size=len(b),sha256=sha(b),exact_ids=exact)
 if not exact and len(b)>=0x20000:
  entry['same_first_128KiB_ids']=[i for i,a in known if len(a)>=0x20000 and a[:0x20000]==b[:0x20000]]
 if not exact and b[0x1c:0x20]==b'VMX0':
  peers=[(i,a) for i,a in known if a[0x1c:0x20]==b'VMX0']
  _,i,a=min((sum(x!=y for x,y in zip(b[:0x23000],a[:0x23000])),i,a) for i,a in peers)
  changes=[k for k,(x,y) in enumerate(zip(b,a)) if x!=y]
  assert b[:0x23000]==a[:0x23000]
  entry['vmx_comparison']=dict(closest_id=i,identical_prefix_bytes=0x23000,candidate_equal=b[0x1e000:0x20200]==a[0x1e000:0x20200],overlay_equal=b[0x20200:0x22200]==a[0x20200:0x22200],common_length_changed_offsets=changes,extra_bytes=len(b)-len(a),installed_tail=b[0x23000:].hex(),original_tail=a[0x23000:].hex())
 files.append(entry)
pe_info=[]
for name in ['EasyJtag.exe','EasyAPI.dll']:
 p=ROOT/name;pe=pefile.PE(str(p));resources=[]
 def walk(nodes,path):
  for node in nodes:
   key=str(node.name) if node.name else node.id
   if hasattr(node,'directory'):walk(node.directory.entries,path+[key])
   else:resources.append(dict(path=path+[key],size=node.data.struct.Size))
 if hasattr(pe,'DIRECTORY_ENTRY_RESOURCE'):walk(pe.DIRECTORY_ENTRY_RESOURCE.entries,[])
 pe_info.append(dict(name=name,sha256=sha(p.read_bytes()),resources=resources,exports=[dict(name=e.name.decode(errors='replace') if e.name else None,rva=hex(e.address)) for e in getattr(pe,'DIRECTORY_ENTRY_EXPORT',type('E',(),{'symbols':[]})()).symbols]))
summary=dict(total_files=len(files),exact_files=sum(bool(f['exact_ids']) for f in files),unmatched_vmx_files=sum('vmx_comparison' in f for f in files),same_prefix_only_files=sum(bool(f.get('same_first_128KiB_ids')) for f in files))
report=dict(status='STATIC_COMPARISON_ONLY',root=str(ROOT),catalog_sha256=sha((BASE/'catalog.json').read_bytes()),script_sha256=sha(Path(__file__).read_bytes()),summary=summary,files=files,pe=pe_info,hardware_operations=False,persistence_verified=False,limits=['File counts are not counts of unique firmware or distinct algorithms.','First128KiB equality alone does not establish complete payload equality.','VMX comparisons separately assert equality of all first0x23000 bytes, including controller candidate and OVLY.','PE exports and resources do not reveal packed function bodies.','CHM directory was parsed separately; hh extraction produced no files, page contents unread.','No controller ISA, positive handshake, native placement, persistent reset or cold reload demonstrated.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(summary))
