"""Regenerate corrected static interpretation separately; preserve historical JSON."""
from pathlib import Path
p=Path(__file__).with_name('audit_raw046_static_cid_rpmb_route.py')
source=p.read_text(encoding='utf-8')
assert '0x432f0 is an internal branch of 0x432b8' in source
assert 'reachable only through an unresolved indirect' not in source
exec(compile(source,str(Path(__file__)),'exec'))
