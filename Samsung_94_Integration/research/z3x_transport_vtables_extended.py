"""Include multi-component class names and keep only the 18 proven method slots."""
from pathlib import Path
source=Path(__file__).with_name('z3x_transport_vtables.py').read_text(encoding='utf-8')
assert source.count('[A-Za-z0-9]+')==1
source=source.replace('[A-Za-z0-9]+','[A-Za-z0-9_]+')
source=source.replace('enumerate(words)','enumerate(words[:18])')
exec(compile(source,str(Path(__file__)),'exec'))
