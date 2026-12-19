from pathlib import Path
source=Path(__file__).with_name('z3x_rpmb_function_cfg.py').read_text(encoding='utf-8')
old='(0x7e114e,0x7e16cc,0x7e1ae4)'
assert source.count(old)==1
source=source.replace(old,'(0x7dd790,0x7dd8d4,0x7dd080,0x987d44)')
exec(compile(source,str(Path(__file__)),'exec'))
