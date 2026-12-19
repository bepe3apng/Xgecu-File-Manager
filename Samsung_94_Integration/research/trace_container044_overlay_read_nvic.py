"""Same read diagnostic with existing bounded NVIC enable semantics; no IRQ."""
from pathlib import Path
p=Path(__file__).with_name('trace_container044_overlay_read_descriptor.py')
source=p.read_text(encoding='utf-8')
nv=Path(__file__).with_name('trace_container044_queue_nvic.py').read_text(encoding='utf-8')
start=nv.index('addition="""')+len('addition="""')
end=nv.index('"""',start)
addition=nv[start:end].replace('boundaries.append','events.append')
needle="u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_INVALID,invalid)"
assert source.count(needle)==1
source=source.replace(needle,addition+'\n'+needle)
source=source.replace("setup=setup,read_entry=case,","nvic_model=dict(initial_enabled='all zero; diagnostic assumption',semantics='ISER set/ICER clear; both read enable state; no IRQ delivery',events=nvic_events),setup=setup,read_entry=case,")
source=source.replace("'RAM begins zero; geometry and startup contexts not supplied. No write, persistent reset or cold read executed.'","'RAM begins zero; geometry and startup contexts not supplied. NVIC enable semantics modeled; no IRQ delivery. No write, persistent reset or cold read executed.'")
exec(compile(source,str(Path(__file__)),'exec'))
