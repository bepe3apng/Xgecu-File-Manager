# Standalone VMX0 application: no native firmware catalogue or general GUI assets.
a = Analysis(['vmx0_gui.py'], pathex=[], binaries=[],
             datas=[('../candidates/VMX0_Trials', 'vmx0_trials')],
             hiddenimports=[], hookspath=[], hooksconfig={},
             runtime_hooks=['packaging_runtime.py'], excludes=[], noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [],
          name='VMX0_13', icon='assets/xgecu_prog.ico', console=False,
          debug=False, strip=False, upx=True, runtime_tmpdir=None)
