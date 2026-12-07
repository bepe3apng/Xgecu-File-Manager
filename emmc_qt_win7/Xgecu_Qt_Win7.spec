# -*- mode: python ; coding: utf-8 -*-
a = Analysis(['gui_qt.py'], pathex=[], binaries=[],
             datas=[('assets', 'assets'), ('129391588.mp3', '.')],
             hiddenimports=['modes.emmc.autoconfig'], hookspath=[], runtime_hooks=[],
             excludes=['kivy', 'kivy_deps', 'tkinter', 'PyQt5.QtQuick', 'PyQt5.QtQml'], noarchive=False)
pyz = PYZ(a.pure, a.zipped_data)

from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable,
    VarFileInfo, VarStruct, VSVersionInfo,
)

release = '2.1.53'
release_tuple = (*map(int, release.split('.')), 0)
version_info = VSVersionInfo(
    ffi=FixedFileInfo(filevers=release_tuple, prodvers=release_tuple, fileType=1),
    kids=[
        StringFileInfo([StringTable('040904B0', [
            StringStruct('FileDescription', 'Xgecu Prog Qt'),
            StringStruct('FileVersion', release),
            StringStruct('ProductName', 'Xgecu Prog Qt'),
            StringStruct('ProductVersion', release),
        ])]),
        VarFileInfo([VarStruct('Translation', [0x0409, 1200])]),
    ],
)

exe = EXE(pyz, a.scripts, a.binaries, a.zipfiles, a.datas, [],
          name='Xgecu_Qt_Win7_x64', icon='assets/xgecu_prog.ico',
          version=version_info, debug=False, strip=False, upx=False, console=False)
