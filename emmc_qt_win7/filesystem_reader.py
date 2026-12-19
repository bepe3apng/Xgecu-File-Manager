"""Read-only filesystem adapter. 7-Zip is required for FAT/NTFS/SquashFS."""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
import dump_tools as d
import ext4_reader
from modes.emmc.partitions import fs_magic

def run(args, cancel):
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(args, stdout=output, stderr=errors,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            while True:
                d.checkpoint(cancel)
                try:
                    code = process.wait(timeout=.1)
                    break
                except subprocess.TimeoutExpired:
                    pass
            if code:
                errors.seek(0)
                raise ValueError(errors.read(8192).decode("utf8", "replace"))
            output.seek(0)
            return output.read()
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()

def _is_directory(record):
    return record.get("Folder") == "+" or "D" in record.get("Attributes", "")


def inspect(image, offset, size, internal="/", destination=None, cancel=None, progress=None,
            *, include_directory_sizes=False):
    with open(image, "rb") as stream:
        stream.seek(offset)
        signature = fs_magic(stream.read(min(size, 2048)))
    if signature == "EXT4":
        return ext4_reader.inspect(image, offset, size, internal, destination, cancel, progress,
                                   include_directory_sizes=include_directory_sizes)
    if signature not in ("FAT12", "FAT16", "FAT32", "NTFS", "SquashFS"):
        raise ValueError("Просмотр не поддерживается: " + signature)
    executable = shutil.which("7z") or shutil.which("7zz")
    if not executable:
        candidate = Path(os.environ.get("ProgramFiles", "")) / "7-Zip" / "7z.exe"
        if candidate.is_file():
            executable = str(candidate)
    if not executable:
        raise ValueError("Для FAT12, FAT16, FAT32, NTFS и SquashFS установите 7-Zip")
    parts = internal.replace("\\", "/").split("/")
    if any(p == ".." for p in parts):
        raise ValueError("Путь не должен содержать ..")
    wanted = "/".join(p for p in parts if p and p != ".")
    with tempfile.TemporaryDirectory(prefix="xgecu-fs-") as temp:
        source = str(image)
        if offset or size != Path(image).stat().st_size:
            source = str(Path(temp) / "partition.img")
            from image_workbench import _copy
            with open(image, "rb") as stream, open(source, "xb") as output:
                stream.seek(offset)
                _copy(stream, output, size, cancel, progress)
        archive_type = ["-tFAT"] if signature in ("FAT12", "FAT16", "FAT32") else []
        listing = run([executable, "l", "-slt", "-sccUTF-8", *archive_type, "--", source],
                      cancel).decode("utf8", "replace").replace("\r\n", "\n")
        body = listing.split("----------", 1)
        if len(body) != 2:
            raise ValueError("7-Zip не вернул список файлов")
        records = {}
        for block in body[1].strip().split("\n\n"):
            row = dict(line.split(" = ", 1) for line in block.splitlines() if " = " in line)
            name = row.get("Path", "").replace("\\", "/").strip("/")
            if name:
                records[name] = row
        selected = records.get(wanted)
        directory = not wanted or (selected and _is_directory(selected))
        report = dict(path=str(image), internal=internal, warnings=["Чтение через 7-Zip; целостность ФС не проверена"])
        prefix = wanted + "/" if wanted else ""
        if directory:
            entries = {}
            directory_sizes = {}
            for name, row in records.items():
                d.checkpoint(cancel)
                if not name.startswith(prefix):
                    continue
                relative = name[len(prefix):]
                if not relative:
                    continue
                first, separator, _ = relative.partition("/")
                folder = _is_directory(row)
                symlink = bool(row.get("Symbolic Link"))
                if separator or folder:
                    entries[first] = dict(name=first, kind="directory", size=0)
                    if include_directory_sizes and separator and not folder and not symlink:
                        directory_sizes[first] = directory_sizes.get(first, 0) + int(row.get("Size", 0))
                else:
                    entries[first] = dict(name=first, kind="symlink" if symlink else "file",
                                          size=int(row.get("Size", 0)))
            if include_directory_sizes:
                for name, entry in entries.items():
                    if entry["kind"] == "directory":
                        entry["directory_size"] = directory_sizes.get(name, 0)
            report["entries"] = list(entries.values())
        else:
            if selected is None:
                raise ValueError("Файл не найден")
            length = int(selected.get("Size", 0))
            if length > 32*1024*1024:
                raise ValueError("Файл превышает предел 32 МиБ")
            data = run([executable, "x", "-so", "-spd", "-sccUTF-8", *archive_type, "--", source, wanted],
                       cancel)
            if len(data) != length:
                raise ValueError("Размер извлечённого файла не совпадает")
            if destination:
                with open(destination, "xb") as output:
                    output.write(data)
                report["output"] = str(destination)
            else:
                report.update(preview=data[:65536].decode("utf8", "replace"), preview_truncated=len(data)>65536)
        if progress:
            progress(100, 0)
        return report
