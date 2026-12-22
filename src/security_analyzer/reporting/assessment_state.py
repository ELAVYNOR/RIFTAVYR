"""Safe assessment export/import with path traversal and symlink defenses."""
from __future__ import annotations

import hashlib
import json
import os
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any


def durability_status(scan_dir: str | Path) -> dict[str, Any]:
    """Checkpoint integrity status for an exported/imported assessment."""
    base = Path(scan_dir)
    path = base / "runtime" / "workflow_state.json"
    if path.is_symlink() or not path.is_file():
        return {"checkpoint": "absent"}
    try:
        env = json.loads(path.read_text(encoding="utf-8"))
        state = env["state"]
        from security_analyzer.runtime.durability.workflow_state import canonical_digest
        ok = env.get("checkpoint_sha256") == canonical_digest(state)
        return {"checkpoint": "valid" if ok else "corrupted",
                "completed": len(state.get("buckets", {}).get("completed", []))}
    except (OSError, ValueError, KeyError, TypeError):
        return {"checkpoint": "corrupted"}


class AssessmentState:
    MANIFEST="riftavyr-assessment-manifest.json"
    def export(self, scan_dir: str|Path, destination: str|Path) -> dict[str,Any]:
        raw_source=Path(scan_dir)
        if raw_source.is_symlink(): raise ValueError("scan directory must not be a symlink")  # noqa: E701
        source=raw_source.resolve(); dest=Path(destination).resolve()  # noqa: E702
        if not source.is_dir(): raise ValueError("scan directory must be a real directory")  # noqa: E701
        try: dest.relative_to(source)  # noqa: E701
        except ValueError: pass  # noqa: E701
        else: raise ValueError("export archive must be outside the scan directory")  # noqa: E701
        files=[]
        for path in sorted(source.rglob("*")):
            if path.is_symlink(): raise ValueError(f"symlink is not exportable: {path.relative_to(source)}")  # noqa: E701
            if not path.is_file(): continue  # noqa: E701
            rel=path.relative_to(source).as_posix()
            parts={part.lower() for part in Path(rel).parts}
            sensitive_parts={"secrets","credentials","auth_profiles","storage_state","cookies","tokens","private_keys","agent_runtime","runtime"}
            filename_lower=Path(rel).name.lower()
            if rel.endswith((".pem",".key")) or parts & sensitive_parts or any(term in filename_lower for term in ("secret","credential","token","auth_session","storage_state")):
                continue
            size=path.stat().st_size
            if size > 200*1024*1024: raise ValueError(f"file exceeds export limit: {rel}")  # noqa: E701
            data=path.read_bytes()
            digest=hashlib.sha256(data).hexdigest()
            files.append({"path":rel,"sha256":digest,"size":size})
        manifest={"schema_version":1,"scan_id":source.name,"files":files}
        dest.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=dest.parent,delete=False) as tmp: tmp_path=Path(tmp.name)  # noqa: E701
        try:
            with tarfile.open(tmp_path,"w:gz") as archive:
                for item in files: archive.add(source/item["path"],arcname=item["path"],recursive=False)  # noqa: E701
                info=tarfile.TarInfo(self.MANIFEST); data=json.dumps(manifest,sort_keys=True,indent=2).encode()  # noqa: E702
                info.size=len(data); info.mode=0o600  # noqa: E702
                import io; archive.addfile(info,io.BytesIO(data))  # noqa: E702,I001
            os.replace(tmp_path,dest)
        finally:
            if tmp_path.exists(): tmp_path.unlink()  # noqa: E701
        return {"archive":str(dest),"scan_id":source.name,"file_count":len(files),"manifest":manifest}
    def import_archive(self, archive_path: str|Path, destination_root: str|Path) -> dict[str,Any]:
        root=Path(destination_root).resolve(); root.mkdir(parents=True,exist_ok=True)  # noqa: E702
        with tarfile.open(archive_path,"r:gz") as archive:
            members=archive.getmembers()
            if len(members)>100000: raise ValueError("archive contains too many entries")  # noqa: E701
            names=set()
            total_size=0
            for member in members:
                normalized_name=member.name.replace("\\","/")
                p=PurePosixPath(normalized_name)
                total_size += max(0,member.size)
                if (p.is_absolute() or ".." in p.parts or "\x00" in member.name
                    or (p.parts and p.parts[0].endswith(":"))
                    or not member.isfile() or member.issym() or member.islnk()
                    or member.size > 200*1024*1024 or total_size > 2*1024*1024*1024):
                    raise ValueError(f"unsafe or oversized archive member: {member.name}")
                if member.name in names: raise ValueError("duplicate archive path")  # noqa: E701
                names.add(member.name)
            manifest_member=archive.extractfile(self.MANIFEST)
            if manifest_member is None: raise ValueError("assessment manifest missing")  # noqa: E701
            manifest=json.load(manifest_member)
            if manifest.get("schema_version")!=1: raise ValueError("unsupported assessment manifest")  # noqa: E701
            scan_id=str(manifest.get("scan_id") or "")
            if (not scan_id or scan_id in {".",".."} or "/" in scan_id
                or "\\" in scan_id or ":" in scan_id or any(ord(ch)<32 for ch in scan_id)):
                raise ValueError("invalid scan ID")
            expected={row["path"]:row for row in manifest.get("files",[])}
            actual=names-{self.MANIFEST}
            if actual!=set(expected): raise ValueError("archive contents do not match manifest")  # noqa: E701
            target=(root/scan_id).resolve()
            if target.parent!=root or target.exists(): raise ValueError("destination exists or escapes destination root")  # noqa: E701
            staging=Path(tempfile.mkdtemp(prefix=".riftavyr-import-",dir=root))
            try:
                for name in sorted(actual):
                    rel=PurePosixPath(name)
                    out=staging.joinpath(*rel.parts)
                    out.parent.mkdir(parents=True,exist_ok=True)
                    stream=archive.extractfile(name)
                    if stream is None: raise ValueError("archive member unreadable")  # noqa: E701
                    data=stream.read()
                    row=expected[name]
                    if len(data)!=row["size"] or hashlib.sha256(data).hexdigest()!=row["sha256"]:
                        raise ValueError(f"integrity check failed: {name}")
                    out.write_bytes(data)
                    os.chmod(out,0o600 if any(x in name.lower() for x in ("token","secret","auth")) else 0o640)
                (staging/self.MANIFEST).write_text(json.dumps(manifest,indent=2),encoding="utf-8")
                os.replace(staging,target)
            finally:
                if staging.exists():
                    import shutil; shutil.rmtree(staging,ignore_errors=True)  # noqa: E702,I001
        return {"scan_id":scan_id,"destination":str(target),"file_count":len(actual),"integrity_verified":True}
