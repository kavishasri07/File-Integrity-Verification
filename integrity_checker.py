from datetime import datetime
from pathlib import Path

from database import connect
from file_monitor import scan_target
from hashing import sha256_file


def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def create_baseline(note: str = "") -> tuple[int, int]:
    timestamp = now()
    with connect() as db:
        targets = db.execute("SELECT target_path,target_kind FROM monitored_files ORDER BY target_path").fetchall()
        paths = {}
        errors = []
        for target in targets:
            try:
                for path in scan_target(target["target_path"], target["target_kind"]):
                    paths[str(path)] = path
            except (OSError, ValueError) as exc:
                errors.append(f"{target['target_path']}: {exc}")
        if errors and not paths:
            raise OSError("No files could be scanned. " + "; ".join(errors))
        baseline_id = db.execute("INSERT INTO baselines(created_at,file_count,note) VALUES(?,?,?)", (timestamp, 0, note[:300])).lastrowid
        added = 0
        for name, path in paths.items():
            try:
                digest = sha256_file(path)
                size = path.stat().st_size
            except OSError as exc:
                errors.append(f"{path}: {exc}")
                continue
            db.execute("INSERT INTO baseline_files(baseline_id,file_path,file_name,file_size,sha256,recorded_at) VALUES(?,?,?,?,?,?)",
                       (baseline_id, name, path.name, size, digest, timestamp))
            added += 1
        if added == 0:
            raise OSError("No readable files were found in the monitored targets.")
        db.execute("UPDATE baselines SET file_count=? WHERE id=?", (added, baseline_id))
    return baseline_id, added


def verify() -> int:
    timestamp = now()
    with connect() as db:
        baseline = db.execute("SELECT id FROM baselines ORDER BY id DESC LIMIT 1").fetchone()
        if not baseline:
            raise ValueError("Create a baseline before verifying files.")
        baseline_id = baseline["id"]
        original = {r["file_path"]: r for r in db.execute("SELECT * FROM baseline_files WHERE baseline_id=?", (baseline_id,))}
        targets = db.execute("SELECT target_path,target_kind FROM monitored_files").fetchall()
        current_paths, scan_errors = {}, []
        for target in targets:
            try:
                for path in scan_target(target["target_path"], target["target_kind"]):
                    current_paths[str(path)] = path
            except (OSError, ValueError) as exc:
                scan_errors.append(f"{target['target_path']}: {exc}")
        if scan_errors and not current_paths:
            raise OSError("Unable to scan monitored targets: " + "; ".join(scan_errors))
        rows = []
        for path, old in original.items():
            current = current_paths.pop(path, None)
            if current is None:
                rows.append((path, old["file_name"], old["sha256"], None, "DELETED", None))
            else:
                try:
                    digest, size = sha256_file(current), current.stat().st_size
                except OSError:
                    # Permission or transient read errors are reported to the user, never mislabeled as changed.
                    raise OSError(f"Cannot read monitored file: {path}")
                status = "INTACT" if digest == old["sha256"] else "MODIFIED"
                rows.append((path, current.name, old["sha256"], digest, status, size))
        for path, current in current_paths.items():
            try:
                digest, size = sha256_file(current), current.stat().st_size
            except OSError:
                raise OSError(f"Cannot read newly detected file: {path}")
            rows.append((path, current.name, None, digest, "NEW", size))
        counts = {s: sum(1 for row in rows if row[4] == s) for s in ("INTACT", "MODIFIED", "DELETED", "NEW")}
        session_id = db.execute("""INSERT INTO verification_sessions(baseline_id,verified_at,total_files,intact,modified,deleted,new_files)
            VALUES(?,?,?,?,?,?,?)""", (baseline_id, timestamp, len(rows), counts["INTACT"], counts["MODIFIED"], counts["DELETED"], counts["NEW"])).lastrowid
        for path, name, original_hash, current_hash, status, size in rows:
            db.execute("""INSERT INTO verification_results(session_id,file_path,file_name,original_hash,current_hash,status,verified_at,file_size)
                VALUES(?,?,?,?,?,?,?,?)""", (session_id,path,name,original_hash,current_hash,status,timestamp,size))
        return session_id
