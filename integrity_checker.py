from datetime import datetime

from database import connect
from file_monitor import scan_target
from hashing import sha256_file_info


def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _scan_targets(targets):
    """Collect unique target files while discarding any target that fails to scan."""
    paths = {}
    errors = []
    for target in targets:
        added_paths = []
        try:
            for path in scan_target(target["target_path"], target["target_kind"]):
                name = str(path)
                if name not in paths:
                    added_paths.append(name)
                paths[name] = path
        except (OSError, ValueError) as exc:
            for name in added_paths:
                paths.pop(name, None)
            errors.append(f"{target['target_path']}: {exc}")
    return paths, errors


def create_baseline(note: str, user_id: int) -> tuple[int, int]:
    timestamp = now()
    with connect() as db:
        targets = db.execute("SELECT target_path,target_kind FROM monitored_files WHERE user_id=? ORDER BY target_path", (user_id,)).fetchall()
        paths, errors = _scan_targets(targets)
        if errors and not paths:
            raise OSError("No files could be scanned. " + "; ".join(errors))
        baseline_id = db.execute("INSERT INTO baselines(user_id,created_at,file_count,note) VALUES(?,?,?,?) RETURNING id", (user_id, timestamp, 0, (note or "")[:300])).fetchone()[0]
        added = 0
        for name, path in paths.items():
            try:
                digest, size = sha256_file_info(path)
            except OSError as exc:
                errors.append(f"{path}: {exc}")
                continue
            db.execute("INSERT INTO baseline_files(user_id,baseline_id,file_path,file_name,file_size,sha256,recorded_at) VALUES(?,?,?,?,?,?,?)",
                       (user_id, baseline_id, name, path.name, size, digest, timestamp))
            added += 1
        if added == 0:
            raise OSError("No readable files were found in the monitored targets.")
        db.execute("UPDATE baselines SET file_count=? WHERE id=? AND user_id=?", (added, baseline_id, user_id))
    return baseline_id, added


def verify(user_id: int) -> int:
    timestamp = now()
    with connect() as db:
        baseline = db.execute("SELECT id FROM baselines WHERE user_id=? ORDER BY id DESC LIMIT 1", (user_id,)).fetchone()
        if not baseline:
            raise ValueError("Create a baseline before verifying files.")
        baseline_id = baseline["id"]
        original = {r["file_path"]: r for r in db.execute("SELECT * FROM baseline_files WHERE baseline_id=? AND user_id=?", (baseline_id, user_id))}
        targets = db.execute("SELECT target_path,target_kind FROM monitored_files WHERE user_id=?", (user_id,)).fetchall()
        current_paths, scan_errors = _scan_targets(targets)
        if scan_errors and not current_paths:
            raise OSError("Unable to scan monitored targets: " + "; ".join(scan_errors))
        rows = []
        for path, old in original.items():
            current = current_paths.pop(path, None)
            if current is None:
                rows.append((path, old["file_name"], old["sha256"], None, "DELETED", None))
            else:
                try:
                    digest, size = sha256_file_info(current)
                except OSError:
                    raise OSError(f"Cannot read monitored file: {path}")
                status = "INTACT" if digest == old["sha256"] else "MODIFIED"
                rows.append((path, current.name, old["sha256"], digest, status, size))
        for path, current in current_paths.items():
            try:
                digest, size = sha256_file_info(current)
            except OSError:
                raise OSError(f"Cannot read newly detected file: {path}")
            rows.append((path, current.name, None, digest, "NEW", size))
        counts = {status: sum(1 for row in rows if row[4] == status) for status in ("INTACT", "MODIFIED", "DELETED", "NEW")}
        session_id = db.execute("""INSERT INTO verification_sessions(user_id,baseline_id,verified_at,total_files,intact,modified,deleted,new_files)
            VALUES(?,?,?,?,?,?,?,?) RETURNING id""", (user_id, baseline_id, timestamp, len(rows), counts["INTACT"], counts["MODIFIED"], counts["DELETED"], counts["NEW"])).fetchone()[0]
        for path, name, original_hash, current_hash, status, size in rows:
            db.execute("""INSERT INTO verification_results(user_id,session_id,file_path,file_name,original_hash,current_hash,status,verified_at,file_size)
                VALUES(?,?,?,?,?,?,?,?,?)""", (user_id, session_id, path, name, original_hash, current_hash, status, timestamp, size))
        return session_id
