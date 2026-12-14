import csv
import io

from database import connect

PROJECT_NAME = "File Integrity Verification System"


def report_rows(session_id: int):
    with connect() as db:
        session = db.execute("SELECT * FROM verification_sessions WHERE id=?", (session_id,)).fetchone()
        if not session:
            raise ValueError("Verification session not found.")
        rows = db.execute("""SELECT r.*,d.classification,d.reason,d.remarks FROM verification_results r
            LEFT JOIN change_documentation d ON d.result_id=r.id WHERE r.session_id=? ORDER BY r.file_path""", (session_id,)).fetchall()
    return session, rows


def csv_report(session_id: int) -> str:
    session, rows = report_rows(session_id)
    out = io.StringIO(newline="")
    out.write(f"Project,{PROJECT_NAME}\nVerification date and time,{session['verified_at']}\n")
    writer = csv.writer(out)
    writer.writerow(["File name","File path","Original SHA-256","Current SHA-256","Status","Classification","Reason","Remarks"])
    for r in rows:
        writer.writerow([r["file_name"],r["file_path"],r["original_hash"] or "",r["current_hash"] or "",r["status"],r["classification"] or "",r["reason"] or "",r["remarks"] or ""])
    return out.getvalue()


def text_report(session_id: int) -> str:
    session, rows = report_rows(session_id)
    lines = [PROJECT_NAME, f"Verification date and time: {session['verified_at']}", f"Session ID: {session_id}", ""]
    for r in rows:
        lines.extend([f"{r['file_name']} [{r['status']}]", f"Path: {r['file_path']}", f"Original SHA-256: {r['original_hash'] or 'N/A'}", f"Current SHA-256: {r['current_hash'] or 'N/A'}", f"Classification: {r['classification'] or 'Undocumented'}", f"Reason: {r['reason'] or ''}", f"Remarks: {r['remarks'] or ''}", ""])
    return "\n".join(lines)
