import csv
import io

from database import connect

PROJECT_NAME = "Integrix"


def report_rows(session_id: int, user_id: int):
    with connect() as db:
        session = db.execute("SELECT * FROM verification_sessions WHERE id=? AND user_id=?", (session_id, user_id)).fetchone()
        if not session:
            raise ValueError("Verification session not found.")
        rows = db.execute("""SELECT r.*,d.classification,d.reason,d.remarks FROM verification_results r
            LEFT JOIN change_documentation d ON d.result_id=r.id AND d.user_id=r.user_id
            WHERE r.session_id=? AND r.user_id=? ORDER BY r.file_path""", (session_id, user_id)).fetchall()
    return session, rows


def _safe_cell(value) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def csv_report(session_id: int, user_id: int) -> str:
    session, rows = report_rows(session_id, user_id)
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(["Project", PROJECT_NAME])
    writer.writerow(["Verification date and time", session["verified_at"]])
    writer.writerow(["File name", "File path", "Original SHA-256", "Current SHA-256", "Status", "Classification", "Reason", "Remarks"])
    for row in rows:
        writer.writerow([_safe_cell(row["file_name"]), _safe_cell(row["file_path"]), row["original_hash"] or "", row["current_hash"] or "", row["status"], _safe_cell(row["classification"]), _safe_cell(row["reason"]), _safe_cell(row["remarks"])])
    return out.getvalue()


def text_report(session_id: int, user_id: int) -> str:
    session, rows = report_rows(session_id, user_id)
    lines = [PROJECT_NAME, f"Verification date and time: {session['verified_at']}", f"Session ID: {session_id}", ""]
    for row in rows:
        lines.extend([f"{row['file_name']} [{row['status']}]", f"Path: {row['file_path']}", f"Original SHA-256: {row['original_hash'] or 'N/A'}", f"Current SHA-256: {row['current_hash'] or 'N/A'}", f"Classification: {row['classification'] or 'Undocumented'}", f"Reason: {row['reason'] or ''}", f"Remarks: {row['remarks'] or ''}", ""])
    return "\n".join(lines)
