# File Integrity Verification System

A local Flask application for a cybersecurity lab practical. It records SHA-256 file hashes in SQLite, creates preserved baselines, compares later file contents, documents expected or unexpected changes, retains verification history, and exports CSV/TXT reports. It runs on Windows 10/11 and uses no cloud services.

## Requirements

- Python 3.11 or newer
- Windows 10/11 (also works on other platforms)

## Install and run on Windows

1. Open PowerShell in this project directory and create a virtual environment:

   ```powershell
   python -m venv venv
   ```

2. Activate it:

   ```powershell
   venv\Scripts\activate
   ```

3. Install dependencies:

   ```powershell
   pip install -r requirements.txt
   ```

4. Start the local application:

   ```powershell
   python app.py
   ```

5. Open [http://127.0.0.1:5000](http://127.0.0.1:5000).

The app binds only to `127.0.0.1`. On first start, choose Sign up and enter your email, first name, second name, and password; subsequent visits require your email and password. Passwords are stored as one-way hashes in SQLite. The first start initializes `database/integrity.db` automatically. Select local file or folder paths in **Monitored Files**, create a baseline, then run verification. Folder scans recurse and skip symbolic links.

## Demonstration workflow

1. Add `test_files` as a folder target and create a baseline.
2. Verify once without editing files: unchanged files should be `INTACT`.
3. Edit a sample file and verify: it should be `MODIFIED`.
4. Document it as Expected or Unexpected with a reason in **Change Documentation**.
5. Delete a sample file and add a new one within the monitored folder, then verify: results should include `DELETED` and `NEW`.
6. Open **Verification History** and export CSV/TXT under **Reports**.

The included sample files are ordinary text. Never use a folder containing files you do not intend to monitor. The application reads files but does not modify or execute them. Removing a target removes only the monitoring selection.

## Design notes

- SHA-256 is calculated with `hashlib.sha256()` and 8,192-byte reads, including for empty and large files.
- Database access uses SQLite parameterized statements and foreign keys.
- Baselines are append-only snapshots. Replacing the active baseline requires checking the confirmation box; prior baseline and verification records remain available.
- A new file means a file under a selected monitoring target that was absent from the active baseline.
- A hash mismatch establishes that contents differ. It does not establish malicious intent.
- Reports are generated from saved session results and saved change documentation.

## Troubleshooting

- **`python` is not recognized:** install Python 3.11+ and enable the Python PATH option, then reopen PowerShell.
- **Activation is blocked:** in the current PowerShell session, use `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then activate `venv\Scripts\activate`.
- **Port 5000 is occupied:** close the other local service using that port, or change the port in the final `app.run()` line in `app.py` and use that address in the browser.
- **Permission denied:** choose files that your Windows account can read. Verification stops with a clear error if it cannot read a selected file.
- **A new or deleted file is not detected:** it must be inside a currently selected file/folder monitoring target. Recheck **Monitored Files** and run verification again.
- **Start over:** stop the app, back up `database/integrity.db`, and remove it only if you intend to erase all baseline, documentation, and verification history. It is recreated at next startup.

## Verification checks

Run the included local integration checks with:

```powershell
python -m unittest -v
```

The checks exercise intact, modified, deleted, and new results; expected and unexpected change notes; the history and report routes; CSV/TXT contents; and correct hashes for empty and multi-chunk files. Symlink rejection is also checked when Windows permits symlink creation for the current account.

## Project modules

- `app.py`: local Flask pages and actions
- `hashing.py`: chunked SHA-256 implementation
- `file_monitor.py`: target validation and safe recursive scanning
- `integrity_checker.py`: baseline snapshots and four-status verification
- `database.py`: schema and SQLite connection management
- `report_generator.py`: CSV and TXT exports
- `templates/`, `static/`: Jinja pages, CSS, and small confirmation script
