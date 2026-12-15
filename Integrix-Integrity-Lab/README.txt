INTEGRIX FILE INTEGRITY LAB

Purpose
Create a baseline, make a few intentional file changes, verify them, and document why they were expected.

Important
Run the local Integrix app on the computer that contains this folder. The hosted website cannot read folders on your computer.

Before you start
1. Extract this ZIP to a folder you can find, such as Documents.
2. Start Integrix locally and sign in.
3. Open Monitored Files and add the full path to the files_to_monitor folder inside this extracted lab folder.
4. Open Create Baseline and create the first baseline. Do not change the files before this step.

Make the lab changes
1. Leave files_to_monitor/keep_unchanged.txt alone.
2. Edit files_to_monitor/expected_update.txt. Change its final line from "Status: BEFORE" to "Status: AFTER (intentional lab edit)" and save it.
3. Delete files_to_monitor/remove_after_baseline.txt.
4. Copy add_after_baseline_template.txt into files_to_monitor and rename the copy to new_after_baseline.txt.

Verify and explain
1. In Integrix, open Verify Integrity and run verification.
2. Expected results: keep_unchanged.txt = INTACT; expected_update.txt = MODIFIED; remove_after_baseline.txt = DELETED; new_after_baseline.txt = NEW.
3. Open Change Documentation. For each detected change, choose Expected and explain that you made it intentionally for this lab. The unchanged file does not need change documentation.
4. Open Reports to review or download the verification results.

Reset the lab
Extract the original ZIP contents again to a fresh folder, or restore the four original files inside files_to_monitor. Create a new baseline after restoring them.

SHA-256 hashes identify byte changes. A mismatch does not by itself mean a file is malicious.
