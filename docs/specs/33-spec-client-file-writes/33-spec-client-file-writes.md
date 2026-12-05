---
id: CFW
title: Client file writes
owner: evanspearman
epic: gominimal/inbox#1327
arch: none
arch_sha: "none"
updated: 2026-12-01
---

# CFW — Client file writes

## Context

`min` writes two files on the client. `min secret set` writes a rule to `config.toml`. The prompt that records a permanent answer writes `user_policy.toml`. Some people keep these files read-only, and Nix manages them in that setup. A read-only file is a supported setup. It is not an error.

Today the writers behave differently. The write to `config.toml` has no read-only check. It replaces the file with a rename, so it overwrites a read-only file in a writable folder. When the file is a link into a read-only store, the write fails. The write to `user_policy.toml` hides the permanent choices when it cannot write. When a save fails, it prints a warning with no lines to add by hand. Its check looks at the folder only when the file is missing. For a file that exists it looks at the file alone, so a writable file in a folder that refuses a new file passes the check, and the rename then fails. Its save renames over a symlink, which replaces the link with a regular file. The backup of `user_policy.toml` is a plain copy, which can leave a truncated file when it fails. This spec changes three behaviours. The test covers the folder. Every write goes through a link. The backup goes through a temporary file and a rename.

Credential approval and the move of policy to Cedar add more writers. This spec gives every writer one rule. A new writer cannot leave the rule out.

A client file is `config.toml`, `user_policy.toml`, or the Cedar policy file that replaces `user_policy.toml`. `min` also writes other files in its configuration directory, such as `user_policy.toml.bak`, `user_policy.toml.tmp` and the mesh enrolment file. Those are not client files, because a person has no lines to add to them. CFW-013 and CFW-014 cover the backup.

`min` can replace a client file when two things are true. The file, or the target of a symlink at its path, allows the person to write it. The folder of the file that `min` writes allows the person to create a file. If that folder is missing, `min` creates it, and the nearest existing folder above it must allow the person to create a folder. A file that does not exist needs only the folder test. These are permission tests. A write that fails for another reason, such as a full disk, is a failure under CFW-006 to CFW-008.

**Success:** a person with read-only client files runs every command that writes them. Each command does its other work and prints what to add by hand. A write that fails for another reason fails the command.

**First slice:** `min secret set` with a read-only `config.toml` prints the rule to add and offers to store the item anyway. A yes stores the item and exits 0.

## Users and stories

**Roles:** a Nix user with read-only client files, and anyone whose write fails for a real reason such as a full disk.

These stories come from the author's description of the work. They do not come from an epic's list.

- AS A person with a read-only client file I WANT `min` to show what to add and offer to store what it can SO THAT I can use `min` with the file read-only.
- AS A person whose write fails for a real reason I WANT the command to fail SO THAT I know `min` did not save my setting.

## Requirements

- **CFW-001** WHEN `min` writes a client file THE SYSTEM SHALL first test whether it can replace the file.
  tier:     T0
  verify:   cargo nextest run -p minimal client_file_write_tests_writability_first
  <!-- event-driven; the Context defines "can replace". The write is a rename, and a rename ignores the permissions of the file it replaces. A file with mode 0444 in a writable folder is therefore replaced unless the test runs first. A link into a read-only store has a read-only target folder, so the same test covers it -->

- **CFW-002** IF `min` cannot replace a client file THEN THE SYSTEM SHALL leave it unchanged.
  tier:     T0
  verify:   cargo nextest run -p minimal unwritable_client_file_is_left_unchanged
  <!-- unwanted; the cases are a read-only file, a read-only folder and a link into a read-only place -->

- **CFW-003** IF `min` cannot replace a client file THEN THE SYSTEM SHALL finish the other steps of the command and exit with their status, except for a command whose only purpose is the write, which SHALL fail.
  tier:     T0
  verify:   cargo nextest run -p minimal read_only_client_file_completes_command_and_succeeds
  <!-- unwanted; a read-only file is not a failure, so the exit status comes from the rest of the command. A command can ask the person before a step that the unwritten file makes unsafe, as `min secret set` does (BEP-093), and the answer decides whether that step runs. A command whose only purpose is to write the file, such as a command that sets a configuration key, has no other step to finish, so it fails and prints the lines (gominimal/arch#209) -->

- **CFW-004** IF `min` cannot replace a client file THEN THE SYSTEM SHALL print on standard error the path of the file, the reason it did not change, and the lines to add or to remove.
  tier:     T0
  verify:   cargo nextest run -p minimal read_only_client_file_prints_path_and_lines_on_stderr
  <!-- unwanted; printed text. The person learns which file to edit and what to put in it or to take out of it. `min secret rm` prints lines to remove (BEP-053). Standard error keeps standard output clean for a script that reads it, and for `-o json` -->

- **CFW-005** THE SYSTEM SHALL leave every secret value out of the lines it asks the person to add to a client file.
  tier:     T0
  verify:   cargo nextest run -p minimal added_lines_hold_no_secret_value
  <!-- ubiquitous; each writer that prints the lines has a test with a known secret value -->

- **CFW-006** IF a write to a client file fails on a file that `min` can replace THEN THE SYSTEM SHALL complete the other steps of the command, except a step that waits for the person's answer.
  tier:     T0
  verify:   cargo nextest run -p minimal failed_client_file_write_completes_other_steps
  <!-- unwanted; a step that BEP-093 or BEP-096 makes conditional on an answer waits for that answer, as in CFW-003. The test covers a full disk on `min secret set`, where the item is stored only after a yes -->

- **CFW-007** IF a write to a client file fails on a file that `min` can replace THEN THE SYSTEM SHALL print on standard error the path of the file and the cause, with the lines to add or to remove.
  tier:     T0
  verify:   cargo nextest run -p minimal failed_client_file_write_prints_path_cause_and_lines
  <!-- unwanted; printed text. The person learns that the setting did not save, why, and what to add or to take out -->

- **CFW-008** IF a write to a client file fails on a file that `min` can replace THEN THE SYSTEM SHALL exit with a non-zero status, after the attach ends when the command attaches a shell.
  tier:     T0
  verify:   cargo nextest run -p minimal failed_client_file_write_exits_nonzero

- **CFW-009** IF a write to a client file fails THEN THE SYSTEM SHALL leave the file with none of the changes that the failed write made.
  tier:     T0
  verify:   cargo nextest run -p minimal failed_client_file_write_leaves_old_file
  <!-- unwanted; the write is one rename, so a failure leaves the file as it was. The requirement covers only the changes of the failed write, so an edit that another process made meanwhile stays -->

- **CFW-010** WHEN a write to a client file that is a symlink proceeds THE SYSTEM SHALL apply it to the file the symlink names and keep the symlink.
  tier:     T0
  verify:   cargo nextest run -p minimal client_file_write_goes_through_symlink_and_keeps_it
  <!-- event-driven; BEP-079 writes `config.toml` through a link today. The save of `user_policy.toml` renames over the link and replaces it, so this requirement extends the behaviour to every client file. A link to a read-only target is a file `min` cannot replace, so CFW-002 applies and the target stays unchanged. A write that proceeds can still fail, and then CFW-006 to CFW-009 apply -->

- **CFW-011** IF `min` prints lines to add to a client file that already has an entry for the same item THEN THE SYSTEM SHALL also say which lines of that entry the new lines replace.
  tier:     T0
  verify:   cargo nextest run -p minimal printed_lines_say_which_existing_entry_they_replace
  <!-- unwanted; printed text, for CFW-004 and CFW-007. Lines added beside an existing entry for the same item make a duplicate entry that the reader refuses. The wording and format of the instruction are left to the implementation -->

- **CFW-012** WHILE a command attaches an interactive shell, IF CFW-004 or CFW-007 applies THEN THE SYSTEM SHALL print its message after the attach ends and print nothing about it before the shell.
  tier:     T0
  verify:   cargo nextest run -p minimal attach_prints_client_file_lines_after_shell_exits
  <!-- unwanted; printed text. Activation saves `user_policy.toml` before the shell opens, and the first paint of the shell replaces any line printed before it. The attach ends when the shell exits and when the person detaches, so both print the message. It stays on screen when it prints after the attach. A command that does not attach prints it at once -->

- **CFW-013** WHEN `min` writes the backup of a client file THE SYSTEM SHALL write it to a temporary file and rename it, so that a failed write leaves the earlier backup as it was.
  tier:     T0
  verify:   cargo nextest run -p minimal failed_backup_write_leaves_earlier_backup
  <!-- event-driven; the backup is a copy for the person and not a client file. Today the backup is a plain copy, so a copy that fails partway leaves a truncated file. A folder that cannot take a new file already fails the test of CFW-001 -->

- **CFW-014** IF the write of the backup of a client file fails THEN THE SYSTEM SHALL still try to save the client file.
  tier:     T0
  verify:   cargo nextest run -p minimal failed_backup_write_does_not_stop_client_file_save
  <!-- unwanted; the save can still fail under CFW-001 to CFW-009, and then those requirements apply. The save is one rename and leaves the old file intact when it fails, so a missing backup does not risk the file. I chose this rule, and the author can change it -->

## Non-goals

- The approval flow itself, and what a remembered approval does when `min` cannot save the policy file. [BEP-108](../24-spec-box-egress-proxy/24-spec-box-egress-proxy.md) states both. CFW-003 and CFW-004 cover the write failure.
- The layout of the consent table in the user policy file: [BEP-094](../24-spec-box-egress-proxy/24-spec-box-egress-proxy.md) and [BEP-106](../24-spec-box-egress-proxy/24-spec-box-egress-proxy.md).
- Writing a project `minimal.toml` or an organization configuration. `min` never writes them: [BEP-079](../24-spec-box-egress-proxy/24-spec-box-egress-proxy.md).
- The contents of the Cedar policy file are in [spec 32](../32-spec-cedar-user-policy/32-spec-cedar-user-policy.md). This spec covers only how `min` writes it.

## Design reasoning

**Any client file, one rule.** Decided on 2026-12-01. The options were any client file `min` writes, only `config.toml` and `user_policy.toml`, and only `config.toml`. The author chose any client file. A new writer, such as the approval writer or the Cedar file in 0.9, cannot leave the rule out. Naming two files means the Cedar file needs its own spec change. Naming only `config.toml` leaves the failed save of `user_policy.toml` with a warning and no lines to add.

**A read-only file is not a failure.** The author ruled on 2026-12-01 that a read-only client file is a supported setup. A write that fails for another reason is a failure. So the first case exits with the status of the rest of the command (CFW-003). The second exits non-zero (CFW-008). Both still do the rest of the command. The author's words were to store what we can and print what to add by hand. On 2026-12-02 the author ruled that a step which the unwritten file makes unsafe, such as storing a secret with no rule, waits for a yes from the person (BEP-093).

**Test before writing.** The options were to test before writing, or to judge by the error that the write returns. The author chose the test. The write is a rename, and a rename ignores the permissions of the file it replaces. The write to `config.toml` today is that rename. Judging by the error still overwrites a file with mode 0444 in a writable folder. The cost is that the test and the write can disagree on an unusual filesystem. CFW-006 to CFW-009 cover that case as an ordinary failure.

**Standard error, and after the shell.** The options for the stream were standard error and standard output. The author chose standard error. It keeps standard output for a script that reads the value, and for `-o json`. A person who redirects standard error loses the lines. Activation saves `user_policy.toml` before the shell opens, so on an interactive attach a line printed then does not stay on screen. The AGENTS.md rule sends such a line to a surface that stays. One option printed after the shell exits. Another listed the lines in `min session policy`. The third printed before the shell anyway. The author chose to print after the shell exits. A review added that a detach also ends the attach, so CFW-012 says after the attach ends. For the exit status of a command that attaches a shell, the options were non-zero or the shell's status. The author chose non-zero, as for any command (CFW-008).

**The backup.** `user_policy.toml.bak` is not a client file, because a person has no lines to add to it. A failed backup write can stop the save, or the save can go on. I chose that the save goes on (CFW-014), because the save is one rename that keeps the old file when it fails. A review found that the backup is a plain copy, which can leave a truncated file. CFW-013 makes the backup use a temporary file and a rename, as the client file does. The author did not decide either rule.

**A new spec.** I proposed a new spec to the author. The alternative was a section of the box CLI spec (spec 28). The writers serve more than the CLI's commands, and specs 24 and 28 point to this one. The author did not ask for the alternative.

**Tiers.** Every requirement stays at T0, with one test on a real temporary filesystem. I offered the author a property test over generated file modes for the rule that `min` leaves an unwritable file unchanged. The author declined it. A Kani harness (T2) does not fit, because the behaviour writes files and calls the operating system. A Lean proof (T3) does not fit for the same reason, and the repository has no Lean project.

**Generality:** the rule applies to any client file, including the Cedar policy file in 0.9. It depends on the write-access test of the operating system. `min` has that test on Linux and macOS. On a filesystem that reports a file writable and then refuses the write, CFW-006 to CFW-009 apply as for any other failure. The access check passes for root on a file with mode 0444 outside a read-only filesystem, so `sudo min secret set` can still overwrite such a file.

## Security considerations

- **Invariant:** THE SYSTEM SHALL never replace a client file that failed the test of CFW-001.
  enforced by: the test that runs before every write (CFW-001). A file that becomes unwritable between the test and the rename is still replaced, because a rename ignores the permissions of the file it replaces. That window is the time between the two steps, and the test cannot close it.
  covered by: CFW-002

- **Invariant:** THE SYSTEM SHALL never print a secret value in the lines it asks the person to add to a client file.
  enforced by: the lines come from the rule's fields, which never include the secret value.
  covered by: CFW-005

## Open questions

None.
