# ZeroTamper v0.9.0-rc18

**Release candidate for local evaluation**

## RC18 local candidate

- Show partial package results and indicate where the current account lacks read access for RPM digest checks. This diagnostic samples up to 512 retained digest gaps and never changes permissions.
- Keep Deep Scan phase names visible with elapsed time. Identify timed-out phases and report partial counts separately from whole-scan totals. A phase with reported errors can contribute counts when its summary is usable.
- The Qt release gate remains closed. This unsigned candidate is for local testing only.

## RC17 history

- Failed startup collection blocks baseline signing, including first-time signing. A missing comparison baseline alone does not prevent collecting a new reference.
- Preserve readable ClamAV alerts across capture, summary and Deep phase errors. If alert evidence cannot be evaluated, signing is blocked. Keep cancellation separate.
- Restore private folders and files under restrictive umasks without changing the desktop process's umask.
- Use `bash verify.sh` for local tests. The Qt startup exception is pinned independently from the application version. `bash verify.sh --release` remains blocked on Qt 6.12.1.
- CI checks basic Python correctness, tests with age absent and still requires age in all existing jobs. Keep the two runtime pins separate from development tools.

This unsigned build is for local evaluation only. Live administrator audits remain disabled.

## RC16 history

- A failed collector now produces a Not checked result. Independent checks continue. Cancellation remains separate, and a failed device snapshot cannot be signed as a baseline.
- Live administrator audits are disabled in the interface and execution path. Existing Lynis and AIDE reports can still be imported after a scan.
- Folder restore creates private directories (0700), including parents omitted from the archive or listed after their children. Files remain private (0600).
- Ten regression tests cover these changes. Run `bash verify.sh` as an ordinary user. Use `--quick` to include a live local ClamAV scan.
- This unsigned candidate retains the Qt 6.12.1 pins and the ClamAV freshness policy. Public release remains blocked. The helper payload and its separate manifest are unchanged.

## RC15 history

- Compact long startup gap indexes within the original budget. Preserve conservative fallback when locations cannot be scoped.
- Before approval, prepare new signed startup references in the RC9-compatible shape. Keep original signed baselines unchanged.
- CVE-2026-124650 remains open. Public release verification requires a fixed runtime and matching pinned wheels. The RC15 local build still uses Qt 6.12.1.

## RC14 history

- Deep Scan shares time across at most three phases and records phase exit codes. One large directory can still use its phase budget. Interrupted scans withhold aggregate totals.
- Long detection paths retain the filename. The dashboard distinguishes archive nesting, oversized files and file access problems. Tooltips use the list label.
- Missing startup entries after index exhaustion stay at Review. Both views show how many baseline entries went unobserved. Deletion remains unconfirmed.
- Unsigned local evaluation build. ClamAV inspection limits and helper payloads are unchanged.

## RC13 history

- Flag missing startup entries for review if the 256 KiB coverage index fills. The warning does not assert deletion. Older versions may reject baselines with the new exhaustion marker.
- Split the Deep Scan engine budget among top-level locations. A local timeout no longer ends the whole job while time remains. Each location starts a separate scanner process and reloads signatures. Per-location exit codes replace a single exit code on multi-location Deep Scans. Aggregate totals are withheld after interruptions.
- Use the same incomplete alert label in the list and detail title. ClamAV limits, Quick and Custom scheduling, and helper payloads are unchanged.
- Unsigned local test build. Run `bash verify.sh --quick` with approved dependencies.

## RC12 history

- Both dashboard views list bounded signature and heuristic samples before oversized files. RC10 and RC11 could show only the oversized file for a mixed result. Status, original evidence, engine limits and anonymous diagnostics are unchanged.
- Unsigned local build. No privileged helper required. New baselines with overflow_gaps may be rejected by older releases.

## RC11 history

- Explain oversized files first for completed scans with errors and a file size alert. Keep the scanner error count, original output and any detections. A summary alone cannot link errors to specific files.
- No changes to engine limits, target selection or privileges. Unsigned local test build. Run `bash verify.sh --quick`.

## RC10 history

- Record scan mode explicitly. Only Deep Scan timeouts suggest changing Deep Scan settings.
- Prioritize eligible temporary directories while preserving target validation and the existing engine limits.
- Show oversized file examples separately from anonymous counts. Additional engine errors may have unrelated causes.
- Preserve scoped startup gaps within a 256 KiB path budget after note truncation. Older snapshots remain readable. The new optional overflow_gaps field can prevent older clients from reading a new baseline.
- No change to app privileges, Qt dependency pins or archive inspection. This candidate is unsigned. Run `bash verify.sh --quick` for regression tests and a live Quick Scan scope check.

## RC9 history

- Startup comparisons retain direct observation failures beyond the 128-note display limit. Replacing a metadata-only startup file with a FIFO or directory now requests review.
- New snapshots with overflow failures include an optional validated path list. Older releases can reject those snapshots. Keep original signed references unchanged.
- ClamAV results show counts by limit category, diagnostic line counts and scope gaps. Diagnostic lines can refer to the same file. Engine limits can still omit archive members silently. The default time limits remain in effect.
- The desktop identifier is set before Qt initialization. Confirmation on a live GNOME session is pending.
- Run `bash verify.sh --quick` to run tests and a local ClamAV check of Quick Scan targets. Only the summary block is intended for sharing. No live privileged audit is requested.
- This build has no release signature. The RC8 validation and RC7 signature apply only to their original archives.

## RC8 changes

Qt 6.12.1 remains affected by CVE-2026-124650 in font loading. The dependency lock has not changed. See the README for the vendor advisory.

- Vault explains how to create a report if no scan has run.
- JSON and encrypted reports suggest available names. Choosing an occupied encrypted destination lets you retry without entering credentials again.
- Public-key export suggests the current Vault recipient for explicit confirmation. Edits leave Vault settings unchanged.
- The previous signature and test totals apply only to RC7. This candidate requires its own verification.

## RC7 changes

- Choose passphrase or recipient public key before saving each encrypted report. The current page and Vault mode stay selected. Cancellation never switches to an unencrypted export.
- An intact ClamAV summary with exit code 2 and positive errors now shows “finished with errors” when capture completed normally. Coverage remains incomplete. Detections retain priority.
- Previous test results apply only to the earlier archives. Leave the helper uninstalled during external tests. Large archive members may be skipped silently. Startup coverage can still be ambiguous after note truncation or replacement of an unreadable file.

## RC6 history

RC6 adds a configurable Deep Scan engine timeout, elapsed time during the ClamAV stage, explicit coverage reasons and separate signature, heuristic and resource-limit fields. The command-line verifier uses the 120-minute default independently of desktop preferences. It prints a heartbeat every minute during the Deep worker and summarizes the engine outcome without individual paths. Earlier test totals apply only to earlier builds.

## Previous comparison fixes

RC5 addresses the two comparison issues from the RC4 review. RC4 test results do not validate this build.

- Startup inventory requests review when a verified path becomes a special file, a configured file becomes a directory, or access to a watched folder is lost. Resource limits alone remain coverage gaps. Truncated notes can still limit attribution.
- Protected integrity requests review when a previously hashed child disappears from a partial or unavailable listing. It records lost verification without claiming deletion. This change is in the client only.

Run `bash verify.sh` with the approved dependency wheelhouse. On a test machine, `bash verify.sh --deep` also runs the real Deep worker as your current user after successful automated checks. This reads selected home and system files, can take over two hours, and does not launch the privileged helper. Check the engine summary even when the worker finishes. A coverage gap is not a clean verdict.

 The signed helper remains at version `0.9.0-rc2.2`. Its version is independent of the application version.

## External testing restrictions

**Leave the administrator helper disabled for external testing.** Do not install it or approve live audit prompts. Required live checks remain pending. Imported reports provide historical evidence only.

The release checksum signature is distributed separately when available. See the README for verification. Verify its exact filename and SHA-256 through an independently trusted channel before running code. Stop if the digest is unavailable or differs. The included detached signature covers only the helper manifest.

Before lifting this restriction, publish the final archive digest, helper version, manifest digest and SHA-256 of the exact release public key PEM file through an independent trusted channel. Repeat verification on a clean machine. A rebuilt archive needs a new digest.

## RC4 changes

- Quick Scan reads localized download locations without running shell code. Missing or unsupported folders limit coverage. Deep Scan includes /usr/libexec and /usr/etc where present. Excluded mounts and unavailable mount inventories limit coverage.
- ClamAV metrics use the final scan summary. English database dates are read independently of the desktop language. The direct scan API accepts a cancellation callback.
- Lost verification requires review. Large startup files keep metadata. Unrelated cron permission gaps no longer hide startup removals. The inventory retains version 2 and now allows size on oversized metadata-only entries. Older clients may reject new baselines with such entries. Keep a copy of previous signed references.
- Application version information is shared by the UI and new reports. Live audit rows identify the helper. Nonfinite JSON numbers are rejected. Partial integrity evidence and incomplete mining assessments have revised summaries and statuses.

## Validation status

RC3 on the user's Tumbleweed VM ran 1,236 tests with 1,231 passes and five Debian-specific skips. The RC3 archive digest was not independently established. Those results do not certify this build.

Use bash verify.sh from the extracted candidate as a regular user. It runs the packaged suite headlessly and does not install the helper. If a trusted wheelhouse is configured it also runs both isolated installer checks. Verify actual GUI operation, cancellation, ClamAV, age, RPM and optional audit engines on a clean system before publication.

## Earlier RC3 changes

- The dashboard explains pending checks and incomplete coverage. It keeps ClamAV alerts visible when a scan stops early. Settings can manage FreshClam scheduling.
- The mining assessment combines process, startup and connection indicators with CPU and GPU context. Review the evidence before attributing resource use to mining.
- File and folder operations check input types, archive limits and changes during processing. Keep the original data until you have verified a restore.
- Live audit retries preserve earlier alerts as historical evidence. Protected Integrity requires the matching signed helper. The client expects helper version `0.9.0-rc2.2`.
- The migration test requests post-quantum keys explicitly on supported age versions. A migration test passing locally does not establish compatibility with every age build.

## Earlier RC2 verification on openSUSE Tumbleweed

These results apply to the 161-file Step 47A archive before this documentation update.

| Check | Result |
| --- | --- |
| Packaged Python suite using the existing virtual environment | 1,136 run, 1,131 passed, 5 skipped, 0 failures |
| Skipped cases | Four real dpkg tests and one multiarch database test needed Debian tools |
| Installer security and smoke scripts | Both passed in separate temporary home directories on the development host |
| Dependency wheels | Both downloaded or cached wheels matched the pinned SHA-256 hashes |
| Signed helper | Signature and checksums verified locally. Protected inventory returned schema 2 with 99 files and 14 directories on this machine |

The inventory counts describe one host. They are not expected totals for other systems.

Test archive — `ZeroTamper-v0.9.0-rc2-step47A-94ad90a0da65.tar.gz`

SHA-256 — `94ad90a0da655c7e9410c2b6dc7e96b27e89d58afb65a0a0a4163172e2690f38`

The helper signature covers its manifest. It does not authenticate the entire source archive.

## Before wider distribution

- Retain the RC11 build log and verify its archive digest before testing. Test a clean Tumbleweed VM separately.
- Repeat the Debian-specific tests on a Debian-family system and validate package checks on Arch. Limit compatibility claims to tested platforms.
- Verify the distribution of the signing key through an independent channel before enabling the helper for other users.
- Recheck the Qt advisory referenced in the README, dependency pins and wheel hashes. Repeat the GUI, authorization, cancellation and live engine checks on the release candidate.
- Reconcile the external reviews with the original findings and record remaining limitations before publishing a beta.
