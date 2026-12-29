# Contributing

Contributions should improve repeatable lab preparation, reliable recovery, or observable exercise outcomes.

For a new control, document the exact setting, supported target, required policy, expected telemetry, and recovery behavior. Add tests for partial setter failures and effective-state mismatch. Every change needs a baseline captured before mutation. Reversible controls need a restore path for existing and absent values. Persistent feature-removal profiles must document VM snapshot recovery, test reboot-aware verification, and never report a pending change as checkpoint-ready.

Keep event logging and collection operational. Use documented administration interfaces. Do not add protection bypasses, hidden execution, embedded credentials, or code that runs an exercise automatically when imported.

Run `tests/Invoke-Tests.ps1` with Pester 5.7.1 in Windows PowerShell 5.1. Native setters must remain mocked in automated tests. Document manual acceptance results from disposable VMs separately and redact identifying evidence before publication.

Use English and ASCII hyphens in code, documentation, and comments. Keep pull requests focused and explain the behavior, validation, and remaining limitations.
