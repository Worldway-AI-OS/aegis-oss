# Local recovery candidate verification

- Independent recovery from original 32-test standalone bundle, SHA-256 `9b07113e6ceac7439314d879abab370404119067b711457c3b80ed301cfdaad9`.
- Python 3.13.5: 37/37 unittest cases passed, including shared-object graph, exact size, escaped Unicode and oversized integer regressions.
- 1,000 seeded canonical-size comparisons with the Python JSON serializer passed (additional local diagnostic).
- Synthetic demo: approved write allowed; absent approval and cross-tenant requests denied.
- No declared third-party runtime dependencies.
- External security and license scanners, exact-commit hosted CI, independent review and public release are not completed.
- This is a recovery candidate, not a claim to reproduce any other successor commit. Reconcile any newer candidate before publication.

Successor: reject Unicode surrogate code points; original 37-test baseline retained
with the Unicode fixture adjusted to the documented scalar-only contract. Three
additional regression tests cover keys, values and approval substitution.
