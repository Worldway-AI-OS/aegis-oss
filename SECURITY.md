# Security policy

This pre-release is not certified for production. Do not use it as the sole authorization
control. A host adapter must authenticate and authorize identities, resolve resources,
verify approval authenticity and single use, enforce atomicity, validate arguments,
limit request size before parsing, and avoid exposing secrets in logs.

Threats addressed by the evaluator: unlisted tool requests, role mismatch, resolved
tenant mismatch, missing/expired approvals, and approval substitution across actor,
tenant, request, tool or arguments. Threats outside the evaluator: compromised host,
replay, forged trusted context, schema attacks, resource resolution mistakes, model
prompt injection, denial of service and side effects after authorization.

After publication, use the repository's private vulnerability reporting mechanism if
available. Do not post credentials, customer data or exploitable details in public issues.
A maintainer must configure and verify the reporting channel before public release.

Argument binding rejects Unicode surrogate code points in strings and object keys.
Use a strict Unicode-aware parser and execute the exact validated arguments.


## Confidential reporting

Report vulnerabilities privately to worldwaytravelsgroup@gmail.com.
Do not disclose vulnerabilities through public issues.
GitHub private vulnerability reporting may also be used when enabled for this repository.
