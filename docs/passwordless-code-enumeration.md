# Passwordless code login responses

The Goodnotes fork extends `security.account_enumeration.mitigate` to code-based
passwordless login at AAL1, excluding session refresh and second-factor flows.
The flag remains disabled by default.

When enabled, requesting or resending a code for an unknown identifier, or an
account without eligible code credentials, advances to the same `sent_email`
flow and UI as an eligible account. Only eligible accounts get a code and email.
Invalid code submissions use the same error and attempt limit in all three cases.
An unknown identifier cannot complete login. Missing required input still returns
a validation error. Existing credential fallback remains available when enabled.

```yaml
security:
  account_enumeration:
    mitigate: true
    login_code_minimum_duration: 500ms
```

`login_code_minimum_duration` defaults to 500ms and covers the code strategy's
send and verification processing. The strategy waits only for the remaining
duration and stops waiting when the request context is cancelled. `0ms` disables
the wait. This is a timing floor, not a constant-time guarantee: processing that
exceeds the configured duration can still expose a latency difference.

Before enabling this in production:

1. Release an image containing this patch and deploy it to staging with the flag
   disabled. The patch alone does not change any deployment configuration.
2. Measure code-request processing latency under representative load. Set the
   duration above normal processing latency, then enable mitigation in staging
   and compare latency distributions for eligible and unknown identifiers.
3. Exercise sign-in, resend, incorrect/expired codes, sign-up, credential fallback,
   and the separate registration entry point on the actual web, iOS, and
   cross-platform clients. Unknown users now see the code-entry screen instead
   of an account-not-found error. Protocol tests are not a substitute for this QA.
4. Check social sign-in and account linking: `mitigate` is an existing shared
   setting also used by other strategies. Scope configuration to the intended
   deployment and review those existing effects before enabling it.
5. Monitor login completion, latency, failures, and resource use. The delay keeps
   requests in flight longer. Roll back the image/configuration if necessary;
   disabling mitigation restores the previous account-specific responses.

Recovery responses and email/IP rate limits are outside this patch.

## Upstream investigation and attribution

Upstream `ory/kratos` was checked at release `v26.2.0` and master commit
`b86338da04a040247a07f46100a86dcfb3875909`. Both still returned the account-specific
lookup error from the code-login strategy; no accepted applicable fix was found
in the related issue/PR search.

The empty-identity approach follows the public proposal in
[ory/kratos#4521](https://github.com/ory/kratos/issues/4521#issuecomment-6264361783),
adapted here to match the structured validation message and add configurable,
context-cancellable timing padding. This proposal is not an accepted upstream
patch; the maintainer's follow-up is
[here](https://github.com/ory/kratos/issues/4521#issuecomment-6270024601).
