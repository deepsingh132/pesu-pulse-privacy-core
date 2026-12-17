# Security policy

PESU Pulse handles student account, academic, chat and study data. Security
reports are welcome and will be handled privately.

## Reporting a vulnerability

Please **do not open a public GitHub issue** for a security problem.

Email **mandeeparora132@gmail.com** with the subject line
`[SECURITY] PESU Pulse privacy core`. Include:

- a short description and impact;
- the affected package version, repository commit or live URL;
- reproduction steps or a proof of concept;
- any logs or screenshots that help;
- whether you want public credit.

You should receive an acknowledgement within 72 hours. Fix timelines depend on
severity and available resources. Please give a reasonable opportunity to fix
the issue before publishing details.

## Scope

In scope for this repository:

- `pesu_pulse_privacy_core.vault` ciphertext format, purpose binding and key
  rotation;
- `pesu_pulse_privacy_core.redaction` cases with a demonstrated secret leak
  (for example a logging path that writes an API key or PESU credential);
- `pesu_pulse_privacy_core.lifecycle` unsafe export or retention helpers;
- `pesu_pulse_privacy_core.policy` rules that contradict the documented data
  map;
- documentation claims that are materially contradicted by the production
  code/configuration.

Out of scope:

- volumetric or distributed denial-of-service testing;
- spam, social engineering or physical attacks;
- third-party providers (PESU Academy, Vercel, Cloudflare, OCI, Azure, Resend,
  Firebase, AI providers, Giphy);
- issues that require a compromised device, browser extension or account;
- automated high-volume scanning against production.

## Safe harbor

Good-faith research is welcome if you:

- only test against accounts you own or with explicit permission;
- do not access, modify or retain another person's data;
- do not disrupt the service or other students' use of it;
- do not use automated high-volume scanning against production;
- report the issue privately and give time to fix it before publishing details.

We will not pursue legal action for good-faith research that follows these
rules. We cannot authorize testing of third-party services; follow their
policies separately.
