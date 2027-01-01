# Handoff: start here

Written 2026-12-27 for an AI agent (Gemini in Antigravity) taking over from Claude. Rules are in
[AGENTS.md](../AGENTS.md); this page is state, open items and things that are easy to get wrong. Keep it current
and short. Facts that shouldn't be public are in `../../SecureTransfer-private/HANDOFF.md`.

## What this is
A file portal for the Hamilton County (Tennessee) Election Commission: the commission shares files with outside
people, and outside people send files to it. Live at https://govotehamiltontn.gov/SecureTransfer/ (unlisted),
test back end with `?staging`.

## State
| What | Live since |
|---|---|
| Portal, admin sign-in, recovery key, email alerts | 2026-11-07 |
| Passkeys | 2026-11-08 |
| One `api` function (faster first load) | 2026-11-09 |
| "Resend invite", "Make / Remove administrator" | 2026-12-11 |
| Files up to 2 GB | 2026-12-14 |
| Quick send email code, auto-email link, status, re-save & retry | 2026-12-31 |
| Branded HTML emails & seal image (PR #7, #8) | 2027-01-01 |

Feature work requested so far is finished. No pull requests were open on 2027-01-01.

## Open items
None is urgent.
- The owner still needed to add a passkey on the live site (noted 2026-11-08).
- Not verified on real Identity Platform: whether an older setup link stops working after "Resend invite". The
  emulator keeps it working. The page makes no claim either way, so keep it that way until tested.

Settled (2026-12-31 / 2027-01-01): `preview.html` and `CLAUDE.md` removed; Firestore TTL backstop stays off
(`"ttl": false` in `firestore.indexes.json`, step removed from `docs/DEPLOY.md`); administrators keep both
`@govotehamiltontn.gov` and `@hamiltontn.gov`; `actions/checkout` and `actions/setup-node` bumped to v7;
`google-github-actions/auth` (v3.1.0) and `setup-gcloud` (v3.0.1) bumped to Node.js 24 in PR #9 (`f4f2b75`);
email footer uses public office info (`700 River Terminal Road, Chattanooga, TN 37406`, `423-209-8683 (VOTE)`,
`vote@hamiltontn.gov`).

## Easy to get wrong
- Sign-in hooks must be registered at their `run.app` addresses. A deploy can register `cloudfunctions.net`
  ones, which breaks every sign-in (it happened on 2026-11-07). `deploy-target.yml` fixes this after each
  deploy: keep that step.
- The auth domain is `hcec--transfer(-staging).firebaseapp.com`, not `hcec-secure-...`. It is not a typo.
- Big files need a normal Chrome or Edge window, not a private one.
- Invite and password links expire in about 1 hour (fixed by Firebase). "Forgot your password?" sends a new one.
- Deploys are started by hand: GitHub > Actions > **deploy**; tick *production* to go on to live.
- CI (`ci.yml`) runs on pull requests and on main, not on other branch pushes. Run the tests yourself.
- For review without the owner's PC: any machine with Node 22 and Java runs every test suite. IPv6
  `EAFNOSUPPORT ::1` warnings from the emulators are harmless.

## Wrong-capitalization redirects (404 lists)
GitHub Pages addresses are case-sensitive, so each site has a `404.html` with a hard-coded list.
- A page added, renamed or removed here: update `var pages = [...]` in this repo's `404.html`.
- A site added, renamed or removed on the domain: update `var sites = [...]` in the `404.html` of the
  `hamcoec-dot/hamcoec-dot.github.io` repo, and give a new site its own `404.html`.
- Then check in a real browser (allow about 10 minutes for Pages): wrong capitals reach the real page, correct
  addresses don't loop, a made-up page shows "Page not found".
