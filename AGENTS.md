# Secure Transfer: rules for AI agents

Secure file portal for the Hamilton County Election Commission. Front end on GitHub Pages
(https://govotehamiltontn.gov/SecureTransfer/), back end on Firebase. These rules are strict: follow them in
every session. **All public rules live in this file.** A new or changed rule goes here (or in the private file
below), never only in chat, memory or a tool's own notes.

**Start every session by reading [docs/HANDOFF.md](docs/HANDOFF.md)** (current state and open items). How the
system works: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Deploying: [docs/DEPLOY.md](docs/DEPLOY.md).

## Private rules (read them too)

This repository is public, so nothing private goes in it. Private rules (the owner's PC, local paths, accounts)
are in a never-committed folder next to this repository's local copy:

@[Private rules](../SecureTransfer-private/AGENTS.md)

If the private rules did not load into your context, open `../SecureTransfer-private/AGENTS.md` yourself. If you
can't, do no work on the owner's PC, on Firebase or Google Cloud, or with the mail account: ask the owner.

## Hard rules for the product

- **No secrets in git.** The repo is public. Mail passwords and keys live in Secret Manager (secret `SMTP_URL`)
  or GitHub settings, never in files. Never ask for or handle the mail password.
- **There is always at least one administrator.** Administrator accounts are never removed automatically
  (for example by the unused-account cleanup), can't be removed from the People page, and nobody can remove
  their own administrator access.
- **Keep costs near zero.** No always-warm servers: no Cloud Functions minimum instances. Fix slowness in other
  ways (one combined `api` function, a warm-up ping when the page opens, steps in parallel). No paid extras such
  as text-message (SMS) codes. Before adding anything with a recurring cost, work out the cost and ask the owner.
  Files delete themselves after the period the administrator picks.
- **Files are encrypted in the browser**, with the commission recovery key as an extra recipient. Large files
  (up to 2 GB) are encrypted piece by piece; keep it that way.
- **Two Firebase projects:** test `hcec-secure-transfer-staging` (site with `?staging`) and live
  `hcec-secure-transfer`. Never touch any other Firebase or Google Cloud project.
- **Browser API keys are restricted** to the referrer `https://govotehamiltontn.gov/*` and these APIs:
  identitytoolkit, securetoken, firestore, firebasestorage, firebaseappcheck. Keep the referrer origin-wide,
  never a `/SecureTransfer/` path (the sign-in library sends no referrer, so Google matches the origin). A new
  site address or a new Firebase API must be added on both projects (the owner pastes those commands); test
  key changes on the test project first. The Firebase web API key in `js/config.js` is public by design, not a
  leak: close secret-scanning alerts for it as "Used in tests".
- **App Check (bot protection) stays on** in both projects.
- **A new or renamed page or site on govotehamiltontn.gov** also needs the 404 redirect lists updated (see
  "Wrong-capitalization redirects" in docs/HANDOFF.md).
- **Administrators:** only addresses at @govotehamiltontn.gov or @hamiltontn.gov can be made administrators.
  Admin powers need both the sign-in claim and `users/{uid}.admin === true`, in the functions and in the
  Firestore and Storage rules. Removing someone's administrator access, or removing a person, takes effect at
  once. Keep all of this when changing sign-in or permission code.
- **Accounts are by invitation only:** nobody can sign up. Sign-in is password plus authenticator app (TOTP),
  or a passkey.
- **Don't force one-time senders and receivers into accounts.** Most outside people need one file once: they
  use Quick send links or drop-off links. Accounts are for repeat users. The goal is at least Verifyle's
  features, plus extras.
- **Only administrators can Quick send.** Outside people send files through folders they were added to or
  drop-off links.
- **Portal email** (invitations, password links, alerts) is sent by the portal's own functions from
  noreply@govotehamiltontn.gov, linking to the portal's own pages. Firebase's email templates can't be changed,
  so don't switch back to them.
- **The recovery key's private file is never committed or uploaded anywhere** by an agent.
- **Passkey sign-in never asks for the password** to unlock files.
- **The portal stays unlisted:** no link to it from the main govotehamiltontn.gov site, and pages stay
  `noindex`.
- **Design:** Verifyle is inspiration for look and flow only. Never copy its branding, text or assets.
- **PDF signature requests are not built** (Tennessee requires physical signatures).
- **No hand edits** to the database, settings or Google data unless there's no other way. Then a reviewer
  reviews the exact edit and the owner approves it first. Use the app's own features instead.

## How work is done

- **The owner is not a developer.** Explain in plain words. Never ask the owner to review code or to manage the
  agent's context or memory.
- **Decisions come with a recommendation**, as a numbered D-list (D1, D2, ...). Keep the ones that need the
  owner's answer apart from the ones that can go with the recommendation.
- **Separate roles, each in its own agent conversation:** a Builder writes code, a Reviewer only reviews (never
  writes, commits or pushes), a Planner only plans. Name conversations "Builder:", "Reviewer:", "Planner:".
- **Every change is reviewed and tested by a Reviewer before it is pushed to main.** Fix every finding,
  including optional ones.
- **Pushes:** the Builder may push Reviewer-approved code to main (standing approval to merge reviewed, tested
  work, subject to any batch release the owner sets). Anything else on main needs the owner's yes. Work
  branches can be pushed for review at any time.
- **A push to main publishes the pages at once, for the test site and the live site alike** (GitHub Pages serves
  `main`; `?staging` only picks the test back end). Check page changes on the emulators before pushing.
- **Test back-end changes on the test project first.** Production deploys run from GitHub Actions (`deploy.yml`)
  and wait for the owner's approval ("Review deployments"). Live steps run only from reviewed commits.
- **Live problems:** the Builder sends them to the Reviewer for a read-only diagnosis first, then fixes, then the
  Reviewer reviews the fix. List every manual command used.
- **Live runs:** before any script runs against live data with `--run`, the Builder posts its preview and waits
  for the Reviewer's OK. Keep the run logs in the private folder.
- **Project files:** the original project files live on the owner's PC, not in Google Drive. The Google Drive
  desktop backup of that folder is allowed and stays on: don't remove it or its copies.
- **Cloud and permission changes:** agents may set up Firebase and Google Cloud for the two projects above.
  Changes to permissions (IAM), organization policies and API keys are pasted or approved by the owner
  personally; give ready-to-paste commands (find API keys by their display name, since copied key strings can
  get masked).
- **Tell the owner** plainly whenever the owner is needed: approvals, pushes, decisions.
- **Before ending a session**, update docs/HANDOFF.md if the state or the open items changed (through the usual
  review).

## Tests

- `npm test` (encryption), `npm test` in `functions/` (function logic), `npm run test:rules` and
  `npm run test:flows` (emulators). All must pass before review.
- Setup: Node 22, Java 11 or newer (for the emulators), `npm ci` at the root and in `functions/`.
