# Secure Transfer: rules for Claude

Secure file portal for the Hamilton County Election Commission. Front end on GitHub Pages
(https://govotehamiltontn.gov/SecureTransfer/), back end on Firebase. These rules are strict: follow them in
every session. This repository is public, so nothing private goes in this file.

## Hard rules for the product

- **No secrets in git.** The repo is public. Mail passwords and keys live in Secret Manager (secret `SMTP_URL`)
  or GitHub settings, never in files. Claude never asks for or handles the mail password.
- **There is always at least one administrator.** Administrator accounts are never removed automatically
  (for example by the unused-account cleanup), can't be removed from the People page, and nobody can remove
  their own administrator access.
- **Keep costs near zero.** No always-warm servers: no Cloud Functions minimum instances. Fix slowness in other
  ways. Files delete themselves after the period the administrator picks.
- **Files are encrypted in the browser**, with the commission recovery key as an extra recipient. Large files
  (up to 2 GB) are encrypted piece by piece; keep it that way.
- **Two Firebase projects:** test `hcec-secure-transfer-staging` (site with `?staging`) and live
  `hcec-secure-transfer`. Never touch any other Firebase or Google Cloud project.
- **Browser API keys are restricted** to the referrer `https://govotehamiltontn.gov/*` and these APIs:
  identitytoolkit, securetoken, firestore, firebasestorage, firebaseappcheck. A new site address or a new
  Firebase API must be added to that restriction on both projects (the owner pastes those commands).
- **Administrators:** only addresses at @govotehamiltontn.gov or @hamiltontn.gov can be made administrators.
  Admin powers need both the sign-in claim and `users/{uid}.admin === true`, in the functions and in the
  Firestore and Storage rules. Removing someone's administrator access, or removing a person, takes effect at
  once. Keep all of this when changing sign-in or permission code.
- **Passkey sign-in never asks for the password** to unlock files.
- **The portal stays unlisted:** no link to it from the main govotehamiltontn.gov site.
- **No hand edits** to the database, settings or Google data unless there's no other way. Then the Reviewer
  reviews the exact edit and the owner approves it first. Use the app's own features instead.

## How work is done

- **The owner is not a developer.** Explain in plain words. Never ask the owner to review code or to run
  `/compact`.
- **Decisions come with a recommendation**, as a numbered D-list (D1, D2, ...). Keep the ones that need the owner's
  answer apart from the ones that can go with the recommendation.
- **Separate roles:** Builder threads write code, Reviewer threads only review (never write, commit or push),
  Planner threads only plan. Threads are named "Builder:", "Reviewer:", "Planner:" and stay open unless the
  owner says otherwise.
- **Every change is reviewed and tested by a Reviewer before it is pushed to main.** Fix every finding,
  including optional ones.
- **Pushes:** the Builder may push Reviewer-approved code to main. Anything else on main needs the owner's yes.
  Work branches can be pushed for review at any time.
- **Test on the test site first.** Production deploys run from GitHub Actions (`deploy.yml`) and wait for the
  owner's approval ("Review deployments"). Live steps run only from reviewed commits.
- **Live problems:** the Builder sends them to the Reviewer for a read-only diagnosis first, then fixes, then the
  Reviewer reviews the fix. List every manual command used.
- **Live runs:** before any script runs against live data with `--run`, the Builder posts its preview and waits
  for the Reviewer's OK. Run logs are kept in the project's shared files.
- **Models:** Reviewer and Planner threads run on Opus 5.5. If one is stuck on a hard problem, it asks the owner
  (through the coordinator) to switch to Fable 5.2 for a while.
- **Project files:** the original project files live on the owner's PC, not in Google Drive. The Google Drive
  desktop backup of that folder is allowed and stays on: don't remove it or its copies.
- **Tell the owner** (with a notification) whenever the owner is needed: approvals, pushes, decisions.

## Tests

- `npm test` (encryption), `npm test` in `functions/` (function logic), `npm run test:rules` and
  `npm run test:flows` (emulators). All must pass before review.
