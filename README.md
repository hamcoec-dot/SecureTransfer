# HCEC Secure Transfer

Secure file sharing for the Hamilton County Election Commission, live at govotehamiltontn.gov/SecureTransfer/.
The commission shares files with outside people, and invited outside people send files to the commission.

Pages are static (GitHub Pages). Sign-in, permissions, file storage, automatic deletion and the activity log run
on Firebase. Files are encrypted in the browser before upload, with a commission-held recovery key.
Rules for AI agents: [AGENTS.md](AGENTS.md). Current state: [docs/HANDOFF.md](docs/HANDOFF.md). How it works:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Tests: `npm test` (encryption), `npm test` in `functions/` (logic), `npm run test:rules` (rules on emulators),
`npm run test:flows` (every flow through the real functions on emulators).
Deploying: [docs/DEPLOY.md](docs/DEPLOY.md).
