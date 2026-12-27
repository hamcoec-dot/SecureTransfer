# How Secure Transfer works

The code is the authority; this is the map. Rules that must not be broken are in [AGENTS.md](../AGENTS.md).

## Pieces
| Piece | Where |
|---|---|
| Pages (static, strict CSP, `noindex`) | GitHub Pages from `main`: `index.html`, `js/app.js`, `css/app.css` |
| Browser encryption | `js/crypto.js` |
| Project settings for the browser | `js/config.js` (`?staging`, or `?emulator` on localhost) |
| All actions | `functions/src/index.js`: one callable `api` taking `{ op, data }`; helpers in `lib.js`, email in `mail.js` |
| Other functions | `blockSignUp`, `checkSignIn` (sign-in hooks), `cleanup` (hourly) |
| Access rules | `firestore.rules`, `storage.rules` |
| Deploy | `.github/workflows/deploy.yml` and `deploy-target.yml`; bucket `cors.json`, `lifecycle.json` |

Firebase: Auth (Identity Platform), Firestore and Storage in us-east1, 2nd-gen Functions on Node 22, App Check
(reCAPTCHA Enterprise).

## People and access
- **Administrator:** manages folders and people, sees every folder, Quick sends, reads the log.
- **Folder member:** `download`, `upload` (sees only what they sent) or `both`, each with an end date.
- **No account:** Quick send links (receive) and drop-off links with a code (send).
- Sign-in: password plus authenticator code, or a passkey (the portal runs WebAuthn itself and mints a token
  marked `passkey: true`). Signed out after 30 idle minutes.
- Unused non-administrator accounts are turned off after a set number of days (default 90).
- "No self-service reset" can be set per person: an email-link password change then blocks sign-in until an
  administrator approves it.

## Encryption
- Each person has an ECDH P-256 key pair made in the browser. The private key is stored only wrapped with a key
  derived from their password (PBKDF2-SHA-256, 600,000 iterations). A passkey can hold its own unlock copy.
- Each file has a random AES-256-GCM key and is encrypted in 1 MiB chunks. The file key is wrapped for each
  reader and for the commission recovery public key. File names are encrypted too.
- The recovery private key is made once, in Settings, and kept offline. It is never uploaded.

## Files
- Upload: the browser encrypts and uploads ciphertext (rules check membership, size and content type; no
  overwrite), then the `api` records it with an expiry date. Limit 2 GB; only listed file types
  (`ALLOWED_EXTENSIONS` in `lib.js`).
- Download: the `api` checks permission, logs it and returns a 5-minute signed link.
- Deletion: the folder's period (1, 7, 14, 30, 60, 90 or 180 days; defaults 7, longest 90). Hourly `cleanup`,
  with a bucket lifecycle rule (181 days) as the backstop for stored files. `firestore.indexes.json` sets no Firestore
  TTL (`"ttl": false`).

## Activity log
Written only by the functions, hash-chained so changes show, checkable and exportable by administrators.
