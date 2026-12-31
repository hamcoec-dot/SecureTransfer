// Email alerts. The SMTP connection string lives in Secret Manager (secret SMTP_URL), never in the repo, e.g.
// smtps://user:app-password@smtp.gmail.com:465 . Set it to "none" to turn alerts off.
import { defineSecret } from 'firebase-functions/params';
import { cleanSubject } from './mailTemplate.js';

export const SMTP_URL = defineSecret('SMTP_URL');
const FROM = 'Hamilton County Election Commission <noreply@govotehamiltontn.gov>';
let transport;

// Emulator tests only (functions/.env.demo-secure-transfer sets MAIL_STUB=1): mail is written to Firestore "emuMail" instead of
// being sent, and any address containing "mailfail" fails, so the send-failure paths can be tested.
const STUB = process.env.FUNCTIONS_EMULATOR === 'true' && process.env.MAIL_STUB === '1';

export function mailConfigured() {
  if (STUB) return true;
  const v = (process.env.SMTP_URL || '').trim();
  return v.startsWith('smtp://') || v.startsWith('smtps://');
}
export async function sendMail(to, subject, text, html) {
  if (!mailConfigured()) return false;
  const safeSubject = cleanSubject(subject);
  if (STUB) {
    if (String(to).includes('mailfail')) throw new Error('stub: send failed');
    const { getFirestore } = await import('firebase-admin/firestore');
    await getFirestore().collection('emuMail').add({ to, subject: safeSubject, text, ...(html ? { html } : {}), at: Date.now() });
    return true;
  }
  // Loaded on first use, so starting an instance doesn't wait for the mail library.
  transport ??= (await import('nodemailer')).default.createTransport(process.env.SMTP_URL.trim());
  await transport.sendMail({ from: process.env.SMTP_FROM || FROM, to, subject: safeSubject, text, ...(html ? { html } : {}) });
  return true;
}
