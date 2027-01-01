import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  SEAL_URL,
  escapeHtml,
  cleanSubject,
  safeHttpsUrl,
  renderEmail,
  notificationEmail,
  passwordActionEmail,
  otpCodeEmail,
  quickSendLinkEmail,
} from '../src/mailTemplate.js';

const PORTAL = 'https://govotehamiltontn.gov/SecureTransfer/';
const STAGING_TEXT = 'TEST SITE (STAGING) — Not a live Secure Transfer email';
const FOOTER_LINE_1 = 'Hamilton County Election Commission · Secure Transfer';
const FOOTER_CONTACT_TEXT = '700 River Terminal Road, Chattanooga, TN 37406 · Phone: 423-209-8683 (VOTE) · vote@hamiltontn.gov';
const FOOTER_LINE_3 = 'This is an automated message — please do not reply directly.';
const FOOTER_ADDRESS = '700 River Terminal Road, Chattanooga, TN 37406';
const FOOTER_PHONE = '423-209-8683 (VOTE)';
const FOOTER_EMAIL = 'vote@hamiltontn.gov';
const XSS = '<script>alert("x")</script><img src=x onerror=alert(\'1\')>&';

function assertShell(html, { staging = false } = {}) {
  assert.match(html, /^<!doctype html><html lang="en">/i);
  assert.ok(html.includes('<meta name="viewport" content="width=device-width,initial-scale=1">'));
  assert.ok(html.includes('<meta name="color-scheme" content="light">'));
  assert.ok(html.includes('role="presentation"'));
  assert.ok(html.includes('#f4f6fb'));
  assert.ok(html.includes('#13286b'));
  assert.ok(html.includes('#f0b25c'));
  assert.ok(html.includes('#eef2fa'));
  assert.ok(html.includes('padding:28px 16px;'));
  assert.ok(html.includes('<!--[if mso]><table role="presentation" cellpadding="0" cellspacing="0" border="0" width="640" align="center"><tr><td><![endif]-->'));
  assert.ok(html.includes('max-width:640px;'));
  assert.ok(html.includes('<!--[if mso]></td></tr></table><![endif]-->'));
  assert.ok(html.includes('padding:18px 32px;'));
  assert.ok(html.includes('padding:30px 32px 26px 32px;'));
  assert.ok(html.includes(`src="${SEAL_URL}"`));
  assert.ok(html.includes('alt="HCEC"'));
  assert.ok(html.includes('width="42" height="42"'));
  assert.ok(html.includes('width:42px;height:42px;'));
  assert.ok(html.includes('border-radius:50%'));
  assert.ok(html.includes('#002147'));
  assert.ok(html.includes('color:#ffffff;font-size:10px;font-weight:700;line-height:42px;text-align:center;'));
  assert.ok(html.includes('font-size:18px;font-weight:800;'));
  assert.ok(html.includes('font-size:13px;line-height:1.3;color:#a9b6dc;'));
  assert.ok(html.includes('font-size:22px;font-weight:800;'));
  assert.ok(html.includes('margin:0 0 16px 0;'));
  assert.ok(html.includes('padding:16px 32px;background-color:#eef2fa;'));
  assert.ok(html.includes('font-size:13px;line-height:1.6;color:#4a5670;"><strong style="color:#13286b">Hamilton County Election Commission</strong>'));
  assert.ok(html.includes('<strong style="color:#13286b">Hamilton County Election Commission</strong> &middot; Secure Transfer'));
  assert.ok(html.includes(FOOTER_ADDRESS));
  assert.ok(html.includes('href="tel:+14232098683"'));
  assert.ok(html.includes(FOOTER_PHONE));
  assert.ok(html.includes(`href="mailto:${FOOTER_EMAIL}"`));
  assert.ok(html.includes(FOOTER_EMAIL));
  assert.ok(html.includes('This is an automated message &mdash; please do not reply directly.'));
  assert.equal(html.includes(STAGING_TEXT), staging);
  if (staging) {
    assert.ok(html.includes('padding:10px 32px;background-color:#fdf3e2;border-bottom:1px solid #f0d7a7;font-size:14px;'));
  }
  assert.ok(!html.includes('<script'), 'no script tags');
  assert.ok(!html.includes('<img src=x'), 'no unescaped img injection');
}

function assertTextFooter(text, { staging = false } = {}) {
  assert.ok(text.endsWith(`${FOOTER_LINE_1}\n${FOOTER_CONTACT_TEXT}\n${FOOTER_LINE_3}`));
  assert.ok(text.includes(FOOTER_ADDRESS));
  assert.ok(text.includes(FOOTER_PHONE));
  assert.ok(text.includes(FOOTER_EMAIL));
  assert.equal(text.includes(STAGING_TEXT), staging);
}

test('escapeHtml, cleanSubject, and safeHttpsUrl sanitize untrusted inputs', () => {
  assert.equal(escapeHtml(XSS), '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;&lt;img src=x onerror=alert(&#39;1&#39;)&gt;&amp;');
  assert.equal(escapeHtml(null), '');
  assert.equal(escapeHtml(42), '42');

  assert.equal(cleanSubject('Hello\r\nBcc: evil@example.com\nNext'), 'Hello Bcc: evil@example.com Next');
  assert.equal(cleanSubject('  Trim\rMe  '), 'Trim Me');
  assert.equal(cleanSubject('A\u0000B\u0085C\u2028D\u2029E'), 'A B C D E');
  assert.equal(cleanSubject('Report\u202e.fdp\u200e\u200f\u2066!\u2069'), 'Report.fdp!');
  assert.equal(cleanSubject('You’re invited · “Test” — OK'), 'You’re invited · “Test” — OK');
  assert.equal(cleanSubject(undefined), '');

  assert.equal(safeHttpsUrl(PORTAL), PORTAL);
  const sendUrl = `${PORTAL}?staging#send-abc.xyz_123`;
  assert.equal(safeHttpsUrl(sendUrl), sendUrl);
  const resetUrl = `${PORTAL}?mode=resetPassword&oobCode=a%2Bb%3Dc`;
  assert.equal(safeHttpsUrl(resetUrl), resetUrl);

  for (const bad of [
    '',
    '   ',
    null,
    123,
    'javascript:alert(1)',
    'JAVASCRIPT:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'http://govotehamiltontn.gov/SecureTransfer/',
    'ftp://example.com/file',
    '//evil.example/path',
    '/relative/path',
    'https://user:pass@example.com/',
    'https://example.com/\r\nInjected: 1',
    'not a url',
  ]) {
    assert.equal(safeHttpsUrl(bad), '', `expected rejected: ${String(bad)}`);
  }
});

test('renderEmail escapes title, preheader, and heading and toggles staging banner', () => {
  const html = renderEmail({
    subject: `Alert\r\n${XSS}`,
    preheader: XSS,
    heading: XSS,
    bodyHtml: '<p>Safe body</p>',
    staging: true,
  });
  assertShell(html, { staging: true });
  assert.ok(html.includes('<title>Alert &lt;script&gt;'));
  assert.ok(html.includes('Safe body'));
  assert.ok(!html.includes('\r'));
  assert.ok(!html.includes('\n'));
  // Ensure no broken double-quoted style attributes from font-family
  assert.ok(!html.includes('font-family:"'));

  // Omitting or passing null bodyHtml never renders literal "undefined"/"null".
  const omitted = renderEmail({ subject: 'Test', heading: 'Test' });
  assert.ok(omitted.includes('</h2></td>'), 'omitted bodyHtml renders empty string');
  const nulled = renderEmail({ subject: 'Test', heading: 'Test', bodyHtml: null });
  assert.ok(nulled.includes('</h2></td>'), 'null bodyHtml renders empty string');
});

test('notificationEmail: strips prefix from heading only, converts newlines after escaping, checks staging', () => {
  const subject = `Secure Transfer: New file in "${XSS}"\r\nBcc: x@y.com`;
  const body = `Line 1 ${XSS}\nLine 2 & more\r\nLine 3`;
  const prod = notificationEmail({ subject, body, portalUrl: PORTAL, staging: false });

  assert.equal(prod.subject, `Secure Transfer: New file in "${XSS}" Bcc: x@y.com`);
  assert.ok(prod.subject.startsWith('Secure Transfer: '), 'header subject keeps prefix');
  assertShell(prod.html, { staging: false });
  assertTextFooter(prod.text, { staging: false });
  const h2 = prod.html.match(/<h2[^>]*>(.*?)<\/h2>/)?.[1] || '';
  assert.ok(!h2.startsWith('Secure Transfer:'), 'inner h2 strips leading prefix');
  assert.ok(h2.startsWith('New file in &quot;&lt;script&gt;'));
  assert.ok(prod.html.includes('Line 1 &lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;&lt;img src=x onerror=alert(&#39;1&#39;)&gt;&amp;<br>Line 2 &amp; more<br>Line 3'));
  assert.ok(prod.html.includes(`href="${PORTAL}"`));
  assert.ok(prod.html.includes('font-size:16px;line-height:1.6;color:#0f172a;'), 'primary body text is 16px');
  assert.ok(prod.html.includes('mso-padding-alt:13px 26px;'), 'Outlook button padding rule present');
  assert.ok(prod.html.includes('padding:13px 26px;'), 'button link padding updated');
  assert.ok(prod.html.includes('font-size:16px;font-weight:700;'), 'button text is 16px');
  assert.ok(prod.html.includes('font-size:13px;line-height:1.55;color:#4a5670;'), 'fallback link text is 13px');
  assert.ok(prod.html.includes('Open Secure Transfer'));
  assert.ok(prod.text.includes(PORTAL));

  // Lowercase text after "Secure Transfer: " is capitalized in inner <h2> while header subject stays unchanged.
  const lower = notificationEmail({
    subject: 'Secure Transfer: a file is ready for you',
    body: 'Check your folder.',
    portalUrl: PORTAL,
    staging: false,
  });
  assert.equal(lower.subject, 'Secure Transfer: a file is ready for you');
  assert.equal(lower.html.match(/<h2[^>]*>(.*?)<\/h2>/)?.[1], 'A file is ready for you');

  const stg = notificationEmail({ subject: 'Secure Transfer: Test', body: 'Hi', portalUrl: 'javascript:alert(1)', staging: true });
  assertShell(stg.html, { staging: true });
  assertTextFooter(stg.text, { staging: true });
  assert.ok(!stg.html.includes('javascript:'), 'invalid portalUrl omitted from HTML');
  assert.ok(!/href=["']?https?:/i.test(stg.html), 'no button/fallback link when URL invalid');
  assert.ok(!stg.text.includes('javascript:'), 'invalid portalUrl omitted from text');
});

test('passwordActionEmail: invite and reset subjects, oobCode link preserved, email escaped', () => {
  const url = `${PORTAL}?staging&mode=resetPassword&oobCode=TEST_OOB_123%3D`;
  const inv = passwordActionEmail({ email: `bob+${XSS}@example.gov`, invited: true, url, staging: true });
  assert.equal(inv.subject, 'You’re invited to Secure Transfer');
  assertShell(inv.html, { staging: true });
  assertTextFooter(inv.text, { staging: true });
  assert.ok(inv.html.includes('Set up your account'));
  assert.ok(inv.html.includes('authenticator app'));
  assert.ok(inv.html.includes('oobCode=TEST_OOB_123%3D'));
  assert.ok(inv.html.includes('href="https://govotehamiltontn.gov/SecureTransfer/?staging&amp;mode=resetPassword&amp;oobCode=TEST_OOB_123%3D"'));
  assert.ok(inv.html.includes('bob+&lt;script&gt;'));
  assert.ok(inv.html.includes('font-size:15px;line-height:1.6;color:#4a5670;'), 'secondary note is 15px');
  assert.ok(inv.html.includes('<td width="1%" valign="top" style="padding:0 20px 0 0;font-size:14px;font-weight:700;line-height:1.45;color:#4a5670;white-space:nowrap;">Account</td>'), 'info box label cell stays tight');
  assert.ok(inv.text.includes(url));

  const reset = passwordActionEmail({ email: 'bob@example.gov', invited: false, url: `${PORTAL}?mode=resetPassword&oobCode=RST_99`, staging: false });
  assert.equal(reset.subject, 'Reset your Secure Transfer password');
  assertShell(reset.html, { staging: false });
  assertTextFooter(reset.text, { staging: false });
  assert.ok(reset.html.includes('Reset password'));
  assert.ok(reset.html.includes('ignore this email'));
  assert.ok(reset.html.includes('oobCode=RST_99'));
  assert.ok(!reset.html.includes('authenticator app'));
  assert.ok(reset.text.includes('oobCode=RST_99'));

  const badUrl = passwordActionEmail({ email: 'bob@example.gov', invited: false, url: 'data:text/html,hi', staging: false });
  assert.ok(!/href=["']?https?:/i.test(badUrl.html));
  assert.ok(!badUrl.html.includes('data:text/html'));
  assert.ok(!badUrl.text.includes('data:'));
});

test('otpCodeEmail: static subject, big monospace box, NO label/link/secret', () => {
  const m = otpCodeEmail({ code: '042918', label: 'TOP SECRET', url: 'https://example.com/#send-secret', secret: 's3cr3t', staging: false });
  assert.equal(m.subject, 'Your Secure Transfer download code');
  assertShell(m.html, { staging: false });
  assertTextFooter(m.text, { staging: false });
  assert.ok(m.html.includes('042918'));
  assert.ok(m.html.includes('font-size:36px'));
  assert.ok(m.html.includes('padding:24px 16px;'));
  assert.ok(m.html.includes('font-size:15px;line-height:1.6;color:#0f172a;'));
  assert.ok(m.html.includes('font-size:14px;line-height:1.55;color:#4a5670;'));
  assert.ok(m.html.includes('letter-spacing:0.32em'));
  assert.ok(m.html.includes('IBM Plex Mono'));
  assert.ok(m.text.includes('042918'));

  for (const forbidden of ['TOP SECRET', '#send-', 's3cr3t']) {
    assert.ok(!m.html.includes(forbidden), `OTP HTML must not contain ${forbidden}`);
    assert.ok(!m.text.includes(forbidden), `OTP text must not contain ${forbidden}`);
  }
  const otpBodyBeforeFooter = m.html.split('bgcolor="#eef2fa" style="padding:16px 32px')[0];
  assert.ok(!otpBodyBeforeFooter.includes('<a '), 'OTP body must not contain anchor links');
  assert.ok(!otpBodyBeforeFooter.includes('href='), 'OTP body must not contain href');
  assert.ok(!/href=["']?https?:/i.test(m.html), 'OTP HTML must not contain any http(s) link');

  const xssCode = otpCodeEmail({ code: XSS, staging: true });
  assertShell(xssCode.html, { staging: true });
  assertTextFooter(xssCode.text, { staging: true });
  assert.ok(xssCode.html.includes('&lt;script&gt;'));
});

test('quickSendLinkEmail: static subject, label escaped & never in subject, no 6-digit code, optional label omitted cleanly', () => {
  const url = `${PORTAL}#send-abc123.SecretToken_456`;
  const m = quickSendLinkEmail({
    url,
    label: `Election File ${XSS}`,
    expiresText: `Jan 5, 2027, 3:00 PM EST ${XSS}`,
    limitText: `2 downloads ${XSS}`,
    staging: false,
  });
  assert.equal(m.subject, 'Hamilton County Election Commission sent you a file');
  assert.ok(!m.subject.includes('Election File'));
  assertShell(m.html, { staging: false });
  assertTextFooter(m.text, { staging: false });
  assert.ok(m.html.includes('Open download link'));
  assert.ok(m.html.includes('Send me a code'));
  assert.ok(m.html.includes(`href="${url}"`));
  assert.ok(m.html.includes('<td width="1%" valign="top" style="padding:0 20px 0 0;font-size:14px;font-weight:700;line-height:1.45;color:#4a5670;white-space:nowrap;">About</td>'), 'first info box label cell keeps width="1%" and nowrap');
  assert.ok(m.html.includes('<td width="1%" valign="top" style="padding:10px 20px 0 0;font-size:14px;font-weight:700;line-height:1.45;color:#4a5670;white-space:nowrap;">Expires</td>'), 'subsequent info box row uses 10px top padding');
  assert.ok(m.html.includes('<td valign="top" style="padding:0 0 0 0;font-size:15px;line-height:1.45;color:#0f172a;word-break:break-word;">Election File &lt;script&gt;'), 'info box value cell is 15px');
  assert.ok(m.html.includes('font-size:15px;line-height:1.6;color:#0f172a;'), 'code note is 15px');
  assert.ok(m.html.includes('font-size:14px;line-height:1.55;color:#4a5670;'), 'muted ignore note is 14px');
  assert.ok(m.html.includes('Election File &lt;script&gt;'));
  assert.ok(m.html.includes('Jan 5, 2027, 3:00 PM EST &lt;script&gt;'));
  assert.ok(m.html.includes('2 downloads &lt;script&gt;'));
  assert.ok(m.text.includes(url));
  assert.ok(m.text.includes('Send me a code'));
  assert.ok(!/\b\d{6}\b/.test(m.text.replace(url, '')), 'no 6-digit code in text');
  assert.ok(!/\b\d{6}\b/.test(m.html.replaceAll(url, '').replace(/#[0-9a-f]{6}\b/gi, '')), 'no 6-digit code in HTML outside hex colors/URL');

  const noLabel = quickSendLinkEmail({ url, label: '   ', expiresText: 'Jan 5, 2027, 3:00 PM EST', limitText: '1 download', staging: true });
  assertShell(noLabel.html, { staging: true });
  assertTextFooter(noLabel.text, { staging: true });
  assert.ok(!noLabel.html.includes('>About<'), 'empty label row omitted from HTML info box');
  assert.ok(!noLabel.text.includes('About this file:'), 'empty label omitted from text');

  const badUrl = quickSendLinkEmail({ url: 'http://insecure.example/#send-1.2', label: 'Note', staging: false });
  assert.ok(!/href=["']?https?:/i.test(badUrl.html));
  assert.ok(!badUrl.html.includes('insecure.example'));
  assert.ok(!badUrl.text.includes('insecure.example'));
});
