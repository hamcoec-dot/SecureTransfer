// Branded HTML + plain-text email templates for Hamilton County Election Commission Secure Transfer.
// Zero external dependencies; table-based layout with inline CSS for Gmail, Outlook, and Apple Mail.

export const SEAL_URL = 'https://govotehamiltontn.gov/SecureTransfer/seal-email.png';
const FOOTER_TITLE = 'Hamilton County Election Commission · Secure Transfer';
const FOOTER_CONTACT_TEXT = '700 River Terminal Road, Chattanooga, TN 37406 · Phone: 423-209-8683 (VOTE) · vote@hamiltontn.gov';
const FOOTER_AUTO = 'This is an automated message — please do not reply directly.';
const FOOTER_TEXT = `${FOOTER_TITLE}\n${FOOTER_CONTACT_TEXT}\n${FOOTER_AUTO}`;
const STAGING_BANNER = 'TEST SITE (STAGING) — Not a live Secure Transfer email';
const FONT_UI = "'Public Sans','Segoe UI',Roboto,Helvetica,Arial,sans-serif";
const FONT_MONO = "'IBM Plex Mono',ui-monospace,SFMono-Regular,Consolas,'Courier New',monospace";

/** Escape text for safe inclusion in HTML elements and quoted attributes. */
export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Strip Bidi controls and collapse CR/LF and other control characters to prevent header injection/spoofing. */
export function cleanSubject(value) {
  return String(value ?? '')
    .replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '')
    .replace(/[\u0000-\u001f\u007f\u0085\u2028\u2029]+/g, ' ')
    .trim();
}

/** Allow only valid https:// URLs without control characters or embedded credentials. */
export function safeHttpsUrl(url) {
  if (typeof url !== 'string') return '';
  const trimmed = url.trim();
  if (!trimmed || /[\u0000-\u001f\u007f]/.test(trimmed)) return '';
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return '';
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password) return '';
  return parsed.href;
}

function escapeMultiline(text) {
  return escapeHtml(text).replace(/\r\n|\r|\n/g, '<br>');
}

function renderButton(label, url) {
  const href = safeHttpsUrl(url);
  if (!href) return '';
  const safeHref = escapeHtml(href);
  return (
    '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:22px 0 18px 0;">' +
      '<tr>' +
        '<td align="center" bgcolor="#1e3a8a" style="background-color:#1e3a8a;border-radius:6px;mso-padding-alt:13px 26px;">' +
          `<a href="${safeHref}" style="display:inline-block;padding:13px 26px;font-family:${FONT_UI};font-size:16px;font-weight:700;line-height:1.2;color:#ffffff;text-decoration:none;border-radius:6px;border:1px solid #1e3a8a;">${escapeHtml(label)}</a>` +
        '</td>' +
      '</tr>' +
    '</table>'
  );
}

function renderFallbackLink(url, intro = 'If the button doesn’t work, copy and paste this link into your browser:') {
  const href = safeHttpsUrl(url);
  if (!href) return '';
  const safeHref = escapeHtml(href);
  return (
    `<p style="margin:14px 0 0 0;font-size:13px;line-height:1.55;color:#4a5670;">${escapeHtml(intro)}<br>` +
    `<a href="${safeHref}" style="color:#1e3a8a;text-decoration:underline;word-break:break-all;">${safeHref}</a></p>`
  );
}

function renderInfoBox(rows) {
  const valid = rows.filter(([, v]) => v !== '' && v != null);
  if (!valid.length) return '';
  const trs = valid.map(([k, v], i) => {
    const padTop = i === 0 ? '0' : '10px';
    return (
      '<tr>' +
        `<td width="1%" valign="top" style="padding:${padTop} 20px 0 0;font-size:14px;font-weight:700;line-height:1.45;color:#4a5670;white-space:nowrap;">${escapeHtml(k)}</td>` +
        `<td valign="top" style="padding:${padTop} 0 0 0;font-size:15px;line-height:1.45;color:#0f172a;word-break:break-word;">${escapeHtml(v)}</td>` +
      '</tr>'
    );
  }).join('');
  return (
    '<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="margin:16px 0 0 0;background-color:#eef2fa;border:1px solid #d9e0ee;border-radius:8px;border-collapse:separate;">' +
      '<tr>' +
        '<td style="padding:14px 16px;">' +
          `<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%">${trs}</table>` +
        '</td>' +
      '</tr>' +
    '</table>'
  );
}

/** Wrap pre-escaped body HTML inside the HCEC Secure Transfer email shell. */
export function renderEmail({ subject, preheader, heading, bodyHtml = '', staging = false }) {
  const safeTitle = escapeHtml(cleanSubject(subject));
  const safePreheader = escapeHtml(cleanSubject(preheader || heading || subject));
  const safeHeading = escapeHtml(cleanSubject(heading || subject));
  const stagingRow = staging
    ? '<tr>' +
        '<td style="padding:10px 32px;background-color:#fdf3e2;border-bottom:1px solid #f0d7a7;font-size:14px;font-weight:700;line-height:1.4;color:#a15c07;">' +
          escapeHtml(STAGING_BANNER) +
        '</td>' +
      '</tr>'
    : '';

  return (
    '<!doctype html>' +
    '<html lang="en">' +
    '<head>' +
      '<meta charset="utf-8">' +
      '<meta name="viewport" content="width=device-width,initial-scale=1">' +
      '<meta name="color-scheme" content="light">' +
      '<meta name="supported-color-schemes" content="light">' +
      `<title>${safeTitle}</title>` +
    '</head>' +
    `<body style="margin:0;padding:0;background-color:#f4f6fb;font-family:${FONT_UI};color:#0f172a;-webkit-font-smoothing:antialiased;">` +
      `<div style="display:none;font-size:1px;line-height:1px;max-height:0;max-width:0;opacity:0;overflow:hidden;mso-hide:all;">${safePreheader}</div>` +
      '<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" bgcolor="#f4f6fb" style="background-color:#f4f6fb;">' +
        '<tr>' +
          '<td align="center" style="padding:28px 16px;">' +
            '<!--[if mso]><table role="presentation" cellpadding="0" cellspacing="0" border="0" width="640" align="center"><tr><td><![endif]-->' +
            '<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="max-width:640px;background-color:#ffffff;border:1px solid #d9e0ee;border-radius:10px;border-collapse:separate;overflow:hidden;">' +
              '<tr>' +
                '<td bgcolor="#13286b" style="padding:18px 32px;background-color:#13286b;">' +
                  '<table role="presentation" cellpadding="0" cellspacing="0" border="0">' +
                    '<tr>' +
                      '<td valign="middle" style="padding:0 12px 0 0;">' +
                        `<img src="${escapeHtml(SEAL_URL)}" alt="HCEC" width="42" height="42" style="display:block;width:42px;height:42px;border:0;border-radius:50%;background-color:#002147;color:#ffffff;font-size:10px;font-weight:700;line-height:42px;text-align:center;">` +
                      '</td>' +
                      '<td valign="middle">' +
                        `<div style="font-family:${FONT_UI};font-size:18px;font-weight:800;line-height:1.2;color:#ffffff;letter-spacing:0.01em;">Secure Transfer</div>` +
                        `<div style="font-family:${FONT_UI};font-size:13px;line-height:1.3;color:#a9b6dc;padding-top:2px;">Hamilton County Election Commission</div>` +
                      '</td>' +
                    '</tr>' +
                  '</table>' +
                '</td>' +
              '</tr>' +
              '<tr>' +
                '<td height="3" bgcolor="#f0b25c" style="height:3px;line-height:3px;font-size:3px;background-color:#f0b25c;">&nbsp;</td>' +
              '</tr>' +
              stagingRow +
              '<tr>' +
                '<td style="padding:30px 32px 26px 32px;">' +
                  `<h2 style="margin:0 0 16px 0;font-family:${FONT_UI};font-size:22px;font-weight:800;line-height:1.3;color:#0f172a;">${safeHeading}</h2>` +
                  String(bodyHtml ?? '') +
                '</td>' +
              '</tr>' +
              '<tr>' +
                '<td bgcolor="#eef2fa" style="padding:16px 32px;background-color:#eef2fa;border-top:1px solid #d9e0ee;">' +
                  `<p style="margin:0;font-family:${FONT_UI};font-size:13px;line-height:1.6;color:#4a5670;"><strong style="color:#13286b">Hamilton County Election Commission</strong> &middot; Secure Transfer</p>` +
                  `<p style="margin:2px 0 0 0;font-family:${FONT_UI};font-size:13px;line-height:1.6;color:#4a5670;">700 River Terminal Road, Chattanooga, TN 37406 &middot; <a href="tel:+14232098683" style="color:#1e3a8a;text-decoration:none">423-209-8683 (VOTE)</a> &middot; <a href="mailto:vote@hamiltontn.gov" style="color:#1e3a8a;text-decoration:none">vote@hamiltontn.gov</a></p>` +
                  `<p style="margin:2px 0 0 0;font-family:${FONT_UI};font-size:13px;line-height:1.6;color:#4a5670;">This is an automated message &mdash; please do not reply directly.</p>` +
                '</td>' +
              '</tr>' +
            '</table>' +
            '<!--[if mso]></td></tr></table><![endif]-->' +
          '</td>' +
        '</tr>' +
      '</table>' +
    '</body>' +
    '</html>'
  );
}

function stagingTextPrefix(staging) {
  return staging ? `${STAGING_BANNER}\n\n` : '';
}

/** General portal alert / notification email. */
export function notificationEmail({ subject, body, portalUrl, staging = false }) {
  const finalSubject = cleanSubject(subject);
  const stripped = finalSubject.replace(/^Secure Transfer:\s*/, '');
  const heading = stripped ? stripped[0].toUpperCase() + stripped.slice(1) : finalSubject;
  const bodyStr = String(body ?? '').trim();
  const safePortalUrl = safeHttpsUrl(portalUrl);
  const preheader = bodyStr.replace(/\s+/g, ' ').slice(0, 140) || heading;

  const bodyHtml =
    `<p style="margin:0;font-size:16px;line-height:1.6;color:#0f172a;">${escapeMultiline(bodyStr)}</p>` +
    renderButton('Open Secure Transfer', safePortalUrl) +
    renderFallbackLink(safePortalUrl);

  const textParts = [stagingTextPrefix(staging) + bodyStr];
  if (safePortalUrl) textParts.push(safePortalUrl);
  textParts.push(FOOTER_TEXT);

  return {
    subject: finalSubject,
    text: textParts.join('\n\n'),
    html: renderEmail({ subject: finalSubject, preheader, heading, bodyHtml, staging }),
  };
}

/** Invitation or password-reset email linking to the portal's set-password page. */
export function passwordActionEmail({ email, invited = false, url, staging = false }) {
  const isInvite = Boolean(invited);
  const subject = isInvite ? 'You’re invited to Secure Transfer' : 'Reset your Secure Transfer password';
  const heading = isInvite ? 'You’re invited' : 'Reset your password';
  const buttonLabel = isInvite ? 'Set up your account' : 'Reset password';
  const safeUrl = safeHttpsUrl(url);
  const cleanEmail = String(email ?? '').trim();
  const intro = isInvite
    ? 'The Hamilton County Election Commission invited you to Secure Transfer, its secure file portal.'
    : 'Someone asked to reset the password for your Secure Transfer account.';
  const expiryNote =
    'The link works once and expires in about an hour. If it has expired, open Secure Transfer and click “Forgot your password?” for a new one.' +
    (isInvite ? ' After setting your password you will set up an authenticator app.' : ' If you didn’t ask for this, you can ignore this email.');

  const bodyHtml =
    `<p style="margin:0;font-size:16px;line-height:1.6;color:#0f172a;">${escapeHtml(intro)}</p>` +
    renderInfoBox([['Account', cleanEmail]]) +
    renderButton(buttonLabel, safeUrl) +
    `<p style="margin:0;font-size:15px;line-height:1.6;color:#4a5670;">${escapeHtml(expiryNote)}</p>` +
    renderFallbackLink(safeUrl);

  const textParts = [
    stagingTextPrefix(staging) + intro,
    safeUrl ? `Set your password here (account: ${cleanEmail}):\n${safeUrl}` : `Account: ${cleanEmail}`,
    expiryNote,
    FOOTER_TEXT,
  ];

  return {
    subject,
    text: textParts.join('\n\n'),
    html: renderEmail({ subject, preheader: intro, heading, bodyHtml, staging }),
  };
}

/**
 * 6-digit Quick send verification code email.
 * Static subject; intentionally excludes labels, download links, and secrets.
 */
export function otpCodeEmail({ code, staging = false }) {
  const subject = 'Your Secure Transfer download code';
  const heading = 'Your download code';
  const cleanCode = String(code ?? '').trim();
  const instructions =
    'Enter this code on the Secure Transfer page you already have open. It expires in 10 minutes (or when the link expires) and stops working if you request a new code or finish the download.';
  const ignoreNote = 'If you didn’t expect this email, you can ignore it.';

  const bodyHtml =
    '<p style="margin:0;font-size:16px;line-height:1.6;color:#0f172a;">Use this 6-digit code to verify your download:</p>' +
    '<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="margin:20px 0;">' +
      '<tr>' +
        '<td align="center" bgcolor="#eef2fa" style="padding:24px 16px;background-color:#eef2fa;border:1px solid #d9e0ee;border-radius:8px;">' +
          `<div style="font-family:${FONT_MONO};font-size:36px;font-weight:700;letter-spacing:0.32em;padding-left:0.32em;line-height:1.2;color:#13286b;">${escapeHtml(cleanCode)}</div>` +
        '</td>' +
      '</tr>' +
    '</table>' +
    `<p style="margin:0 0 12px 0;font-size:15px;line-height:1.6;color:#0f172a;">${escapeHtml(instructions)}</p>` +
    `<p style="margin:0;font-size:14px;line-height:1.55;color:#4a5670;">${escapeHtml(ignoreNote)}</p>`;

  const text =
    stagingTextPrefix(staging) +
    `Your 6-digit download code is:\n\n${cleanCode}\n\n` +
    `${instructions}\n\n` +
    `${ignoreNote}\n\n` +
    FOOTER_TEXT;

  return {
    subject,
    text,
    html: renderEmail({
      subject,
      preheader: 'Enter this 6-digit code on the Secure Transfer page you already have open.',
      heading,
      bodyHtml,
      staging,
    }),
  };
}

/**
 * Quick send download link email (separate from the OTP code email).
 * Static subject — never includes the optional label or any 6-digit code.
 */
export function quickSendLinkEmail({ url, label = '', expiresText = '', limitText = '', staging = false }) {
  const subject = 'Hamilton County Election Commission sent you a file';
  const heading = 'A file was sent to you';
  const safeUrl = safeHttpsUrl(url);
  const cleanLabel = String(label ?? '').trim();
  const cleanExpires = String(expiresText ?? '').trim();
  const cleanLimit = String(limitText ?? '').trim();
  const codeNote = 'When the page opens, click “Send me a code” to receive a 6-digit download code in a separate email.';
  const ignoreNote = 'If you didn’t expect this email, you can ignore it.';

  const limitSummary = cleanExpires && cleanLimit
    ? `This link expires on ${cleanExpires} and allows up to ${cleanLimit}.`
    : cleanExpires
      ? `This link expires on ${cleanExpires}.`
      : cleanLimit
        ? `This link allows up to ${cleanLimit}.`
        : '';

  const infoRows = [];
  if (cleanLabel) infoRows.push(['About', cleanLabel]);
  if (cleanExpires) infoRows.push(['Expires', cleanExpires]);
  if (cleanLimit) infoRows.push(['Limit', cleanLimit]);

  const bodyHtml =
    '<p style="margin:0;font-size:16px;line-height:1.6;color:#0f172a;">The Hamilton County Election Commission sent you a file securely.</p>' +
    renderInfoBox(infoRows) +
    renderButton('Open download link', safeUrl) +
    `<p style="margin:0 0 12px 0;font-size:15px;line-height:1.6;color:#0f172a;">${escapeHtml(codeNote)}</p>` +
    `<p style="margin:0;font-size:14px;line-height:1.55;color:#4a5670;">${escapeHtml(ignoreNote)}</p>` +
    renderFallbackLink(safeUrl);

  const textParts = [stagingTextPrefix(staging) + 'The Hamilton County Election Commission sent you a file securely.'];
  if (cleanLabel) textParts.push(`About this file: ${cleanLabel}`);
  if (safeUrl) textParts.push(`Open this link to download it:\n${safeUrl}`);
  textParts.push(codeNote);
  if (limitSummary) textParts.push(limitSummary);
  textParts.push(ignoreNote);
  textParts.push(FOOTER_TEXT);

  return {
    subject,
    text: textParts.join('\n\n'),
    html: renderEmail({
      subject,
      preheader: 'The Hamilton County Election Commission sent you a file securely.',
      heading,
      bodyHtml,
      staging,
    }),
  };
}
