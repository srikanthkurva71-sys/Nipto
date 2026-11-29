export function renderPrivacyPolicyHtml(): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nipto Privacy Policy</title>
<style>
:root{color-scheme:light;--ink:#17152b;--muted:#66647a;--brand:#6554e8;--line:#e7e5f4}
*{box-sizing:border-box}
body{margin:0;background:#f6f6fb;color:var(--ink);font:16px/1.65 Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
main{width:min(100%,860px);margin:0 auto;padding:42px 24px 70px}
.card{background:#fff;border:1px solid var(--line);border-radius:22px;padding:38px 42px;box-shadow:0 20px 60px rgba(34,29,76,.07)}
h1{margin:0 0 6px;font-size:clamp(28px,5vw,38px);letter-spacing:-1px}
h2{margin:34px 0 8px;font-size:20px;color:#2b245f}
p,li{color:var(--ink)}
ul{padding-left:22px}
.eyebrow{display:inline-flex;align-items:center;gap:8px;margin-bottom:16px;padding:7px 12px;border:1px solid #ded9ff;border-radius:999px;background:#f2efff;color:#4f3fd0;font-size:12px;font-weight:750;letter-spacing:.7px;text-transform:uppercase}
.muted{color:var(--muted);font-size:14px}
a{color:var(--brand)}
footer{margin-top:26px;color:var(--muted);font-size:13px}
@media(max-width:640px){.card{padding:28px 22px;border-radius:18px}}
</style></head><body><main><article class="card">
<span class="eyebrow">Nipto</span>
<h1>Privacy Policy</h1>
<p class="muted">Effective date: November 29, 2026</p>

<p>This Privacy Policy explains how Nipto collects, uses, shares and protects information when you use the Nipto mobile application and related services (the “Service”). Nipto is designed around a Nipto ID and password; it does not require an email address or phone number to create an account.</p>

<h2>Information we collect</h2>
<ul>
<li><strong>Account information:</strong> your Nipto ID, display name, password (stored only as a cryptographic hash), account status, session/device records, and an optional recovery Nipto ID that you choose to link.</li>
<li><strong>Content and activity:</strong> profile details, avatars, posts, Shorts, comments, likes, statuses, messages, media attachments, follows, blocks, reports, feedback and support requests you choose to submit.</li>
<li><strong>Photos, video and audio:</strong> camera, microphone, gallery and file content is collected only when you record, upload, or join an audio/video call.</li>
<li><strong>Device and network information:</strong> push-notification token, app/device session metadata, IP address and request information used for security, rate limiting, delivery and abuse prevention.</li>
<li><strong>Call and delivery information:</strong> call signaling metadata and temporary WebRTC/TURN connection information needed to connect calls, plus notification identifiers needed to deliver messages and call alerts.</li>
</ul>

<h2>How we use information</h2>
<ul>
<li>To provide, secure and operate the Service, including sign-in, messaging, media, calls, notifications and support.</li>
<li>To personalize your experience, show relevant content and keep your account and conversations functioning.</li>
<li>To detect abuse, enforce platform rules, moderate content and protect users.</li>
<li>To fulfill privacy requests, maintain auditable security records and comply with applicable law.</li>
<li>To debug, improve reliability and understand aggregate service performance.</li>
</ul>

<h2>How we share information</h2>
<p>Nipto does not sell or rent your personal information, and it is not used for third-party advertising. Information may be shared only with service providers that help operate the Service, including:</p>
<ul>
<li><strong>Supabase</strong> for hosting, database, authentication, storage and realtime delivery;</li>
<li><strong>Google Firebase Cloud Messaging</strong> for push-notification delivery;</li>
<li><strong>WebRTC/TURN infrastructure</strong> for temporary connection credentials and call connectivity; and</li>
<li>authorities or advisers when required by law or needed to protect rights and safety.</li>
</ul>

<h2>Retention and deletion</h2>
<ul>
<li>Account and content data is retained while your account is active and until a deletion request is completed.</li>
<li>Privacy export files are available for seven days and are then removed.</li>
<li>A deletion request can be cancelled for fourteen days. After the cancellation window, deletion is executed, personal attribution is anonymized where audit records must be kept, sessions are revoked and the account is removed.</li>
<li>Feedback and support records are removed after 365 days unless an appeal or another legal/audit obligation requires longer retention.</li>
<li>Media validation records and stale pending jobs follow the Service’s published cleanup windows.</li>
</ul>

<h2>Your choices and rights</h2>
<ul>
<li>Access, correct or delete profile and content information in the app.</li>
<li>Request an export or account deletion from <strong>Settings → Privacy</strong> in the app.</li>
<li>Cancel a pending deletion request within the fourteen-day window.</li>
<li>Manage camera, microphone, photos/files, notification and network permissions in Android settings.</li>
<li>Use the in-app <strong>Feedback & support</strong> screen for privacy questions or concerns.</li>
</ul>

<h2>Security</h2>
<p>Nipto uses HTTPS/TLS in transit, server-side authorization, password hashing, and protected storage for session material. No method of transmission or storage is completely secure, so we cannot guarantee absolute security.</p>

<h2>Children’s privacy</h2>
<p>The Service is not directed to children who are prohibited from using it under applicable law. If you believe a child has provided personal information in violation of this policy, contact us through the in-app support channel so we can review and remove it.</p>

<h2>Changes to this policy</h2>
<p>We may update this Privacy Policy as the Service changes. The effective date at the top of this page will be updated when material changes are made.</p>

<h2>Contact</h2>
<p>For privacy questions, data requests or concerns, use the in-app <strong>Feedback & support</strong> screen. The same page is available at this URL and can be shared from the app’s settings.</p>

<footer>Nipto Privacy Policy · Effective November 29, 2026</footer>
</article></main></body></html>`;
}
