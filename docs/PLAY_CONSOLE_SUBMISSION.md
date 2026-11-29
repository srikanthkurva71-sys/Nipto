# Nipto Play Console submission packet

This packet lists the exact values needed for a Google Play Console submission.
It does not claim that any Play form has been completed; the owner must sign in
to Play Console and submit.

## 1. App identity

| Field | Value |
|---|---|
| App name | Nipto |
| Android package | `com.nipto.nipto` |
| Version in `mobile/app/pubspec.yaml` | `0.1.0+1` |
| Release AAB | `C:\Nipto\mobile\app\build\app\outputs\bundle\release\app-release.aab` |
| Release signing | Owner-held PKCS12 keystore; see `docs/RELEASE_SIGNING.md` |
| Privacy policy URL | `https://advmjribduqzyuwktkod.supabase.co/functions/v1/nipto-identity/privacy-policy` |
| In-app privacy policy links | Sign-in screen footer and **Settings → Privacy & data → Privacy policy** |
| In-app privacy controls | `Settings → Privacy requests` (export, cancel, delete) |
| Support/contact path | `Settings → Feedback & support` |

The privacy policy page is served by the deployed `nipto-identity` Edge Function
and is the same policy stored in `docs/PRIVACY_POLICY.md`.

## 2. Data safety form

Use these answers in **App content → Data safety**. “Collected” means sent off
the device for processing; data that only stays on the device is not collected.

| Data type | Collected? | Shared? | Purpose | Encrypted in transit | User can request deletion |
|---|---:|---:|---|---:|---:|
| **Account info** — Nipto ID, display name, password hash | Yes | Service providers only (Supabase) | App functionality, account management, security | Yes | Yes, in-app privacy request |
| **User content** — posts, statuses, messages, comments, likes, follows, reports, feedback, uploaded photos/video/audio/documents | Yes | Shared with intended recipients/users as part of core functionality; not sold or shared for advertising | App functionality, moderation/safety | Yes | Yes |
| **Photos and videos** | Yes | Recipients/conversation participants; Supabase Storage | App functionality | Yes | Yes |
| **Audio** | Yes | Call participants; Supabase Storage | Calls and voice messages | Yes | Yes |
| **Device IDs** — Firebase Cloud Messaging registration token | Yes | Google Firebase Cloud Messaging | Push notifications | Yes | Yes |
| **Approximate/precise location** | No | — | — | — | — |
| **Email address / phone number** | No | — | Nipto sign-up does not require email or phone | — | — |
| **Contacts, calendar, health, financial info** | No | — | — | — | — |
| **Diagnostics / security logs** | Yes | Supabase hosting/operators as needed | Fraud prevention, rate limiting, debugging | Yes | Yes |

Additional notes for the form:

- Nipto **does not sell or rent** personal information and does not use
  third-party advertising SDKs.
- Private messages and media are shared only with the conversation’s intended
  participants through app functionality.
- A user can request export or deletion from **Settings → Privacy requests**.
  Deletion can be cancelled for 14 days; export files expire after 7 days.
- Data is encrypted in transit with HTTPS/TLS. Confirm the current Supabase
  provider encryption-at-rest answer in the Play form before submission.

## 3. Android permission justifications

| Permission | Play justification |
|---|---|
| `INTERNET` | Load profiles, feed, chats, media, and communicate with Nipto backend. |
| `RECORD_AUDIO` | Record voice messages and participate in audio/video calls. |
| `CAMERA` | Capture photos/video for posts, status, chat and video calls. |
| `MODIFY_AUDIO_SETTINGS` | Switch between earpiece and speaker during calls. |
| `ACCESS_NETWORK_STATE` | Detect connectivity loss and show call reconnect state. |
| `CHANGE_NETWORK_STATE` | Allow WebRTC to re-establish media after a network change. |
| `POST_NOTIFICATIONS` | Deliver new-message, call and account notifications. |
| `WAKE_LOCK` | Keep the device awake long enough to deliver/ring calls and process notification work. |

No location, contacts, SMS, background-location or media-scanner permissions are
declared by the app.

## 4. Store listing inputs

**Short description (80 chars max):**  
`Nipto is a private social app for your people: chat, statuses, Shorts and calls.`

**Full description draft:**

> Nipto helps you stay close to the people who matter. Create your Nipto ID,
> share photos, statuses and Shorts, message friends in private conversations,
> and jump into one-to-one voice or video calls. Your account uses a Nipto ID
> and password — no email address or phone number required. Nipto includes
> privacy controls for export and account deletion, blocking/reporting, and a
> feedback channel for support.

**Category suggestion:** Social or Communication (owner decision).

## 5. Submission order

1. Complete and verify the privacy policy URL in a browser.
2. Complete **App content → Data safety** using section 2.
3. Complete permission justifications using section 3.
4. Complete content rating, target audience, ads declaration and data deletion
   declarations.
5. Upload the signed AAB to an **internal/closed testing** track first.
6. Run the physical-device and two-network call gates before any production
   rollout.
7. Promote through tracks only after `README.md` production gates pass.

## 6. Things that still block a production rollout

- Physical Android device validation (sign-in/session, FCM, calls, media,
  Bluetooth/audio routing, deep links, network handoff).
- Real TURN relay verification from two independent mobile networks.
- Two-user RLS/Storage probe consent phrase run on the release commit.
- Real staff-session and privacy export/deletion acceptance runs.
- Media scanner/processor integration or documented human-review operation.
- Owner sign-in to Play Console and completion of all Play policy forms.
