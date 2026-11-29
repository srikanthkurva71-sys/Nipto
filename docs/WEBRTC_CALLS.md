# Nipto Live Calls — WebRTC Architecture

Status: implementation in progress on the review branch; not production-ready. Backend call control, private signaling authorization, foreground Flutter calling flows, and short-lived TURN credential issuance are implemented in source. A self-hosted coturn server, Edge Function secrets, push wake-up, network handoff and two-device verification remain release gates.

## Product scope

Nipto will support real-time voice and video calls from direct conversations. The initial release target is one-to-one audio and video. Group calls are a later phase and require an SFU media server; do not attempt multi-party mesh calls as a production design.

## Media and signaling architecture

- **Media plane:** WebRTC peer connections carry encrypted audio/video directly where possible.
- **NAT traversal:** Nipto uses a self-hosted coturn relay with UDP and TCP/TLS fallback. The Nipto identity Edge Function mints one-hour TURN REST credentials using the server-only shared secret. The Flutter app receives only time-limited username/credential pairs; the static shared secret never leaves the server.
- **Signaling plane:** use authenticated, private Supabase Realtime channels scoped to a call ID. Exchange SDP offer/answer and ICE candidates over signaling only; do not store SDP or ICE payloads in public tables or notifications.
- **Call control:** persist minimal call lifecycle metadata (caller, callee, conversation, state, timestamps, end reason) so devices can recover UI state and enforce membership. Do not persist media.
- **Push:** use push only to wake/notify the callee; the callee must authenticate and join the private signaling channel before receiving signaling.
- **Group calls:** introduce an SFU (for example, a managed WebRTC SFU) with capacity limits, regional routing and server-side participant authorization. Do not use client-mesh fan-out for production group video.

## Call lifecycle

1. Caller starts a call from an accepted direct conversation.
2. Backend validates caller membership, callee membership, active account state, block state and call rate limits.
3. Backend creates a short-lived ringing call session. The authenticated app shell polls the incoming-call RPC while foregrounded; FCM wake-up and notification tap routing are implemented but physical-device verification is an operational gate.
4. Callee accepts or declines. Only the invited callee can accept; either participant can end. Declines are sent over the private channel when available.
5. Both clients join a private call signaling channel; the callee-ready handshake prevents the caller from sending an SDP offer before the callee has joined. They then exchange offer/answer and trickled ICE candidates.
6. Clients establish the peer connection, request camera/microphone permission only after a user action, and display explicit mute/camera/hang-up controls.
7. End, decline, timeout, disconnect and app-background transitions converge on an idempotent terminal state. Expired ringing sessions are cleaned up server-side.

## Security and privacy requirements

- Private channel authorization must check authenticated user identity against the call's two participants on every join.
- Re-check accepted conversation membership, account state and blocks when creating a call; do not trust client-supplied participant IDs.
- Only the invited callee can accept. A participant cannot forge another participant's state or terminate unrelated calls.
- Use short-lived, single-purpose TURN credentials; never expose service-role keys or TURN shared secrets to the app.
- WebRTC DTLS-SRTP encrypts media in transit. Document that TURN relays encrypted packets but can observe connection metadata; avoid claiming end-to-end encryption beyond the WebRTC security properties actually verified.
- Do not record calls by default. Any future recording requires a separate explicit consent flow and legal/privacy review.
- Add per-user and per-target call rate limits, spam controls, block enforcement, abuse reporting and clear permission-denied handling.
- Never auto-enable camera or microphone on incoming call acceptance without a clear user action and OS permission.
- Avoid leaking SDP, ICE candidates, IP addresses, tokens or TURN credentials to analytics, logs, crash reports or push payloads.

## Flutter implementation requirements

- Use a maintained Flutter WebRTC plugin and pin a reviewed compatible version.
- Implement a call service/repository separate from widgets; keep signaling, peer-connection lifecycle and call state out of screen build methods.
- Handle permission denial, Bluetooth/audio route changes, speaker toggle, mute, camera switch, camera-off, network handoff, app lifecycle, remote track removal and peer-connection failure.
- Dispose tracks, renderers, peer connections and Realtime subscriptions on every terminal path.
- Add call UI for outgoing ringing, incoming call, connecting, active audio/video, reconnecting, declined, missed and ended states.
- Provide accessible controls and a voice-only fallback when camera permission is unavailable.
- Add tests for call authorization, state transitions, duplicate events, timeout, reconnect, blocks, rejected invites and resource cleanup.

## Current implementation checkpoint

- Flutter dependency: `flutter_webrtc: ^1.6.3`.
- Android manifest generation in CI includes microphone, camera and network permissions; camera hardware is optional so voice-only devices remain eligible.
- Direct conversation UI exposes voice/video call entry points; group conversations hide those controls. Voice call actions are also available directly on direct-chat rows and on accepted follower/following rows, and message actions open the matching conversation by ID.
- Call service handles local media, peer connection, SDP, trickled ICE, serialized signaling, mute, camera enable/disable, camera switching, speaker/earpiece routing, ringing/connection/disconnect timeouts and cleanup. Signaling payload sizes and queued ICE candidates are bounded. Backend termination is attempted independently of realtime hang-up delivery, and local media teardown continues even if one native cleanup operation fails.
- Incoming calls are surfaced through authenticated foreground polling in the app shell, with accept/decline UI. This does not wake a terminated or backgrounded app.
- The Flutter call service now obtains ICE servers from the authenticated Nipto identity endpoint and refuses to start a call unless a TURN relay is configured. It no longer depends on a public third-party STUN service. TURN will remain unavailable until a real relay and the matching Edge Function secrets are configured.
- A bounded reconnect phase now handles connectivity loss with ICE restart/renegotiation and shows `Reconnecting…` in the call UI. Focused state-transition tests exist; real network transitions remain unverified.
- CI has passed static analysis and tests on the call UI integration commit, and the Android APK build completed successfully on that commit. Later small changes remain subject to their own CI runs.
- No physical-device call test has been completed. Do not describe calling as production-ready.

## Release gates

- Provision either a managed TURN credential or a Linux host and DNS name for Nipto's self-hosted coturn deployment in `deploy/turn/`; for coturn, configure TLS certificates, firewall ports 3478/5349 and the UDP relay range 49160–49200.
- Set `TURN_URLS`, `TURN_STUN_URL` and either `TURN_USERNAME` + `TURN_CREDENTIAL` (managed provider) or `TURN_SHARED_SECRET` (self-hosted coturn) in Supabase Edge Function Secrets. Never commit the secret.
- Verify TURN allocation and relay from at least two independent mobile networks before enabling calling for production users.
- Verify the implemented private Realtime channel authorization and cross-user isolation with two real accounts.
- Verify the implemented server-side `start/accept/decline/end_nipto_call` RPCs and per-hour call limits with authenticated cross-user sessions.
- Complete two-physical-device tests on Wi-Fi, mobile data, restrictive NAT and background/foreground transitions.
- Verify Android microphone/camera permissions, audio routing, interruption handling and battery/network behavior.
- Complete privacy policy, Play Console permission declarations and incident/abuse handling.
- Group calls remain out of scope until an SFU is deployed and load-tested.

## Explicit non-goals for the first calling milestone

- No recording, transcription or call analytics containing media or network identifiers.
- No public call rooms or arbitrary user-ID dialing.
- No group video mesh.
- No static TURN credentials embedded in the APK.
