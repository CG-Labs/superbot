# 0357: Hosted Live Mode, then attended Local Companion Sessions

## Status

Accepted (20 Dec 2026). Part of the [iPhone and desktop-first product plan](../product-plan.md), locked by the product owner, David Kennedy, on 20 Dec 2026. Q1, Q3 and Q5 of [Round 1](../product-decisions.md#round-1) settle the computer boundary, transient raw media and Mac-first advanced local control. Q7, Q9 and Q11 of [Round 2](../product-decisions.md#round-2) settle phone requests, desk permissions and processor consent. Q13 and Q23 of [Round 3](../product-decisions.md#round-3) settle human interruption (pause and ask, no lockouts or forced disconnects) and what a session may leave behind (only a user-reviewed private Skill). Sensitive actions follow [ADR 0356](0356-standing-rules-and-vault-isolation.md); session sync follows [ADR 0354](0354-shared-client-protocol-one-brain-window-clients.md). Terms are defined in the [glossary](../GLOSSARY.md).

## Context

The hosted viewer streams each Bot screen's virtual display through voxl ([`server/src/screen.rs`](../../server/src/screen.rs)), with Takeover and Handoff ([computer](../computer.md)). Viewing alone does not establish continuous model perception. OpenAI's Skydive, a desktop feature that operates the person's own computer from live screen video and voice with overlay guidance, informs the interaction design; it has no public API, so direct integration and acceptable processor terms remain unverified.

## Decision

### One Server, two targets

Live Mode starts on a selected Bot screen. The Hosted Computer is the default and only unattended target. The full hosted journey works on iPhone, including voice, Guidance, Takeover, Handoff and Approvals. Sessions begin with Guidance overlays, and Bot input needs a distinct permission. Live capture ends with the session; only separately authorised hosted work may continue.

Later comes an optional, attended Local Companion Session on Mac, then Windows. A paired iPhone may request help. Personal desktop viewing, voice, overlays and control stay at the desk. The phone receives only a content-free request status: never local viewer or input rights, relayed local audio or remote steering. Pairing, OS permissions and an ordinary Approval cannot substitute for either Desk Confirmation.

The Server orders session changes and syncs the same chat across windows. Local media, observations, desk-permission prompts and guidance stay out of shared chat, snapshots, push and replay. Access is enforced on the Server and the companion, even against another client on the same Account. Clipboard, files, cookies, input grants and Approvals never move between targets automatically.

### Phone-requested local session

| Current state | Event and guard | Next state and effect |
|---|---|---|
| Idle | An authenticated, paired phone requests help on a specific desktop on the same Server and Account | **Requested**. Issue an expiring request ID and prompt the desk. No capture, microphone, inference or input. |
| Requested | Decline, cancellation, timeout, invalid pairing or failed checks | **Ended**. Invalidate the request without starting capture. |
| Requested | At the unlocked desk a person selects the window or display, sees the processor and duration, consents to processing and confirms capture. OS permission and Server authorisation are verified. The microphone needs a separate opt-in. | **Guidance**. Consume the request once. Start only the selected streams and show local overlays. Bot input stays disabled. |
| Guidance | The Bot asks for control | **Control pending**. Guidance stays active. Show a second trusted desk prompt. |
| Control pending | Decline or prompt timeout | **Guidance**. No input rights. |
| Control pending | A separate Desk Confirmation grants control for this session and target. OS input permission and current authorisation are verified. | **Control**. Bounded Bot input while the grant stays valid. |
| Control or Control pending | The person withdraws control or the input grant expires | **Guidance**. Cancel pending input and invalidate the grant. A new desk control prompt is needed before acting again. |
| Control | The person moves the mouse or types | **Paused (Guidance)**. The Bot yields input at once, says "Let me know when you want me to take back control", and resumes Control when the person tells it to. No lockout or forced disconnect. |
| Any open state | Explicit Stop, revoked consent, lost OS capture permission, session expiry or an unapproved processor route | **Ended**. Stop input and media locally, discard buffers and revoke session rights. |
| Ended | Reconnect, a repeated request ID or a delayed confirmation | **Ended**. Reject stale messages. A new session needs a new invitation and fresh confirmations. |

Per Q13, ordinary human input only pauses Bot control and asks; it never locks the person out or disconnects them, and the Bot never resumes silently on its own. Desk decisions are bound to the authenticated companion, session, target, current state revision and expiry. Phone responses, injected clicks and offline replay are rejected. Q8 governs ordinary Approval cards only.

### Input and interruption

Target, processor, mode, microphone state and Stop are shown throughout. Voice, typed corrections and frames are aligned on one timeline. Before each input the session revision, frame age, focus, window geometry and target are checked, and stale actions are dropped. Guidance cannot change anything. Control grants no independent right to send or buy; sensitive actions follow ADR 0356, and an effect that cannot be verified is left to the person. Observation is suspended during private entry.

Human input, hosted Takeover and Stop have priority. A visible local Stop and shortcut work offline: they invalidate input rights, empty queues, release held keys and cut capture and audio before contacting the Server. The Server expires abandoned sessions on heartbeat loss and rejects delayed input even after reconnection. Effects already submitted are reported separately.

### Processing and retention on both targets

Before capture, the person sees the selected scope, the named Approved Processor and the optional microphone, and gives informed consent for this session at the initiating hosted client or at the local desk. The approved route is checked before transmission and throughout. Frames are cropped before sending and unverified routes are blocked. A processor change ends the session and needs fresh consent; there is no silent failover.

Raw screen video, extracted frames and microphone audio stay transient across clients, agents, relays and inference providers: bounded memory buffers, discarded on use or termination, with no recordings, disk caches, diagnostics, crash uploads, backups, training or provider retention. Consent cannot waive this.

Transcripts and screen summaries are off by default. Only minimal action audit is kept: opaque session and actor IDs, time, permission change, action class and outcome, without content, window titles, keystrokes or spoken words. A session never becomes chat history, a Voice note or Bot memory automatically. Per Q23, raw transcripts and screen summaries are discarded; a person may explicitly review cleaned-up instructions and save them as a private Skill.

## Alternatives considered

- **Permanent remote access to the personal desktop.** Exposes unrelated applications outside the invitation.
- **Recording sessions for debugging.** Violates Q3. Synthetic fixtures and content-free timing measurements are used instead.
- **Locking the person out while the Bot has control.** Rejected by the owner in Q13 as unnatural; pause and ask instead.

## Consequences

- Tests cover phone-only attempts to capture, confirm, subscribe or inject input; zero frames before desk consent and zero Bot input before the second confirmation; control refusal, offline Stop, stale grants after reconnect, revoked processor approval, and synthetic media leaking through crash and replay paths.
- Measurements cover speech response, Stop delay, wrong-target clicks and cost per active minute.
- Until continuous model perception is proven, a screenshot loop is labelled voice-assisted computer use.
- Hosted Live Mode, then the Mac Local Companion Session, then Windows, are later phases of the [product plan](../product-plan.md), after the Daily Briefing pilot.
