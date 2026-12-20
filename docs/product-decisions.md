# Product decisions for the iPhone and desktop-first plan

Status: locked, 20 Dec 2026. The product owner, David Kennedy, answered three rounds of questions about the [product plan](product-plan.md). His answers are recorded verbatim below, with what each one means for the design. Vocabulary is in the [glossary](GLOSSARY.md). The decisions are carried into ADRs [0354](adr/0354-shared-client-protocol-one-brain-window-clients.md), [0355](adr/0355-apple-native-swiftui-and-windows-web-clients.md), [0356](adr/0356-standing-rules-and-vault-isolation.md) and [0357](adr/0357-live-mode-and-local-companion-sessions.md).

## Round 1

| # | Question | David's answer (verbatim) |
|---|---|---|
| Q1 | Whose computer | "Yes, hosted computer as default and only unattended target, plus an optional explicitly invited local Mac/PC companion later." |
| Q2 | Authority to commit | "Require explicit approval by default, but allow opt-in standing rules for specific trusted actions." |
| Q3 | Live media | "Yes, never keep raw live screen video or microphone audio (transient only)." |
| Q4 | First customer | "Yes, small business teams with a named administrator after Entra and internal dogfood." |
| Q5 | Desktop priority | "Yes, Mac and Windows equal with iPhone for the core experience; advanced local control Mac-first." |
| Q5b | Client technology | "Build native SwiftUI for iPhone and macOS using the Line of Site / Espo Mobile architecture." |
| Q6 | Parity timing | "Yes, ship complete workflows in a clearly labelled pilot first, and claim full Grok Bot parity only when every scenario passes." |

What follows:

- Q5b overrides the earlier recommendation to keep Expo on Apple platforms. It amends the client part of [ADR 0027](adr/0027-expo-primary-hermes-default.md) (Expo as the single primary interface), in [ADR 0355](adr/0355-apple-native-swiftui-and-windows-web-clients.md).
- Q5 still requires Windows to be equal with iPhone and Mac for the core experience. The existing Expo web build (`/app/`) and its Electron wrapper become the Windows and web core client.
- Q2 adds a new policy concept, the Standing Rule, which needs an engine, an admin ceiling, audit and a kill switch ([ADR 0356](adr/0356-standing-rules-and-vault-isolation.md)).
- Q1 and Q3 fix the computer boundary and media retention for Live Mode ([ADR 0357](adr/0357-live-mode-and-local-companion-sessions.md)).

## Round 2

### One Brain, Window Clients

Two of David's own messages set the core architectural invariant:

> "Just to clarify, the iPhone app and the desktop app should be a mirror image of each other on the user chat sessions"

> "We do not have a split brain. We have one brain, but the interface is just a window."

Interpretation used for planning: one authoritative server-side brain. Every client (iPhone, macOS, Windows, web) is a live, synchronised window into the same chat sessions: threads, streaming replies, tool runs, approval cards, drafts and read state. No client owns conversation truth, and there is no split-brain local state. An offline cache is read-through; commands sent from it are queued for the server to order with server-assigned sequence numbers, and it never becomes divergent local chat state ([ADR 0354](adr/0354-shared-client-protocol-one-brain-window-clients.md)).

### Answers

| # | Question | David's answer (verbatim from the card summary) |
|---|---|---|
| Q7 | Starting local help | "Allow paired phone to request help; desk confirms capture, then control" |
| Q8 | Two devices, one decision | "First valid decision from any unlocked, signed-in device on that account" |
| Q9 | Live privacy boundary | "Org-approved processor with user consent; transcripts/summaries off by default" |
| Q10 | First team job | "Daily briefing with links to source messages" |
| Q11 | Where iPhone participates | "Full hosted journey (including voice) on iPhone; personal desktop stays at the desk" |
| Q19 | What a Standing Rule may cover at first | "Also allow repeat purchases from one merchant within per-order and total limits" |
| Q20 | Releasing core changes | "Turn on together once iPhone, Mac, Windows, and web all pass the journey" |
| Q21 | Older clients and servers | "Require matching protocol versions for interactive work, with an update prompt" |

What follows:

- Q7: a paired phone may *request* a Local Companion Session, but capture starts only after someone at the desk confirms it, and control is a separate desk confirmation.
- Q8: decisions are server-arbitrated; the first valid decision wins and other devices' cards close immediately. This applies the One Brain principle directly.
- Q9: Live Mode media may go to an organisation-approved processor for that session with user consent. Transcripts and screen summaries are off by default; only minimal action audit is kept. Raw media stays transient (Round 1 Q3).
- Q10: the first pilot milestone is a Daily Briefing with links to the source messages, on iPhone, Mac, Windows and web.
- Q11: iPhone carries the full hosted journey including voice; personal-desktop help stays at the desk.
- Q19: v1 Standing Rules may cover reversible internal actions, fixed single-recipient reports with frequency caps, and repeat purchases from one merchant within per-order and total limits, all within the admin ceiling.
- Q20: builds may ship separately, but each new core workflow turns on for the pilot only once iPhone, Mac, Windows and web all pass it.
- Q21: interactive work requires matching protocol versions, with an inline update path. This replaces the earlier "current plus previous version" overlap.

## Round 3

David found that the Round 3 questions had drifted into edge-case ceremony, and gave a clear, natural rule for local control. The remaining minor items were settled with lightweight defaults, which locked the plan for Phase 1.

### David's decision

- **Q13, human input during local control.** When the person moves the mouse or types while the Bot has control, the Bot simply **pauses** and asks something like *"Let me know when you want me to take back control"*, and resumes when the person tells it *"you're back in control."* **No lockouts or forced disconnects**: keep it natural and low-friction. An explicit Stop still stops at once.

### Defaults settled

- **Q27, first Daily Briefing source.** The reader's own Microsoft 365 inbox, delivered privately to them.
- **Q16, pilot expansion.** Expand after the first internal dogfood team completes successful Daily Briefings across all four clients with zero unauthorised actions or cross-account leaks.
- **Q22, Standing Rule authoring.** The Administrator sets the ceiling and publishes templates; members choose and narrow templates, and the Administrator may allow custom internal-action and report rules inside the same ceiling.
- **Q14, Routine review while the Requester is away.** Wait for the Requester up to the deadline or 24 hours, then expire without acting.
- **Q23, saving from Live Mode.** Raw transcripts and screen summaries stay discarded; a person may explicitly review and save cleaned-up instructions as a private Skill.
- **Q26, repeat purchase payment authority.** A separately authorised, revocable mandate for that merchant within the rule's limits, through a payment provider that keeps card details away from the Bot.
