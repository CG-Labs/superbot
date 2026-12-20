# SuperBot glossary

The canonical product vocabulary, as locked on 20 Dec 2026 with the product owner's answers in the [product decisions](product-decisions.md). Use these terms, with their capitals, in the [product plan](product-plan.md), ADRs and the apps. Terms that describe target capabilities carry no shipping commitment.

People work with named Bots across devices. They can delegate a job, guide the work, and decide when a Bot may act on their behalf.

## People and access

**Server**:
A SuperBot service with its own set of access rights for each **Account**.
_Avoid_: Computer, Bot

**Account**:
One person's or team's identity on one **Server**.
_Avoid_: Email address, device

**Administrator**:
The named person who manages a team's SuperBot: members, the **Policy ceiling**, team stops and audit.
_Avoid_: Bot owner, reviewer

**Provider key**:
A credential for using an outside service through SuperBot.
_Avoid_: SuperBot API key

**SuperBot API key**:
A credential for another program to use SuperBot on behalf of an **Account**.
_Avoid_: Provider key, sign-in code

**Vault**:
A private collection of logins, cards and other secrets available for authorised use, whose values a **Bot** never sees.
_Avoid_: Memory, key list

**Policy ceiling**:
The most authority an **Administrator** allows a person to exercise or delegate. Raising it grants nobody permission.
_Avoid_: Standing Rule, user setting

## Teammates and work

**Bot**:
A named AI teammate with its own conversation and **Bot memory**.
_Avoid_: Model, computer

**Primary Bot**:
The **Bot** a person normally asks to coordinate work across other Bots.
_Avoid_: Administrator, default model

**Bot owner**:
The **Account** responsible for a **Bot**.
_Avoid_: Current requester

**Requester**:
The person on whose behalf a **Run** takes place.
_Avoid_: Bot owner, reviewer

**Bot memory**:
Knowledge kept by one **Bot** across jobs, including its working rules and past work.
_Avoid_: Chat history, personal facts

**Personal fact**:
Information about one person available across that person's Bots.
_Avoid_: Team knowledge, Bot memory

**Job**:
An outcome a **Requester** wants, potentially involving several Bots.
_Avoid_: Message, run

**Run**:
One attempt by a **Bot** to carry out work for a **Job**.
_Avoid_: Job, routine

**Skill**:
Reusable instructions for a kind of work.
_Avoid_: Routine, connector

**Routine**:
A rule for when a **Bot** starts work, on a schedule or event. A Routine starts work; it grants no authority.
_Avoid_: Skill, run, Standing Rule

**Connector**:
An authorised link to an outside app that gives a **Bot** specific actions or information.
_Avoid_: Channel, browser session

**Channel**:
A place where people exchange messages with a **Bot**.
_Avoid_: Connector

**Page**:
An editable document that a person and a **Bot** can work on together.
_Avoid_: Chat reply, screenshot

## Computers and control

**Hosted Computer**:
The persistent computer shared by one person's **Bot** teammates. It is the default place for delegated work and the only place a **Bot** may work unattended. (Settled, Round 1 Q1.)
_Avoid_: Box, Server, Bot screen, Personal desktop

**Bot screen**:
A visual workspace for a **Bot** on a **Hosted Computer**.
_Avoid_: Computer, account

**Personal desktop**:
The person's own Mac or Windows working environment.
_Avoid_: Hosted Computer, desktop app

**Local Companion Session**:
An attended period of help that a person explicitly invites on their **Personal desktop**, one session at a time. It is optional, comes after the hosted experience, and is never unattended. A paired phone may request one, but capture and then control each need a **Desk Confirmation**. (Settled, Round 1 Q1 and Round 2 Q7.)
_Avoid_: Remote worker, permanent pairing

**Live Mode**:
A visible session in which a person shares a selected computer view with a model, by live video and optional voice, for **Guidance** or permitted actions. Raw screen video and microphone audio are never kept. (Settled, Round 1 Q3.)
_Avoid_: Screen viewing, recording

**Guidance**:
On-screen directions that leave clicking and typing to the person.
_Avoid_: Control, takeover

**Takeover**:
A period when a person controls a **Bot screen** directly.
_Avoid_: Approval, handoff

**Handoff**:
A request from a **Bot** for a person to complete a step, such as signing in. It grants no authority to send or buy.
_Avoid_: Approval, takeover

**Approval**:
Permission for one specific proposed action, bound to its exact details as presented for review. Explicit Approval is the default for sensitive actions. (Settled, Round 1 Q2.)
_Avoid_: Login, handoff, acknowledgement, Standing Rule

**Standing Rule**:
An optional permission a person gives in advance for a specific trusted action under stated conditions, within the **Policy ceiling** set by their **Administrator**. It can be revoked at any time. v1 covers reversible internal actions, fixed single-recipient reports with frequency caps, and repeat purchases from one merchant within per-order and total limits. (Settled, Round 1 Q2, Round 2 Q19 and Round 3 Q22.)
_Avoid_: Routine, blanket approval, remembered command, always allow

**Voice note**:
A spoken message deliberately sent to a **Bot**.
_Avoid_: Voice call

**Voice call**:
A live spoken conversation with a **Bot**.
_Avoid_: Voice note, desktop control

## One brain and windows

**One Brain**:
The product owner's principle: "We do not have a split brain. We have one brain, but the interface is just a window." On each **Server**, botd and its stores own all committed session state and order every accepted change. (Settled, Round 2.)
_Avoid_: Device authority, global cross-server brain

**Window Client**:
An app or browser (iPhone, macOS, Windows, web) that shows an **Account**'s authorised sessions and submits commands to their **Server**. (Settled, Round 2.)
_Avoid_: Independent chat owner

**Session Mirror**:
A window's confirmed view of one **Account**'s sessions up to a known server cursor. Pending edits and provisional streaming replies are shown separately and never count as committed.
_Avoid_: Local source of truth

**Read Marker**:
The highest committed message position an **Account** has read in one thread, shared across all its windows.
_Avoid_: Device badge, stream cursor

**Draft**:
An **Account**'s unsent composer content for one thread, saved with a revision on the **Server** and mirrored to every window.
_Avoid_: Streaming Bot reply, failed send

**Protocol Version**:
The identifier for the shared rules a **Server** and **Window Client** must match before interactive work. A mismatch leaves only safe read-only access and an inline update path. (Settled, Round 2 Q21.)
_Avoid_: App build number, feature flag

## Clients and releases

**Apple Native Client**:
The SuperBot app family for iPhone, iPad and Mac, built in native SwiftUI on the Line of Site / Espo Mobile architecture, with the same core workflows on each. (Settled, Round 1 Q5b.)
_Avoid_: Expo iOS app, iOS-only app, Local Companion Session

**Windows/Web Core Client**:
The SuperBot experience for Windows (Electron) and web browsers (Expo web at `/app/`) that provides the same core workflows as the **Apple Native Client**. (Settled, Round 1 Q5 and Q5b.)
_Avoid_: Admin console, fallback client

**Core experience**:
The workflows every supported client must provide equally: sign-in, chat, live hosted screen, **Takeover** and **Approvals**. iPhone, Mac and Windows have equal priority for it. (Settled, Round 1 Q5.)
_Avoid_: Feature list, local control

**Pilot Release**:
A clearly labelled release for a limited audience, first small business teams with a named **Administrator**, with complete workflows and published limits. (Settled, Round 1 Q4 and Q6.)
_Avoid_: Full launch, parity release

**Full Parity**:
The milestone reached when every agreed Grok Bot target scenario passes. (Settled, Round 1 Q6.)
_Avoid_: Pilot complete, feature count

**Daily Briefing**:
A private, dated summary of new messages from one connected source, with each item linking to its source message. It is the first **Pilot Release** workflow; the first source is the reader's own Microsoft 365 inbox. (Settled, Round 2 Q10 and Round 3 Q27.)
_Avoid_: Newsletter, report email

## Payments and live processing

**Purchase Rule**:
A **Standing Rule** for repeating a specified purchase from one merchant within per-order and total limits.
_Avoid_: Subscription, saved card

**Payment Token**:
A provider-issued substitute for card details that only the isolated payment service may use on the **Requester**'s behalf. The **Bot** never sees the card number or security code.
_Avoid_: Card number, Vault item

**Payment Mandate**:
The **Requester**'s separate, revocable permission for a payment service to charge a specified payment method for one merchant under agreed terms. A **Purchase Rule** acts only with a valid one. (Settled, Round 3 Q26.)
_Avoid_: Purchase Rule, Approval

**Spend Ledger**:
The **Server**'s record of held amounts, charges, releases and refunds, used to enforce spending limits.
_Avoid_: Billing, invoice

**Desk Confirmation**:
A deliberate decision by a person at the selected **Personal desktop** to allow either capture or control for one **Local Companion Session**. (Settled, Round 2 Q7.)
_Avoid_: Pairing, remote approval

**Approved Processor**:
A service the organisation permits to process specified live media under verified privacy terms; each session still needs user consent. (Settled, Round 2 Q9.)
_Avoid_: Any cloud provider
