export type MessageRole = "user" | "bot" | "routine" | "peer" | "reply";

export interface QuestionCard {
  title: string;
  options: string[];
  handoff?: boolean;
  picked?: number | null;
}

export interface Message {
  id: number;
  botId: string;
  role: MessageRole;
  text: string;
  question?: QuestionCard;
  error?: boolean;
  fromBot?: string;
  at: number;
}

export interface BotView {
  id: string;
  name: string;
  color: string;
  shape: string;
  harness: string;
  model?: string | null;
  effort?: string | null;
  primary: boolean;
  hidden: boolean;
  unread: boolean;
  /** Id of the Bot's handoff card the user hasn't answered yet. */
  handoff?: number | null;
  preview?: string;
  working: boolean;
  status?: string;
  /** Set while its run waits for a free slot on the computer it runs on (ADR 0073). */
  queued?: RunQueue;
  draft?: string;
  /** Effective harness policy: "ask" pauses risky tool calls for approval. */
  policy?: PolicyMode;
  /** True when this Bot overrides the global policy. */
  policyOverride?: boolean;
  /** Bot ACLs (ADR 0017). Servers from before send none of these. */
  owner?: { id: string; name: string } | null;
  /** The owner's service account that made and keeps this Bot (ADR 0222). It runs as
   *  its owner's, but its runs reach only what that account may. */
  serviceAccount?: { id: string; name: string } | null;
  visibility?: Visibility;
  /** What you may do with it. */
  access?: BotAccess;
  /** Where its runs go now (ADR 0046): this server, its owner's machine, or nowhere
   *  yet. Sent only when Bots can run on users' machines. */
  runsOn?: "server" | "machine" | "nowhere";
  /** "isolated": runs for anyone but its owner get their access and the server's keys,
   *  never the owner's own. Absent: it acts as its owner for everyone. */
  sharedBots?: "isolated";
  /** True when teammates log in its harness with their own account on its owner's
   *  machine (ADR 0062): their runs there never use the owner's login. */
  teammateLogins?: boolean;
  /** The owner's plan (ADR 0033). On a managed plan the server picks the model and
   *  sends `model` and `effort` only to admins. */
  tier?: TierBadge;
  /** Admins only: the route this Bot's runs take. */
  route?: { harness: string; provider?: string; model?: string | null; effort?: string };
  /** Admins only: the harnesses the owner's plan allows, for editing someone else's Bot. */
  harnesses?: string[];
  /** Suggested prompts in its details (ADR 0054). Null or absent: the defaults. */
  prompts?: string[] | null;
}

/** A run waiting its turn: the computer runs `limit` at once and `running` are going. */
export interface RunQueue {
  reason: "at_capacity" | "starting";
  host: "server" | "machine";
  position?: number;
  running?: number;
  limit?: number;
}

export interface TierBadge {
  name: string;
  label: string;
  managed: boolean;
}

/** A plan as anyone may see it: no model names. */
export interface TierView extends TierBadge {
  limits: {
    maxBots?: number | null;
    monthlyRuns?: number | null;
    monthlyTokens?: number | null;
    /** Routine runs a day, UTC (ADR 0040). */
    dailyRoutineRuns?: number | null;
    /** The machine size (provider plan) the control plane gives this plan's users. */
    machineType?: string | null;
    /** Bot runs at once on this plan's machines; more wait their turn (ADR 0073). */
    concurrentRuns?: number | null;
    /** Storage for one user's files, in MB of 1,000,000 bytes (ADR 0082). */
    maxStorageMb?: number | null;
  };
}

/** A user's storage against their plan's cap (ADR 0082). Sizes in bytes; null until measured. */
export interface StorageUsage {
  used: number | null;
  files?: number | null;
  data?: number | null;
  limit: number | null;
  limitMb?: number | null;
  percent: number | null;
  state: "ok" | "warning" | "over" | null;
  /** The percentage from which people are warned. */
  warnAt: number;
  /** Some folders couldn't be read, or the machine hasn't said yet: the number is a lower bound. */
  partial: boolean;
  measuredAt: number | null;
  /** Their Bots work on their own machine: its homes count instead of the workspace (ADR 0105). */
  onMachine?: boolean;
  /** What that machine last said its homes hold, however old (ADR 0105). */
  machine?: MachineStorage | null;
}

/** A machine's report of its homes (ADR 0105): `used` is null until it first says. */
export interface MachineStorage {
  used: number | null;
  report: "fresh" | "stale" | "missing";
  partial: boolean;
  measuredAt: number | null;
}

/** A plan with what the user has used of it (`/api/me/tier`, and admins' user views). */
export interface PlanUsage extends TierView {
  usage: {
    period: string;
    runs: number;
    bots: number;
    day?: string;
    routineRuns?: number;
    /** Model tokens this billing period (ADR 0050). Missing from older servers. */
    tokens?: number;
    periodStart?: number;
    periodEnd?: number;
    periodSource?: "subscription" | "calendar";
    /** Missing from servers before ADR 0082. */
    storage?: StorageUsage;
  };
}
/** Model tokens over some runs, as harnesses report them (ADR 0050). */
export interface TokenTotals {
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
  total: number;
  runs: number;
  /** Runs whose harness reported no tokens: not counted, not free. */
  unreportedRuns: number;
}
/** `GET /api/me/usage`: your model tokens and runs this billing period (ADR 0050). */
export interface MyUsage {
  user: string;
  tier: TierView;
  /** Your paid subscription's period, else the calendar month (UTC). Unix ms, end excluded. */
  period: { key: string; start: number; end: number; source: "subscription" | "calendar" };
  tokens: TokenTotals & { limit: number | null };
  runs: { used: number; limit: number | null };
  /** Missing from servers before ADR 0082. */
  storage?: StorageUsage;
  /** `name` is null for a Bot that was deleted, or that you no longer own. */
  byBot: (TokenTotals & { bot: string; name: string | null })[];
  /** Only when your plan lets you pick models (ADR 0033), or for admins. */
  byModel?: (TokenTotals & { model: string | null })[];
}

/** How often a checkout's price bills (ADR 0346). */
export type CheckoutInterval = "month" | "year";

/** A plan for sale through Stripe Checkout (ADR 0042). */
export interface BillingPlan extends TierView {
  /** The plan the user is on now. */
  current: boolean;
  /** The intervals it's sold at (ADR 0346); missing when the server sells one price, as before. */
  intervals?: CheckoutInterval[];
}

/** `/api/billing`: your plan and use, the plans you can buy, and your billing account. */
export interface BillingView {
  plan: PlanUsage;
  plans: BillingPlan[];
  /** The subscription paying for your plan now, if one does. Change it in the portal. */
  subscription: { status: string; tier: string | null; periodEnd: number | null } | null;
  /** You have a Stripe customer, so "Manage billing" works. */
  portal: boolean;
  /** False for read-only people: they see their plan but can't buy or manage it. */
  canChange: boolean;
  /** Billing emails (ADR 0091). Missing from older servers. */
  emails?: BillingEmails;
  /** Your team pays for your plan (ADR 0093): then it's the team's, changed on the Team screen. */
  teamPlan?: { id: string; name: string | null; tier: string | null; periodEnd: number | null; source?: "stripe" | "admin" } | null;
}

/** `/api/me/emails`: whether this server sends billing emails, and whether you get the usage ones. */
export interface BillingEmails {
  /** The server sends billing emails at all. */
  on: boolean;
  /** You get the token and storage limit emails. Plan and payment emails always go. */
  usage: boolean;
  /** False for read-only people. Only from `/api/me/emails`. */
  canChange?: boolean;
}

/** One of your own secrets, as `/api/me/secrets` lists it (ADR 0029, 0044). Never the value. */
export interface PersonalSecret {
  name: string;
  /** Unix seconds. Older servers send only `updatedAt`; neither comes for a value you never saved (`saved: false`). */
  createdAt?: number;
  updatedAt?: number;
  /** The server has a secret of this name for every Bot; yours wins for your Bots. */
  overrides?: boolean;
  /**
   * Where the value your Bots get comes from: `sealed` (saved here), or the external store an
   * admin keeps your folder in (`vault`, `azure-keyvault`, `gcp-secret-manager`, `aws`; ADR 0174),
   * which you can't change from here. Older servers leave it out: saved here.
   */
  store?: string;
  /** You saved one here. False for a value only in your external folder. */
  saved?: boolean;
}

export type Visibility = "private" | "shared";
/** Each level includes the ones before it. */
export type BotAccess = "view" | "operate" | "manage";

/** `/api/bots/{id}/access`. Grants come only with "manage". */
export interface BotAccessView {
  botId: string;
  owner: { id: string; name: string | null; email: string | null };
  /** The owner's service account that made and keeps it (ADR 0222). */
  serviceAccount?: { id: string; name: string | null; email: string | null } | null;
  visibility: Visibility;
  access: BotAccess;
  grants?: { user: { id: string; name: string | null; email: string | null }; level: "viewer" | "operator" }[];
  /**
   * The owner's service accounts that could keep it (ADR 0229), only for its owner and
   * admins, and never on a primary Bot. Servers from before leave it out.
   */
  keepers?: BotKeeper[];
  maxKeptBots?: number;
}

/** One of a Bot owner's service accounts, as a keeper for the Bot (ADR 0229). */
export interface BotKeeper {
  id: string;
  name: string;
  role: RoleBase;
  status: "active" | "disabled";
  keptBots: number;
  /** It keeps as many Bots as one may, so it can't take this one. */
  full: boolean;
}

export type PolicyMode = "ask" | "bypass";
export type PolicyAction = "allow" | "ask" | "deny";

export interface Policy {
  mode: PolicyMode;
  classes: Record<string, PolicyAction>;
  timeoutMinutes: number;
  /** The harness's own sandbox (ADR 0055), on top of approvals. */
  sandbox: boolean;
}

/** A Bot's own settings on top of the global policy; missing fields follow it. */
export interface PolicyOverride {
  mode?: PolicyMode;
  classes?: Record<string, PolicyAction>;
  timeoutMinutes?: number;
  sandbox?: boolean;
}

/** A change to a policy. On a Bot, `null` puts that field back to following the global policy. */
export interface PolicyPatch {
  mode?: PolicyMode | null;
  classes?: Record<string, PolicyAction | null>;
  timeoutMinutes?: number | null;
  sandbox?: boolean | null;
}

/** Which harnesses have a sandbox of their own, and which of those can start it on the server. */
export interface SandboxSupport {
  harnesses: string[];
  available: string[];
}

export interface PolicyClass {
  id: string;
  label: string;
}

/** An allow or deny rule. `tool` is "*", a kind (shell, file, web, mcp, other), or a tool name. */
export interface PolicyRule {
  id: string;
  /** null: applies to every Bot. */
  botId: string | null;
  action: "allow" | "deny";
  tool: string;
  pattern: string;
  note: string | null;
  at: number;
}

export interface NewPolicyRule {
  botId?: string;
  action: "allow" | "deny";
  tool: string;
  pattern: string;
  note?: string;
}

/**
 * `/api/policy` (global rules only) or `/api/bots/{id}/policy`: the Bot's effective policy,
 * its override (null when it follows the global policy), and its rules plus the global ones.
 */
export interface PolicyView {
  policy: Policy;
  classes: PolicyClass[];
  rules: PolicyRule[];
  override?: PolicyOverride | null;
  /** Missing from an older server. */
  sandbox?: SandboxSupport;
}

// Approval notifications (ADR 0061): admins only.

export type NotifyFormat = "slack" | "json";
export type NotifyDetail = "summary" | "minimal";

export interface NotificationSettings {
  email: { enabled: boolean; to: string[]; deciders: boolean };
  webhook: { enabled: boolean; format: NotifyFormat };
  delaySeconds: number;
  throttleSeconds: number;
  detail: NotifyDetail;
}

/** A webhook URL is a secret: only whether it's set, and its host. */
export interface WebhookUrlView {
  set: boolean;
  host: string | null;
  store: string | null;
  /** False when the server's environment holds it, so it changes there. */
  writable: boolean;
}

export interface NotificationsView {
  settings: NotificationSettings;
  email: { configured: boolean; server: string | null; passwordSet: boolean };
  webhook: WebhookUrlView;
  signing: boolean;
  /** Push (ADR 0080): the provider when an operator turned it on; each person opts in per phone. */
  push?: { provider: string | null; accessTokenSet: boolean };
  links: { app?: string | null; console?: string | null; problem?: string };
  /** Bots with settings of their own. */
  bots: string[];
}

/** This session's phone for push notifications (ADR 0080). The token never comes back. */
export interface PushDeviceView {
  id: string;
  platform: "ios" | "android";
  approvals: boolean;
  routines: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface PushView {
  /** Whether this server sends push at all. */
  available: boolean;
  provider: string | null;
  device: PushDeviceView | null;
}

export interface PushRegistration {
  token: string;
  platform: "ios" | "android";
  approvals?: boolean;
  routines?: boolean;
}

export interface NotificationsPatch {
  email?: { enabled?: boolean; to?: string[]; deciders?: boolean };
  /** url: a string saves it, null removes it. */
  webhook?: { enabled?: boolean; format?: NotifyFormat; url?: string | null };
  delaySeconds?: number;
  throttleSeconds?: number;
  detail?: NotifyDetail;
}

/** Unset fields follow the global settings. */
export interface BotNotifySettings {
  email?: boolean;
  webhook?: boolean;
  format?: NotifyFormat;
}

export interface BotNotificationsView {
  botId: string;
  override: BotNotifySettings;
  webhook: WebhookUrlView;
  global: { email: boolean; webhook: boolean; format: NotifyFormat };
  /** Where its next notice goes, as things are now. */
  reaches: { email: number; deciders: { id: string; name: string; hasEmail: boolean }[]; webhook: "global" | "own" | null };
}

export interface BotNotificationsPatch {
  email?: boolean | null;
  webhook?: boolean | null;
  format?: NotifyFormat | null;
  webhookUrl?: string | null;
}

export interface NotifyTestResult {
  ok: boolean;
  results: { channel: string; ok: boolean; delivered?: number; error?: string | null }[];
}

export type ApprovalStatus = "pending" | "approved" | "denied" | "expired" | "cancelled";

export interface Approval {
  id: string;
  botId: string;
  harness: string;
  tool: string;
  kind: string;
  subject: string;
  class: string;
  reason: string;
  status: ApprovalStatus;
  createdAt: number;
  expiresAt: number;
  decidedAt?: number | null;
  decidedBy?: string | null;
  note?: string | null;
  /** The run the call came from, while it was the Bot's live run (ADR 0051). */
  runId?: string | null;
  /** What "Approve for this run" would cover. Null: this call can only be approved once. */
  runScope?: ApprovalRunScope | null;
  /** How it was approved: just this call, or for the rest of its run. */
  scope?: ApprovalScope | null;
}

export type ApprovalScope = "once" | "run";

export interface ApprovalRunScope {
  /** The kinds of call it lets through, e.g. "Pushes to a git remote". */
  covers: string[];
  /** True when it covers only this exact call again (deletes outside the workspace). */
  exact: boolean;
}

export interface ModelOption {
  id: string;
  label: string;
  efforts: string[];
  aliases?: string[];
}

export type Role = "admin" | "member" | "readonly";

/** A user as `/api/users` lists them (ADR 0012, 0021). Admins only. */
export interface AdminUser {
  id: string;
  email: string | null;
  name: string;
  role: Role;
  status: "active" | "disabled";
  /** The owner account: break-glass signs in as it. Can't be demoted or disabled. */
  breakGlass: boolean;
  createdAt: number;
  updatedAt: number;
  lastLoginAt?: number | null;
  /** How they last signed in, in the audit log's terms (ADR 0019). */
  lastLogin?: LastLogin | null;
  identities?: UserIdentity[];
  /** Codes made for this user and not used yet. Never the codes themselves. */
  pendingCodes?: { count: number; expiresAt: number } | null;
  /** Their plan and their use of it (ADR 0033, 0040). */
  plan?: PlanUsage;
  /** Their second factor (ADR 0094). */
  mfa?: { enabled: boolean; enabledAt: number | null };
  /** Their custom role across the server (ADR 0123); its base is `role`. */
  roleId?: string | null;
  customRole?: CustomRoleRef | null;
  /** What they can do across the server: their role's permissions and their custom role's (ADR 0132). */
  permissions?: string[];
  /** Made by sign-up and waiting for an admin to turn it on (ADR 0353). */
  pendingApproval?: boolean;
  emailVerified?: boolean;
}

/** One sign-in provider on `GET /api/admin/sign-in` (ADR 0353). Never its secret. */
export interface SignInProvider {
  id: string;
  label: string;
  type: string;
  /** Set up in full: people can sign in with it unless it's hidden. */
  on: boolean;
  /** Left off the sign-in screen by an admin. */
  hidden: boolean;
  /** The settings still to set, by name. */
  missing: string[];
  /** The redirect URI to register at the provider. */
  redirectUri: string | null;
  warning?: string | null;
}

/** `GET /api/admin/sign-in`: how people get into this server (ADR 0353). */
export interface SignInSettings {
  providers: SignInProvider[];
  signup: { policy: "off" | "approval" | "domains" | "open"; role: Role; domains: string[] };
  /** Email and password sign-in (PASSWORD_SIGNIN). */
  password: boolean;
  /** SMTP is set, so verify and reset links are mailed. */
  email: boolean;
  /** Accounts waiting for approval. */
  pending: number;
}

/** A custom role, named (ADR 0123). */
export interface CustomRoleRef {
  id: string;
  name: string;
  /** When a role given by hand ends, in Unix ms; null or absent when it doesn't (ADR 0197). */
  expiresAt?: number | null;
  /** In a team: their identity provider gives it (a SCIM group), so only its mapping changes it (ADR 0254). */
  fromIdp?: boolean;
}

/** A permission a custom role can hold; `team` ones also apply when given within a team. */
export interface RolePermission {
  name: string;
  description: string;
  team: boolean;
}

/** A built-in role, as a preset of permissions. Can't be changed. */
export interface BuiltInRole {
  id: Role;
  name: string;
  builtIn: true;
  permissions: string[];
}

export type RoleBase = Exclude<Role, "admin">;

/** A custom role (ADR 0123): a base plus delegable permissions. */
export interface CustomRole {
  id: string;
  name: string;
  description: string;
  base: RoleBase;
  builtIn: false;
  permissions: string[];
  /** Names this server doesn't know, saved by another version: shown, never granted. */
  unknown: string[];
  /** Its base's permissions and its own. */
  effective: string[];
  /** How many people have it across the server, and within a team. */
  users: number;
  teamMembers: number;
  /** Time-bound (ADR 0197): given only by hand, with an end at most this many days away. */
  maxDays?: number | null;
  /** People may ask for it (ADR 0209). Only a time-bound role can be. */
  requestable?: boolean;
  /** How many different people approve a request for it, 1 or 2 (ADR 0320). Servers from before leave it out: 1. */
  approvals?: number;
  createdAt: number;
  createdBy: string | null;
  updatedAt: number;
  /** Only from `GET /api/roles/{id}`. `expiresAt` is when each one's role ends, if it does. */
  holders?: {
    users: { id: string; name: string; email: string | null; expiresAt?: number | null }[];
    teams: { team: { id: string; name: string }; user: { id: string; name: string; email: string | null }; expiresAt?: number | null }[];
  };
}

/** `GET /api/roles`. */
export interface RolesView {
  permissions: RolePermission[];
  builtIn: BuiltInRole[];
  roles: CustomRole[];
}

/** Someone named in an admin view. */
export interface PersonRef {
  id: string;
  name: string;
  email: string | null;
}

/** A service account (ADR 0143): a non-human caller that acts only through its tokens. Never an admin. */
export interface ServiceAccount {
  id: string;
  name: string;
  description: string;
  role: RoleBase;
  status: "active" | "disabled";
  /** Its custom role across the server; null within a team. */
  customRole: CustomRoleRef | null;
  team: { id: string; name: string } | null;
  /** Its custom role within `team`. */
  teamRole: CustomRoleRef | null;
  owner: PersonRef | null;
  /** False once the owner is disabled or gone: they lend nothing, so its tokens are refused. */
  ownerActive: boolean;
  /**
   * In a team: whether its owner is an admin or on that team. While false it acts in no team
   * (ADR 0182). Null in none; servers from before ADR 0182 leave it out.
   */
  ownerOnTeam?: boolean | null;
  /** What it holds across the server, and within its team. */
  permissions: string[];
  teamPermissions: string[];
  /** What its tokens can use today: what it holds, within what its owner holds now. */
  effective: string[];
  /** Live tokens. */
  tokens: number;
  lastUsedAt: number | null;
  /** Bots it made and keeps for its owner (ADR 0222). Servers from before leave it out. */
  keptBots?: number;
  createdAt: number;
  createdBy: string | null;
  updatedAt: number;
  /** Only from `GET /api/service-accounts/{id}`, newest first. */
  tokenList?: ServiceToken[];
  /** Only from `GET /api/service-accounts/{id}`: every Bot it keeps (ADR 0222, 0229). */
  keptBotList?: { id: string; name: string; visibility: Visibility }[];
  /**
   * Only from `GET /api/service-accounts/{id}`: the owner's Bots you may hand it (ADR 0229).
   * `keptBy` is another of the owner's accounts keeping one now; handing it over moves it.
   */
  keepable?: { id: string; name: string; visibility: Visibility; keptBy: { id: string; name: string } | null }[];
}

/** `POST /api/service-accounts/{id}/kept-bots` (ADR 0324): the account as `GET` shows it, and which Bots changed. */
export interface KeptBotsResult extends ServiceAccount {
  handed: string[];
  unchanged: string[];
}

/** A service account's API token, never its secret. */
export interface ServiceToken {
  id: string;
  accountId: string;
  name: string;
  /** `sbsa_…` and its last four characters. */
  preview: string;
  /** Null: all its account holds. */
  scopes: string[] | null;
  state: "active" | "expired" | "revoked";
  createdAt: number;
  createdBy: string | null;
  expiresAt: number;
  lastUsedAt: number | null;
  lastUsedIp: string | null;
  revokedAt: number | null;
  revokedBy: string | null;
  revokedReason: string | null;
  /** The token that replaced it; it may still work until `expiresAt`. */
  rotatedTo: string | null;
}

/** `GET /api/service-accounts`. */
export interface ServiceAccountsView {
  serviceAccounts: ServiceAccount[];
  /** `all` for admins; `own` for a delegate, who sees only the ones they own (ADR 0182). */
  view?: "all" | "own";
  /** What the caller may give the ones they own (ADR 0182). Servers from before it leave it out. */
  choices?: ServiceAccountChoices | null;
  /**
   * False for an owner without users.manage, who may only see theirs, revoke their tokens and
   * disable them (ADR 0239). Servers from before it leave it out: only managers got a list.
   */
  manage?: boolean;
  /** Every permission a token can be scoped to. */
  scopes: string[];
  defaultDays: number;
  maxDays: number;
  /** Most Bots one may keep (ADR 0222). */
  maxKeptBots?: number;
}

/** A role the caller may give a service account: built in (`readonly`, `member`) or custom. */
export interface ServiceAccountRoleChoice {
  id: string;
  name: string;
  base: RoleBase;
  builtIn: boolean;
  /** What a custom role adds to its base. */
  permissions: string[];
}

/** `choices` in `GET /api/service-accounts`: as the server would take them from the caller. */
export interface ServiceAccountChoices {
  roles: ServiceAccountRoleChoice[];
  /** Role ids allowed across the server. */
  server: string[];
  /** Teams the caller may put one in (an admin: any; anyone else: their own), with the roles allowed there. */
  teams: { id: string; name: string; roles: string[] }[];
}

/** The form for `POST /api/service-accounts`, and `PATCH` with what changed. */
export interface ServiceAccountDraft {
  name: string;
  description: string;
  /** `member`, `readonly`, or a custom role's id. */
  role: string;
  /** A team's id, or "" for across the server. */
  team: string;
  /** The owner's email or id; only admins change it. */
  owner: string;
}

/** The reply to making or rotating a token: the only time its secret is sent. */
export interface MintedServiceToken {
  token: string;
  tokenInfo: ServiceToken;
  serviceAccount: { id: string; name: string };
  /** On rotate: the old token, and when it stops. */
  replaced?: { id: string; endsAt: number };
}

/** `POST /api/roles`, and `PATCH` with any of it. */
export interface RoleDraft {
  name: string;
  description: string;
  base: RoleBase;
  permissions: string[];
  /** Null: no limit. */
  maxDays?: number | null;
  /** People may ask for it (ADR 0209); needs `maxDays`. */
  requestable?: boolean;
  /** How many different people approve a request for it (ADR 0320). */
  approvals?: 1 | 2;
}

export type RoleRequestStatus = "pending" | "approved" | "denied" | "cancelled" | "lapsed";

/** A request for a role (ADR 0209), for `hours` from when an admin approves it. */
export interface RoleRequest {
  id: string;
  role: { id: string; name: string; maxDays: number | null; permissions: string[]; applies: string[] } | null;
  scope: "org" | "team";
  team: { id: string; name: string | null } | null;
  user: { id: string; name: string; email: string | null } | null;
  hours: number;
  reason: string;
  status: RoleRequestStatus;
  createdAt: number;
  /** When it lapses if nobody decides. */
  expiresAt: number;
  decidedAt: number | null;
  decidedBy: { id: string; name?: string; email?: string | null } | null;
  note: string | null;
  /** When the role it gave ends. */
  grantedUntil: number | null;
  /** While pending: what they hold in its scope now. */
  current?: CustomRoleRef | null;
  /** How many different people approve it (ADR 0320). Servers from before leave it out: 1. */
  approvals?: number;
  /** The first of two approvals: the second can't give more than `hours`. */
  /** `counts` is false once its approver couldn't approve now; the next approval replaces it (ADR 0320). */
  firstApproval?: { by: { id: string; name?: string; email?: string | null }; at: number; hours: number; note: string | null; counts?: boolean } | null;
}

/** Whether you may ask for a role in one scope, and why not. */
export interface RequestOffer {
  ok: boolean;
  why: string | null;
}

/** A role you may request, from `GET /api/me/role-requests`. */
/** An approval's reply. With two approvers (ADR 0320) the first gives nothing yet: `role` is null and the request stays pending. */
export interface RoleApproval {
  request: RoleRequest;
  role: CustomRoleRef | null;
  approvals?: { needed: number; given: number };
}

export interface RequestableRole {
  id: string;
  name: string;
  description: string;
  base: RoleBase;
  permissions: string[];
  teamPermissions: string[];
  maxDays: number;
  maxHours: number;
  /** How many different people approve a request for it (ADR 0320). */
  approvals?: number;
  org: RequestOffer;
  /** Null when you're on no team. */
  team: RequestOffer | null;
}

/** `GET /api/me/role-requests`. */
export interface MyRoleRequests {
  requestable: RequestableRole[];
  team: { id: string; name: string } | null;
  requests: RoleRequest[];
  pendingDays: number;
  maxPending: number;
}

/** `POST /api/me/role-requests`. */
export interface RoleRequestDraft {
  role: string;
  scope: "org" | "team";
  hours: number;
  reason: string;
}

/** `GET /api/role-requests` (admins). */
export interface RoleRequestsView {
  requests: RoleRequest[];
  pending: number;
  pendingDays: number;
}

/** `GET /api/team/role-requests` (the team's owners and admins, ADR 0263). */
export interface TeamRoleRequestsView extends RoleRequestsView {
  team: { id: string; name: string };
}

/** How a role is given by hand (ADR 0197): until when, and why, for the audit log. */
export interface RoleGiving {
  expiresAt?: number | null;
  reason?: string;
}

/** Who must have a second factor to sign in with a code or password (ADR 0094). */
export type MfaPolicy = "off" | "admins" | "all";

/** `GET /api/auth/mfa`: your own second factor, and the policy. */
export interface MfaStatus {
  enabled: boolean;
  enabledAt: number | null;
  /** Set up but not confirmed with a code yet. */
  pending: boolean;
  recoveryCodesLeft: number;
  /** The policy requires one for you. */
  required: boolean;
  policy: MfaPolicy;
  /** Set by AUTH_MFA on the server, so it can't be changed here. */
  policyPinned: boolean;
}

/** A key to add to an authenticator app. */
export interface MfaSetup {
  /** Base32, to type in. */
  secret: string;
  otpauthUrl: string;
  /** The otpauth URL as a QR code, an SVG document. */
  qrSvg: string;
}

/** A code from the app, or a recovery code. */
export type MfaProof = { totp: string } | { recoveryCode: string };

export interface LastLogin {
  at: number;
  /** "password", "code", or "sso". */
  authMethod?: string | null;
  /** The SSO provider id it came through, and that provider's type ("entra", "google", …). */
  idpProvider?: string | null;
  idp?: string | null;
}

/** An SSO sign-in linked to a user (ADR 0014). */
export interface UserIdentity {
  id: string;
  provider: string;
  idp?: string | null;
  email?: string | null;
  subject?: string;
  createdAt: number;
  lastLoginAt?: number | null;
}

/** `POST /api/users/:id/login-codes`. The code is shown once; the server keeps only its hash. */
export interface LoginCode {
  code: string;
  expiresAt: number;
}

/** A request for access from the landing page (ADR 0022), as `/api/signups` lists it. Admins only. */
export interface SignupRequest {
  id: string;
  name: string;
  email: string;
  company: string;
  teamSize: string;
  useCase: string;
  /** The sign-in they'd like: "microsoft", "google", "github", "apple", or "other". */
  signIn: string;
  status: "pending" | "approved" | "rejected";
  createdAt: number;
  decidedAt?: number | null;
  reason?: string | null;
  userId?: string | null;
  /** A user has this email already, so approving would fail. */
  existingUser: boolean;
}

/** `POST /api/signups/:id/approve`: the new user and their code, shown once. */
export interface SignupApproval extends LoginCode {
  signup: SignupRequest;
  user: AdminUser;
  /** Configured SSO providers that fit the request; link one so they can skip codes. */
  sso: { id: string; label: string; type: string }[];
  emailed: boolean;
}

/** `GET /api/sessions?user=` */
export interface SessionView {
  id: string;
  kind: "cookie" | "token";
  method: string;
  /** The second factor it was signed in with: "totp" or "recovery_code". */
  mfa?: string | null;
  idpProvider?: string | null;
  label?: string | null;
  createdAt: number;
  lastSeenAt: number;
  endsAt: number;
}

/** `GET /api/me/sessions`: one of your own sessions. */
export interface MySession extends SessionView {
  ip?: string | null;
  userAgent?: string | null;
  /** The session asking. */
  current: boolean;
}

/** `GET /api/auth/me`, as Settings reads it (ADR 0353). */
export interface AuthMe {
  user?: { id: string; email?: string | null; name?: string | null; role?: Role } | null;
  role?: Role | "bot";
  session?: SessionView | null;
  /** Missing for the owner's break-glass password and on older servers. */
  password?: { set: boolean; setAt?: number | null };
  emailVerified?: boolean;
}

/** `GET /api/auth/options`: what this server's sign-in offers. */
export interface AuthOptions {
  /** Email and password sign-in; off with `PASSWORD_SIGNIN=0`. */
  password: boolean;
  passwordMinLength?: number;
}

/** `PUT /api/me/password`. */
export interface PasswordChange {
  ok: boolean;
  email?: string | null;
  /** Your other sessions it ended. */
  sessionsRevoked: number;
}

/** `GET /api/me/identities`. */
export interface MyIdentities {
  /** `working` is false for an identity at a provider no longer set up; it signs no one in. */
  identities: { id: string; provider: string; label?: string | null; email?: string | null; createdAt: number; lastLoginAt?: number | null; working?: boolean }[];
  /** Providers you could link: on, and not SAML. */
  providers: { id: string; label: string; type: string }[];
  password: boolean;
  /** The owner, whose AUTH_PASSWORD signs in while break-glass is on. */
  breakGlass?: boolean;
}

/** `POST /api/me/identities/link`. */
export interface LinkTicket {
  ticket: string;
  provider: string;
  expiresAt: number;
}

/** `GET /api/users/:id/bots`: what one user can reach, per ADR 0017. */
export interface UserBots {
  active: boolean;
  bots: {
    bot: { id: string; name: string; color: string; shape: string };
    owner: { id: string; name: string | null };
    visibility: Visibility;
    access: BotAccess;
    grant: "viewer" | "operator" | null;
  }[];
}

/** A removal of a leaving teammate's account on this server (ADR 0066). */
export interface TeammateRemoval {
  id: string;
  ownerId: string;
  userId: string;
  account: string;
  reason: string;
  files: "archive" | "delete";
  state: "pending" | "held" | "done" | "cancelled";
  attempts: number;
  lastError: string | null;
  archivedTo: string | null;
  purgeAt: number | null;
  createdAt: number;
  doneAt: number | null;
  owner: { id: string; name?: string | null; email?: string | null };
  teammate: { id: string; name?: string | null; email?: string | null };
}

/** `/api/users/{id}/teammate-accounts`: teammates' own accounts for the user's shared Bots here, and the user's for others' (ADR 0064, 0066). */
export interface TeammateAccounts {
  userId: string;
  /** `ISOLATION_TEAMMATE_FILES`: what becomes of a removed teammate's work. */
  files: "archive" | "delete";
  /** `ISOLATION_TEAMMATE_FILES_DAYS`: with `delete`, how long it's held first. */
  graceDays: number;
  accounts: {
    owner: { id: string; name?: string | null; email?: string | null };
    teammate: { id: string; name?: string | null; email?: string | null };
    account: string;
    /** They still may use the owner's Bots. */
    wanted: boolean;
    removal: TeammateRemoval | null;
  }[];
  removals: TeammateRemoval[];
}

/** One row of `/api/audit` (ADR 0009, 0019). Admins only. Actor fields are null on rows from before ADR 0019. */
export interface AuditEvent {
  id: number;
  /** Unix ms. */
  at: number;
  /** `at` as RFC 3339 UTC. */
  time: string;
  actorKind: "user" | "bot" | "system";
  actorId?: string | null;
  actorName?: string | null;
  /** The IdP subject, `<issuer>|<sub>`, after an SSO sign-in. */
  actorSubject?: string | null;
  action: string;
  targetType?: string | null;
  targetId?: string | null;
  botId?: string | null;
  outcome: "success" | "failure" | "denied";
  ip?: string | null;
  userAgent?: string | null;
  details?: Record<string, unknown> | null;
  actorEmail?: string | null;
  actorRole?: string | null;
  /** "password" (break-glass), "code", "sso", "none", or "bot_token". */
  authMethod?: string | null;
  idp?: string | null;
  idpProvider?: string | null;
  sessionId?: string | null;
  /** The user a Bot or the scheduler acted for. */
  onBehalfOf?: string | null;
}

/** `GET /api/audit`: newest first. Pass `nextBefore` back as `before` for the next page. */
export interface AuditPage {
  events: AuditEvent[];
  nextBefore: number | null;
}

/** A row on the audit log's hash chain and its hash (ADR 0122). */
export interface ChainLink {
  id: number;
  hash: string;
}

/** A signed checkpoint of the chain's head, and its RFC 3161 timestamp (ADR 0149). */
export interface AuditCheckpoint {
  /** The `audit.checkpoint` event that carries it. */
  id: number;
  at: number;
  /** The event it signs, and that event's hash. */
  seq: number;
  hash: string;
  keyId: string;
  publicKey: string;
  signature: string;
  statement: string;
  timestamp: {
    /** "off" (no TSA when it was made), "pending" or "stamped". */
    status: "off" | "pending" | "stamped";
    tsa: string | null;
    time: number | null;
    tries: number;
    error: string | null;
  };
}

/** The last `audit.verified` check. */
export interface AuditVerification {
  id: number;
  at: number;
  by: string | null;
  ok: boolean;
  /** Why it failed: `contents`, `link`, `pin`, `checkpoint`, `timestamp`, ... */
  reason: string | null;
  checked: number;
  broken: number;
  firstBroken: { id: number; reason: string } | null;
  /** Set when only part of the log was checked (`--from`/`--to`); null bounds are open. */
  range?: { from: number | null; to: number | null } | null;
  /** The archive's part, when the check read it (ADR 0163, 0183). */
  archive?: AuditArchiveCheck | null;
}

/** What a check of the S3 archive found: `after` is set when it read only what was new since the last pass. */
export interface AuditArchiveCheck {
  ok: boolean;
  objects: number;
  skipped?: number;
  head: ChainLink | null;
  after?: number | null;
  /** Checkpoint timestamps checked from the archive, and how many chain to AUDIT_TIMESTAMP_CA_FILE; null when it isn't set (ADR 0207). */
  timestamps?: number;
  trustedTimestamps?: number | null;
  problems: number;
  firstProblem: { key: string | null; id: number | null; reason: string; error: string } | null;
  error?: string | null;
}

/** One export sink's progress: a SIEM (`webhook`, `syslog`) or the S3 archive (`s3`). */
export interface AuditExportSink {
  kind: string;
  /** Its name in `AUDIT_EXPORT` (`<name>=<url>`), when it has one (ADR 0191). */
  name?: string | null;
  sink: string;
  delivered: number;
  pending: number;
  deliveredAt: number | null;
  failing: boolean;
  lastError: string | null;
  /** Whether its request bodies or objects are gzipped (ADR 0227). */
  compress?: "gzip" | "off";
  archive?: AuditArchiveState;
}

/** A sink taken out of `AUDIT_EXPORT`, recorded as `audit.export_stopped` (ADR 0264, ADR 0273). */
export interface AuditStoppedSink {
  kind: string;
  name?: string | null;
  sink: string | null;
  /** The last event it took. */
  delivered: number;
  /** Events since, which it hasn't taken. */
  pending: number;
  stoppedEvent: number;
  /** When it was recorded as stopped and why; null once retention has deleted that event. */
  stoppedAt?: number | null;
  reason?: "removed" | "export_off" | null;
}

/** The export's progress (`GET /api/audit/siem`): the sink in the worst state, every sink under `sinks` (ADR 0173), and sinks taken out under `stopped` (ADR 0264). */
export type AuditExportState = ({ enabled: false } | ({ enabled: true; sinks?: AuditExportSink[] } & AuditExportSink)) & { stopped?: AuditStoppedSink[] };

/** The S3 archive's settings and last object, when the export is `s3://` (ADR 0154). */
export interface AuditArchiveState {
  endpoint: string;
  bucket: string;
  prefix: string;
  lock: "bucket" | "compliance" | "governance" | "off";
  retainDays: number | null;
  batchSeconds: number;
  /** Whether botd's daily check reads new objects (`AUDIT_EXPORT_S3_CHECK`, ADR 0183). */
  dailyCheck?: boolean;
  /** `AUDIT_EXPORT_S3_COMPRESS` (ADR 0227). */
  compress?: "gzip" | "off";
  lastObject: {
    key: string;
    version: string | null;
    events: number;
    bytes?: number;
    /** Only for a gzipped object. */
    uncompressedBytes?: number;
    lockMode?: string;
    retainUntil?: number;
  } | null;
}

/** `GET /api/audit/chain`: the chain's state for admins (ADR 0149). */
export interface AuditChainState {
  head: ChainLink | null;
  events: number;
  anchor: ChainLink | null;
  checkpoints: {
    everyMinutes: number;
    count: number;
    key: { id: string; publicKey: string; algorithm: string };
    last: AuditCheckpoint | null;
    /** Events since the last checkpoint. */
    behind: number;
  };
  timestamps: {
    enabled: boolean;
    tsa: string | null;
    trustAnchors: number;
    stamped: number;
    pending: number;
    failing: boolean;
    failingSince: number | null;
    lastError: string | null;
    last: { checkpoint: number; event: number | null; time: number | null; tsa: string | null } | null;
  };
  export: AuditExportState;
  verification: AuditVerification | null;
}

/** `GET /api/audit/verify`: a check of the chain, its checkpoints and timestamps. */
export interface AuditVerifyReport {
  ok: boolean;
  checked: number;
  broken: number;
  firstBroken: { id: number; reason: string } | null;
  head: ChainLink | null;
  error?: string;
  checkpoints?: {
    checked: number;
    timestamped: number;
    trustedTimestamps: number | null;
    broken: number;
    firstBroken: { id: number; reason: string; error: string } | null;
  };
}

/** A live sign-in in the access review: metadata only, never the token. */
export interface AccessReviewSession {
  id: string;
  /** "cookie" (the web app) or "token" (a bearer token: the client, botctl). */
  kind: string;
  method: string;
  idpProvider?: string | null;
  label?: string | null;
  createdAt: number;
  lastSeenAt: number;
  endsAt: number;
  mfa?: string | null;
}

/** One person in `GET /api/access-review` (ADR 0099). */
export interface AccessReviewPerson {
  id: string;
  name: string;
  email: string | null;
  role: Role;
  status: "active" | "disabled";
  breakGlass: boolean;
  tier?: string | null;
  createdAt: number;
  /** The SCIM tenant that manages them, if any. */
  scim: { tenant: string; deleted: boolean } | null;
  team: { id: string; name: string; role: string } | null;
  mfa: { enabled: boolean; enabledAt: number | null };
  lastLogin: { at: number; method: string | null; idpProvider: string | null } | null;
  /** Admins reach every Bot by role, so `all` is set and `bots` is empty. */
  botAccess: {
    all: boolean;
    bots: {
      id: string;
      name: string;
      owner: { id: string; name: string | null };
      own: boolean;
      visibility: string;
      access: string;
      grant: string | null;
      /** A service account's: one it made and keeps for its owner (ADR 0222). */
      kept?: boolean;
    }[];
  };
  sessions: AccessReviewSession[];
  apiTokens: AccessReviewSession[];
  machine: { id: string; provider: string; state: string; enrollment: string; assignedAt: number | null } | null;
}

/** A live service account token in the access review: never its secret, hash or address. */
export interface AccessReviewServiceToken {
  id: string;
  name: string;
  /** `sbsa_…` and its last four characters. */
  preview: string;
  /** Null: everything the account holds. */
  scopes: string[] | null;
  createdAt: number;
  expiresAt: number;
  lastUsedAt: number | null;
  /** Rotated: still works until it expires. */
  replaced: boolean;
}

/** Why a reviewer should look at a service account twice (ADR 0165). */
export type AccessReviewServiceFlag = "disabled" | "owner_inactive" | "owner_off_team" | "unscoped_token" | "unused_token";

/** One live service account in `GET /api/access-review` (ADR 0165). */
export interface AccessReviewServiceAccount {
  id: string;
  name: string;
  description: string;
  role: Role;
  status: "active" | "disabled";
  createdAt: number;
  createdBy: string | null;
  customRole: { id: string; name: string; permissions: string[] } | null;
  team: { id: string; name: string; role: string; customRole?: { id: string; name: string; permissions: string[] } } | null;
  owner: { id: string; name: string; email: string | null; status: string } | null;
  ownerActive: boolean;
  /** Whether its owner is an admin or on its team, so it acts there; null in no team, absent from older servers (ADR 0188). */
  ownerOnTeam?: boolean | null;
  permissions: string[];
  teamPermissions: string[];
  /** What its tokens can use today, capped by its owner. */
  effective: string[];
  botAccess: AccessReviewPerson["botAccess"];
  tokens: AccessReviewServiceToken[];
  flags: (AccessReviewServiceFlag | string)[];
}

export interface AccessReviewSignOff {
  eventId: number;
  at: number;
  time: string;
  reviewer: { id: string | null; name: string | null; email: string | null; role: string | null; method: string | null };
  digest: string;
  summary: AccessReviewSummary | null;
  notes: string | null;
}

export interface AccessReviewSummary {
  people: number;
  active: number;
  disabled: number;
  admins: number;
  activeWithoutMfa: number;
  scimManaged: number;
  browserSessions: number;
  apiAccess: number;
  machines: number;
  /** Servers from before ADR 0165 leave these out. */
  serviceAccounts?: number;
  serviceApiAccess?: number;
  serviceAccountsFlagged?: number;
}

/** `GET /api/access-review` (admins, ADR 0099): everyone, by SCIM tenant then team, and past sign-offs. */
export interface AccessReview {
  generatedAt: number;
  generatedTime: string;
  /** Names exactly this access; a sign-off sends it back. */
  digest: string;
  summary: AccessReviewSummary;
  groups: { tenant: string | null; team: { id: string; name: string } | null; people: AccessReviewPerson[] }[];
  /** Live service accounts, by name. Servers from before ADR 0165 leave it out. */
  serviceAccounts?: AccessReviewServiceAccount[];
  reviews: AccessReviewSignOff[];
}

/** `GET /api/setup` (admins, ADR 0034): the parts the client uses. The wizard itself is in the console. */
export interface SetupStatus {
  progress: { step: string; show: boolean; dismissed: boolean; completedAt: number | null };
  checklist: { id: string; label: string; done: boolean; detail: string }[];
  done: number;
  total: number;
}

/** `/api/state` `me`. Servers from before ADR 0012 send only the name. */
export interface Me {
  name: string;
  id?: string | null;
  email?: string | null;
  role?: Role | "bot";
  permissions?: string[];
  session?: boolean;
  tier?: TierView;
  /** How many live service accounts they own (ADR 0239). */
  ownedServiceAccounts?: number | null;
}

export interface AppState {
  me: Me;
  harnesses: string[];
  defaultHarness: string;
  bots: BotView[];
  policy?: Policy;
  approvals?: Approval[];
}

export interface Routine {
  id: string;
  bot_id: string;
  name: string;
  cron: string;
  instruction: string;
  enabled: boolean;
  last_run_at?: number | null;
  created_at?: number;
}

export type SseEvent =
  | { type: "message"; message: Message; bot?: BotView }
  | { type: "bot"; bot: BotView }
  | { type: "botDeleted"; botId: string }
  | { type: "draft"; botId: string; text: string }
  | { type: "status"; botId: string; working: boolean; status?: string; queued?: RunQueue }
  | { type: "approval"; approval: Approval }
  | { type: "policy"; policy: Policy }
  | { type: "resync" };

/**
 * A session token (servers with sign-in, ADR 0012), the legacy shared password, or, on
 * the web build the server hosts, the browser's own session cookie from its sign-in
 * page (ADR 0027). The cookie is never readable here, so it is never saved.
 */
export interface ServerConfig {
  baseUrl: string;
  token?: string;
  password?: string;
  cookie?: boolean;
}
/** A harness login, as one person's runs on a machine see it (ADR 0041, 0062). */
export type HarnessLoginState = "logged_in" | "logged_out" | "logging_in";

export interface TeammateHarnessLogin {
  state: HarnessLoginState;
  /** When the login was saved (Unix ms), if there is one. */
  since?: number | null;
  /** A server-wide key logs your runs in without a login of your own. */
  serverKey: boolean;
}

/** Your own harness logins on a teammate's machine (ADR 0062). */
export interface TeammateLoginsView {
  /** Null when the owner's Bots run on this server, as your own account there (ADR 0064). */
  machineId: string | null;
  /** Where your login is kept: the owner's computer, or this server. Unset: the computer. */
  on?: "machine" | "server";
  owner: { id: string; name: string | null } | null;
  forUser: string;
  logins: "on";
  /** You have your own user there (on this server, your account for the owner's Bots) yet. */
  hasUser: boolean;
  harnesses: Record<string, TeammateHarnessLogin>;
}

/** What a running login sends, one per line. */
export type LoginEvent =
  | { type: "started"; loginId: string }
  | { type: "output"; text: string }
  | { type: "ping" }
  | { type: "exit"; success: boolean; status: string; loggedIn: boolean }
  | { type: "error"; message: string };

// Team accounts (ADR 0087, 0088): your own team, from `GET /api/team`.

export type TeamRole = "owner" | "admin" | "member";

/** A teammate's machine as the team's owners and admins see it: its lifecycle, never its address, files, logins or screens. */
export interface TeamMachine {
  state: string;
  tier: string;
  region: string;
  enrollment: string;
  agentSeenAt: number | null;
  assigned: boolean;
  backups: boolean;
  lastBackupAt: number | null;
  createdAt: number;
  /** The team gave it, so the team manages it; else it's the teammate's own. */
  team: boolean;
  /** Set once they've left: when the released machine is destroyed. */
  releaseAt: number | null;
}

export interface TeamMember {
  id: string;
  name: string | null;
  email: string | null;
  role: TeamRole;
  joinedAt: number;
  active: boolean;
  /** A custom role given within this team (ADR 0123): only its team permissions apply here. */
  customRole?: CustomRoleRef | null;
  /** Read-only across the server, so no custom role in the team; shown to those who manage members (ADR 0254). */
  readOnly?: boolean;
  /** Only for the team's owners and admins; null when they have none. */
  machine?: TeamMachine | null;
}

export interface TeamInvite {
  id: string;
  teamId: string;
  email: string;
  role: TeamRole;
  createdAt: number;
  createdBy: string | null;
  expiresAt: number;
}

export interface Team {
  id: string;
  name: string;
  /** Joining gives a machine. */
  machines: boolean;
  createdAt: number;
  members: TeamMember[];
  /** Your role in it. */
  role?: TeamRole;
  /** Owners and admins only. */
  invites?: TeamInvite[];
  /** Owners and admins only: how long a leaver's team machine is kept suspended. */
  machineDays?: number;
  /** The team's plan (ADR 0093), while this server sells them. */
  billing?: TeamBilling;
  /** Where members' machines and backups live (ADR 0117), unless one has their own; null is the server's default. */
  region?: string | null;
  /** Owners and admins only: the custom roles they may give in the team (ADR 0254). */
  roleChoices?: TeamRoleChoice[];
  /** Owners and admins only: how many requests for roles within the team wait for a decision (ADR 0263). */
  roleRequests?: number;
}

/** A custom role a team's owners and admins may give in it, and what it adds there (ADR 0254). */
export interface TeamRoleChoice {
  id: string;
  name: string;
  description: string;
  /** Its team permissions: all it does in a team. */
  applies: string[];
  /** Time-bound: given only with an end at most this many days away (ADR 0197). */
  maxDays: number | null;
}

/** A team's plan, paid for by the team for everyone on it (ADR 0093). Never a Stripe id. */
export interface TeamBilling {
  /** The team's plan; null while it has none. `admin`: a server admin gave it and nobody pays for it (ADR 0347). */
  plan: { name: string; label: string; source?: "stripe" | "admin" } | null;
  /** Owners and admins only, from here down. */
  subscription?: { status: string; tier: string | null; periodEnd: number | null; cancelAt: number | null } | null;
  /** Seats Stripe bills, against the people on the team; null while nothing pays. */
  seats?: { members: number; billed: number | null; syncing: boolean; error: string | null } | null;
  /** The team has a Stripe customer, so "Manage billing" works. */
  portal?: boolean;
  /** Plans sold to teams; `intervals` as on `BillingPlan`. */
  plans?: (TierView & { intervals?: CheckoutInterval[] })[];
  /** You manage the team and may change its plan. */
  canChange?: boolean;
}

/** An invite waiting for you, from `GET /api/me/team-invites`. */
export interface MyTeamInvite {
  id: string;
  team: { id: string; name: string | null };
  role: TeamRole;
  expiresAt: number;
}

export interface WorkPolicy {
  files: "archive" | "delete";
  graceDays: number;
}

/** What taking a teammate off the team would do, from `GET /api/team/members/{user}/offboarding`. */
export interface OffboardingPreview {
  user: { id: string; name: string | null };
  role: TeamRole;
  allowed: boolean;
  blocked: "self" | "owner" | null;
  /** Grants between them and teammates that end. */
  grants: number;
  machine: { fate: "suspend" | "destroy" | "kept" | "none"; days?: number };
  /** What becomes of their work: on teammates' machines, and on their accounts on this server. Each null when that cleanup is off. */
  work: { machines: WorkPolicy | null; accounts: WorkPolicy | null };
}

/** The residency pin on your data, and where your data is against it (`GET /api/me/residency`, ADR 0168). */
/** The team a pin was kept from when you left it; `name` is null once the team is gone. */
export interface KeptFrom {
  team: { id: string; name: string | null };
  /** It ends by itself once the server holds none of your computer's data (ADR 0205). Missing from servers before it. */
  endsWhenDataGone?: boolean;
}

export interface MyResidency {
  /** Your team's pin, else your own; null when nothing pins your data. */
  pin: {
    on: "user" | "team";
    region: string;
    /** Unix ms. */
    pinnedAt: number;
    /** The agreement it is under: your own pin's, or your team's for its owners and admins. */
    reference?: string;
    team?: { id: string; name: string | null };
    /** Your own pin, kept from a team you left (ADR 0171): shown instead of its reference. */
    keptFrom?: KeptFrom;
  } | null;
  /** Your own pin, when your team's holds your data too. */
  ownPin: { region: string; pinnedAt: number; reference?: string; keptFrom?: KeptFrom } | null;
  status?: "kept" | "data_outside";
  /** `inRegion` checks the host it is on too: `hostRegion` is null for a host with no region, `host` null off Incus. */
  machine?: { id: string; state: string; region: string; inRegion: boolean; host?: string | null; hostRegion?: string | null } | null;
  backups?: { kept: number; inRegion: number; outside: number };
  modelRoutes?: { inRegion: boolean; gap: string | null };
  /** Where your own Bots run (the server itself, your computer, or nowhere yet) and whether that is in the pin's region; runs outside it are refused (ADR 0267). Missing from servers before it. */
  runs?: { on: "server" | "machine" | "nowhere"; inRegion: boolean | null };
  /** Where the server's own copy of your account, sign-ins, chats, routines, approvals, Bots' memory and facts is, as its operator states it (ADR 0184). Missing from servers before it. */
  serverData?: {
    region: string | null;
    inRegion: boolean;
    /** Whether the server's backups are kept in the pin's region too (they can be elsewhere while `region` matches). */
    backupsInRegion?: boolean;
    /** The server holds every pin to its own region (RESIDENCY_SERVER_DATA=require), so being outside it is a fault. */
    required?: boolean;
  };
  /** Whether the pin's region keeps chats, routines, approvals, Bots' memory, owners' facts, sign-ins, own secrets, second factors, model usage records and the details of your audit events in a database of its own (ADR 0215, ADR 0228, ADR 0276, ADR 0277, ADR 0283, ADR 0293, ADR 0299, ADR 0304, ADR 0316), whether all of your Bots' are in the region, whether some are still to move there, and how many backups of another region's store still hold them from before they moved. Missing from servers before it. `signIns`: the store keeps your sign-ins too; missing from servers before ADR 0283, which keep them in their own database. `secrets`: and your own secrets; missing from servers before ADR 0293. `secondFactors`: and your second factor; missing from servers before ADR 0299. `usageRecords`: and the model usage records of your Bots' runs; missing from servers before ADR 0304. `auditEvents`: and the details (IP address, browser, names, what changed) of the audit log's events about what you did, while botd's log keeps their sealed rows; missing from servers before ADR 0316. `auditAbout`: and of the events others make about you, unless the person acting is held to another region's database; missing from servers before ADR 0321. */
  chats?: { store: boolean; inRegion: boolean; moving?: boolean; earlierBackups?: number; signIns?: boolean; secrets?: boolean; secondFactors?: boolean; usageRecords?: boolean; auditEvents?: boolean; auditAbout?: boolean };
  /** The pins whose residency report you can get. */
  reports: ("user" | "team")[];
}

/** One of your API keys (ADR 0353), as listed: never the key itself. */
export interface ApiKey {
  id: string;
  label: string;
  last4: string;
  readOnly: boolean;
  createdAt: number;
  /** Null: never expires. */
  expiresAt: number | null;
  lastUsedAt: number | null;
  lastUsedIp: string | null;
  /** Set once rotated: it keeps working until then. */
  endsAt: number | null;
}

/** Your live keys, and the lifetimes this server lets you give a new one. */
export interface ApiKeyList {
  keys: ApiKey[];
  max: number;
  /** Days, within API_KEY_MAX_DAYS. */
  expiryChoices?: number[];
  /** Whether you may make a key that never expires. */
  neverExpires?: boolean;
  defaultExpiryDays?: number;
}

/** A key just made or rotated, with the key itself, shown once. */
export interface NewApiKey extends ApiKey {
  key: string;
  replaced?: { id: string; endsAt: number };
}
