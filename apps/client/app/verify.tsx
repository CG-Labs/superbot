import { AccountLink } from "../components/AccountLink";

/** An email verification link: `/app/verify#token=…`, or `superbot://verify?token=…` (ADR 0353). */
export default function VerifyEmail() {
  return <AccountLink step="verify" />;
}
