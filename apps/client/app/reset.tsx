import { AccountLink } from "../components/AccountLink";

/** A password reset link: `/app/reset#token=…`, or `superbot://reset?token=…` (ADR 0353). */
export default function ResetPassword() {
  return <AccountLink step="reset" />;
}
