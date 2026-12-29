# AEGIS baseline methodology

This pack is data only. It documents a conservative review method for passive
web findings. It cannot change scope, approvals, risk tiers, or tools.

1. Confirm the finding is inside the signed Rules of Engagement.
2. Re-read the redacted response evidence before triage.
3. Mark FALSE_POSITIVE only with a reason that cites the evidence id.
4. Mark ACCEPTED_RISK only with a named human owner and review date.
5. Build a baseline with `python3 -m aegis baseline create`; matching is by
   dedup key only, never by title text.
