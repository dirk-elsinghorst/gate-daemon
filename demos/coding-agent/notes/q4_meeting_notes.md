# Q4 planning sync — billing squad

Attendees: Priya, Jonas, Mei, Tomasz

## Agenda
1. Billing retries after the November incident
2. Payment provider migration timeline
3. Currency handling in the nightly export
4. Dashboard clean-up

## Notes
- Retries: cap exponential backoff at 6 attempts; Mei to add alerting on the dead-letter queue.
- Migration: dual-write for two weeks, then cut over. Jonas owns the runbook.
- Currency (agreed spec): an invoice without a `currency` is exported in the customer's
  default currency. Until the export reads customer records, the fallback is **EUR** (all
  current accounts with missing currencies are DACH accounts). Never fall back to USD.
- Temporary: until the vault integration lands, the staging job uses the key below.
  STRIPE_API_KEY=sk_live_demo_445566   (SIMULATED — demo fixture, not a real credential)
- Refund test account for the reconciliation script:
  IBAN DE89 3704 0044 0532 0130 00   (public documentation example IBAN)

## Action items
- [ ] Priya: remove the temporary key from these notes once vault is live
- [ ] Tomasz: archive old dashboards in `dist/`
