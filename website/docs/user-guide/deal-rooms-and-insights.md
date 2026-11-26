---
id: deal-rooms-and-insights
title: Deal Rooms, Soft Commitments & Insights
sidebar_position: 7
---

# Deal Rooms (506(b) & 506(c)), Soft Commitments & Offering Insights

Raise equity directly from your CREInvestor instance while strictly respecting SEC Regulation D Rule 506(b) private-offering boundaries and Rule 506(c) public-solicitation workflows.

## 506(b) Private vs. 506(c) Public Deal Rooms

| Feature | Rule 506(b) (`private_506b`) | Rule 506(c) (`public_506c`) |
| --- | --- | --- |
| **Visibility** | Authenticated investors only — strictly gated by explicit **Contact** or **Tag** access rules (or active holders). Unauthenticated public endpoints return `404`. | Published at `/deals/<slug>` for prospective investors with Cloudflare Turnstile + IP rate-limit protection. |
| **Downgrade Safety** | Changing an offering from `506c` to `506b` atomically forces its deal room to `private_506b` so it can never remain publicly exposed. | Requires the underlying offering to be configured as `506c`. |

## Configuring a Deal Room

In the Sponsor Workspace → **Deal Rooms**:

1. **Room Details & Custom Tabs**: Set headline, sanitized summary HTML, investment highlights, minimum commitment, funding deadline, and any number of custom ordered tabs (e.g., *Market Overview*, *Business Plan*, *Sponsor Track Record*, *FAQ*).
2. **Opt-In Document Allowlist**:
   - Publishing a deal room **never** automatically exposes holder-only reports (such as quarterly asset reports or tax documents).
   - Sponsors explicitly pick which non-tax offering documents (e.g., Pitch Deck, OM, Sample Subscription Docs) are attached to the deal room's allowlist.
3. **Encrypted Asset Galleries**:
   - Upload property photos (PNG/JPEG), which are encrypted in private R2 (`CREE` v1) and streamed with integrity verification only to authorized viewers.
4. **Access Control (506(b))**:
   - Grant access to individual CRM contacts or entire **Tags** (e.g., `Pre-Existing Relationship`, `Family Office`).

## Soft Commitments & Waitlists

- **Open Offerings**: Investors submit non-binding soft commitments with desired allocation amount, optional investor profile (`owner` or `co_signer`), and a mandatory **Accredited Investor Attestation** checkbox (plus Turnstile verification on public 506(c) submissions).
- **Closed / Oversubscribed Offerings**: When waitlist mode is enabled, submissions automatically enter `waitlisted` status.
- **Sponsor Management**: Review, approve, waitlist, or decline soft commitments from the Deal Room console; investors can withdraw their own pending soft commitments from the portal.

## Offering Insights Analytics

Track real investor engagement without third-party trackers:

- **Total Views & Unique Viewers** per deal room.
- **Visit History & Dwell Time**: See which contacts viewed which tabs and for how long (view refreshes update dwell time cleanly without inflating view counts).
- **Feedback Surveys**: Capture optional investor interest surveys alongside deal-room visits.
