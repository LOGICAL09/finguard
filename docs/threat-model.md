# Threat model: account takeover to payout fraud

Scope: the merchant login and payout flow of PayFlow Europe (fictional).
Status: V1 draft, December 2026.

## 1. What are we protecting?

| Asset | Why an attacker wants it |
| --- | --- |
| Merchant balance (money waiting to be paid out) | This is the real target. It is the money the attacker wants to steal. |
| Payout bank account (IBAN) | Whoever controls the IBAN decides where the money goes. Changing it is the key to stealing the balance. |
| Merchant login account | The first door. Without it, the attacker cannot change settings or request payouts. |
| API keys | A hidden second door. A key keeps working even after the merchant changes the password, and it works without MFA. |

## 2. Who is the attacker?

- **Goal:** money. The attacker is a fraudster who wants to move a merchant's balance into an account they control (a mule account).
- **Starting point:** the attacker already has the merchant's password, taken from a phishing page or from a password list leaked by another website (many people reuse passwords).
- **What they do not have:** the merchant's phone or the merchant's usual device. That is why they try to change MFA and create an API key: to keep access after the merchant notices.

## 3. The attack chain

| # | Attacker does | Event logged | Normal look-alike |
| --- | --- | --- | --- |
| 1 | Gets the password | (none, happens outside PayFlow) | - |
| 2 | Logs in from a new device and country | `LOGIN` | The merchant bought a new phone, or is on a business trip abroad. |
| 3 | Changes MFA | `MFA_CHANGED` | The merchant lost or replaced their phone and set up MFA again. |
| 4 | Creates an API key | `API_KEY_CREATED` | The merchant's developer is building a new integration or rotating old keys. |
| 5 | Changes the payout IBAN | `PAYOUT_ACCOUNT_CHANGED` (week 3) | The merchant switched banks or opened a new business account. |
| 6 | Requests a payout | `PAYOUT_REQUESTED` (week 3) | The merchant needs cash early, for example before a festival or sale season. |

## 4. Why one signal is not enough

Every step above also happens for honest merchants. If FinGuard alerted on each step alone, it would raise many false alarms every day, and analysts would start ignoring alerts.
The attack becomes clear only when the steps are looked at together: the same account, in this order, within a few hours, starting from a new device or country. One odd event is noise; the chain is the signal. This is why FinGuard correlates alerts into one incident instead of judging each event alone.

## 5. Where FinGuard must stop the attack

The best point is step 5: an IBAN change soon after a risky login should raise the risk sharply, before any money moves.
The last possible point is step 6: the payout must be held before it is sent. After the money reaches the attacker's bank, getting it back is slow and often impossible. So FinGuard holds the payout, and a human analyst decides whether to release it.

## 6. What FinGuard will not catch (yet)

- **Attacker uses the merchant's own device** (stolen or remote-controlled). The login will not look new.
- **Very slow attack**, with steps spread over days or weeks, outside the correlation time window.
- **Attacker hides their location** with a VPN or proxy in the merchant's own country.
- **Insider attack**, where someone who already has legitimate access changes the IBAN.
- **Social engineering of support staff**, for example convincing PayFlow support to change the IBAN on the merchant's behalf.

These limits are written down on purpose. Later versions reduce some of them (for example longer baselines, device fingerprinting and four-eyes approval for IBAN changes), but none of them can be removed completely.
