# Threat model: account takeover to payout fraud

> Write every answer in your own words. Short sentences are fine.
> Delete the hints in *italics* once you have written your answer.

## 1. What are we protecting?

*Which assets matter? Hint: the merchant's balance, the payout bank account,
merchant login accounts, API keys. Why is each one valuable to an attacker?*

## 2. Who is the attacker?

*What do they want, and what do they already have at the start? (For example a
password from a phishing page or a leaked password list.)*

## 3. The attack chain

For each step, write: what the attacker does, which event PayFlow logs, and a
normal activity that looks the same.

| # | Attacker does | Event logged | Normal look-alike |
| --- | --- | --- | --- |
| 1 | Gets the password | (none, happens outside PayFlow) | - |
| 2 | Logs in from a new device and country | `LOGIN` | *your answer* |
| 3 | Changes MFA | `MFA_CHANGED` | *your answer* |
| 4 | Creates an API key | `API_KEY_CREATED` | *your answer* |
| 5 | Changes the payout IBAN | `PAYOUT_ACCOUNT_CHANGED` (week 3) | *your answer* |
| 6 | Requests a payout | `PAYOUT_REQUESTED` (week 3) | *your answer* |

## 4. Why one signal is not enough

*Explain why FinGuard must look at the steps together, in order and within a
time window, instead of alerting on each step alone.*

## 5. Where FinGuard must stop the attack

*At which step must the payout be held at the latest, and why?*

## 6. What FinGuard will not catch (yet)

*Be honest. Examples to think about: an attacker using the merchant's own device,
a very slow attack spread over weeks.*
