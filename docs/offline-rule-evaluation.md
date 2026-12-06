# Offline signed detection rule evaluation

AWECYBERSEARCH can evaluate an owner-signed declarative rule pack against a bounded JSON batch of normalized events. Evaluation is local and offline. The evaluator does not execute commands, scripts, regular expressions, or rule-supplied code.

## 1. Prepare a signing key

Generate at least 32 random bytes using a trusted local secret generator. Store the key in an OS-protected secret store where possible. For a one-session test, expose its hexadecimal representation through the environment variable `AWECYBER_RULE_SIGNING_KEY_HEX`. Never commit the key, put it in a rule pack, or share one key across unrelated fleets.

Example PowerShell session setup (replace the placeholder with a locally generated 64+ character hexadecimal secret):

```powershell
$env:AWECYBER_RULE_SIGNING_KEY_HEX = "<64-or-more-hex-characters>"
```

## 2. Signed rule pack

The evaluator accepts the signed envelope produced by `create_signed_rule_pack` in `awecybersearch.rules`. The pack has an expiry, version, and up to 500 validated rules. Rule conditions use the fixed allowlisted operators; they cannot run shell commands or arbitrary code.

## 3. Normalized event batch

The input is a JSON array. Each event contains exactly `source` and `record`. Supported source names include `host`, `process`, `service`, `auth_event`, and `network`, plus the integration categories `web`, `cloud`, `database`, `identity`, and `office`.

```json
[
  {
    "source": "process",
    "record": {
      "name": "example-process",
      "publisher_verified": false
    }
  },
  {
    "source": "auth_event",
    "record": {
      "failed_count": 12,
      "window_minutes": 10
    }
  }
]
```

Do not include passwords, access tokens, private keys, raw authentication messages, or unnecessary personal data in event records. Prefer normalized, minimized fields.

## 4. Run locally

```powershell
awecyber rules-evaluate --pack signed-rules.json --events events.json --output findings.json
```

The command verifies the HMAC signature before evaluation. The key is read from the named environment variable and is not written to the report. Reports contain matched finding metadata only; raw event records are not copied.

## Limits and current status

- Maximum event input file: 5 MiB.
- Maximum events per batch: 10,000.
- Maximum signed rule pack file: 600 KiB.
- Rule conditions are bounded and declarative.
- This is an offline evaluation interface, not yet an automatic Windows Event Log, Linux journal, EDR, or cloud-event ingestion pipeline. Those sources must be connected and normalized separately before their events are automatically evaluated.
- A match is an investigative signal, not proof of malicious activity. Review evidence before taking action.
