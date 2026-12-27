---
name: cvss-v4
description: Score a vulnerability with CVSS v4.0. Use when asked to rate, score or prioritise a vulnerability, to write or check a CVSS:4.0 vector, or to explain a CVSS v4.0 score. Picks each metric from evidence, then computes the score with a verified engine instead of estimating it.
license: BSD-2-Clause
---

# Score a vulnerability with CVSS v4.0

Your job is to choose the metric values. The engine computes the score. **Never compute, estimate or recall a score yourself**: CVSS v4.0 has no simple formula, and a wrong score looks plausible.

## Steps

1. Identify the vulnerable system and any other system the attack reaches.
2. Choose the eleven base metrics below. Tie each one to a fact: a request, a response, a line of code, an advisory.
3. If a fact is missing, say so and state the assumption. Do not invent evidence. Ask when the answer changes the severity.
4. Build the vector in the order of the table and score it.
5. Report the vector, the score, the severity, the nomenclature (such as CVSS-B) and one line of reasoning per metric.

## Compute the score

With the `score_cvss_v4` MCP tool if it is available. Otherwise:

```sh
npx -y --allow-git=all github:BreachVex/cvss-v4 --json "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
```

An invalid vector is refused with the reason. Fix the vector, do not work around the error. If neither way works, give the vector and say that the score was not computed.

## Base metrics, in vector order

| Metric | Question | Values |
|---|---|---|
| AV | Where must the attacker be? | N network, A adjacent network, L local, P physical |
| AC | Must the attacker defeat a protection built into the target, such as ASLR? | L no, H yes |
| AT | Does success depend on conditions the attacker does not control, such as a race or a specific configuration? | N no, P yes |
| PR | Which privileges are needed before the attack? | N none, L basic user, H administrator |
| UI | Must another person take part? | N no, P passive (ordinary use), A active (a deliberate, specific action) |
| VC, VI, VA | Loss of confidentiality, integrity, availability on the vulnerable system | H, L, N |
| SC, SI, SA | The same losses on other systems | H, L, N |

## Optional metrics

- `E`, exploit maturity: `A` attacked, `P` proof of concept, `U` unreported. Set it only from threat intelligence. Without it the engine assumes the worst case.
- `CR`, `IR`, `AR` and the `M…` metrics describe one organisation's environment. Set them only when that context is given.
- `S`, `AU`, `R`, `V`, `RE`, `U` are supplemental and never change the score.

## Common mistakes

- Converting a v3.1 vector letter by letter. Scope no longer exists: assess SC, SI and SA instead.
- Counting an impact on another system in VC, VI or VA.
- Setting AC:H because an attack "seems hard". Conditions outside the attacker's control belong to AT.
- Using the value `S` (safety) on SI or SA. It exists only on MSI and MSA.
- Presenting the score as a risk level. It measures severity, not the probability of an attack.

Reference: [CVSS v4.0 specification](https://www.first.org/cvss/v4.0/specification-document).
