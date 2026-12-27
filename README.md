# @breachvex/cvss-v4

CVSS v4.0 scoring for TypeScript and JavaScript, the command line and AI agents. No dependencies.

It returns the same score as the [official engine](https://github.com/RedHatProductSecurity/cvss-v4-calculator) on all 450,201 distinct scored vectors [published by the FIRST CVSS group](https://github.com/FIRSTdotorg/cvss-resources/tree/main/vectorFiles). It also rejects the 23,648 invalid vectors in those files. Run `npm run verify` to check this yourself.

This is the scoring code behind the free [CVSS v4.0 calculator](https://breachvex.com/tools/cvss-calculator) by BreachVex ([version française](https://breachvex.com/fr/tools/cvss-calculator)).

## Install

```sh
npm install --allow-git=all github:BreachVex/cvss-v4
```

The package is not on the npm registry yet, so npm 12 needs `--allow-git=all` to install it from GitHub. Until this page says otherwise, a package with this name there is not ours.

## Use

```ts
import { macroVector, nomenclature, score, severity } from "@breachvex/cvss-v4";

const vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";

score(vector);           // 9.3
severity(score(vector)); // "Critical"
macroVector(vector);     // "000200"
nomenclature(vector);    // "CVSS-B"
```

Base, threat, environmental and supplemental metrics are supported. Supplemental metrics are parsed and never change the score, as the specification requires.

## Command line

```sh
npx -y --allow-git=all github:BreachVex/cvss-v4 "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
# 9.3 Critical CVSS-B CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N
```

Add `--json` for structured output. The exit code is 1 when a vector is invalid.

## AI agents

A language model can choose CVSS metrics, but it should not guess the score. Give it this engine instead. Everything runs locally: no account, no key, and the server makes no network request.

**MCP server.** One read-only tool, `score_cvss_v4`, over standard input and output. In Claude Code:

```sh
claude mcp add cvss-v4 -- npx -y --allow-git=all github:BreachVex/cvss-v4 mcp
```

In any other MCP client:

```json
{
  "mcpServers": {
    "cvss-v4": { "command": "npx", "args": ["-y", "--allow-git=all", "github:BreachVex/cvss-v4", "mcp"] }
  }
}
```

The server speaks MCP 2026-07-28 and the earlier versions back to 2024-11-05.

**Agent skill.** [`skills/cvss-v4`](skills/cvss-v4/SKILL.md) teaches an agent to choose each metric from evidence, then call the engine. Copy that folder into your agent's skills folder, such as `~/.claude/skills/`.

## API

| Function | Returns |
|---|---|
| `score(input)` | Score from 0 to 10 |
| `severity(score)` | `"None"`, `"Low"`, `"Medium"`, `"High"` or `"Critical"` |
| `macroVector(input)` | The six equivalence-class digits |
| `nomenclature(input)` | `"CVSS-B"`, `"CVSS-BT"`, `"CVSS-BE"` or `"CVSS-BTE"` |
| `parse(vector)` | A typed object of metrics |
| `stringify(metrics)` | A vector string, without "Not Defined" values |

`input` is a vector string or the object returned by `parse`.

Parsing is strict. A wrong prefix, an illegal value, a repeated or unknown metric, a wrong order or a missing base metric throws `CvssVectorError`.

## Verification

`npm run verify` downloads the official engine and the FIRST vector files, both pinned to a commit and a SHA-256. It compares score, severity, macrovector and nomenclature on every scored vector.

The published score files predate a rounding fix in the official engine, so 1,571 of their lines are 0.1 lower than the engine. [FIRSTdotorg/cvss-resources#2](https://github.com/FIRSTdotorg/cvss-resources/pull/2) regenerates them. This library follows the engine.

## Development

Node 22.18 or later runs the tests directly from TypeScript, without a build.

```sh
npm test
npm run verify
npm install && npm run typecheck
```

## License

BSD-2-Clause. The scoring logic and tables are ported from the official implementation, copyright FIRST.ORG, Inc., Red Hat, and contributors. See [LICENSE](LICENSE).

CVSS is owned by FIRST. This project is not affiliated with or endorsed by FIRST or Red Hat.
