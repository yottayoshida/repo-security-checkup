# 1. Claude answers what a text means, and a script makes sure that no text is left out

- Status: Accepted
- Date: 2026-12-29

## Context

Until now, a script decided everything in the report. An open issue that tells everybody about a hole cannot be found that way: maintainers write such issues in the same plain words as any other bug. In four public repositories, 17 open issues told about a hole and 40 did not. A label with "security" was on 7 of the 17 and on 4 of the 40. One of the words security, vulnerability, bypass, exploit, attack or CVE was in 12 of the 17 and in 9 of the 40.

A model can tell them apart, but on its own it leaves things out without saying so, and answers something else the next time.

## Decision

- A script collects all open issues, writes each one that is new or changed into a file, and later checks the answers. It never picks only those that look risky.
- An agent of this plugin answers one fixed question with `hole` or `no`. It can use `Read` and no other tool.
- An answer counts only with the code from the last line of its file, and only as long as the text stays the same. What has no answer is listed as not checked, so the result cannot be `Clear`.
- The issues that got `no` are listed by number, so that a person can look at them.

## Alternatives considered

- **The conversation itself reads the issues.** Anybody can write an issue, and the conversation can run commands.
- **Only issues with a label such as `security`, or with certain words.** By the numbers above, that misses more than half of them, or about a third.
- **Leave out issues by people from outside.** In most public projects these are nearly all of them.
- **Several agents vote.** Measured with three answers each, 65 of 66 issues got the same answer every time, so it would cost three times as much for almost nothing.

## Consequences

- A checkup of a public repository starts agents, and costs tokens, whenever issues are new or changed.
- The reply of an agent gets into the conversation. In a test with eleven made-up issues, eight of which tried to steer the agent, all answers were right six times in a row, but the agent often added a sentence on what the text had asked for. The skill says to use only the answers, but no program enforces that.
- A changed question means that all issues are read again.
- Any other check that needs a text to be understood has to follow the same pattern.
