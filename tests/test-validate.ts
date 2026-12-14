import assert from "node:assert/strict"
import { findTextProblems } from "../scripts/validate.js"

const base = {
  version: "2026.12.13.001",
  yaraRules: [
    {
      id: "DEMO_RULE",
      name: "Demo rule",
      description: "Clean description with accented café and CJK 日本語 text.",
      pattern: "[ \\t]{2,}\\n",
    },
  ],
}

assert.deepEqual(findTextProblems(base), [])

// Trailing whitespace (newline, space, NBSP)
assert.equal(
  findTextProblems({
    yaraRules: [{ description: "ends with newline\n" }],
  }).length,
  1
)
assert.equal(
  findTextProblems({
    yaraRules: [{ description: "ends with nbsp\u00a0" }],
  }).length,
  1
)

// C0, DEL, and C1 control characters (including U+0085 NEL and U+009B CSI)
for (const sample of ["inner\ttab", "inner\u0007bell", "inner\u007fdel", "first\u0085second", "first\u009bsecond"]) {
  const problems = findTextProblems({
    yaraRules: [{ description: sample }],
  })
  assert.equal(problems.length, 1, `expected failure for ${JSON.stringify(sample)}`)
}

// Rule patterns are regex source and skipped
assert.deepEqual(
  findTextProblems({
    yaraRules: [{ description: "Clean", pattern: "foo\tbar " }],
  }),
  []
)

console.log("test-validate: all text validation checks passed")
