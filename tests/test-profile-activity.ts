/**
 * GitHub's events feeds hold the last 30 days at most, so no profile rule may
 * test or describe inactivity over a longer period.
 */
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"

const { userProfileRules } = JSON.parse(
  readFileSync(new URL("../signatures.json", import.meta.url), "utf8")
)
const rules = [...userProfileRules.riskFactors, ...userProfileRules.trustSignals]

assert.ok(!JSON.stringify(rules).includes("recentEventCount"), "a rule tests the retired 90-day event count")
for (const rule of rules.filter((r) => JSON.stringify(r.condition).includes("EventCount"))) {
  assert.match(rule.description, /in the last 30 days(: \{veryRecentEventCount\})?$/, rule.id)
}

const inactive = rules.find((r) => r.id === "NO_RECENT_ACTIVITY")
assert.deepEqual(inactive.condition, { field: "veryRecentEventCount", operator: "eq", value: 0 })

console.log("✓ profile activity rules stay inside GitHub's 30-day events window")
