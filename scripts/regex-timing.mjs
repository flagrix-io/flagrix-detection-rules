#!/usr/bin/env node
/**
 * Times every rule pattern against crafted inputs, to catch patterns that
 * get much slower than their input grows.
 *
 *   node scripts/regex-timing.mjs [--rules signatures.json] [--only <regex>] [--json out.json]
 *                                 [--max-chars 100000]
 *
 * scanner-core runs each rule over a whole file of up to 1 MB, with the `gi`
 * flags (`g` for a few case-sensitive ids), and again over each line of a
 * file that matched, to show evidence. A pattern that backtracks on a crafted
 * line can stall a scan for minutes, in a CLI or in a browser tab.
 *
 * Adapted from flagrix-scanner-core's scripts/regex-timing.mjs, which also
 * times the scanner's own regexes. Inputs are built from each pattern's own
 * structure: a prefix the pattern can match, then one piece of it (a literal
 * run, a character a class allows, one branch of an alternation) repeated,
 * with no ending, so the match fails at the end. Prefixes come from one
 * string the pattern could match per branch of each alternation, so a slow
 * second branch is tried too, with each repeat taken once and left out. A
 * few real matches of the pattern are tried first, each repeated along one
 * line, and so is each start of them that ends at a word edge (`node -e
 * fetch(` from a full match): a check that looks back to the line start from
 * every match is quadratic on the first kind, and a window scanned again from
 * every opener is slow on the second. Each of these is also tried with a
 * backslash in front (`\node -e fetch(`), since a window that reads `\n` as
 * one escape pair can skip past a check meant to stop it at the next opener.
 *
 * Each pattern runs in its own child process, killed after 60 s of wall-clock
 * time. Times are the child's CPU time, so a busy machine doesn't read as
 * growth. Every shape runs at 8k characters. The slowest shapes, and every
 * repeated real match, run again at 32k, which shows how fast each one grows.
 * The slowest at 32k and the fastest-growing run at 100k and 1M, unless the
 * growth seen so far says a run would pass the guard.
 *
 * A rule fails when one of its shapes:
 * - takes over 50 ms at 1M characters and over 25x its own time at 100k
 *   (linear is 10x, quadratic 100x),
 * - has a run skipped or killed because it would take too long, or
 * - takes over MAX_1M_MS at 1M characters.
 * Growth is judged per shape, and only from 100k to 1M: a few milliseconds
 * at 8k or 32k are noise on a CI machine. Exits 1 when any rule fails.
 * `--only` times just the rules whose id matches. `--max-chars` stops at a
 * smaller size, for patterns known to be slow; growth is then not judged, so
 * only a skipped or killed run fails a rule. Runs as part of `npm test`:
 * about 26 s on an 8-core laptop, about 60 s with 8 other busy processes.
 */
import { fork } from "node:child_process"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { fileURLToPath, pathToFileURL } from "node:url"

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const GUARD_MS = 60_000
const PROBE = 8_000
const SCREEN = 32_000
const SIZES = [100_000, 1_000_000]
const MAX_SHAPES = 4000
const MAX_BRANCH_SKELETONS = 90
/** Shapes rerun at 32k: the slowest at 8k, plus every repeated real match. */
const SCREEN_SHAPES = 300
/** Shapes run at 100k and 1M: the slowest at 32k, and the fastest-growing. */
const SCALE_SLOWEST = 8
const SCALE_GROWING = 8
/**
 * The slowest a rule may be on one crafted 1M-character input, a backstop for
 * linear rules with a large constant (MCP_CONFIG_DOWNLOAD_EXEC took 7 s). The
 * slowest rule takes under 1 s on a laptop; this leaves room for slower CI
 * machines.
 */
const MAX_1M_MS = 3_000

/** Rule ids scanner-core compiles without the `i` flag (rule-matcher.ts). */
const CASE_SENSITIVE_RULE_IDS = new Set([
  "HARDCODED_AWS_KEY",
  "HARDCODED_GITHUB_TOKEN",
  "HARDCODED_STRIPE_KEY",
  "NETWORK_TELEGRAM_TOKEN",
])

// ─── Child: time one pattern ─────────────────────────────────────────────────

if (process.argv[2] === "--child") {
  process.on("message", ({ source, flags, maxChars }) => {
    const send = (msg) => process.send(msg)
    let shapes
    try {
      shapes = buildShapes(source, flags)
      shapes.forEach((shape, key) => (shape.key = key))
    } catch (error) {
      send({ kind: "error", message: String(error) })
      process.exit(0)
    }
    // Times are this process's CPU time, not wall-clock time. A 1M run lasts
    // longer than a scheduler slice, so on a busy machine wall-clock time
    // also counts the time spent waiting for a CPU, and a linear rule read
    // as 25-31x growth with 8 busy processes running.
    const timeOne = (shape, n) => {
      const input = makeInput(shape, n)
      const re = new RegExp(source, flags)
      const start = process.cpuUsage()
      run(re, input)
      const used = process.cpuUsage(start)
      return (used.user + used.system) / 1000
    }
    // Probe every shape at 8k, keeping total probe time bounded.
    const probed = []
    let spent = 0
    for (const shape of shapes) {
      const ms = timeOne(shape, PROBE)
      probed.push({ shape, ms })
      spent += ms
      if (spent > 15_000) break
    }
    probed.sort((a, b) => b.ms - a.ms)
    send({ kind: "probe", shapes: shapes.length, probed: probed.length, worst: describe(probed[0]?.shape), ms: probed[0]?.ms ?? 0 })
    // Rerun the slowest shapes and every repeated real match at 32k, to see
    // how fast each one grows. A shape slow at 8k is not always the one that
    // grows fastest.
    const screened = []
    spent = 0
    for (const p of probed) {
      if (screened.length >= SCREEN_SHAPES && !p.shape.real) continue
      if (spent > 10_000) break
      const ms = timeOne(p.shape, SCREEN)
      spent += ms
      // Below about 0.5 ms the timer and the JIT are too noisy to read growth.
      const growth = ms > 0.5 ? Math.log(ms / Math.max(p.ms, 0.01)) / Math.log(SCREEN / PROBE) : 1
      screened.push({ shape: p.shape, ms8: p.ms, ms, growth })
    }
    const chosen = new Set([
      ...[...screened].sort((a, b) => b.ms - a.ms).slice(0, SCALE_SLOWEST),
      ...[...screened].filter((x) => x.growth > 1.2).sort((a, b) => b.growth - a.growth).slice(0, SCALE_GROWING),
    ])
    let failed = false
    for (const { shape, ms8, ms: base, growth } of chosen) {
      // One failing shape fails the rule; the rest would only add time.
      if (failed) break
      send({ kind: "time", key: shape.key, shape: describe(shape), n: PROBE, ms: ms8 })
      send({ kind: "time", key: shape.key, shape: describe(shape), n: SCREEN, ms: base })
      let last = { n: SCREEN, ms: base, growth: Math.max(1, growth) }
      for (const n of SIZES) {
        // Predict from the growth so far, assuming at least linear, and skip
        // a run that would likely pass the guard.
        const predicted = last.ms * Math.pow(n / last.n, last.growth)
        if (predicted > GUARD_MS / 2) {
          send({ kind: "skip", key: shape.key, shape: describe(shape), n, predicted })
          failed = true
          break
        }
        if (n > maxChars) break
        send({ kind: "start", shape: describe(shape), n })
        // A run that looks too slow is retimed once and the faster kept, so a
        // garbage-collection pause doesn't read as growth.
        let ms = timeOne(shape, n)
        const fails = (t) => n === 1_000_000 && (t > MAX_1M_MS || (t > 50 && t > 25 * last.ms))
        if ((fails(ms) || (n < 1_000_000 && ms > 20 && ms < 2000)) && ms < GUARD_MS / 4) ms = Math.min(ms, timeOne(shape, n))
        failed ||= fails(ms)
        const growth = last.ms > 1 ? Math.log(ms / last.ms) / Math.log(n / last.n) : 1
        send({ kind: "time", key: shape.key, shape: describe(shape), n, ms })
        last = { n, ms, growth: Math.max(1, growth) }
      }
    }
    send({ kind: "done" })
    process.exit(0)
  })
} else if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  await main()
}

function run(re, input) {
  if (!re.global && !re.sticky) return re.test(input)
  let count = 0
  re.lastIndex = 0
  let m
  while ((m = re.exec(input)) !== null) {
    count++
    if (m[0] === "") re.lastIndex++
  }
  return count
}

function makeInput({ prefix, pump, suffix }, n) {
  const room = Math.max(0, n - prefix.length - suffix.length)
  const body = pump.repeat(Math.ceil(room / pump.length)).slice(0, room)
  return prefix + body + suffix
}

function describe(shape) {
  if (!shape) return ""
  const show = (s) => JSON.stringify(s.length > 40 ? `${s.slice(0, 40)}…` : s)
  return `${show(shape.prefix)} + ${show(shape.pump)}×n${shape.suffix ? ` + ${show(shape.suffix)}` : ""}`
}

// ─── Shapes from a pattern's structure ──────────────────────────────────────

/** Characters tried against every class, `.` and escape in a pattern. */
const POOL = [
  "a", "A", "z", "0", "1", "_", " ", "\t", "\n", "\r", "-", ".", "/", "\\", ":", ";", ",", "\"", "'", "`",
  "=", "@", "(", ")", "[", "]", "{", "}", "<", ">", "$", "#", "!", "?", "*", "+", "%", "&", "|", "~", "^",
  "x", "é", " ", " ",
]

/**
 * A pattern's syntax tree, and its capture groups by number. A back-reference
 * stands for the text its group took, so `(?=([ \t]*))\1` (spaces taken whole)
 * still puts the spaces in a skeleton.
 */
function parse(src) {
  let i = 0
  const groups = []
  let groupCount = 0
  const peek = () => src[i]
  const atomText = () => {
    // One atom's source text, for testing which POOL characters it accepts.
    const start = i
    if (src[i] === "\\") {
      i += 2
      if (src[i - 1] === "u" && src[i] === "{") while (src[i] !== "}") i++, i === src.length && (i = src.length)
      else if (src[i - 1] === "u") i += 4
      else if (src[i - 1] === "x") i += 2
      else if (src[i - 1] === "c") i += 1
      else if (/[pP]/.test(src[i - 1]) && src[i] === "{") { while (src[i] !== "}") i++; i++ }
      return src.slice(start, i)
    }
    if (src[i] === "[") {
      i++
      if (src[i] === "^") i++
      if (src[i] === "]") i++
      while (i < src.length && src[i] !== "]") i += src[i] === "\\" ? 2 : 1
      i++
      return src.slice(start, i)
    }
    i++
    return src.slice(start, i)
  }
  const parseAlt = () => {
    const alts = [parseSeq()]
    while (peek() === "|") {
      i++
      alts.push(parseSeq())
    }
    return alts.length === 1 ? alts[0] : { t: "alt", alts }
  }
  const parseSeq = () => {
    const items = []
    while (i < src.length && peek() !== "|" && peek() !== ")") {
      let node
      const c = peek()
      if (c === "(") {
        i++
        const capturing = src[i] !== "?" || (src.startsWith("?<", i) && !src.startsWith("?<=", i) && !src.startsWith("?<!", i))
        const index = capturing ? ++groupCount : 0
        let look = false
        if (src.startsWith("?:", i)) i += 2
        else if (src.startsWith("?=", i) || src.startsWith("?!", i)) { i += 2; look = true }
        else if (src.startsWith("?<=", i) || src.startsWith("?<!", i)) { i += 3; look = true }
        else if (src.startsWith("?<", i)) { i = src.indexOf(">", i) + 1 }
        const child = parseAlt()
        i++ // ")"
        if (capturing) groups[index] = child
        node = look ? { t: "look" } : { t: "group", child }
      } else if (c === "^" || c === "$") {
        i++
        node = { t: "look" }
      } else if (c === "\\" && /[bB]/.test(src[i + 1])) {
        i += 2
        node = { t: "look" }
      } else if (c === "\\" && /[1-9]/.test(src[i + 1])) {
        const start = ++i
        while (/[0-9]/.test(src[i] ?? "")) i++
        node = { t: "ref", n: Number(src.slice(start, i)) }
      } else {
        node = { t: "atom", text: atomText() }
      }
      // Quantifier
      let min = 1
      let max = 1
      const q = peek()
      if (q === "*" || q === "+" || q === "?") {
        i++
        min = q === "+" ? 1 : 0
        max = q === "?" ? 1 : Infinity
      } else if (q === "{" && /^\{\d+(,\d*)?\}/.test(src.slice(i))) {
        const m = /^\{(\d+)(,(\d*))?\}/.exec(src.slice(i))
        i += m[0].length
        min = Number(m[1])
        max = m[2] === undefined ? min : m[3] === "" ? Infinity : Number(m[3])
      }
      if (min !== 1 || max !== 1) {
        if (peek() === "?") i++
        node = { t: "q", child: node, min, max }
      }
      items.push(node)
    }
    return { t: "seq", items }
  }
  return { tree: parseAlt(), groups }
}

function samplesOf(text, flags) {
  if (!/^[\\[.]/.test(text)) return [text]
  try {
    const re = new RegExp(`^${text}$`, flags.replace(/[gy]/g, ""))
    return POOL.filter((c) => re.test(c))
  } catch {
    return ["a"]
  }
}

export function buildShapes(source, flags) {
  const { tree, groups } = parse(source)
  const pieces = new Set()
  // Skeleton: one string the pattern could match, taking the first branch of
  // each alternation and, for each repeat, its smallest count ("min") or its
  // smallest non-zero one ("one"). Cuts mark where each node starts and ends.
  // `choice` picks another branch at one alternation: [node, branch index].
  // `second` takes each class's second sample (`'` for `['"]`, not `"`).
  const skeletonOf = (mode, choice = null, second = false) => {
    const bounds = new Set([0])
    let skeleton = ""
    const inRef = new Set()
    const walk = (node) => {
      bounds.add(skeleton.length)
      if (node.t === "ref") {
        if (groups[node.n] && !inRef.has(node.n)) {
          inRef.add(node.n)
          walk(groups[node.n])
          inRef.delete(node.n)
        }
      } else if (node.t === "atom") {
        const samples = samplesOf(node.text, flags)
        skeleton += (second ? samples[1] : undefined) ?? samples[0] ?? "a"
        for (const s of samples.slice(0, 12)) pieces.add(s)
      } else if (node.t === "seq") {
        for (const item of node.items) walk(item)
      } else if (node.t === "group") {
        walk(node.child)
      } else if (node.t === "alt") {
        const start = skeleton.length
        walk(choice && choice[0] === node ? node.alts[choice[1]] : node.alts[0])
        pieces.add(skeleton.slice(start))
        for (const alt of node.alts.slice(1, 30)) {
          const save = skeleton
          walk(alt)
          pieces.add(skeleton.slice(save.length))
          skeleton = save
        }
      } else if (node.t === "q") {
        const count = Math.min(mode === "min" ? node.min : Math.max(node.min, 1), 3)
        for (let k = 0; k < count; k++) walk(node.child)
      }
      bounds.add(skeleton.length)
    }
    walk(tree)
    return { skeleton, cuts: [...bounds].sort((a, b) => a - b) }
  }
  // Every alternation, found before any skeleton is built.
  const alternations = []
  const collected = new Set()
  const collect = (node) => {
    if (node.t === "ref") {
      if (groups[node.n] && !collected.has(node.n)) {
        collected.add(node.n)
        collect(groups[node.n])
      }
    } else if (node.t === "alt") {
      alternations.push(node)
      node.alts.forEach(collect)
    } else if (node.t === "seq") node.items.forEach(collect)
    else if (node.t === "group" || node.t === "q") collect(node.child)
  }
  collect(tree)
  const skeletons = [skeletonOf("one"), skeletonOf("min"), skeletonOf("min", null, true)]
  // Then one skeleton per other branch, in pattern order, up to a cap so a
  // rule with many alternatives stays within MAX_SHAPES.
  // Each branch is tried with its repeats taken once and left out, so a
  // branch reached only through optional parts (`node -e fetch(`) is built too.
  for (const alt of alternations) {
    for (let k = 1; k < Math.min(alt.alts.length, 30) && skeletons.length < MAX_BRANCH_SKELETONS; k++) {
      skeletons.push(skeletonOf("one", [alt, k]), skeletonOf("min", [alt, k]), skeletonOf("min", [alt, k], true))
    }
  }
  const prefixes = new Set()
  for (const { skeleton, cuts } of skeletons) {
    for (let a = 0; a < cuts.length; a++) {
      prefixes.add(skeleton.slice(0, cuts[a]))
      for (let b = a + 1; b < Math.min(cuts.length, a + 5); b++) {
        const piece = skeleton.slice(cuts[a], cuts[b])
        if (piece.length > 0 && piece.length <= 48) pieces.add(piece)
      }
    }
  }
  const pumpList = [...pieces].filter((p) => p.length > 0)
  const shapes = []
  const seen = new Set()
  const add = (prefix, pump, suffix = "") => {
    const key = `${prefix}\0${pump}\0${suffix}`
    if (!pump || seen.has(key) || shapes.length >= MAX_SHAPES) return
    seen.add(key)
    shapes.push({ prefix, pump, suffix })
  }
  for (const { skeleton, cuts } of skeletons) {
    // Natural continuations: the piece that follows each prefix.
    for (let a = 0; a < cuts.length; a++) {
      for (let b = a + 1; b < Math.min(cuts.length, a + 5); b++) {
        add(skeleton.slice(0, cuts[a]), skeleton.slice(cuts[a], cuts[b]))
      }
    }
    // Repeated prefixes, the whole skeleton, and the skeleton one short.
    for (const c of cuts) add("", skeleton.slice(0, c))
    add("", skeleton.slice(0, -1))
    add("", `${skeleton.slice(0, -1)}\n`)
  }
  for (const pump of pumpList) add("", pump)
  for (const prefix of prefixes) for (const pump of pumpList) add(prefix, pump)
  // Many real matches on one line: a check that looks back over the line
  // from every match (`(?<!…[^\n]*)`) costs matches × line length. These go
  // first so the probe budget always reaches them.
  // The start of a real match, repeated, keeps each opener's window busy
  // with the next opener: `node -e fetch(` repeated scans a 600-character
  // window from every `node -e` and every `fetch(` in it.
  // Each one is also built with a backslash in front. A window that takes
  // `\\.` as one escape pair takes `\n` from `\node -e`, so a check that stops
  // the window at the next opener never sees that opener.
  const repeats = []
  const seenRepeat = new Set()
  const addRepeat = (pump) => {
    if (pump.length === 0) return
    for (const p of [pump, `\\${pump}`]) {
      if (seenRepeat.has(p)) continue
      seenRepeat.add(p)
      repeats.push({ prefix: "", pump: p, suffix: "", real: true })
    }
  }
  const skeletonMatches = skeletons.map((k) => k.skeleton)
  for (const text of sampleMatches(source, flags, [...prefixes, ...pumpList], skeletonMatches)) {
    for (const sep of [" ", ";", "\t"]) addRepeat(text + sep)
    const isWord = (c) => /\w/.test(c ?? "")
    for (let i = 1; i < text.length; i++) {
      if (isWord(text[i - 1]) === isWord(text[i])) continue
      for (const sep of ["", " "]) addRepeat(text.slice(0, i) + sep)
    }
  }
  return [...repeats.slice(0, 600), ...shapes]
}

/**
 * Up to ten different strings the pattern matches: up to eight skeletons that
 * match, then strings found by joining its own pieces at random (seeded, so
 * every run times the same inputs).
 */
function sampleMatches(source, flags, pieces, skeletons) {
  const re = new RegExp(source, flags.replace(/[gy]/g, ""))
  const found = new Set()
  for (const text of skeletons) {
    if (found.size >= 8) break
    const m = re.exec(text)
    if (m && m[0].length > 0 && m[0].length <= 400 && !m[0].includes("\n")) found.add(m[0])
  }
  const pool = [...new Set(pieces)].filter((p) => p.length > 0 && p.length <= 80)
  const glue = ["", " ", "\n", "a", "/", "(", "\"", "=", ":", "@"]
  let seed = 1
  const rnd = (n) => ((seed = (seed * 1103515245 + 12345) % 2 ** 31), seed % n)
  for (let k = 0; k < 4000 && found.size < 10 && pool.length > 0; k++) {
    let text = ""
    for (let parts = 1 + rnd(8); parts > 0; parts--) text += pool[rnd(pool.length)] + glue[rnd(glue.length)]
    const m = re.exec(text)
    if (m && m[0].length > 0 && m[0].length <= 400 && !m[0].includes("\n")) found.add(m[0])
  }
  return found
}

// ─── Parent: collect patterns, run them, report ─────────────────────────────

async function main() {
  const args = process.argv.slice(2)
  let rulesFile = path.join(ROOT, "signatures.json")
  let jsonOut = null
  let only = null
  let maxChars = 1_000_000
  for (let k = 0; k < args.length; k++) {
    if (args[k] === "--rules") rulesFile = args[++k]
    else if (args[k] === "--json") jsonOut = args[++k]
    else if (args[k] === "--only") only = new RegExp(args[++k])
    else if (args[k] === "--max-chars") maxChars = Number(args[++k])
  }

  const db = JSON.parse(fs.readFileSync(rulesFile, "utf8"))
  let list = (db.yaraRules ?? []).map((rule) => ({
    id: rule.id,
    source: rule.pattern,
    flags: CASE_SENSITIVE_RULE_IDS.has(rule.id) ? "g" : "gi",
  }))
  if (only) list = list.filter((p) => only.test(p.id))
  console.error(`${list.length} rule patterns; timing with a ${GUARD_MS / 1000} s guard each…`)

  const results = []
  const workers = Math.max(1, Math.min(4, os.cpus().length - 2))
  let next = 0
  let finished = 0
  const runOne = (p) =>
    new Promise((resolve) => {
      const child = fork(fileURLToPath(import.meta.url), ["--child"], { stdio: ["ignore", "ignore", "inherit", "ipc"] })
      const result = { ...p, times: [], skips: [], probe: null, guard: null, error: null }
      let current = null
      const timer = setTimeout(() => {
        result.guard = current ?? { n: PROBE, shape: "probe" }
        child.kill("SIGKILL")
      }, GUARD_MS)
      child.on("message", (msg) => {
        if (msg.kind === "probe") result.probe = msg
        else if (msg.kind === "start") current = msg
        else if (msg.kind === "time") { result.times.push(msg); current = null }
        else if (msg.kind === "skip") result.skips.push(msg)
        else if (msg.kind === "error") result.error = msg.message
      })
      child.on("exit", () => {
        clearTimeout(timer)
        resolve(result)
      })
      child.send({ source: p.source, flags: p.flags, maxChars })
    })
  await Promise.all(
    Array.from({ length: workers }, async () => {
      while (next < list.length) {
        const p = list[next++]
        const r = await runOne(p)
        results.push(r)
        finished++
        if (r.guard || r.skips.length > 0) console.error(`  [${finished}/${list.length}] slow: ${p.id}`)
      }
    })
  )

  for (const r of results) {
    // Growth is judged per shape, from its own 100k run to its own 1M run: the
    // smaller runs are a few milliseconds, where a CI machine's noise can look
    // like 2x growth (REVERSE_SHELL once measured 5.7 ms at 8k, 155 ms at 100k
    // and then grew 5.7x to 1M). A super-linear shape is skipped at 1M or
    // grows about 100x there.
    const byShape = new Map()
    for (const t of r.times) {
      const row = byShape.get(t.key) ?? { shape: t.shape, ms: {} }
      row.ms[t.n] = t.ms
      byShape.set(t.key, row)
    }
    r.shapes = [...byShape.values()].map((row) => {
      const at100k = row.ms[100_000] ?? 0
      const at1m = row.ms[1_000_000] ?? 0
      const superLinear = at1m > 50 && at1m > 25 * Math.max(at100k, 0.05)
      return { ...row, verdict: superLinear ? "SUPER-LINEAR" : at1m > MAX_1M_MS ? "SLOW" : "ok" }
    })
    r.ms1m = Math.max(0, ...r.shapes.map((row) => row.ms[1_000_000] ?? 0))
    const failingShape = r.shapes.find((row) => row.verdict === "SUPER-LINEAR") ?? r.shapes.find((row) => row.verdict === "SLOW")
    r.worst = failingShape ?? [...r.shapes].sort((a, b) => (b.ms[1_000_000] ?? 0) - (a.ms[1_000_000] ?? 0))[0] ?? null
    const superLinear = r.guard !== null || r.skips.length > 0 || r.shapes.some((row) => row.verdict === "SUPER-LINEAR")
    r.verdict = r.error ? "error" : superLinear ? "SUPER-LINEAR" : r.shapes.some((row) => row.verdict === "SLOW") ? "SLOW" : "ok"
  }
  results.sort((a, b) => (a.verdict === b.verdict ? b.ms1m - a.ms1m : a.verdict === "ok" ? 1 : b.verdict === "ok" ? -1 : 0))

  const fmt = (ms) => (ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${ms.toFixed(1)} ms`)
  const times = (row) =>
    [[PROBE, "8k"], [SCREEN, "32k"], [100_000, "100k"], [1_000_000, "1M"]]
      .map(([n, label]) => `${label} ${row.ms[n] === undefined ? "not run" : fmt(row.ms[n])}`)
      .join(" · ")
  const failing = results.filter((r) => r.verdict !== "ok")
  console.log(
    `${results.length} rule patterns timed: ${results.filter((r) => r.verdict === "SUPER-LINEAR").length} super-linear, ` +
      `${results.filter((r) => r.verdict === "SLOW").length} over ${fmt(MAX_1M_MS)} at 1M characters, ` +
      `${results.filter((r) => r.error).length} errors.\n`
  )
  for (const r of failing) {
    console.log(`${r.verdict} ${r.id} /${r.source.length > 120 ? `${r.source.slice(0, 120)}…` : r.source}/${r.flags}`)
    if (r.error) console.log(`  ${r.error}`)
    if (r.worst) console.log(`  shape ${r.worst.shape}: ${times(r.worst)}`)
    if (r.guard) console.log(`  killed by the ${GUARD_MS / 1000} s guard at ${r.guard.n} chars on ${r.guard.shape}`)
    for (const s of r.skips) console.log(`  skipped ${s.n} chars on ${s.shape}: predicted ${fmt(s.predicted)}`)
  }
  const top = results.filter((r) => r.verdict === "ok").sort((a, b) => b.ms1m - a.ms1m).slice(0, 10)
  console.log(`\nSlowest of the rest at 1M characters:`)
  for (const r of top) console.log(`  ${fmt(r.ms1m).padStart(9)}  ${r.id}  (shape ${r.worst?.shape ?? r.probe?.worst ?? ""})`)
  if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(results, null, 2))
  process.exitCode = failing.length > 0 ? 1 : 0
}
