// Compares src/core/ignore.zig with `git check-ignore` on seeded random rule sets and paths.
//
//   node scripts/test-ignore-against-git.mjs [--seed <n>] [--cases <n>] [--tmp <dir>] [--zig <path>]
//
// Each case is a real directory tree with several .gitignore files, because git decides whether a
// path is a directory by looking at it. A mismatch prints the case and fails the run: fix the
// matcher and add the case to the table tests in ignore.zig.
import { execFileSync, spawn } from "node:child_process"
import { lstatSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs"
import { availableParallelism, tmpdir } from "node:os"
import { join } from "node:path"

const option = (name, fallback) => {
  const at = process.argv.indexOf(`--${name}`)
  return at < 0 ? fallback : process.argv[at + 1]
}
const seed = Number(option("seed", Date.now() % 2 ** 32)) >>> 0
const caseCount = Number(option("cases", 3000))
const zig = option("zig", "zig")
const tmpRoot = option("tmp", tmpdir())
const pathsPerCase = 100
console.log(`seed=${seed} cases=${caseCount}`)

mkdirSync(tmpRoot, { recursive: true })
const tmp = mkdtempSync(join(tmpRoot, "ignore-git-"))
const home = join(tmp, "home")
mkdirSync(home)
const env = {
  PATH: process.env.PATH,
  HOME: home,
  XDG_CONFIG_HOME: home,
  GIT_CONFIG_GLOBAL: join(home, "none"),
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_CEILING_DIRECTORIES: tmp,
  LC_ALL: "C"
}

// All text is latin1 so that one character is one byte.
const bytes = (text) => Buffer.from(text, "latin1")

function random(state) {
  // mulberry32
  const next = () => {
    state = (state + 0x6d2b79f5) | 0
    let t = Math.imul(state ^ (state >>> 15), 1 | state)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32
  }
  const below = (n) => Math.floor(next() * n)
  return { below, chance: (p) => next() < p, pick: (list) => list[below(list.length)] }
}

const accent = "\xc3\xa9"
const dirNames = ["a", "b", "ab", "foo", "foo.d", "a b", "a ", "*", "[a]", "#a", "!a", "a\\", accent, "-", "x1", "]"]
const fileNames = [
  ...dirNames, "aa", "aab", "ba", "bar", "foobar", "a.o", "b.o", "a.b.o", ".o", "A", "FOO", "Z9", "?", "**", "\\", "\\a",
  "[", "^", "a-b", "a\t", "a\r", " ", " a", "a\n", "a\x0b", "\x0c", "\x7f", "\x01", "\xc3", "\xff", ":", ":a", "~", "{a}", "\xe9", "_", "5"
]
const classes = [
  "alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "xdigit", "nope", ""
]
const members = ["a", "b", "A", "z", "-", "-", "]", "[", "!", "^", "\\]", "\\a", "\\-", "\\\\", "/", ":", "*", "?", "0", "9", ".", " ", "\xff", "\x01"]

function bracket(r) {
  let text = "[" + r.pick(["", "", "", "!", "^"])
  for (let n = r.below(4) + 1; n > 0; n--) {
    const kind = r.below(6)
    if (kind === 0) text += `[:${r.pick(classes)}:]`
    else if (kind === 1) text += `${r.pick(members)}-${r.pick(members)}`
    else if (kind === 2 && r.chance(0.2)) text += r.pick(["[:", "[:alpha", "[:alpha]", ":]"])
    else text += r.pick(members)
  }
  return r.chance(0.93) ? text + "]" : text
}

function component(r) {
  const base = r.pick(r.chance(0.7) ? dirNames : fileNames)
  switch (r.below(10)) {
    case 0: case 1: case 2: return base
    case 3: return "*"
    case 4: return r.pick(["**", "**", "***", "**", "?", "??", "*?", "?*"])
    case 5: return bracket(r) + r.pick(["", "", "*", "a", "b"])
    case 6: return r.pick(["*", "**"]) + base
    case 7: return base + r.pick(["*", "**", "?", "\\", "\\ ", " "])
    case 8: return base.replace(/[^\n]/gs, (c) => r.chance(0.4) ? "\\" + c : r.chance(0.25) ? "?" : r.chance(0.2) ? "*" : c)
    default: {
      let text = ""
      for (let n = r.below(6) + 1; n > 0; n--) text += r.pick(["*", "*", "**", "a", "b", "o", ".", "?", "\\*", "\\\\", "f", bracket(r)])
      return text
    }
  }
}

/** A rule built from a real path, so that deep anchored rules match often enough to matter. */
function fromPath(r, path) {
  const parts = path.split("/").map((part) => {
    if (r.chance(0.55)) return part
    if (r.chance(0.3)) return "*"
    if (r.chance(0.3)) return "**"
    const at = r.below(part.length + 1)
    return part.slice(0, at) + r.pick(["*", "**", "?", "\\", "[!x]", "[[:print:]]"]) + part.slice(at + r.below(2))
  })
  if (r.chance(0.3)) parts.splice(r.below(parts.length + 1), r.below(2), "**")
  if (r.chance(0.3)) parts.splice(0, r.below(parts.length))
  return parts.join(r.chance(0.04) ? "\\/" : "/")
}

function rule(r, paths) {
  if (r.chance(0.05)) return r.pick(["", "#a", "\\#a", " ", "  ", "/", "//", "!", "!/", "\\", "**", "*/", "**/", "/**", "/*", "!*/", "!**", "\r", "a\x00b", "\xef\xbb\xbfa"])
  let text
  if (r.chance(0.5)) text = fromPath(r, r.pick(paths))
  else {
    const parts = [component(r)]
    while (r.chance(0.4)) parts.push(component(r))
    text = parts.join(r.pick(["/", "/", "/", "/", "\\/", "//", "/**/"]))
  }
  if (r.chance(0.25)) text = "/" + text
  if (r.chance(0.2)) text += "/"
  if (r.chance(0.28)) text = "!" + text
  if (r.chance(0.06)) text += r.pick([" ", "  ", "\\ ", "\\  ", "\t", " \t", "\\", "\r", " \r"])
  return text
}

/** One or two rules and no ignore files below the root, so that no rule hides another's mistake. */
function focusedCase(index, r, makeRule, makePath) {
  const paths = new Set()
  for (let tries = 0; paths.size < pathsPerCase && tries < 1000; tries++) paths.add(makePath())
  const rules = Array.from({ length: r.below(2) + 1 }, makeRule)
  return { index, dirs: [""], files: [["", rules.join("\n") + "\n"]], paths: [...paths] }
}

/** One bracket expression against single bytes. */
function bracketCase(index, r) {
  const makePath = () => {
    const c = r.chance(0.3) ? r.pick(members).slice(-1) : String.fromCharCode(r.below(255) + 1)
    return c === "/" || c === "." ? "x" + r.pick(["", "a", "5"]) : c
  }
  return focusedCase(index, r, () => (r.chance(0.1) ? "!" : "") + bracket(r), makePath)
}

/** Dense wildcards against paths over a tiny alphabet. */
function starCase(index, r) {
  const word = () => Array.from({ length: r.below(4) + 1 }, () => r.pick(["a", "a", "b"])).join("")
  const makeRule = () => {
    let text = r.pick(["", "", "/", "a/", "**/"])
    for (let n = r.below(7) + 1; n > 0; n--) {
      text += r.pick(["*", "*", "**", "**/", "/**/", "/", "/", "a", "a", "b", "?", "[ab]", "[!a]", "\\/", "\\a"])
    }
    return text
  }
  return focusedCase(index, r, makeRule, () => Array.from({ length: r.below(6) + 1 }, word).join("/"))
}

function makeCase(index) {
  const r = random((Math.imul(seed, 0x9e3779b1) + index) | 0)
  if (index % 4 === 0) return bracketCase(index, r)
  if (index % 4 === 1) return starCase(index, r)
  const dirs = [""]
  for (let n = r.below(9) + 3; n > 0; n--) {
    const parent = r.pick(dirs)
    const dir = (parent && parent + "/") + r.pick(dirNames)
    if (!dirs.includes(dir)) dirs.push(dir)
  }
  const paths = new Set(dirs.slice(1))
  for (let tries = 0; paths.size < pathsPerCase && tries < 1000; tries++) {
    const parts = [r.pick(dirs), r.pick(fileNames)]
    while (r.chance(0.25)) parts.splice(1, 0, r.pick(dirNames))
    paths.add(parts.filter(Boolean).join("/"))
  }
  const pathList = [...paths]
  const files = []
  for (const dir of dirs) {
    if (dir !== "" && !r.chance(0.35)) continue
    // Rules see paths relative to their own directory.
    const below = pathList.filter((path) => path.startsWith(dir && dir + "/")).map((path) => path.slice(dir && dir.length + 1))
    let text = r.chance(0.08) ? "\xef\xbb\xbf" : ""
    const newline = r.chance(0.15) ? "\r\n" : "\n"
    for (let n = r.below(dir === "" ? 8 : 5) + 1; n > 0; n--) text += rule(r, below.length ? below : pathList) + newline
    if (r.chance(0.3)) text = text.slice(0, -newline.length)
    files.push([dir, text])
  }
  return { index, dirs, files, paths: pathList }
}

function gitVerdicts(repo, paths) {
  return new Promise((resolve, reject) => {
    const args = ["check-ignore", "--no-index", "--stdin", "-z", "-v", "-n"]
    const git = spawn("git", args, { cwd: repo, env, stdio: ["pipe", "pipe", "pipe"] })
    const out = [], err = []
    git.stdout.on("data", (chunk) => out.push(chunk))
    git.stderr.on("data", (chunk) => err.push(chunk))
    git.on("error", reject)
    git.stdin.on("error", () => {}) // git's exit status says why
    git.on("close", (code) => {
      const fields = Buffer.concat(out).toString("latin1").split("\0")
      if (code > 1 || code === null || err.length || fields.length !== paths.length * 4 + 1) {
        return reject(new Error(`git check-ignore exited ${code}: ${Buffer.concat(err)}`))
      }
      resolve(paths.map((path, i) => {
        const [source, line, pattern, echoed] = fields.slice(i * 4, i * 4 + 4)
        if (echoed !== `./${path}`) throw new Error(`git answered for ${JSON.stringify(echoed)}`)
        return { ignored: source !== "" && !pattern.startsWith("!"), why: source && `${source}:${line}:${pattern}` }
      }))
    })
    // "./" keeps a leading ":" from being read as pathspec magic.
    git.stdin.end(Buffer.concat(paths.map((path) => bytes(`./${path}\0`))))
  })
}

async function runWorker(repo, cases) {
  mkdirSync(repo)
  execFileSync("git", ["init", "-q", "--template=", repo], { env })
  execFileSync("git", ["-C", repo, "config", "core.ignorecase", "false"], { env })
  const at = (path) => Buffer.concat([Buffer.from(repo + "/"), bytes(path)])
  for (let test; (test = cases.next().value); ) {
    for (const name of readdirSync(repo, { encoding: "buffer" })) {
      if (name.toString() !== ".git") rmSync(Buffer.concat([Buffer.from(repo + "/"), name]), { recursive: true })
    }
    for (const dir of test.dirs.slice(1)) mkdirSync(at(dir))
    for (const [dir, text] of test.files) writeFileSync(at((dir && dir + "/") + ".gitignore"), bytes(text))
    test.isDir = test.paths.map((path) => {
      try {
        return lstatSync(at(path)).isDirectory()
      } catch {
        return false
      }
    })
    test.git = await gitVerdicts(repo, test.paths)
  }
}

function encode(cases) {
  const out = []
  const int = (n) => {
    const b = Buffer.alloc(4)
    b.writeUInt32LE(n)
    out.push(b)
  }
  const string = (text) => {
    int(text.length)
    out.push(bytes(text))
  }
  for (const test of cases) {
    int(test.files.length)
    for (const [dir, text] of test.files) {
      string(dir)
      string(text)
    }
    int(test.paths.length)
    test.paths.forEach((path, i) => {
      int(test.isDir[i] ? 1 : 0)
      string(path)
    })
  }
  return Buffer.concat(out)
}

try {
  const cases = Array.from({ length: caseCount }, (_, i) => makeCase(i))
  const queue = cases.values()
  await Promise.all(
    Array.from({ length: Math.min(8, availableParallelism()) }, (_, i) => runWorker(join(tmp, `repo${i}`), queue))
  )
  const verdicts = execFileSync(zig, ["build", "ignore-oracle"], {
    input: encode(cases),
    maxBuffer: 1 << 28,
    stdio: ["pipe", "pipe", "inherit"]
  })

  let compared = 0, ignored = 0, reincluded = 0, mismatches = 0
  for (const test of cases) {
    test.paths.forEach((path, i) => {
      const ours = verdicts[compared++]
      const { ignored: theirs, why } = test.git[i]
      if (theirs) ignored++
      else if (why) reincluded++
      if (ours === (theirs ? 0x31 : 0x30)) return
      if (++mismatches > 20) return
      console.error(`MISMATCH case ${test.index}: git ignored=${theirs} (${JSON.stringify(why)})`)
      console.error(`  path ${JSON.stringify(path)} dir=${test.isDir[i]} files ${JSON.stringify(test.files)}`)
    })
  }
  if (verdicts.length !== compared) throw new Error(`oracle printed ${verdicts.length} verdicts, expected ${compared}`)
  if (ignored < compared / 20 || reincluded < compared / 100) throw new Error("the generated cases are not balanced")
  console.log(JSON.stringify({ seed, compared, ignored, reincluded, notMatched: compared - ignored - reincluded, mismatches }))
  if (mismatches > 0) process.exitCode = 1
} finally {
  rmSync(tmp, { recursive: true, force: true })
}
