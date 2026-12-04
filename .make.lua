local make = oslo.make

local NAME = "secy"
local MODULE = oslo.fs.read("go.mod"):match("^module%s+(%S+)")
assert(MODULE, "go.mod is missing its module line")

local function detect_version()
  local tag = oslo.run{ "git", "describe", "--tags", "--abbrev=0", capture = true }
  if tag.ok and tag.out then
    local v = tag.out:gsub("%s+$", ""):gsub("^v", "")
    if v ~= "" then return v end
  end
  return "dev"
end

local VERSION = detect_version()
local BIN = NAME
local RAW = "target/" .. NAME
local ENTRY = "."
local PREFIX = os.getenv("PREFIX") or (os.getenv("HOME") .. "/.local")

local SOURCES = {
  "*.go",
  "go.mod",
  "go.sum",
}

local function ldflags()
  local commit = oslo.run{ "git", "rev-parse", "--short", "HEAD", capture = true }
  local commit_date = oslo.run{ "git", "log", "-1", "--date=format-local:%Y-%m-%d", "--format=%cd", capture = true }
  local flags = { "-s", "-w" }
  if VERSION ~= "dev" then
    flags[#flags + 1] = "-X main.version=v" .. VERSION
  end
  if commit.ok and commit.out then
    local rev = commit.out:gsub("%s+$", "")
    if rev ~= "" then flags[#flags + 1] = "-X main.commit=" .. rev end
  end
  if commit_date.ok and commit_date.out then
    local d = commit_date.out:gsub("%s+$", "")
    if d ~= "" then flags[#flags + 1] = "-X main.commitDate=" .. d end
  end
  return table.concat(flags, " ")
end

local function absolute(path)
  if oslo.path.is_absolute(path) then return oslo.path.normalize(path) end
  return oslo.path.normalize(oslo.path.join(oslo.fs.cwd(), path))
end

local function on_path(dir)
  local want = absolute(dir)
  for entry in ((os.getenv("PATH") or "") .. ":"):gmatch("([^:]*):") do
    if entry ~= "" and absolute(entry) == want then return true end
  end
  return false
end

local function grouped(n)
  local text = tostring(math.floor(n))
  local out = text:sub(-3)
  local at = #text - 3
  while at > 0 do
    out = text:sub(math.max(1, at - 2), at) .. "," .. out
    at = at - 3
  end
  return out
end

local function dim(text)
  return oslo.ui.style(text, { dim = true })
end

local function line(label, value)
  print(dim(oslo.ui.pad(label, 8)) .. value)
end

local function report(path)
  local stat = oslo.fs.stat(path)
  if not stat then return end
  local dir = oslo.path.parent(absolute(path))
  local megabytes = ("%.2f MB"):format(stat.size / 1048576)

  print("")
  print(oslo.ui.title(("%s %s   %s"):format(NAME, VERSION, megabytes)))
  line("binary", path)
  line("size", megabytes .. dim("   " .. grouped(stat.size) .. " bytes"))
  line("linking", oslo.ui.style("✓ static", { fg = "green" }) .. dim("   CGO_ENABLED=0"))
  if on_path(dir) then
    line("path", oslo.ui.style("✓ on $PATH", { fg = "green" }) .. dim("  " .. dir))
  else
    line("path", oslo.ui.style("✗ not on $PATH", { fg = "yellow" }))
    print(oslo.ui.subtitle(('         add to .env.lua:  oslo.direnv.path_add("%s")'):format(dir)))
  end
  print("")
end

-- Build recipes
make.recipe{
  name = "version",
  desc = "print package version",
  run = function() print(("%s %s"):format(NAME, VERSION)) end,
}

make.recipe{
  name = "build",
  desc = "build the static release binary",
  run = function()
    make.run("_compile")
    make.run("_pack")
    report(BIN)
  end,
}

make.recipe{
  name = "_compile",
  desc = "compile the release binary",
  inputs = SOURCES,
  outputs = { RAW },
  stale = "content",
  run = function()
    oslo.env.set("CGO_ENABLED", "0")
    sh.mkdir("-p", oslo.path.parent(RAW))
    sh.go("build", "-trimpath", "-ldflags", ldflags(), "-o", RAW, ENTRY)
  end,
}

make.recipe{
  name = "_pack",
  desc = "stage the compiled binary into the repo root",
  inputs = { RAW },
  outputs = { BIN },
  stale = "content",
  run = function()
    local staging = BIN .. ".new"
    sh.cp(RAW, staging)
    sh.mv("-f", staging, BIN)
  end,
}

make.recipe{
  name = "ctaptest",
  desc = "build the standalone CTAP2 test client",
  inputs = { "cmd/ctaptest/*.go", "go.mod", "go.sum" },
  outputs = { "ctaptest" },
  stale = "content",
  run = function()
    oslo.env.set("CGO_ENABLED", "0")
    sh.go("build", "-trimpath", "-o", "ctaptest", "./cmd/ctaptest")
  end,
}

make.recipe{
  name = "clean",
  desc = "remove build outputs",
  run = function()
    sh.rm("-rf", BIN, BIN .. ".new", "ctaptest", "target", "dist", "coverage.out")
    oslo.run{ "go", "clean", capture = true }
  end,
}

make.recipe{ name = "compile", desc = "clean, then build", deps = { "clean", "build" } }
make.alias("c", "compile")

-- Run recipe
make.recipe{
  name = "run",
  desc = "run secy (flags go in --args)",
  deps = { "build" },
  params = { { "--args", desc = "quoted argument string" } },
  run = function(a)
    local argv = { "./" .. BIN }
    for _, word in ipairs(a.rest or {}) do argv[#argv + 1] = word end
    if type(a.args) == "string" then
      for word in a.args:gmatch("%S+") do argv[#argv + 1] = word end
    end
    local ran = oslo.run(argv)
    os.exit(ran.status or 0)
  end,
}
make.alias("r", "run")

-- Quality and verification recipes
make.recipe{
  name = "test",
  desc = "run the test suite",
  run = function() sh.go("test", "./...") end,
}
make.alias("t", "test")

make.recipe{
  name = "test-all",
  desc = "run the test suite with the race detector",
  run = function()
    oslo.env.set("CGO_ENABLED", "1")
    sh.go("test", "-race", "./...")
  end,
}

make.recipe{
  name = "cover",
  desc = "run tests with coverage profile",
  run = function()
    sh.go("test", "-coverprofile=coverage.out", "./...")
    sh.go("tool", "cover", "-func=coverage.out")
  end,
}

make.recipe{
  name = "check",
  desc = "run go vet",
  run = function() sh.go("vet", "./...") end,
}
make.alias("vet", "check")

make.recipe{
  name = "lint",
  desc = "run golangci-lint",
  run = function()
    assert(oslo.run{ "sh", "-c", "command -v golangci-lint" }.ok,
           "golangci-lint is not installed; enter the dev shell first")
    sh["golangci-lint"]("run", "./...")
  end,
}

make.recipe{
  name = "fmt",
  desc = "format Go source files",
  run = function() sh.gofmt("-w", "-s", ".") end,
}

make.recipe{
  name = "fmt-check",
  desc = "verify Go formatting",
  run = function()
    local listed = oslo.run{ "gofmt", "-l", "-s", ".", capture = true }
    assert(listed.ok, "gofmt failed")
    local unformatted = (listed.out or ""):gsub("%s+$", "")
    assert(unformatted == "", "gofmt needed on: " .. unformatted:gsub("\n", " "))
  end,
}

make.recipe{
  name = "tidy",
  desc = "sync go.mod and go.sum",
  run = function() sh.go("mod", "tidy") end,
}

make.recipe{
  name = "audit-go",
  desc = "run govulncheck on source and binary",
  deps = { "build" },
  run = function()
    local source = oslo.run{ "govulncheck", "./..." }
    local binary = oslo.run{ "govulncheck", "-mode=binary", "./" .. BIN }
    assert(source.ok and binary.ok, "govulncheck failed")
  end,
}

make.recipe{
  name = "workflow-check",
  desc = "validate GitHub Actions workflows",
  run = function() sh.actionlint() end,
}

make.recipe{
  name = "nix-build",
  desc = "build the Nix package",
  params = { { "--source", desc = "flake reference, default ." } },
  run = function(a)
    if type(a.source) == "string" then
      sh.nix("build", "--accept-flake-config", "--no-link", a.source .. "#secy", "-L", "--print-out-paths")
    else
      sh.nix("build", "--accept-flake-config", ".#secy", "-L")
    end
  end,
}

make.recipe{
  name = "nix-check",
  desc = "run nix flake check",
  run = function() sh.nix("flake", "check", "--accept-flake-config", "-L") end,
}

make.recipe{
  name = "verify",
  desc = "run format check, vet, tests, and build",
  deps = { "fmt-check", "check", "test", "build" },
}
make.alias("v", "verify")

-- Install recipes
make.recipe{
  name = "install",
  desc = "install binary into $PREFIX/bin",
  deps = { "build" },
  run = function()
    local dest = (os.getenv("DESTDIR") or "") .. PREFIX .. "/bin"
    sh.install("-d", dest)
    sh.install("-m", "0755", BIN, dest .. "/" .. NAME)
    print(oslo.ui.style("✓ ", { fg = "green" }) .. dest .. "/" .. NAME)
    if not on_path(dest) then
      print(oslo.ui.subtitle(("  %s is not on $PATH"):format(dest)))
    end
  end,
}

make.recipe{
  name = "uninstall",
  desc = "remove binary from $PREFIX/bin",
  run = function()
    local dest = PREFIX .. "/bin/" .. NAME
    sh.rm("-f", dest)
    print("removed " .. dest)
  end,
}

-- Release recipes
make.recipe{
  name = "changelog",
  desc = "regenerate CHANGELOG.md",
  run = function()
    assert(oslo.run{ "sh", "-c", "command -v git-cliff" }.ok,
           "git-cliff is not installed")
    sh.git("cliff", "-o", "CHANGELOG.md")
  end,
}

make.recipe{
  name = "release",
  desc = "cut a version: --type patch | minor | major | M.m.p",
  params = { { "--type", desc = "patch | minor | major | M.m.p" } },
  run = function(a)
    assert(oslo.run{ "sh", "-c", "command -v git-rel" }.ok,
           "git-rel is not installed")
    assert(type(a.type) == "string",
           "usage: make release --type patch|minor|major|M.m.p")
    sh.git("rel", a.type)
  end,
}
