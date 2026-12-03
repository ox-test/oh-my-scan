# AI Scan Review

1. **Requirements.** Linux x86_64 (tested on Ubuntu 26.04), Node.js 24.2+
   with npm, Git 2.36+, Codex CLI 0.172.0, and OpenGrep 2.1.0. The authenticated
   Codex account must have access to `gpt-6-luna`; installation and runtime need
   outbound HTTPS access to GitHub and OpenAI. On Ubuntu/Debian, install
   everything and build the application with:

   ```bash
   sudo apt-get update
   sudo apt-get install -y ca-certificates curl git
   curl -fsSL https://deb.nodesource.com/setup_24.x | sudo -E bash -
   sudo apt-get install -y nodejs
   sudo npm install -g @openai/codex@0.172.0
   codex login
   curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | bash -s -- -v v2.1.0
   npm ci
   npm run build
   ```

2. **Run.** From the repository root, start the production application with
   one command:

   ```bash
   NODE_ENV=production \
   OPENGREP_EXECUTABLE="<path-to-opengrep>/opengrep" \
   CODEX_EXECUTABLE="/<path-to-codex>/codex" \
   npm start
   ```

3. **Open.** Go to <http://127.0.0.1:3000>. In **Add project**, enter a public
   canonical GitHub URL in the form `https://github.com/{owner}/{repo}`. Copy it
   from the repository's **Code → Local → HTTPS** field. For the test project,
   use <https://github.com/ox-test/oh-my-test.git>.

## Development workflow

### My input

```text
Product owner
      |
      | authors
      v
SPEC.md + DATA-LAYER.md
      |
      v
  /grill-me
      |
      v
REQUIRED-DECISIONS.md
(critical open decisions resolved by the product owner)
```

### Agentic approach (the way I asked it to approach the build process)

```text
SPEC.md + DATA-LAYER.md + REQUIRED-DECISIONS.md
                         |
                         v
                       /plan
       (turns source decisions into an executable plan)
                         |
                         v
               IMPLEMENTATION_PLAN.md
       (AI-generated and reviewed against the source files)
                         |
                         v
                   /orchestrator
          (selects the next bounded plan task)
                         |
                         v
                     next-task
                         |
                         v
       +--------------> /executor
       |      (implements, tests, and builds the change)
       |                 |
       |                 v
       |             /reviewer
       |      (independent requirements and risk review)
       |                 |
       |           +-----+-----------------------------+
       |           |                                   |
       |           | changes requested                 | approved
       |           v                                   v
       |      Fix findings                       /orchestrator
       |           |                    (runs the complete verification gate)
       +-----------+                                   |
       |                                         +-----+-----+
       |                                         |           |
       |                                         | failed    | passed
       |                                         v           v
       |                                    Fix findings  Task completed
       |                                         |
       +-----------------------------------------+
```

**Documentation provenance.** [`SPEC.md`](SPEC.md),
[`DATA-LAYER.md`](DATA-LAYER.md), and
[`REQUIRED-DECISIONS.md`](REQUIRED-DECISIONS.md) contain the product owner's
decisions—not AI slop. [`IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md) was
AI-generated from those files and reviewed against them.

**Building approach.** The orchestrator splits work into small changes; an
executor implements, tests, and builds; an independent reviewer/judge checks
the result; findings are fixed and re-reviewed until the verification gate
passes.
