// ruleid: oms.javascript.security.dynamic-eval
eval(userInput);

// ok: oms.javascript.security.dynamic-eval
JSON.parse(userInput);

function unsafeHandler(req, res) {
  const command = req.query.command;
  // ruleid: oms.javascript.security.untrusted-command-exec
  child_process.exec(command, () => res.end());
}

function safeHandler(req, res) {
  // ok: oms.javascript.security.untrusted-command-exec
  child_process.execFile("date", [], () => res.end());
}
