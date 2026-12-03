function dynamicCode(userCode) {
  eval(userCode);
}

function unsafeHandler(req, res) {
  const command = req.query.command;
  child_process.exec(command, () => res.end());
}
