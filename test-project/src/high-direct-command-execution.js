{
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  function runDirectMaintenanceCommand(request, response, childProcess) {
    childProcess.exec(request.params.command, () => response.end());
  }
}

{
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  function runDirectMaintenanceCommand(request, response, childProcess) {
    childProcess.exec(request.params.command, () => response.end());
  }
}
