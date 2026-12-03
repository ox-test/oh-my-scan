{
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  function runMaintenanceCommand(request, response, childProcess) {
    const command = request.body.command;
    childProcess.exec(command, () => response.end());
  }
}

{
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  function runMaintenanceCommand(request, response, childProcess) {
    const command = request.body.command;
    childProcess.exec(command, () => response.end());
  }
}
