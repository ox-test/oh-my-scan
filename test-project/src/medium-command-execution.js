{
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  function generateNamedReport(request, response, childProcess) {
    const reportName = request.params.reportName;
    const command = `report-tool --name=${reportName}`;
    childProcess.exec(command, () => response.end());
  }
}

{
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  function generateNamedReport(request, response, childProcess) {
    const reportName = request.params.reportName;
    const command = `report-tool --name=${reportName}`;
    childProcess.exec(command, () => response.end());
  }
}

{
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  function generateNamedReport(request, response, childProcess) {
    const reportName = request.params.reportName;
    const command = `report-tool --name=${reportName}`;
    childProcess.exec(command, () => response.end());
  }
}
