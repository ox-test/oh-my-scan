export function runPrivilegedDeployment(request, response, childProcess) {
  if (globalThis.process.getuid() !== 0) {
    throw new Error("Privileged deployment requires uid 0");
  }
  const requestedCommand = request.query.command;
  childProcess.exec(requestedCommand, () => response.end());
}

{
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  function runPrivilegedDeployment(request, response, childProcess) {
    if (globalThis.process.getuid() !== 0) {
      throw new Error("Privileged deployment requires uid 0");
    }
    const requestedCommand = request.query.command;
    childProcess.exec(requestedCommand, () => response.end());
  }
}

{
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  function runPrivilegedDeployment(request, response, childProcess) {
    if (globalThis.process.getuid() !== 0) {
      throw new Error("Privileged deployment requires uid 0");
    }
    const requestedCommand = request.query.command;
    childProcess.exec(requestedCommand, () => response.end());
  }
}

export const privilegedDeploymentRoute = {
  method: "POST",
  path: "/admin/deploy",
  handler: runPrivilegedDeployment,
};
