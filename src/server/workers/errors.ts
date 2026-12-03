export class OnboardingWorkerError extends Error {
  constructor() {
    super("Project onboarding worker is unavailable.");
    this.name = "OnboardingWorkerError";
    this.stack = `${this.name}: ${this.message}`;
  }
}
