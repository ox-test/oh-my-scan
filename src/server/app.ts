import express, { type Express } from "express";
import { installApi, type ApiDependencies } from "./http/api.js";

export function createApp(dependencies?: ApiDependencies): Express {
  const app = express();
  app.disable("x-powered-by");
  installApi(app, dependencies);
  return app;
}
