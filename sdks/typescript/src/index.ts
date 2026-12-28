/**
 * Put the AgentTaint Gateway between an AI agent and its tools.
 *
 * Every decision is made by the `agenttaint-gateway` program; this package
 * starts it, talks to it and enforces what it says.
 */
export * from "./approval.ts";
export * from "./contracts.ts";
export * from "./gateway.ts";
export * from "./middleware.ts";
export { ProgramNotFound, findProgram } from "./programs.ts";
export * from "./sandbox.ts";
