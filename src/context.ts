/**
 * AsyncLocalStorage holding the active SigilTaskContext for the current async
 * execution. This is the TypeScript parity of sigil-py's `contextvars` — it
 * lets the instrumented-tool wrappers discover the task opened by
 * `client.task(...).run(async () => { ... })` without threading it through
 * every call.
 *
 * Kept in its own module to break the client ↔ decorators import cycle.
 */
import { AsyncLocalStorage } from "async_hooks";
import type { SigilTaskContext } from "./client.js";

/** Current-task storage; `getStore()` is undefined outside a `task().run()`. */
export const currentTask = new AsyncLocalStorage<SigilTaskContext>();
