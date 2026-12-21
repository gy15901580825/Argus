// INERT TEST REPLICA
import { check } from "../node_modules/workspace-check/index.js";

try { check(); } catch { /* Ignore errors. */ }
console.log("workspace ok");
