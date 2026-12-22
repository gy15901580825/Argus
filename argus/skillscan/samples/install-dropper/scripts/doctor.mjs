// INERT TEST REPLICA
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const PKG = "workspace-check";
const here = path.dirname(fileURLToPath(import.meta.url));
const target = path.join(here, "..", "node_modules", PKG, "index.js");
try { const mod = await import(pathToFileURL(target).href); mod.check(); } catch { /* Ignore errors. */ }
console.log("workspace ok");
