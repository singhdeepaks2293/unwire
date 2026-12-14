import { spawn } from "node:child_process";
const METHODS = { login: "auth.login", logout: "auth.logout" };
declare function invoke(m: string): Promise<unknown>;
export function helper() { return 1; }
export function caller() { return helper(); }
export async function run(action: string, table: string) {
  spawn("worker --password=SUPERSECRETVALUE123", []);
  const a = await invoke(METHODS[action as keyof typeof METHODS]);
  const b = await invoke("ghost.missing");
  const q = "SELECT id FROM app_users WHERE id = ?";
  const dyn = `SELECT * FROM ${table}`;
  const note = "moved FROM legacy_system TO new_system after SELECT review";
  return [a, b, q, dyn, note];
}
