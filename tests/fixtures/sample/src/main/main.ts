import { app, ipcMain } from "electron";
import { spawn } from "node:child_process";
ipcMain.handle("app:invoke", async (_e, method: string) => method);
void app.whenReady().then(() => { spawn("engine-bin", []); });
const dir = process.env.DATA_DIR;
