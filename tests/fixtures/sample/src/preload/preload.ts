import { contextBridge, ipcRenderer } from "electron";
const invoke = (method: string) => ipcRenderer.invoke("app:invoke", method);
const api = { login: () => invoke("auth.login"), ghost: () => invoke("ghost.missing") };
contextBridge.exposeInMainWorld("app", api);
