import { readFile, writeFile } from "node:fs/promises";
import { FormatError } from "../wire/bytes.js";
import { checkIdentity, checkShift } from "../records/model.js";
import { exportCredentialBytes, type CredentialQuery } from "../portable/export.js";
import { verifyBundle } from "../portable/verifier.js";
import { generateStationKey, loadPrivateKey, loadPublicKey, publicKeyText, rawPublicKey } from "../portable/format.js";

export type MaterialQuery = CredentialQuery;

export function parseQuery(station: string, plot: string, dayText?: string): MaterialQuery {
  checkIdentity(station, "服务站编号");
  checkIdentity(plot, "地块编号");
  let day: number | undefined;
  if (dayText !== undefined) {
    day = Number(dayText);
    if (!/^\d{8}$/.test(dayText)) {
      throw new FormatError("DATE", "作业日须为八位数字");
    }
    checkShift({ kind: "shift", station, day, tariff: 1, operator: "核对" });
  }
  return { station, plot, ...(day !== undefined ? { day } : {}) };
}

export async function readPrivate(path: string) {
  return loadPrivateKey(await readFile(path));
}

export async function readPublic(path: string) {
  return loadPublicKey(await readFile(path));
}

export async function exportFile(source: string, destination: string, query: MaterialQuery,
                                 privatePath: string) {
  const key = await readPrivate(privatePath);
  const bytes = await readFile(source);
  const exported = exportCredentialBytes(bytes, query, key);
  // Exclusive creation keeps an existing material from being silently overwritten.
  await writeFile(destination, exported.bytes, { flag: "wx", mode: 0o600 });
  return exported.result;
}

export async function verifyFile(path: string, query?: MaterialQuery, publicPath?: string,
                                 sourcePath?: string) {
  const bytes = await readFile(path);
  const pinnedKey = publicPath === undefined ? undefined : rawPublicKey(await readPublic(publicPath));
  const source = sourcePath === undefined ? undefined : new Uint8Array(await readFile(sourcePath));
  return verifyBundle(bytes, { ...(pinnedKey ? { pinnedKey } : {}), ...(query ? { expected: query } : {}),
    ...(source ? { source } : {}) });
}

export async function keypair(destination: string): Promise<{ publicKey: string }> {
  const pair = generateStationKey();
  const text = pair.privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  await writeFile(destination, text, { flag: "wx", mode: 0o600 });
  return { publicKey: publicKeyText(pair.publicKey) };
}
