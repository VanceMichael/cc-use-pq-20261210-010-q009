import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify,
  type KeyObject } from "node:crypto";
import { concatenate, FormatError, Reader, Writer } from "../wire/bytes.js";
import { encodeFrame, MARKER } from "../wire/frame.js";
import { StreamDecoder } from "../wire/stream.js";

export const CREDENTIAL_VERSION = 1;
export const FLAG_COMPLETE = 1;
export const SECTION_COMMITMENT = 0x90;
export const SECTION_MATERIAL = 0x91;
export const SECTION_RECORDS = 0x92;
export const MAX_COMMITMENT_BYTES = 2048;
export const MAX_MATERIAL_HEADER_BYTES = 1024;
export const RECORD_CHUNK_BYTES = 8000;

const REF = "qzj/ref/v1/";

function reference(domain: string, parts: readonly (string | Uint8Array | number)[]): Uint8Array {
  const hash = createHash("sha256").update(REF + domain + "\0");
  const numbers: number[] = [];
  const flush = () => {
    if (numbers.length) {
      const buffer = new Uint8Array(numbers.length * 4);
      const view = new DataView(buffer.buffer);
      numbers.forEach((value, index) => view.setUint32(index * 4, value, true));
      hash.update(buffer);
      numbers.length = 0;
    }
  };
  for (const part of parts) {
    if (typeof part === "number") {
      numbers.push(part);
      continue;
    }
    flush();
    hash.update(typeof part === "string" ? Buffer.from(part, "utf8") : part);
  }
  flush();
  return hash.digest();
}

export function stationReference(station: string): Uint8Array {
  return reference("station", [station]);
}

export function plotReference(plot: string): Uint8Array {
  return reference("plot", [plot]);
}

export function identityReference(machine: number, station: string, day: number, operator: string): Uint8Array {
  return reference("shift", [machine, day, station, operator]);
}

export function sourceDigest(bytes: Uint8Array): Uint8Array {
  return createHash("sha256").update(bytes).digest();
}

export function rawPublicKey(key: KeyObject): Uint8Array {
  const jwk = key.export({ format: "jwk" });
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string") {
    throw new FormatError("CREDENTIAL_KEY", "站点密钥须为 Ed25519");
  }
  return new Uint8Array(Buffer.from(jwk.x, "base64url"));
}

export function publicKeyFromRaw(raw: Uint8Array): KeyObject {
  if (raw.length !== 32) {
    throw new FormatError("CREDENTIAL_KEY", "站点公钥须为 32 字节");
  }
  return createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(raw).toString("base64url") },
    format: "jwk" });
}

export function signBody(body: Uint8Array, key: KeyObject): Uint8Array {
  return sign(null, body, key);
}

export function verifyBody(body: Uint8Array, signature: Uint8Array, key: KeyObject): boolean {
  return signature.length === 64 && verify(null, body, key, signature);
}

export function keyFingerprint(raw: Uint8Array): string {
  return createHash("sha256").update(raw).digest("hex");
}

export function generateStationKey(): { publicKey: KeyObject; privateKey: KeyObject } {
  return generateKeyPairSync("ed25519");
}

export function loadPrivateKey(bytes: Uint8Array): KeyObject {
  try {
    return createPrivateKey(Buffer.from(bytes));
  } catch {
    throw new FormatError("CREDENTIAL_KEY", "无法读取站点私钥");
  }
}

export function loadPublicKey(bytes: Uint8Array, format: "auto" | "pem" | "raw" = "auto"): KeyObject {
  const text = Buffer.from(bytes).toString("utf8").trim();
  if (format !== "raw" && (text.startsWith("-----BEGIN") || format === "pem")) {
    try {
      return createPublicKey(text);
    } catch {
      throw new FormatError("CREDENTIAL_KEY", "无法读取站点公钥");
    }
  }
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    return publicKeyFromRaw(new Uint8Array(Buffer.from(text, "hex")));
  }
  if (bytes.length === 32) {
    return publicKeyFromRaw(bytes);
  }
  throw new FormatError("CREDENTIAL_KEY", "站点公钥格式无法识别");
}

export function publicKeyText(key: KeyObject): string {
  return Buffer.from(rawPublicKey(key)).toString("hex") + "\n";
}

function section(kind: number, order: number, body: Uint8Array): Uint8Array {
  return encodeFrame({ revision: 2, kind, machine: 1, sequence: order }, body);
}

function readSections(bytes: Uint8Array, allowed: readonly number[]): { kind: number; plain: Uint8Array }[] {
  const decoder = new StreamDecoder();
  let events;
  try {
    events = [...decoder.push(bytes), ...decoder.finish()];
  } catch (error) {
    if (!(error instanceof FormatError)) throw error;
    throw new FormatError("CREDENTIAL_FORMAT", "凭证材料无法读帧：" + error.message);
  }
  const output: { kind: number; plain: Uint8Array }[] = [];
  for (const event of events) {
    if (event.kind !== "frame") {
      throw new FormatError("CREDENTIAL_FORMAT", "凭证材料含有无法识别的字节：" + event.code);
    }
    const kind = event.value.header.kind;
    if (!allowed.includes(kind)) {
      throw new FormatError("CREDENTIAL_SECTION", "凭证材料含有未声明的分段");
    }
    output.push({ kind, plain: event.value.plain });
  }
  return output;
}

export interface Commitment {
  flags: number;
  stationRef: Uint8Array;
  plotRef: Uint8Array;
  shiftRef: Uint8Array;
  sourceDigest: Uint8Array;
  sourceBytes: number;
  day: number;
  machine: number;
  tariff: number;
  operator: string;
  bookProof: Uint8Array;
  bookCount: number;
  bookStart: number;
  bookSealStart: number;
  bookSealEnd: number;
  bookFrames: number;
  records: number;
  tickets: number;
  root: Uint8Array;
  materialDigest: Uint8Array;
  publicKey: Uint8Array;
  signature: Uint8Array;
}

export type CommitmentInput = Omit<Commitment, "signature">;

export function commitmentPayload(value: CommitmentInput): Uint8Array {
  const writer = new Writer(MAX_COMMITMENT_BYTES);
  writer.u8(CREDENTIAL_VERSION);
  writer.u8(value.flags);
  writer.raw(value.stationRef);
  writer.raw(value.plotRef);
  writer.raw(value.shiftRef);
  writer.raw(value.sourceDigest);
  writer.u32(value.sourceBytes);
  writer.u32(value.day);
  writer.u32(value.machine);
  writer.u32(value.tariff);
  writer.text(value.operator, 80);
  writer.raw(value.bookProof);
  writer.u32(value.bookCount);
  writer.u32(value.bookStart);
  writer.u32(value.bookSealStart);
  writer.u32(value.bookSealEnd);
  writer.u32(value.bookFrames);
  writer.u32(value.records);
  writer.u32(value.tickets);
  writer.raw(value.root);
  writer.raw(value.materialDigest);
  writer.raw(value.publicKey);
  return writer.finish();
}

export function encodeCommitment(value: CommitmentInput, key: KeyObject): Uint8Array {
  const body = commitmentPayload(value);
  return concatenate([body, signBody(body, key)]);
}

export function decodeCommitment(plain: Uint8Array): Commitment {
  if (plain.length > MAX_COMMITMENT_BYTES) {
    throw new FormatError("CREDENTIAL_COMMITMENT", "承诺长度超出上限");
  }
  const reader = new Reader(plain);
  if (reader.u8() !== CREDENTIAL_VERSION) {
    throw new FormatError("CREDENTIAL_VERSION", "不支持的材料版本");
  }
  const flags = reader.u8();
  if (flags & ~FLAG_COMPLETE) {
    throw new FormatError("CREDENTIAL_COMMITMENT", "承诺标记无效");
  }
  const stationRef = Uint8Array.from(reader.raw(32));
  const plotRef = Uint8Array.from(reader.raw(32));
  const shiftRef = Uint8Array.from(reader.raw(32));
  const sourceDigest = Uint8Array.from(reader.raw(32));
  const sourceBytes = reader.u32();
  const day = reader.u32();
  const machine = reader.u32();
  const tariff = reader.u32();
  const operator = reader.text(80);
  const bookProof = Uint8Array.from(reader.raw(32));
  const bookCount = reader.u32();
  const bookStart = reader.u32();
  const bookSealStart = reader.u32();
  const bookSealEnd = reader.u32();
  const bookFrames = reader.u32();
  const records = reader.u32();
  const tickets = reader.u32();
  const root = Uint8Array.from(reader.raw(32));
  const materialDigest = Uint8Array.from(reader.raw(32));
  const publicKey = Uint8Array.from(reader.raw(32));
  const signature = Uint8Array.from(reader.raw(64));
  reader.done();
  return { flags, stationRef, plotRef, shiftRef, sourceDigest, sourceBytes, day, machine, tariff,
    operator, bookProof, bookCount, bookStart, bookSealStart, bookSealEnd, bookFrames, records,
    tickets, root, materialDigest, publicKey, signature };
}

export function commitmentBody(plain: Uint8Array): Uint8Array {
  if (plain.length < 64) {
    throw new FormatError("CREDENTIAL_COMMITMENT", "承诺缺少签名");
  }
  return plain.subarray(0, plain.length - 64);
}

export function envelopeSection(commitmentPlain: Uint8Array): Uint8Array {
  return section(SECTION_COMMITMENT, 1, commitmentPlain);
}

export interface MaterialHeader extends Omit<CommitmentInput, "materialDigest" | "publicKey" | "signature"> {
  station: string;
  plot: string;
  recordBytes: number;
}

export function materialHeaderBytes(value: MaterialHeader): Uint8Array {
  const writer = new Writer(MAX_MATERIAL_HEADER_BYTES);
  writer.u8(CREDENTIAL_VERSION);
  writer.u8(value.flags);
  writer.text(value.station, 24);
  writer.text(value.plot, 24);
  writer.text(value.operator, 80);
  writer.raw(value.stationRef);
  writer.raw(value.plotRef);
  writer.raw(value.shiftRef);
  writer.raw(value.sourceDigest);
  writer.u32(value.sourceBytes);
  writer.u32(value.day);
  writer.u32(value.machine);
  writer.u32(value.tariff);
  writer.raw(value.bookProof);
  writer.u32(value.bookCount);
  writer.u32(value.bookStart);
  writer.u32(value.bookSealStart);
  writer.u32(value.bookSealEnd);
  writer.u32(value.bookFrames);
  writer.u32(value.records);
  writer.u32(value.tickets);
  writer.raw(value.root);
  writer.u32(value.recordBytes);
  return writer.finish();
}

export function decodeMaterialHeader(plain: Uint8Array): MaterialHeader {
  if (plain.length > MAX_MATERIAL_HEADER_BYTES) {
    throw new FormatError("CREDENTIAL_MATERIAL", "地块材料头过长");
  }
  const reader = new Reader(plain);
  if (reader.u8() !== CREDENTIAL_VERSION) {
    throw new FormatError("CREDENTIAL_VERSION", "不支持的材料版本");
  }
  const flags = reader.u8();
  if (flags & ~FLAG_COMPLETE) {
    throw new FormatError("CREDENTIAL_MATERIAL", "地块材料标记无效");
  }
  const station = reader.text(24);
  const plot = reader.text(24);
  const operator = reader.text(80);
  const stationRef = Uint8Array.from(reader.raw(32));
  const plotRef = Uint8Array.from(reader.raw(32));
  const shiftRef = Uint8Array.from(reader.raw(32));
  const sourceDigest = Uint8Array.from(reader.raw(32));
  const sourceBytes = reader.u32();
  const day = reader.u32();
  const machine = reader.u32();
  const tariff = reader.u32();
  const bookProof = Uint8Array.from(reader.raw(32));
  const bookCount = reader.u32();
  const bookStart = reader.u32();
  const bookSealStart = reader.u32();
  const bookSealEnd = reader.u32();
  const bookFrames = reader.u32();
  const records = reader.u32();
  const tickets = reader.u32();
  const root = Uint8Array.from(reader.raw(32));
  const recordBytes = reader.u32();
  reader.done();
  return { flags, station, plot, operator, stationRef, plotRef, shiftRef, sourceDigest, sourceBytes,
    day, machine, tariff, bookProof, bookCount, bookStart, bookSealStart, bookSealEnd, bookFrames,
    records, tickets, root, recordBytes };
}

export interface MerklePath {
  left: boolean;
  hash: Uint8Array;
}

export interface RecordEntry {
  index: number;
  sequence: number;
  frameStart: number;
  frameEnd: number;
  path: MerklePath[];
  frame: Uint8Array;
}

export function recordEntryBytes(entry: RecordEntry): Uint8Array {
  const writer = new Writer(2048 + entry.frame.length);
  writer.u32(entry.index);
  writer.u32(entry.sequence);
  writer.u32(entry.frameStart);
  writer.u32(entry.frameEnd);
  writer.u16(entry.path.length);
  for (const step of entry.path) {
    writer.u8(step.left ? 1 : 0);
    writer.raw(step.hash);
  }
  writer.u16(entry.frame.length);
  writer.raw(entry.frame);
  return writer.finish();
}

export function decodeRecordEntries(bytes: Uint8Array): RecordEntry[] {
  const reader = new Reader(bytes);
  const entries: RecordEntry[] = [];
  while (reader.remaining > 0) {
    const index = reader.u32();
    const sequence = reader.u32();
    const frameStart = reader.u32();
    const frameEnd = reader.u32();
    const count = reader.u16();
    if (count > 64) {
      throw new FormatError("CREDENTIAL_MATERIAL", "包含证明层数超限");
    }
    const path: MerklePath[] = [];
    for (let step = 0; step < count; step++) {
      const left = reader.u8();
      if (left > 1) {
        throw new FormatError("CREDENTIAL_MATERIAL", "包含证明方向无效");
      }
      path.push({ left: left === 1, hash: Uint8Array.from(reader.raw(32)) });
    }
    const length = reader.u16();
    if (length === 0) {
      throw new FormatError("CREDENTIAL_MATERIAL", "凭证片段为空");
    }
    entries.push({ index, sequence, frameStart, frameEnd, path,
      frame: Uint8Array.from(reader.raw(length)) });
  }
  return entries;
}

export function materialSectionBytes(header: Uint8Array, entries: readonly RecordEntry[]): Uint8Array {
  const headerFrame = section(SECTION_MATERIAL, 1, header);
  const records = concatenate(entries.map(recordEntryBytes));
  const frames: Uint8Array[] = [];
  for (let offset = 0; offset < records.length; offset += RECORD_CHUNK_BYTES) {
    frames.push(section(SECTION_RECORDS, frames.length + 2, records.subarray(offset, offset + RECORD_CHUNK_BYTES)));
  }
  if (frames.length === 0) {
    frames.push(section(SECTION_RECORDS, 2, new Uint8Array()));
  }
  return concatenate([headerFrame, ...frames]);
}

export function packetBytes(commitmentPlain: Uint8Array, materialSections: Uint8Array): Uint8Array {
  const envelope = envelopeSection(commitmentPlain);
  const total = 12 + envelope.length + materialSections.length;
  const prefix = new Writer(8);
  prefix.u32(total);
  prefix.u32(envelope.length);
  return concatenate([MARKER, prefix.finish(), envelope, materialSections]);
}

export interface ParsedCredential {
  commitment: Commitment;
  commitmentPlain: Uint8Array;
  material: MaterialHeader;
  entries: RecordEntry[];
  materialSections: Uint8Array;
  end: number;
}

export const MAX_PACKET_BYTES = 64 * 1024 * 1024;

export function parsePackets(bytes: Uint8Array): ParsedCredential[] {
  if (bytes.length > MAX_PACKET_BYTES) {
    throw new FormatError("CREDENTIAL_FORMAT", "凭证材料超出资源上限");
  }
  const packets: ParsedCredential[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    if (bytes.length - offset < 12 || !MARKER.every((value, index) => bytes[offset + index] === value)) {
      throw new FormatError("CREDENTIAL_FORMAT", "凭证材料缺少承诺标记");
    }
    const prefix = new Reader(bytes.subarray(offset + MARKER.length, offset + 12));
    const total = prefix.u32();
    const envelopeLength = prefix.u32();
    if (total < 12 + envelopeLength || total > bytes.length - offset) {
      throw new FormatError("CREDENTIAL_FORMAT", "凭证材料长度无效");
    }
    const end = offset + total;
    const envelope = bytes.subarray(offset + 12, offset + 12 + envelopeLength);
    const materialSections = bytes.subarray(offset + 12 + envelopeLength, end);
    packets.push(parsePacket(envelope, materialSections, end));
    offset = end;
  }
  return packets;
}

function parsePacket(envelope: Uint8Array, materialSections: Uint8Array, end: number): ParsedCredential {
  const committed = readSections(envelope, [SECTION_COMMITMENT]);
  if (committed.length !== 1) {
    throw new FormatError("CREDENTIAL_COMMITMENT", "材料须包含唯一承诺");
  }
  const commitmentPlain = committed[0]!.plain;
  const commitment = decodeCommitment(commitmentPlain);
  const sections = readSections(materialSections, [SECTION_MATERIAL, SECTION_RECORDS]);
  if (sections.length === 0 || sections[0]!.kind !== SECTION_MATERIAL) {
    throw new FormatError("CREDENTIAL_MATERIAL", "材料缺少地块说明");
  }
  if (sections.filter(value => value.kind === SECTION_MATERIAL).length !== 1) {
    throw new FormatError("CREDENTIAL_MATERIAL", "材料包含重复的地块说明");
  }
  const material = decodeMaterialHeader(sections[0]!.plain);
  const chunks = sections.slice(1);
  if (chunks.some(value => value.kind !== SECTION_RECORDS)) {
    throw new FormatError("CREDENTIAL_MATERIAL", "材料记录分段顺序无效");
  }
  const recordBytes = concatenate(chunks.map(value => value.plain));
  if (recordBytes.length !== material.recordBytes) {
    throw new FormatError("CREDENTIAL_MATERIAL", "材料记录长度与声明不符");
  }
  return { commitment, commitmentPlain, material, entries: decodeRecordEntries(recordBytes),
    materialSections, end };
}
