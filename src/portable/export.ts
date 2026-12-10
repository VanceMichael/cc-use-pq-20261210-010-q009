import { createHash, type KeyObject } from "node:crypto";
import { FormatError } from "../wire/bytes.js";
import { codes, type Frame } from "../wire/frame.js";
import { StreamDecoder, type Span } from "../wire/stream.js";
import { decodeRecord } from "../records/codec.js";
import { ArchiveReader, type ClosedShift } from "../audit/archive.js";
import type { Shift } from "../records/model.js";
import { frameDigest } from "../audit/proof.js";
import { buildMerkle, merkleProof } from "./merkle.js";
import {
  commitmentPayload, FLAG_COMPLETE, identityReference, materialHeaderBytes, materialSectionBytes,
  packetBytes, plotReference, rawPublicKey, signBody, sourceDigest, stationReference,
  type CommitmentInput, type MaterialHeader, type RecordEntry,
} from "./format.js";

export const MAX_EXPORT_SHIFTS = 512;

export interface CredentialQuery {
  station: string;
  plot: string;
  day?: number;
}

export interface ExportBook {
  station: string;
  plot: string;
  day: number;
  machine: number;
  tickets: number;
  records: number;
  bookFrames: number;
  bookStart: number;
  bookSealStart: number;
  bookSealEnd: number;
  totalCents: number;
  confirmedTickets: number;
  withdrawnTickets: number;
}

export interface ExportOptions {
  /** Keep only correction and void frames, omitting the opening job. */
  partial?: boolean;
}

export interface ExportResult {
  kind: "issued";
  sourceBytes: number;
  sourceDigest: string;
  packetBytes: number;
  books: ExportBook[];
}

interface Scanned {
  location: Span;
  sequence: number;
  machine: number;
  kind: number;
  frame: Frame;
  ticket?: string;
}

function scan(bytes: Uint8Array): Scanned[] {
  const decoder = new StreamDecoder();
  const events = [...decoder.push(bytes), ...decoder.finish()];
  const output: Scanned[] = [];
  for (const event of events) {
    if (event.kind !== "frame") {
      throw new FormatError("CREDENTIAL_SOURCE", "原件未通过核对：" + event.code);
    }
    const record = decodeRecord(event.value);
    output.push({ location: event.location, sequence: event.value.header.sequence,
      machine: event.value.header.machine, kind: event.value.header.kind, frame: event.value,
      ...(record.kind === "job" || record.kind === "correction" || record.kind === "void"
        ? { ticket: record.ticket } : {}) });
  }
  return output;
}

function audited(bytes: Uint8Array): ClosedShift[] {
  const reader = new ArchiveReader();
  const events = [...reader.push(bytes), ...reader.finish()];
  const bad = events.find(event => event.kind === "notice");
  if (bad && bad.kind === "notice") {
    throw new FormatError("CREDENTIAL_SOURCE", "原件未通过封册核对：" + bad.code);
  }
  return events.filter((event): event is ClosedShift => event.kind === "closed");
}

function bookLeaves(book: ClosedShift, frames: readonly Scanned[]): Scanned[] {
  const inside = frames.filter(frame => frame.machine === book.machine &&
    frame.location.start >= book.start.start && frame.location.end <= book.seal.start)
    .sort((left, right) => left.location.start - right.location.start);
  if (inside.length === 0) {
    throw new FormatError("CREDENTIAL_SOURCE", "找不到已封作业册的原始帧");
  }
  inside.forEach((frame, position) => {
    if (frame.sequence !== position + 1) {
      throw new FormatError("CREDENTIAL_SOURCE", "作业册原始帧序号不连续");
    }
  });
  if (inside[0]!.kind !== codes.shift) {
    throw new FormatError("CREDENTIAL_SOURCE", "作业册缺少起始凭证");
  }
  return inside;
}

function entrySize(entry: RecordEntry): number {
  return 4 + 4 + 4 + 4 + 2 + entry.path.length * 33 + 2 + entry.frame.length;
}

function shiftOf(leaves: readonly Scanned[]): Shift {
  const record = decodeRecord(leaves[0]!.frame);
  if (record.kind !== "shift") {
    throw new FormatError("CREDENTIAL_SOURCE", "作业册起始凭证无效");
  }
  return record;
}

function selectChains(book: ClosedShift, leaves: readonly Scanned[], plot: string): {
  selected: Scanned[][]; tickets: number; active: number; totalCents: number;
} {
  // `selected` is mutable here so the partial option may drop opening frames.
  const wanted = new Set(book.bill.tickets.filter(ticket => ticket.plot === plot).map(ticket => ticket.ticket));
  const chains = new Map<string, Scanned[]>();
  for (const frame of leaves) {
    if (!frame.ticket || !wanted.has(frame.ticket)) {
      continue;
    }
    if (frame.kind !== codes.job && frame.kind !== codes.correction && frame.kind !== codes.void) {
      throw new FormatError("CREDENTIAL_SOURCE", "作业凭证明细帧类别异常");
    }
    const chain = chains.get(frame.ticket) ?? [];
    chain.push(frame);
    chains.set(frame.ticket, chain);
  }
  if (chains.size !== wanted.size) {
    throw new FormatError("CREDENTIAL_SOURCE", "作业册明细与台账不一致");
  }
  for (const [ticket, chain] of chains) {
    const ordered = chain.slice().sort((left, right) => left.sequence - right.sequence);
    if (ordered[0]!.kind !== codes.job) {
      throw new FormatError("CREDENTIAL_SOURCE", ticket + "：明细缺少起始凭证");
    }
    for (const frame of ordered.slice(1)) {
      if (frame.kind === codes.job) {
        throw new FormatError("CREDENTIAL_SOURCE", ticket + "：明细出现重复起始凭证");
      }
    }
  }
  const selected: Scanned[][] = [...chains.values()]
    .sort((left, right) => left[0]!.sequence - right[0]!.sequence);
  const active = book.bill.tickets.filter(ticket => ticket.plot === plot && !ticket.voided);
  return {
    selected,
    tickets: chains.size,
    active: active.length,
    totalCents: active.reduce((sum, ticket) => sum + ticket.feeCents, 0),
  };
}

function buildPacket(bytes: Uint8Array, book: ClosedShift, leaves: readonly Scanned[],
                    plot: string, key: KeyObject, options: ExportOptions): {
  bytes: Uint8Array; summary: ExportBook;
} {
  const chosen = selectChains(book, leaves, plot);
  if (options.partial) {
    chosen.selected = chosen.selected.map(chain => chain.filter(frame => frame.kind !== codes.job));
    if (chosen.selected.every(chain => chain.length === 0)) {
      throw new FormatError("CREDENTIAL_PARTIAL", "没有可单独成立的非起始凭证");
    }
    chosen.selected = chosen.selected.filter(chain => chain.length > 0);
    chosen.tickets = chosen.selected.length;
  }
  const tree = buildMerkle(leaves.map(frame => frameDigest(frame.frame.header, frame.frame.plain)));
  const bySequence = new Map(leaves.map((frame, index) => [frame.sequence, { frame, index }]));
  const entries: RecordEntry[] = [];
  for (const chain of chosen.selected) {
    for (const frame of chain) {
      const found = bySequence.get(frame.sequence);
      if (!found) {
        throw new FormatError("CREDENTIAL_SOURCE", "找不到作业凭证明细帧");
      }
      entries.push({
        index: found.index,
        sequence: found.frame.sequence,
        frameStart: found.frame.location.start,
        frameEnd: found.frame.location.end,
        path: merkleProof(tree, found.index),
        frame: Uint8Array.from(bytes.subarray(found.frame.location.start, found.frame.location.end)),
      });
    }
  }
  entries.sort((left, right) => left.index - right.index);
  const shift = shiftOf(leaves);
  const header: MaterialHeader = {
    flags: options.partial ? 0 : FLAG_COMPLETE,
    station: shift.station,
    plot,
    operator: shift.operator,
    stationRef: stationReference(shift.station),
    plotRef: plotReference(plot),
    shiftRef: identityReference(book.machine, shift.station, shift.day, shift.operator),
    sourceDigest: sourceDigest(bytes),
    sourceBytes: bytes.length,
    day: shift.day,
    machine: book.machine,
    tariff: shift.tariff,
    bookProof: Buffer.from(book.proof, "hex"),
    bookCount: book.entries,
    bookStart: book.start.start,
    bookSealStart: book.seal.start,
    bookSealEnd: book.seal.end,
    bookFrames: leaves.length,
    records: entries.length,
    tickets: chosen.tickets,
    root: tree.root,
    recordBytes: 0,
  };
  header.recordBytes = entries.reduce((sum, entry) => sum + entrySize(entry), 0);
  const sections = materialSectionBytes(materialHeaderBytes(header), entries);
  const materialDigest = createHash("sha256").update(sections).digest();
  const value: CommitmentInput = {
    flags: header.flags,
    stationRef: header.stationRef,
    plotRef: header.plotRef,
    shiftRef: header.shiftRef,
    sourceDigest: header.sourceDigest,
    sourceBytes: header.sourceBytes,
    day: header.day,
    machine: header.machine,
    tariff: header.tariff,
    operator: header.operator,
    bookProof: header.bookProof,
    bookCount: header.bookCount,
    bookStart: header.bookStart,
    bookSealStart: header.bookSealStart,
    bookSealEnd: header.bookSealEnd,
    bookFrames: header.bookFrames,
    records: header.records,
    tickets: header.tickets,
    root: header.root,
    materialDigest,
    publicKey: rawPublicKey(key),
  };
  const body = commitmentPayload(value);
  const signature = signBody(body, key);
  const commitment = new Uint8Array(body.length + signature.length);
  commitment.set(body);
  commitment.set(signature, body.length);
  return {
    bytes: packetBytes(commitment, sections),
    summary: {
      station: shift.station,
      plot,
      day: shift.day,
      machine: book.machine,
      tickets: chosen.tickets,
      records: entries.length,
      bookFrames: leaves.length,
      bookStart: book.start.start,
      bookSealStart: book.seal.start,
      bookSealEnd: book.seal.end,
      totalCents: chosen.totalCents,
      confirmedTickets: chosen.active,
      withdrawnTickets: chosen.tickets - chosen.active,
    },
  };
}

export function exportCredentialBytes(bytes: Uint8Array, query: CredentialQuery, key: KeyObject,
                                     options: ExportOptions = {}): {
  bytes: Uint8Array; result: ExportResult;
} {
  const books = audited(bytes);
  if (books.length === 0) {
    throw new FormatError("CREDENTIAL_EMPTY", "未找到已验证的封册作业");
  }
  if (books.length > MAX_EXPORT_SHIFTS) {
    throw new FormatError("CREDENTIAL_LIMIT", "导出涉及的封册数量超出上限");
  }
  const frames = scan(bytes);
  const packets: Uint8Array[] = [];
  const summaries: ExportBook[] = [];
  for (const book of books) {
    if (book.bill.station !== query.station || (query.day !== undefined && book.bill.day !== query.day)) {
      continue;
    }
    if (!book.bill.tickets.some(ticket => ticket.plot === query.plot)) {
      continue;
    }
    const built = buildPacket(bytes, book, bookLeaves(book, frames), query.plot, key, options);
    packets.push(built.bytes);
    summaries.push(built.summary);
  }
  if (packets.length === 0) {
    throw new FormatError("CREDENTIAL_ABSENT", "查询范围内没有本地块的已封作业");
  }
  const total = new Uint8Array(packets.reduce((sum, value) => sum + value.length, 0));
  let offset = 0;
  for (const item of packets) {
    total.set(item, offset);
    offset += item.length;
  }
  return {
    bytes: total,
    result: {
      kind: "issued",
      sourceBytes: bytes.length,
      sourceDigest: Buffer.from(sourceDigest(bytes)).toString("hex"),
      packetBytes: total.length,
      books: summaries,
    },
  };
}

export function exportCredential(bytes: Uint8Array, query: CredentialQuery, key: KeyObject,
                                 options: ExportOptions = {}): ExportResult {
  return exportCredentialBytes(bytes, query, key, options).result;
}
