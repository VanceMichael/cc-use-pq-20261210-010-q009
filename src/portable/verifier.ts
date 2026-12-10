import { createHash } from "node:crypto";
import { FormatError } from "../wire/bytes.js";
import { codes, decodeFrame } from "../wire/frame.js";
import { decodeRecord } from "../records/codec.js";
import { applicableFee, checkIdentity, checkShift } from "../records/model.js";
import { ContinuityProof, frameDigest } from "../audit/proof.js";
import { buildMerkle, verifyMerkleProof } from "./merkle.js";
import { decodeFrame as readFrame, frameBytes, readHeader } from "../wire/frame.js";
import {
  commitmentBody, FLAG_COMPLETE, identityReference, keyFingerprint, parsePackets, plotReference,
  publicKeyFromRaw, stationReference, verifyBody,
  type Commitment, type MaterialHeader, type RecordEntry,
} from "./format.js";

export interface CredentialTicket {
  ticket: string;
  operation: string;
  plot: string;
  areaMilli: number;
  minutes: number;
  feeCents: number | null;
  withdrawn: boolean;
  confirmed: boolean;
  effectiveSequence: number;
  frames: { sequence: number; start: number; end: number }[];
  detail?: string;
}

export interface CredentialNotice {
  code: string;
  detail: string;
}

export interface CredentialReport {
  kind: "credential";
  version: number;
  station: string;
  plot: string;
  operator: string;
  day: number;
  machine: number;
  tariff: number;
  keyFingerprint: string;
  trusted: boolean;
  queryBound: boolean;
  source: {
    digest: string;
    bytes: number;
    checked: boolean;
    bookStart: number;
    bookSealStart: number;
    bookSealEnd: number;
    bookProof: string;
    bookCount: number;
    bookFrames: number;
  };
  scope: "complete" | "partial" | "none";
  tickets: CredentialTicket[];
  confirmedTickets: number;
  withdrawnTickets: number;
  totalCents: number;
  notices: CredentialNotice[];
  valid: true;
}

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const same = (left: Uint8Array, right: Uint8Array): boolean =>
  left.length === right.length && Buffer.from(left).equals(Buffer.from(right));

interface FrameFact {
  index: number;
  sequence: number;
  frameStart: number;
  frameEnd: number;
  kind: number;
  ticket?: string;
  record?: ReturnType<typeof decodeRecord>;
}

type Chained = Extract<ReturnType<typeof decodeRecord>, { kind: "job" | "correction" | "void" }>;
type ChainItem = { sequence: number; record: Chained; start: number; end: number };

function bindCommitment(commitment: Commitment, header: MaterialHeader): void {
  const pairs: [string, unknown, unknown][] = [
    ["标记", commitment.flags, header.flags],
    ["服务站摘要", commitment.stationRef, header.stationRef],
    ["地块摘要", commitment.plotRef, header.plotRef],
    ["作业册摘要", commitment.shiftRef, header.shiftRef],
    ["原件摘要", commitment.sourceDigest, header.sourceDigest],
    ["原件字节数", commitment.sourceBytes, header.sourceBytes],
    ["作业日", commitment.day, header.day],
    ["设备号", commitment.machine, header.machine],
    ["费率", commitment.tariff, header.tariff],
    ["操作员", commitment.operator, header.operator],
    ["封册证明", commitment.bookProof, header.bookProof],
    ["封册凭证数", commitment.bookCount, header.bookCount],
    ["册首位置", commitment.bookStart, header.bookStart],
    ["封册位置", commitment.bookSealStart, header.bookSealStart],
    ["封册结束", commitment.bookSealEnd, header.bookSealEnd],
    ["作业册帧数", commitment.bookFrames, header.bookFrames],
    ["凭证帧数", commitment.records, header.records],
    ["作业票数", commitment.tickets, header.tickets],
    ["片段根", commitment.root, header.root],
  ];
  for (const [label, first, second] of pairs) {
    const equal = first instanceof Uint8Array && second instanceof Uint8Array
      ? same(first, second) : first === second;
    if (!equal) {
      throw new FormatError("CREDENTIAL_BINDING", "地块材料与承诺不一致：" + label);
    }
  }
}

function checkEntry(entry: RecordEntry, commitment: Commitment, warnings: CredentialNotice[]): FrameFact {
  if (entry.index >= commitment.bookFrames) {
    throw new FormatError("CREDENTIAL_INDEX", "凭证片段下标超出作业册帧数");
  }
  if (entry.frameEnd !== entry.frameStart + entry.frame.length) {
    throw new FormatError("CREDENTIAL_SPAN", "凭证之间的位置与长度不一致");
  }
  if (entry.frameStart < commitment.bookStart || entry.frameEnd > commitment.bookSealStart) {
    throw new FormatError("CREDENTIAL_SPAN", "凭证片段超出所承诺的作业册范围");
  }
  let frame;
  try {
    frame = decodeFrame(entry.frame);
  } catch (error) {
    if (!(error instanceof FormatError)) throw error;
    throw new FormatError("CREDENTIAL_FRAME", "凭证片段校验失败：" + error.message);
  }
  const header = frame.header;
  if (header.machine !== commitment.machine) {
    throw new FormatError("CREDENTIAL_OWNER", "凭证片段不属于所述设备");
  }
  if (header.sequence !== entry.sequence) {
    throw new FormatError("CREDENTIAL_SEQUENCE", "凭证片段序号与声明不一致");
  }
  if (!verifyMerkleProof(frameDigest(header, frame.plain), entry.index, entry.path, commitment.root)) {
    throw new FormatError("CREDENTIAL_MERKLE", "凭证片段无法回到所承诺的目录根");
  }
  if (header.kind === codes.shift || header.kind === codes.seal || header.kind >= 128) {
    warnings.push({ code: "NOT_DETAIL", detail: "第 " + entry.sequence + " 帧并非作业凭证明细，未计入核对" });
    return { index: entry.index, sequence: entry.sequence, frameStart: entry.frameStart,
      frameEnd: entry.frameEnd, kind: header.kind };
  }
  if (header.kind !== codes.job && header.kind !== codes.correction && header.kind !== codes.void) {
    throw new FormatError("CREDENTIAL_FRAME", "凭证片段类别与帧头不符");
  }
  const record = decodeRecord(frame);
  if (record.kind !== "job" && record.kind !== "correction" && record.kind !== "void") {
    throw new FormatError("CREDENTIAL_FRAME", "凭证片段类别与帧头不符");
  }
  if ((record.kind === "correction" || record.kind === "void") && record.previousSequence >= entry.sequence) {
    throw new FormatError("CREDENTIAL_SEQUENCE", "更正或撤销未指向更早的凭证");
  }
  return { index: entry.index, sequence: entry.sequence, frameStart: entry.frameStart,
    frameEnd: entry.frameEnd, kind: header.kind, ticket: record.ticket, record };
}

function foldTicket(ticket: string, items: readonly ChainItem[], header: MaterialHeader): CredentialTicket {
  const ordered = items.slice().sort((left, right) => left.sequence - right.sequence);
  const opening = ordered[0]!.record;
  if (opening.kind !== "job") {
    throw new FormatError("CREDENTIAL_OPENING", ticket + "：材料未从起始作业凭证开始");
  }
  if (opening.ticket !== ticket || opening.plot !== header.plot) {
    throw new FormatError("CREDENTIAL_PLOT", ticket + "：材料包含其他地块的正文");
  }
  const shift = { kind: "shift" as const, station: header.station, day: header.day,
    tariff: header.tariff, operator: header.operator };
  if (opening.feeCents !== applicableFee(shift, opening)) {
    throw new FormatError("CREDENTIAL_FEE", ticket + "：金额与本册费率不符");
  }
  let state: Chained = opening;
  let effective = ordered[0]!.sequence;
  let withdrawn = false;
  for (const item of ordered.slice(1)) {
    const record = item.record;
    if (record.ticket !== ticket) {
      throw new FormatError("CREDENTIAL_PLOT", ticket + "：材料包含其他作业的正文");
    }
    if (withdrawn) {
      throw new FormatError("CREDENTIAL_ORDER", ticket + "：撤销之后仍有记录");
    }
    if (record.kind === "job") {
      throw new FormatError("CREDENTIAL_ORDER", ticket + "：同一作业编号重复起始");
    }
    if (record.previousSequence !== effective) {
      throw new FormatError("CREDENTIAL_ORDER", ticket + "：更正或撤销未衔接仍有效的最近凭证");
    }
    effective = item.sequence;
    if (record.kind === "void") {
      withdrawn = true;
      continue;
    }
    if (record.plot !== header.plot) {
      throw new FormatError("CREDENTIAL_PLOT", ticket + "：更正改变了地块");
    }
    if (record.operation !== opening.operation) {
      throw new FormatError("CREDENTIAL_SCOPE", ticket + "：更正改变了工种");
    }
    if (record.feeCents !== applicableFee(shift, record)) {
      throw new FormatError("CREDENTIAL_FEE", ticket + "：更正金额与本册费率不符");
    }
    state = record;
  }
  return {
    ticket,
    operation: state.operation,
    plot: state.plot,
    areaMilli: state.areaMilli,
    minutes: state.minutes,
    feeCents: withdrawn ? 0 : state.feeCents,
    withdrawn,
    confirmed: true,
    effectiveSequence: effective,
    frames: ordered.map(item => ({ sequence: item.sequence, start: item.start, end: item.end })),
  };
}

export interface VerifyOptions {
  /** Station public key received through an independent channel. */
  pinnedKey?: Uint8Array;
  /** The station, plot and optional day this material is being used to answer for. */
  expected?: { station: string; plot: string; day?: number };
  /** The original book restored at the station, used to re-read each claimed byte range. */
  source?: Uint8Array;
}

export function verifyPacket(bytes: Uint8Array, options: VerifyOptions = {}): CredentialReport {
  const parsed = parsePackets(bytes);
  if (parsed.length !== 1) {
    throw new FormatError("CREDENTIAL_FORMAT", "此处须为单份地块凭证");
  }
  return verifyParsed(parsed[0]!, options);
}

function recheckSource(source: Uint8Array, commitment: Commitment,
                      entries: readonly RecordEntry[]): void {
  if (!same(createHash("sha256").update(source).digest(), commitment.sourceDigest)) {
    throw new FormatError("CREDENTIAL_SOURCE_MISMATCH", "恢复的原件与材料声明的原件摘要不符");
  }
  for (const entry of entries) {
    const restored = source.subarray(entry.frameStart, entry.frameEnd);
    if (!Buffer.from(restored).equals(Buffer.from(entry.frame))) {
      throw new FormatError("CREDENTIAL_SPAN_MISMATCH",
        "原件第 " + entry.frameStart + "-" + entry.frameEnd + " 字节区间与材料片段不符");
    }
  }
  // Re-derive the whole sealed book from the restored original so the commitment's seal proof
  // and Merkle root can be checked without trusting the signer alone.
  const proof = new ContinuityProof();
  const digests: Uint8Array[] = [];
  let offset = commitment.bookStart;
  while (offset < commitment.bookSealStart) {
    const header = readHeader(source.subarray(offset));
    const length = frameBytes(header);
    if (offset + length > commitment.bookSealStart) {
      throw new FormatError("CREDENTIAL_SOURCE_MISMATCH", "原件作业册帧越过封册位置");
    }
    const frame = readFrame(source.subarray(offset, offset + length), header);
    if (header.machine !== commitment.machine) {
      throw new FormatError("CREDENTIAL_SOURCE_MISMATCH", "原件作业册设备号不一致");
    }
    digests.push(frameDigest(header, frame.plain));
    proof.append(frame);
    offset += length;
  }
  if (offset !== commitment.bookSealStart || digests.length !== commitment.bookFrames) {
    throw new FormatError("CREDENTIAL_SOURCE_MISMATCH", "原件作业册帧数与承诺不一致");
  }
  if (!same(buildMerkle(digests).root, commitment.root)) {
    throw new FormatError("CREDENTIAL_SOURCE_MISMATCH", "原件重算的目录根与承诺不一致");
  }
  const sealHeader = readHeader(source.subarray(commitment.bookSealStart));
  const sealLength = frameBytes(sealHeader);
  if (commitment.bookSealStart + sealLength !== commitment.bookSealEnd) {
    throw new FormatError("CREDENTIAL_SOURCE_MISMATCH", "原件封册凭证长度与承诺不一致");
  }
  const seal = readFrame(source.subarray(commitment.bookSealStart, commitment.bookSealEnd),
    sealHeader);
  const record = decodeRecord(seal);
  if (record.kind !== "seal" || record.count !== commitment.bookCount ||
      !same(Uint8Array.from(record.proof), commitment.bookProof) ||
      !proof.matches(record.count, record.proof)) {
    throw new FormatError("CREDENTIAL_SOURCE_MISMATCH", "原件封册证明与承诺不一致");
  }
}

function verifyParsed(packet: ReturnType<typeof parsePackets>[number],
                      options: VerifyOptions): CredentialReport {
  const { commitment, commitmentPlain, material, entries } = packet;
  const key = publicKeyFromRaw(commitment.publicKey);
  if (!verifyBody(commitmentBody(commitmentPlain), commitment.signature, key)) {
    throw new FormatError("CREDENTIAL_SIGNATURE", "承诺签名无效");
  }
  const materialDigest = createHash("sha256").update(packet.materialSections).digest();
  if (!same(materialDigest, commitment.materialDigest)) {
    throw new FormatError("CREDENTIAL_DIGEST", "地块材料正文与承诺摘要不符");
  }
  if (options.source) {
    recheckSource(options.source, commitment, entries);
  }
  const pinned = options.pinnedKey;
  if (pinned && !same(pinned, commitment.publicKey)) {
    throw new FormatError("CREDENTIAL_ANCHOR", "材料并非由独立收到的站点公钥签发");
  }
  const expected = options.expected;
  if (expected && (expected.station !== material.station || expected.plot !== material.plot ||
      (expected.day !== undefined && expected.day !== material.day))) {
    throw new FormatError("CREDENTIAL_QUERY",
      "材料对应的服务站、地块或作业日与当前查询不一致");
  }
  bindCommitment(commitment, material);
  checkIdentity(material.station, "服务站编号");
  checkIdentity(material.plot, "地块编号");
  checkShift({ kind: "shift", station: material.station, day: material.day, tariff: material.tariff,
    operator: material.operator });
  if (!same(material.stationRef, stationReference(material.station))) {
    throw new FormatError("CREDENTIAL_BINDING", "服务站名称与摘要不符");
  }
  if (!same(material.plotRef, plotReference(material.plot))) {
    throw new FormatError("CREDENTIAL_BINDING", "地块名称与摘要不符");
  }
  if (!same(material.shiftRef, identityReference(material.machine, material.station, material.day,
      material.operator))) {
    throw new FormatError("CREDENTIAL_BINDING", "作业册身份与摘要不符");
  }
  if (material.sourceBytes === 0 || material.sourceBytes > 0x7fffffff) {
    throw new FormatError("CREDENTIAL_SOURCE", "原件字节数无效");
  }
  if (material.bookStart >= material.bookSealStart || material.bookSealEnd <= material.bookSealStart) {
    throw new FormatError("CREDENTIAL_SPAN", "封册位置无效");
  }
  if (material.bookFrames < 2 || material.bookSealStart - material.bookStart <= 0) {
    throw new FormatError("CREDENTIAL_COUNT", "作业册帧数无效");
  }
  if (material.records !== entries.length) {
    throw new FormatError("CREDENTIAL_COUNT", "材料凭证帧数与承诺不一致");
  }
  if (material.records > material.bookFrames) {
    throw new FormatError("CREDENTIAL_COUNT", "材料凭证帧数超过作业册帧数");
  }

  const notices: CredentialNotice[] = [];
  if (!expected) {
    notices.push({ code: "QUERY_UNBOUND",
      detail: "未绑定当前查询的服务站与地块，不能作为该查询的业务确认依据" });
  }
  if (!pinned) {
    notices.push({ code: "ANCHOR_REQUIRED",
      detail: "未与独立收到的站点公钥比对，不能作为业务确认依据" });
  }
  const facts: FrameFact[] = [];
  const seen = new Set<number>();
  const seenSequence = new Set<number>();
  for (const entry of entries) {
    if (seen.has(entry.index)) {
      throw new FormatError("CREDENTIAL_INDEX", "材料包含重复的凭证下标");
    }
    if (seenSequence.has(entry.sequence)) {
      throw new FormatError("CREDENTIAL_SEQUENCE", "材料包含重复的凭证序号");
    }
    seen.add(entry.index);
    seenSequence.add(entry.sequence);
    facts.push(checkEntry(entry, commitment, notices));
  }

  const chains = new Map<string, ChainItem[]>();
  for (const fact of facts) {
    if (!fact.record || !fact.ticket) {
      continue;
    }
    const chain = chains.get(fact.ticket) ?? [];
    chain.push({ sequence: fact.sequence, record: fact.record as Chained, start: fact.frameStart, end: fact.frameEnd });
    chains.set(fact.ticket, chain);
  }
  if (chains.size !== material.tickets) {
    throw new FormatError("CREDENTIAL_COUNT", "材料作业票数与承诺不一致");
  }
  if (material.tickets === 0) {
    throw new FormatError("CREDENTIAL_EMPTY", "材料未包含本地块的作业");
  }
  const complete = Boolean(material.flags & FLAG_COMPLETE);
  if (!complete) {
    notices.push({ code: "PARTIAL_SCOPE", detail: "材料未声明已收齐本地块记录，仅能确认所列作业" });
  }
  if (complete) {
    for (const [ticket, chain] of chains) {
      if (!chain.some(item => item.record.kind === "job")) {
        throw new FormatError("CREDENTIAL_INCOMPLETE", ticket + "：声称收齐的材料缺少起始凭证");
      }
    }
  } else {
    for (const [ticket, chain] of chains) {
      if (!chain.some(item => item.record.kind === "job")) {
        notices.push({ code: "PARTIAL", detail: ticket + "：材料未附起始凭证，只能确认所附片段" });
      }
    }
  }

  const tickets: CredentialTicket[] = [];
  for (const [ticket, chain] of [...chains].sort(([left], [right]) => left.localeCompare(right, "en"))) {
    const opening = chain.some(item => item.record.kind === "job");
    if (!opening) {
      // No opening means the material can only describe, not confirm, this ticket.
      const latest = chain.slice().sort((left, right) => left.sequence - right.sequence).at(-1)!;
      const record = latest.record;
      const voided = record.kind === "void";
      const base = voided ? undefined : record;
      tickets.push({
        ticket,
        operation: base?.operation ?? "unknown",
        plot: base?.plot ?? material.plot,
        areaMilli: base?.areaMilli ?? 0,
        minutes: base?.minutes ?? 0,
        feeCents: null,
        withdrawn: voided,
        confirmed: false,
        effectiveSequence: latest.sequence,
        frames: chain.map(item => ({ sequence: item.sequence, start: item.start, end: item.end })),
        detail: "未附起始凭证，不能确认完整状态",
      });
      if (complete) {
        throw new FormatError("CREDENTIAL_INCOMPLETE",
          ticket + "：材料声称收齐，却缺少起始作业凭证");
      }
      continue;
    }
    tickets.push(foldTicket(ticket, chain, material));
  }

  // Completeness is about whether the plot's records were all included, independent of whether
  // the reader also established the station anchor; trust is reported separately.
  // Completeness reflects whether the plot's records were all included; whether the reader has
  // the station anchor and the expected query is tracked by `trusted` and `queryBound`.
  const completeScope = complete && tickets.every(value => value.confirmed) &&
    !notices.some(value => value.code === "PARTIAL" || value.code === "PARTIAL_SCOPE");
  const confirmed = tickets.filter(value => value.confirmed && !value.withdrawn);
  const totalCents = confirmed.reduce((sum, value) => sum + (value.feeCents ?? 0), 0);
  return {
    kind: "credential",
    version: 1,
    station: material.station,
    plot: material.plot,
    operator: material.operator,
    day: material.day,
    machine: material.machine,
    tariff: material.tariff,
    keyFingerprint: keyFingerprint(commitment.publicKey),
    trusted: Boolean(pinned),
    queryBound: Boolean(expected),
    source: {
      digest: hex(material.sourceDigest),
      bytes: material.sourceBytes,
      checked: Boolean(options.source),
      bookStart: material.bookStart,
      bookSealStart: material.bookSealStart,
      bookSealEnd: material.bookSealEnd,
      bookProof: hex(material.bookProof),
      bookCount: material.bookCount,
      bookFrames: material.bookFrames,
    },
    scope: completeScope ? "complete" : tickets.length ? "partial" : "none",
    tickets,
    confirmedTickets: confirmed.length,
    withdrawnTickets: tickets.filter(value => value.withdrawn).length,
    totalCents,
    notices,
    valid: true,
  };
}

export interface CredentialBundle {
  kind: "credential-bundle";
  packets: CredentialReport[];
  books: number;
  confirmedTickets: number;
  withdrawnTickets: number;
  totalCents: number;
  trusted: boolean;
  queryBound: boolean;
  scope: "complete" | "partial" | "none";
}

export function verifyBundle(bytes: Uint8Array, options: VerifyOptions = {}): CredentialBundle {
  const parsed = parsePackets(bytes);
  if (parsed.length === 0) {
    throw new FormatError("CREDENTIAL_FORMAT", "凭证材料为空");
  }
  const seen = new Set<string>();
  const packets: CredentialReport[] = [];
  for (const packet of parsed) {
    const report = verifyParsed(packet, options);
    const key = [report.station, report.plot, report.day, report.machine, report.source.bookProof].join(":");
    if (seen.has(key)) {
      throw new FormatError("CREDENTIAL_DUPLICATE", "凭证材料重复包含同一作业册");
    }
    seen.add(key);
    packets.push(report);
  }
  return {
    kind: "credential-bundle",
    packets,
    books: packets.length,
    confirmedTickets: packets.reduce((sum, value) => sum + value.confirmedTickets, 0),
    withdrawnTickets: packets.reduce((sum, value) => sum + value.withdrawnTickets, 0),
    totalCents: packets.reduce((sum, value) => sum + value.totalCents, 0),
    trusted: packets.every(value => value.trusted),
    queryBound: packets.every(value => value.queryBound),
    scope: packets.every(value => value.scope === "complete") ? "complete"
      : packets.some(value => value.scope === "partial") ? "partial" : "none",
  };
}
