import { ShiftIssuer } from "../audit/issuer.js";
import { ArchiveReader } from "../audit/archive.js";
import { concatenate } from "../wire/bytes.js";
import { applicableFee, type Job, type Record as Entry } from "../records/model.js";
import { exportCredentialBytes } from "../portable/export.js";
import { verifyPacket, type CredentialReport } from "../portable/verifier.js";
import { generateStationKey, rawPublicKey } from "../portable/format.js";
import type { KeyObject } from "node:crypto";

export const SYNTHETIC_TICKETS = 100;
export const SYNTHETIC_PLOTS = 30;
export const AMENDED_TICKET = "T-014";
export const AMENDED_PLOT = "P-04";
export const WITHDRAWN_TICKET = "T-057";
export const WITHDRAWN_PLOT = "P-13";
export const ABSENT_PLOT = "P-99";

export interface SyntheticBook {
  bytes: Uint8Array;
  key: KeyObject;
  ledger: {
    plot: string;
    ticket: string;
    feeCents: number;
    withdrawn: boolean;
    operation: string;
    areaMilli: number;
    minutes: number;
  }[];
  totalBytes: number;
  ticketCount: number;
  amendedSequence: number;
  withdrawnSequence: number;
  correctionSource: number;
}

function plotOf(index: number): string {
  // 100 tickets spread over 30 plots; the amended and withdrawn plots are fixed.
  if (index === 14) {
    return AMENDED_PLOT;
  }
  if (index === 57) {
    return WITHDRAWN_PLOT;
  }
  return "P-" + String((index % SYNTHETIC_PLOTS) + 20).padStart(2, "0");
}

export function syntheticBook(revision: 1 | 2 = 2): SyntheticBook {
  const key = generateStationKey().privateKey;
  const shift = { kind: "shift" as const, station: "RIDGE", day: 20261210, tariff: 750,
    operator: "段师傅" };
  const issuer = new ShiftIssuer(9, shift);
  const parts: Uint8Array[] = [issuer.start(revision)];
  const jobs: Job[] = [];
  for (let index = 1; index <= SYNTHETIC_TICKETS; index++) {
    const plot = plotOf(index);
    const areaMilli = 900 + (index % 7) * 150;
    const minutes = 20 + (index % 23);
    const job: Job = { kind: "job", ticket: "T-" + String(index).padStart(3, "0"), plot,
      operation: (["till", "sow", "crop-care", "harvest", "haul"] as const)[index % 5]!,
      areaMilli, minutes, feeCents: applicableFee(shift, { plot, operation: "till", areaMilli, minutes,
        feeCents: 0 }) };
    jobs.push(job);
    parts.push(issuer.write(job, revision));
  }
  const amended = jobs.find(job => job.ticket === AMENDED_TICKET)!;
  const corrected: Entry = { ...amended, kind: "correction", previousSequence: 15,
    areaMilli: amended.areaMilli + 500, minutes: amended.minutes + 6, reason: "按复核后的界址重算",
    feeCents: applicableFee(shift, { ...amended, areaMilli: amended.areaMilli + 500 }) };
  parts.push(issuer.write(corrected, revision));
  const withdrawn = jobs.find(job => job.ticket === WITHDRAWN_TICKET)!;
  const withdrawSequence = 58;
  parts.push(issuer.write({ kind: "void", ticket: withdrawn.ticket, previousSequence: withdrawSequence,
    reason: "重复开票，原票撤销" }, revision));
  parts.push(issuer.write({ kind: "unlisted", code: 141,
    content: new Uint8Array(200).fill(23) }, revision));
  parts.push(issuer.seal(revision));
  const bytes = concatenate(parts);

  const reader = new ArchiveReader();
  const events = [...reader.push(bytes), ...reader.finish()];
  const closed = events.find(event => event.kind === "closed");
  if (!closed || closed.kind !== "closed") {
    throw new Error("合成档案未形成已封作业册");
  }
  return {
    bytes,
    key,
    totalBytes: bytes.length,
    ticketCount: SYNTHETIC_TICKETS,
    amendedSequence: 102,
    withdrawnSequence: 103,
    correctionSource: 15,
    ledger: closed.bill.tickets.map(ticket => ({
      plot: ticket.plot,
      ticket: ticket.ticket,
      feeCents: ticket.voided ? 0 : ticket.feeCents,
      withdrawn: Boolean(ticket.voided),
      operation: ticket.operation,
      areaMilli: ticket.areaMilli,
      minutes: ticket.minutes,
    })),
  };
}

export interface SyntheticCase {
  ticket: string;
  plot: string;
  report: CredentialReport;
  bytes: number;
}

export interface SyntheticAcceptance {
  kind: "portable";
  bookBytes: number;
  ticketCount: number;
  materials: SyntheticCase[];
  absent: { plot: string; code: string };
  checks: Record<string, boolean>;
}

export function syntheticAcceptance(): SyntheticAcceptance {
  const book = syntheticBook();
  const publicKey = rawPublicKey(book.key);
  const cases: [string, string][] = [
    [AMENDED_TICKET, AMENDED_PLOT],
    [WITHDRAWN_TICKET, WITHDRAWN_PLOT],
  ];
  const materials: SyntheticCase[] = [];
  for (const [ticket, plot] of cases) {
    const { bytes } = exportCredentialBytes(book.bytes, { station: "RIDGE", plot }, book.key);
    const report = verifyPacket(bytes, { pinnedKey: publicKey,
      expected: { station: "RIDGE", plot } });
    materials.push({ ticket, plot, report, bytes: bytes.length });
  }
  let absentCode = "OK";
  try {
    exportCredentialBytes(book.bytes, { station: "RIDGE", plot: ABSENT_PLOT }, book.key);
  } catch (error) {
    absentCode = (error as { code?: string }).code ?? "UNKNOWN";
  }

  const checks: Record<string, boolean> = {};
  for (const material of materials) {
    const ledger = book.ledger.find(row => row.ticket === material.ticket)!;
    const row = material.report.tickets.find(value => value.ticket === material.ticket);
    checks["faces-" + material.ticket] =
      Boolean(row) && row!.feeCents === ledger.feeCents && row!.withdrawn === ledger.withdrawn;
    checks["complete-" + material.ticket] = material.report.scope === "complete";
    checks["trusted-" + material.ticket] = material.report.trusted;
    checks["size-" + material.ticket] = material.bytes * 2 <= book.totalBytes;
  }
  const amended = materials.find(value => value.ticket === AMENDED_TICKET)!;
  checks["amended-fee"] = amended.report.tickets.find(value => value.ticket === AMENDED_TICKET)
    ?.feeCents === book.ledger.find(row => row.ticket === AMENDED_TICKET)!.feeCents;
  checks["amended-shows-correction"] = amended.report.tickets.find(
    value => value.ticket === AMENDED_TICKET)?.effectiveSequence === book.amendedSequence;
  const withdrawn = materials.find(value => value.ticket === WITHDRAWN_TICKET)!;
  checks["withdrawn-zero"] = withdrawn.report.tickets.find(
    value => value.ticket === WITHDRAWN_TICKET)?.feeCents === 0;
  checks["withdrawn-flag"] = withdrawn.report.tickets.find(
    value => value.ticket === WITHDRAWN_TICKET)?.withdrawn === true;
  checks["absent-explicit"] = absentCode === "CREDENTIAL_ABSENT";
  checks["other-plots-absent"] = materials.every(material =>
    material.report.tickets.every(row => row.plot === material.plot));
  checks["size-half"] = materials.every(material => material.bytes * 2 <= book.totalBytes);

  // A genuine material for a different plot must not answer this plot's query.
  const other = exportCredentialBytes(book.bytes, { station: "RIDGE", plot: "P-21" }, book.key);
  checks["other-plot-rejected"] = other.result.books.every(row => row.plot === "P-21") &&
    !other.result.books.some(row => row.plot === AMENDED_PLOT);

  return {
    kind: "portable",
    bookBytes: book.totalBytes,
    ticketCount: book.ticketCount,
    materials,
    absent: { plot: ABSENT_PLOT, code: absentCode },
    checks,
  };
}
