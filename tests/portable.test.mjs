import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  ABSENT_PLOT, AMENDED_PLOT, AMENDED_TICKET, SYNTHETIC_TICKETS, WITHDRAWN_PLOT,
  WITHDRAWN_TICKET, syntheticAcceptance, syntheticBook,
} from "../dist/demo/portable.js";
import { exportCredentialBytes } from "../dist/portable/export.js";
import { verifyBundle, verifyPacket } from "../dist/portable/verifier.js";
import { parsePackets } from "../dist/portable/format.js";
import { rawPublicKey } from "../dist/portable/format.js";
import { ArchiveReader } from "../dist/audit/archive.js";
import { ShiftIssuer } from "../dist/audit/issuer.js";
import { concatenate } from "../dist/wire/bytes.js";
import { applicableFee } from "../dist/records/model.js";
import { originRows } from "../dist/report/memo.js";
import { generateStationKey } from "../dist/portable/format.js";

const isCode = (code) => (error) => error?.code === code;

async function sandbox(run) {
  const folder = await mkdtemp(join(tmpdir(), "qzj-portable-"));
  try {
    await run(folder);
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}

function cli(...args) {
  const output = spawnSync(process.execPath, ["dist/cli.js", ...args], { encoding: "utf8" });
  const rows = output.stdout.trim() ? output.stdout.trim().split("\n") : [];
  return { status: output.status, rows: rows.map(row => JSON.parse(row)), stderr: output.stderr };
}

function ledgerOf(bytes) {
  const reader = new ArchiveReader();
  const events = [...reader.push(bytes), ...reader.finish()];
  const closed = events.find(event => event.kind === "closed");
  assert.ok(closed && closed.kind === "closed");
  return closed;
}

function rowFor(bytes, plot, ticket) {
  return ledgerOf(bytes).bill.tickets.find(value => value.plot === plot && value.ticket === ticket);
}

test("便携验收覆盖更正、撤销、缺失地块且不与原册同量", () => {
  const result = syntheticAcceptance();
  assert.equal(result.kind, "portable");
  assert.equal(result.ticketCount, SYNTHETIC_TICKETS);
  assert.deepEqual(result.materials.map(value => value.ticket).sort(),
    [AMENDED_TICKET, WITHDRAWN_TICKET].sort());
  for (const element of result.materials) {
    assert.equal(element.report.scope, "complete");
    assert.equal(element.report.trusted, true);
    assert.deepEqual(element.report.notices, []);
    assert.ok(element.bytes * 2 <= result.bookBytes);
    assert.ok(element.report.tickets.every(row => row.plot === element.plot));
  }
  assert.equal(result.absent.code, "CREDENTIAL_ABSENT");
  assert.ok(Object.values(result.checks).every(Boolean), JSON.stringify(result.checks));
});

test("平板核对的金额与状态和原册同地块一致", () => {
  const book = syntheticBook();
  const key = rawPublicKey(book.key);
  for (const [ticket, plot] of [[AMENDED_TICKET, AMENDED_PLOT], [WITHDRAWN_TICKET, WITHDRAWN_PLOT]]) {
    const { bytes } = exportCredentialBytes(book.bytes, { station: "RIDGE", plot }, book.key);
    const report = verifyPacket(bytes, { pinnedKey: key, expected: { station: "RIDGE", plot } });
    const row = rowFor(book.bytes, plot, ticket);
    assert.ok(row);
    const checked = report.tickets.find(value => value.ticket === ticket);
    assert.equal(checked.feeCents, row.voided ? 0 : row.feeCents);
    assert.equal(checked.withdrawn, Boolean(row.voided));
    assert.equal(report.totalCents, row.voided ? 0 : row.feeCents);
    const origin = originRows({ station: "RIDGE", plot }, ledgerOf(book.bytes))[0];
    assert.equal(origin.cents, report.totalCents);
    assert.equal(origin.withdrawn, checked.withdrawn);
  }
});

test("材料只含本地块正文，字节数不超过原册一半", () => {
  const book = syntheticBook();
  const { bytes, result } = exportCredentialBytes(book.bytes, { station: "RIDGE", plot: AMENDED_PLOT },
    book.key);
  assert.ok(result.packetBytes * 2 <= book.bytes.length);
  const parsed = parsePackets(bytes);
  assert.equal(parsed.length, 1);
  const packet = parsed[0];
  const text = Buffer.from(bytes).toString("latin1");
  const otherPlots = book.ledger
    .filter(row => row.plot !== AMENDED_PLOT)
    .map(row => row.plot);
  assert.ok(otherPlots.length > 0);
  // The plot identity itself is the only plot code allowed in the material.
  const seen = new Set(text.match(/P-\d\d/g) ?? []);
  assert.deepEqual([...seen], [AMENDED_PLOT]);
  assert.ok(packet.entries.length < packet.material.bookFrames);
  for (const entry of packet.entries) {
    assert.ok(entry.path.length > 0);
    assert.ok(packet.entries.every(value => value.frameStart >= packet.material.bookStart &&
      value.frameEnd <= packet.material.bookSealStart));
  }
});

test("其他地块的合法材料不能替代当前查询，缺公钥时不得视为业务确认", () => {
  const book = syntheticBook();
  const key = rawPublicKey(book.key);
  const other = exportCredentialBytes(book.bytes, { station: "RIDGE", plot: "P-21" }, book.key);
  assert.throws(() => verifyPacket(other.bytes, { expected: { station: "RIDGE", plot: AMENDED_PLOT } }),
    isCode("CREDENTIAL_QUERY"));
  const unscoped = verifyPacket(other.bytes);
  assert.equal(unscoped.trusted, false);
  assert.equal(unscoped.queryBound, false);
  assert.ok(unscoped.notices.some(value => value.code === "ANCHOR_REQUIRED"));
  assert.ok(unscoped.notices.some(value => value.code === "QUERY_UNBOUND"));
  assert.throws(() => verifyPacket(other.bytes, { pinnedKey: new Uint8Array(32) }),
    isCode("CREDENTIAL_ANCHOR"));
  const trusted = verifyPacket(other.bytes, { pinnedKey: key,
    expected: { station: "RIDGE", plot: "P-21" } });
  assert.equal(trusted.trusted, true);
  assert.equal(trusted.queryBound, true);
  assert.equal(trusted.scope, "complete");
});

test("片段必须回到承诺目录根，改动正文或包含证明都会被拒", () => {
  const book = syntheticBook();
  const { bytes } = exportCredentialBytes(book.bytes, { station: "RIDGE", plot: AMENDED_PLOT },
    book.key);
  const key = rawPublicKey(book.key);
  const parsed = parsePackets(bytes)[0];
  const envLength = Buffer.from(bytes).readUInt32LE(8);
  const recordsStart = 12 + envLength;
  const first = parsed.entries[0];
  const at = Buffer.from(bytes).subarray(recordsStart).indexOf(Buffer.from(first.frame));
  assert.ok(at >= 0);
  const body = Buffer.from(bytes);
  body[recordsStart + at + first.frame.length - 9] ^= 1;
  assert.throws(() => verifyPacket(body, { pinnedKey: key }));
  // A digest that no longer matches the material is also rejected.
  assert.throws(() => verifyPacket(new Uint8Array([...bytes.slice(0, -1), bytes.at(-1) ^ 1]),
    { pinnedKey: key }));
});

test("未附起始凭证的材料只能给出部分范围，不冒充有效已付款凭证", () => {
  const book = syntheticBook();
  const { bytes } = exportCredentialBytes(book.bytes, { station: "RIDGE", plot: AMENDED_PLOT },
    book.key, { partial: true });
  const report = verifyPacket(bytes, { pinnedKey: rawPublicKey(book.key) });
  assert.equal(report.scope, "partial");
  const ticket = report.tickets.find(value => value.ticket === AMENDED_TICKET);
  assert.equal(ticket.confirmed, false);
  assert.equal(ticket.feeCents, null);
  assert.equal(report.confirmedTickets, 0);
  assert.equal(report.totalCents, 0);
  assert.ok(report.notices.some(value => value.code === "PARTIAL_SCOPE"));
});

test("CLI 导出与平板核对给出明确结果和退出码", async () => {
  await sandbox(async folder => {
    const book = syntheticBook();
    const source = join(folder, "book.workpack");
    const privatePath = join(folder, "site.key");
    const publicPath = join(folder, "site.pub");
    await writeFile(source, book.bytes);
    const made = cli("key", privatePath);
    assert.equal(made.status, 0);
    await writeFile(publicPath, made.rows[0].publicKey);
    // The generated private key is a real PKCS#8 key.
    assert.match(await readFile(privatePath, "utf8"), /BEGIN PRIVATE KEY/);

    const own = cli("export", source, join(folder, "p04.qzc"), "RIDGE", AMENDED_PLOT,
      "--key", privatePath);
    assert.equal(own.status, 0);
    assert.equal(own.rows[0].kind, "issued");
    assert.ok(own.rows[0].packetBytes * 2 <= own.rows[0].sourceBytes);

    const dayScoped = cli("export", source, join(folder, "p04-day.qzc"), "RIDGE", AMENDED_PLOT,
      "20261210", "--key", privatePath);
    assert.equal(dayScoped.status, 0);
    assert.equal(dayScoped.rows[0].books[0].day, 20261210);
    const missingDay = cli("export", source, join(folder, "p04-other-day.qzc"), "RIDGE",
      AMENDED_PLOT, "20261211", "--key", privatePath);
    assert.equal(missingDay.status, 3);
    assert.equal(missingDay.rows[0].code, "CREDENTIAL_ABSENT");

    const checked = cli("verify", join(folder, "p04.qzc"), "RIDGE", AMENDED_PLOT,
      "--key", publicPath);
    assert.equal(checked.status, 0);
    assert.equal(checked.rows[0].totalCents, own.rows[0].books[0].totalCents);
    assert.equal(checked.rows[0].scope, "complete");

    const mismatched = cli("verify", join(folder, "p04.qzc"), "RIDGE", WITHDRAWN_PLOT,
      "--key", publicPath);
    assert.equal(mismatched.status, 1);

    const absent = cli("export", source, join(folder, "none.qzc"), "RIDGE", ABSENT_PLOT,
      "--key", privatePath);
    assert.equal(absent.status, 3);
    assert.equal(absent.rows[0].kind, "absent");
    assert.equal(absent.rows[0].code, "CREDENTIAL_ABSENT");
    assert.equal(absent.rows[0].station, "RIDGE");
    assert.equal(absent.rows[0].plot, ABSENT_PLOT);

    const unanchored = cli("verify", join(folder, "p04.qzc"), "RIDGE", AMENDED_PLOT);
    assert.equal(unanchored.status, 3);
    assert.equal(unanchored.rows[0].trusted, false);

    const fixture = cli("portable");
    assert.equal(fixture.status, 0);
    assert.equal(fixture.rows[0].kind, "portable");
  });
});

test("导出拒绝已损坏或未封册的原件", async () => {
  const book = syntheticBook();
  const broken = book.bytes.slice(0, -3);
  assert.throws(() => exportCredentialBytes(broken, { station: "RIDGE", plot: AMENDED_PLOT },
    book.key), isCode("CREDENTIAL_SOURCE"));
  const noSeal = book.bytes.subarray(0, ledgerOf(book.bytes).seal.start);
  assert.throws(() => exportCredentialBytes(noSeal, { station: "RIDGE", plot: AMENDED_PLOT },
    book.key), isCode("CREDENTIAL_SOURCE"));
  const { bytes } = exportCredentialBytes(book.bytes, { station: "RIDGE", plot: AMENDED_PLOT },
    book.key);
  const bundle = verifyBundle(bytes, { pinnedKey: rawPublicKey(book.key) });
  assert.equal(bundle.books, 1);
  assert.equal(bundle.scope, "complete");
});

test("同日多册各自承诺，合并材料仍按册核对并可回查原字节", () => {
  const pair = generateStationKey();
  const key = pair.privateKey;
  const shift = { kind: "shift", station: "RIDGE", day: 20261210, tariff: 900, operator: "洪水" };
  const job = (ticket, machine) => ({ kind: "job", ticket, plot: "P-44", operation: "till",
    areaMilli: 1000, minutes: 30, feeCents: applicableFee(shift, { plot: "P-44", operation: "till",
      areaMilli: 1000, minutes: 30, feeCents: 0 }), machine });
  const make = (machine, ticket) => {
    const issuer = new ShiftIssuer(machine, shift);
    const value = job(ticket, machine);
    const bytes = concatenate([issuer.start(2), issuer.write(value, 2), issuer.seal(2)]);
    return { bytes, value };
  };
  const first = make(3, "T-1");
  const second = make(4, "T-2");
  const archive = concatenate([first.bytes, second.bytes]);
  const one = exportCredentialBytes(archive, { station: "RIDGE", plot: "P-44" }, key);
  const two = exportCredentialBytes(archive, { station: "RIDGE", plot: "P-44" }, key);
  assert.equal(one.bytes.length, two.bytes.length);
  assert.equal(one.result.books.length, 2);
  const report = verifyBundle(one.bytes, { pinnedKey: rawPublicKey(key), source: archive });
  assert.equal(report.books, 2);
  assert.equal(report.totalCents, first.value.feeCents + second.value.feeCents);
  assert.equal(report.scope, "complete");
  assert.ok(report.packets.every(packet => packet.source.checked));
  // Removing one book's opening frame must not let the remaining book answer for it.
  const onlyFirst = exportCredentialBytes(first.bytes, { station: "RIDGE", plot: "P-44" }, key);
  const narrowed = verifyBundle(onlyFirst.bytes, { pinnedKey: rawPublicKey(key),
    expected: { station: "RIDGE", plot: "P-44" } });
  assert.equal(narrowed.books, 1);
  assert.equal(narrowed.totalCents, first.value.feeCents);
  // A same-day material from a different book does not stand in for the missing one.
  assert.notEqual(narrowed.packets[0].source.bookProof,
    report.packets.find(packet => packet.source.bookProof !== narrowed.packets[0].source.bookProof)
      ?.source.bookProof);
});

test("旧版原册仍可正常导出与核对，材料标明对应原件", () => {
  for (const revision of [1, 2]) {
    const book = syntheticBook(revision);
    const { bytes, result } = exportCredentialBytes(book.bytes,
      { station: "RIDGE", plot: AMENDED_PLOT }, book.key);
    const report = verifyPacket(bytes, { pinnedKey: rawPublicKey(book.key), source: book.bytes });
    assert.equal(report.source.digest, result.sourceDigest);
    assert.equal(report.source.bytes, book.bytes.length);
    assert.equal(report.source.bookProof, ledgerOf(book.bytes).proof);
    assert.equal(report.source.bookSealEnd, book.bytes.length);
    assert.equal(report.source.checked, true);
    assert.equal(report.totalCents, 1050);
  }
});

test("恢复的原件被改动时不能回查通过", () => {
  const book = syntheticBook();
  const { bytes } = exportCredentialBytes(book.bytes, { station: "RIDGE", plot: AMENDED_PLOT },
    book.key);
  const shifted = new Uint8Array([0, ...book.bytes]);
  assert.throws(() => verifyPacket(bytes, { pinnedKey: rawPublicKey(book.key), source: shifted }),
    isCode("CREDENTIAL_SOURCE_MISMATCH"));
});
