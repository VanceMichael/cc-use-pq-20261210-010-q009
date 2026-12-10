import { createReadStream, createWriteStream } from "node:fs";
import { once } from "node:events";
import { pipeline } from "node:stream/promises";
import { Readable } from "node:stream";
import { ArchiveReader, type AuditEvent } from "./audit/archive.js";
import { auditDemo, exampleArchive } from "./demo/scenario.js";
import { ReportTotals } from "./report/summary.js";
import { comparisonInput, receive, byteChunks } from "./io/receive.js";
import { compareArchives } from "./report/reconcile.js";
import { originRows } from "./report/memo.js";
import { checkIdentity, checkShift } from "./records/model.js";
import { FormatError } from "./wire/bytes.js";
import { recode } from "./io/recode.js";
import { exportFile, keypair, parseQuery, verifyFile } from "./io/portable.js";
import { syntheticAcceptance } from "./demo/portable.js";

const help = [
  "丘作凭证流",
  "node dist/cli.js sample <文件>    写入一份合成作业册",
  "node dist/cli.js audit <文件>     流式核对文件，以逐行 JSON 输出",
  "node dist/cli.js compare <来件甲> <来件乙>  并列核对两份已封作业册",
  "node dist/cli.js trace <文件> <站点> <地块> [作业日]  查找入账凭证的位置",
  "node dist/cli.js recode <来件> <新文件> <1|2>  无损转写凭证",
  "node dist/cli.js key <私钥文件>   生成站点签名密钥，并向标准输出给出公钥",
  "node dist/cli.js export <原册> <材料> <站点> <地块> [作业日] --key <私钥文件>",
  "                                  按地块导出可独立核验的凭证材料",
  "node dist/cli.js verify <材料> [站点 地块 [作业日]] [--key <公钥文件>] [--source <原册>]",
  "                                  在无原册时核对材料；服务站恢复后可加原册回查字节区间",
  "node dist/cli.js portable         运行百张凭证的便携材料验收",
  "node dist/cli.js demo            展示跨站点凭证核对结果",
].join("\n");

function parseFlags(args: readonly string[], allowed: readonly string[]): {
  positional: string[]; flags: Map<string, string>;
} {
  const positional: string[] = [];
  const flags = new Map<string, string>();
  for (let index = 0; index < args.length; index++) {
    const value = args[index]!;
    if (value.startsWith("--")) {
      const next = args[index + 1];
      if (!allowed.includes(value) || next === undefined || flags.has(value)) {
        throw new FormatError("ARGS", "未知或重复的命令选项：" + value);
      }
      flags.set(value, next);
      index++;
      continue;
    }
    positional.push(value);
  }
  return { positional, flags };
}

async function output(record: unknown): Promise<void> {
  if (!process.stdout.write(JSON.stringify(record) + "\n")) {
    await once(process.stdout, "drain");
  }
}

async function audit(input: string): Promise<number> {
  const reader = new ArchiveReader();
  const totals = new ReportTotals();
  async function report(events: AuditEvent[]) {
    for (const event of events) {
      const included = totals.accept(event);
      await output(event.kind === "closed" ? { ...event, included } : event);
    }
  }
  for await (const chunk of createReadStream(input, { highWaterMark: 16384 })) {
    if (!(chunk instanceof Uint8Array)) {
      throw new Error("读取结果不是字节");
    }
    await report(reader.push(chunk));
  }
  await report(reader.finish());
  const snapshot = totals.snapshot();
  await output({ kind: "totals", ...snapshot, peakBufferedBytes: reader.decoder.peakPending });
  return snapshot.warnings ? 2 : 0;
}

async function compare(leftPath: string, rightPath: string): Promise<number> {
  const first = await comparisonInput(leftPath);
  const second = await comparisonInput(rightPath);
  const differences = compareArchives(first.closed, second.closed);
  const incomplete = first.totalDiagnostics + second.totalDiagnostics;
  for (const row of differences) {
    await output({ kind: "comparison", ...row });
  }
  await output({ kind: "comparison-totals", groups: differences.length,
    leftDiagnostics: first.totalDiagnostics, rightDiagnostics: second.totalDiagnostics });
  return incomplete || differences.some(row => row.decision !== "exact" && row.decision !== "same-bill") ? 2 : 0;
}

async function trace(file: string, station: string, plot: string, dayText?: string): Promise<number> {
  checkIdentity(station, "站点");
  checkIdentity(plot, "地块");
  const day = dayText === undefined ? undefined : Number(dayText);
  if (day !== undefined) {
    checkShift({ kind: "shift", station, day, tariff: 1, operator: "核对" });
  }
  let warnings = 0;
  let count = 0;
  for await (const event of receive(byteChunks(createReadStream(file, { highWaterMark: 16384 })))) {
    if (event.kind === "notice") {
      warnings++;
      continue;
    }
    for (const row of originRows({ station, plot, day }, event)) {
      await output({ kind: "origin", ...row });
      count++;
    }
  }
  await output({ kind: "trace-totals", count, warnings });
  return warnings ? 2 : count ? 0 : 3;
}

async function main(argv: string[]): Promise<number> {
  const [action, path] = argv;
  if (action === "--help" && argv.length === 1) {
    process.stdout.write(help + "\n");
    return 0;
  }
  if (action === "demo" && argv.length === 1) {
    const result = auditDemo();
    if (result.totals.closedShifts !== 2 || result.totals.warnings ||
        result.totals.stations.find(row => row.station === "EAST")?.cents !== 1020 ||
        result.totals.stations.find(row => row.station === "WEST")?.cents !== 0) {
      throw new Error("作业册结果未达到合成案例的核对目标");
    }
    await output(result);
    return 0;
  }
  if (action === "key" && path && argv.length === 2) {
    const result = await keypair(path);
    process.stdout.write(JSON.stringify({ kind: "key", ...result }) + "\n");
    return 0;
  }
  if (action === "export" && path) {
    const parsed = parseFlags(argv.slice(2), ["--key"]);
    const privatePath = parsed.flags.get("--key");
    const rest = parsed.positional;
    if (!privatePath || rest.length < 3 || rest.length > 4) {
      return 64;
    }
    const query = parseQuery(rest[1]!, rest[2]!, rest[3]);

    try {
      const result = await exportFile(path, rest[0]!, query, privatePath);
      await output(result);
      return 0;
    } catch (error) {
      if ((error as { code?: string }).code !== "CREDENTIAL_ABSENT") {
        throw error;
      }
      await output({ kind: "absent", ...query, code: "CREDENTIAL_ABSENT",
        detail: "查询范围内没有本地块的已封作业" });
      return 3;
    }
  }
  if (action === "verify" && path) {
    const parsed = parseFlags(argv.slice(2), ["--key", "--source"]);
    const publicPath = parsed.flags.get("--key");
    const sourcePath = parsed.flags.get("--source");
    const rest = parsed.positional;
    if (rest.length !== 0 && rest.length !== 2 && rest.length !== 3) {
      return 64;
    }
    const query = rest.length ? parseQuery(rest[0]!, rest[1]!, rest[2]) : undefined;
    const report = await verifyFile(path, query, publicPath, sourcePath);
    await output(report);
    // 0: complete, anchored to the station key and bound to this query; 3: anything less.
    return report.trusted && report.queryBound && report.scope === "complete" ? 0 : 3;
  }
  if (action === "portable" && argv.length === 1) {
    const result = syntheticAcceptance();
    const failed = Object.entries(result.checks).filter(([, value]) => !value);
    if (failed.length) {
      throw new Error("便携材料验收未通过：" + failed.map(([name]) => name).join(", "));
    }
    await output(result);
    return 0;
  }
  if (action === "sample" && path && argv.length === 2) {
    await pipeline(Readable.from([exampleArchive()]), createWriteStream(path, { flags: "wx" }));
    return 0;
  }
  if (action === "audit" && path && argv.length === 2) {
    return audit(path);
  }
  if (action === "compare" && path && argv[2] && argv.length === 3) {
    return compare(path, argv[2]);
  }
  if (action === "trace" && path && argv[2] && argv[3] && argv.length <= 5) {
    return trace(path, argv[2], argv[3], argv[4]);
  }
  if (action === "recode" && path && argv[2] && (argv[3] === "1" || argv[3] === "2") && argv.length === 4) {
    const result = await recode(path, argv[2], argv[3] === "1" ? 1 : 2);
    await output({ kind: "recoded", ...result });
    return 0;
  }
  process.stderr.write(help + "\n");
  return 64;
}

main(process.argv.slice(2)).then(code => {
  process.exitCode = code;
}).catch((error: unknown) => {
  process.stderr.write((error instanceof Error ? error.message : "无法办理凭证核对") + "\n");
  process.exitCode = 1;
});
