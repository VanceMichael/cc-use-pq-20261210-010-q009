import { createHash, timingSafeEqual } from "node:crypto";
import { FormatError } from "../wire/bytes.js";

export interface MerkleStep {
  hash: Uint8Array;
  left: boolean;
}

export interface MerkleTree {
  root: Uint8Array;
  layers: Uint8Array[][];
}

const LEAF = Uint8Array.of(0);
const NODE = Uint8Array.of(1);

export function hashLeaf(digest: Uint8Array): Uint8Array {
  if (digest.length !== 32) {
    throw new FormatError("MERKLE_LEAF", "叶子摘要须为 32 字节");
  }
  return createHash("sha256").update(LEAF).update(digest).digest();
}

export function hashNode(left: Uint8Array, right: Uint8Array): Uint8Array {
  if (left.length !== 32 || right.length !== 32) {
    throw new FormatError("MERKLE_NODE", "内部摘要须为 32 字节");
  }
  return createHash("sha256").update(NODE).update(left).update(right).digest();
}

export function buildMerkle(digests: readonly Uint8Array[]): MerkleTree {
  if (digests.length === 0) {
    throw new FormatError("MERKLE_EMPTY", "没有可承诺的凭证摘要");
  }
  const layers: Uint8Array[][] = [digests.map(hashLeaf)];
  while (layers[layers.length - 1]!.length > 1) {
    const previous = layers[layers.length - 1]!;
    const next: Uint8Array[] = [];
    for (let index = 0; index < previous.length; index += 2) {
      const left = previous[index]!;
      const right = previous[index + 1];
      next.push(right ? hashNode(left, right) : left);
    }
    layers.push(next);
  }
  return { root: layers[layers.length - 1]![0]!, layers };
}

export function merkleProof(tree: MerkleTree, index: number): MerkleStep[] {
  if (!Number.isInteger(index) || index < 0 || index >= tree.layers[0]!.length) {
    throw new FormatError("MERKLE_INDEX", "凭证摘要下标超出范围");
  }
  const steps: MerkleStep[] = [];
  let position = index;
  for (let level = 0; level < tree.layers.length - 1; level++) {
    const sibling = position ^ 1;
    const layer = tree.layers[level]!;
    if (sibling < layer.length) {
      steps.push({ hash: layer[sibling]!, left: sibling < position });
    }
    position >>>= 1;
  }
  return steps;
}

export function verifyMerkleProof(digest: Uint8Array, index: number,
                                  steps: readonly MerkleStep[], root: Uint8Array): boolean {
  if (digest.length !== 32 || root.length !== 32 || !Number.isInteger(index) || index < 0) {
    return false;
  }
  let value = hashLeaf(digest);
  for (const step of steps) {
    if (step.hash.length !== 32) {
      return false;
    }
    value = step.left ? hashNode(step.hash, value) : hashNode(value, step.hash);
  }
  return timingSafeEqual(value, root);
}
