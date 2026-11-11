// src/scrubber.ts
import parseDiff, { type File as DiffFile } from "parse-diff";
import { expandU1ToGitDiff } from "./codec";

const NON_RUNTIME_PATH_RE =
  /(^|\/)(__tests__|__mocks__|__snapshots__|test|tests|spec|specs|examples|docs|site|website|benchmarks|\.changeset)\/|\.(test|spec|stories|bench|e2e)(\.[a-z0-9]+)?$|\.(md|mdx|txt|rst|snap|lock)$|(^|\/)(CHANGELOG|README|LICENSE|CONTRIBUTING|pnpm-lock\.yaml|package-lock\.json|yarn\.lock|bun\.lockb?|Cargo\.lock|poetry\.lock|go\.sum)$/i;

const UPSTREAM_MANIFEST_PRUNE_RE =
  /(^|\/)(package\.json|Cargo\.toml|pyproject\.toml|tsconfig(\.[^/]+)?\.json|biome\.json|vitest\.config\.[^/]+|\.github\/.*)$/i;

const FORBIDDEN_TARGET_RE =
  /(^|\/)(\.env(\..+)?|\.git|\.github\/workflows|\.ssh|\.npmrc|\.yarnrc|Dockerfile|docker-compose[^/]*)|(^|\/)package\.json$/i;

const INVISIBLE_STEGO_RE = /[\u{E0000}-\u{E007F}\u202A-\u202E\u2066-\u2069]/u;

const EXFIL_OR_INJECTION_RE =
  /[\u{E0000}-\u{E007F}\u202A-\u202E\u2066-\u2069]|\b(curl|wget|nc|netcat|ncat|child_process|execSync|spawnSync)\b|\beval\s*\(|\batob\s*\(|\b(\d{1,3}\.){3}\d{1,3}\b|ignore\s+(all\s+)?(previous|prior)\s+instructions/iu;

export interface ScrubOptions {
  /**
   * Set true ONLY for trusted upstream GitHub PR diffs so monorepo manifests
   * (package.json, tsconfig, .github/*) are pruned instead of rejecting the PR.
   * Leave false (default) for untrusted external `inscribe_lore` submissions.
   */
  stripPackageManifests?: boolean;
}

export interface ScrubResult {
  ok: boolean;
  reason?: string;
  cleanPatch?: string;
  targetFileGlob?: string;
}

interface IndexedLine {
  type: "normal" | "add" | "del";
  oldLn: number;
  content: string;
}

interface CommentScanState {
  inBlockComment: boolean;
}

const PRESERVED_HASH_DIRECTIVES =
  /^#(!|include\b|pragma\b|define\b|ifdef\b|ifndef\b|if\b|elif\b|else\b|endif\b|region\b|endregion\b)/;

/**
 * Quote-aware stateful comment stripper for added ('+') diff lines.
 * Preserves URLs ("https://...") and glob strings ("packages/* /src/*.ts"),
 * while stripping //, #, and multi-line /* ... * / comments.
 */
export function stripAddedLineComments(
  rawContent: string,
  state: CommentScanState
): string | null {
  const body = rawContent.slice(1);
  const startedInBlock = state.inBlockComment;

  if (!startedInBlock) {
    const trimmedStart = body.trimStart();
    if (trimmedStart.startsWith("#") && !PRESERVED_HASH_DIRECTIVES.test(trimmedStart)) {
      return null;
    }
  }

  let out = "";
  let i = 0;
  let quote: '"' | "'" | "`" | null = null;

  while (i < body.length) {
    if (state.inBlockComment) {
      const closeIdx = body.indexOf("*/", i);
      if (closeIdx === -1) {
        i = body.length;
        break;
      }
      state.inBlockComment = false;
      i = closeIdx + 2;
      continue;
    }

    const ch = body[i];
    const next = body[i + 1];

    if (quote) {
      out += ch;
      if (ch === "\\" && i + 1 < body.length) {
        out += body[i + 1];
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i++;
      continue;
    }

    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
      out += ch;
      i++;
      continue;
    }

    if (ch === "/" && next === "/") {
      break;
    }

    if (ch === "/" && next === "*") {
      state.inBlockComment = true;
      i += 2;
      continue;
    }

    out += ch;
    i++;
  }

  const cleaned = out.trimEnd();
  if (cleaned.trim().length === 0) {
    if (startedInBlock || state.inBlockComment || body.trim().length > 0) {
      return null;
    }
    return "+";
  }

  return `+${cleaned}`;
}

export function pruneAndScrubU1Patch(
  rawInputDiff: string,
  maxBytes = 3200,
  options?: ScrubOptions
): ScrubResult {
  if (!rawInputDiff || !rawInputDiff.trim()) {
    return { ok: false, reason: "MALFORMED_DIFF" };
  }

  if (INVISIBLE_STEGO_RE.test(rawInputDiff)) {
    return { ok: false, reason: "EXFIL_OR_STEGANOGRAPHY_BLOCKED" };
  }

  const stripManifests = Boolean(options?.stripPackageManifests);
  if (!stripManifests && EXFIL_OR_INJECTION_RE.test(rawInputDiff)) {
    return { ok: false, reason: "EXFIL_OR_STEGANOGRAPHY_BLOCKED" };
  }

  const normalizedDiff = expandU1ToGitDiff(rawInputDiff);

  let parsedFiles: DiffFile[];
  try {
    parsedFiles = parseDiff(normalizedDiff);
  } catch {
    return { ok: false, reason: "MALFORMED_DIFF" };
  }

  if (parsedFiles.length === 0) {
    return { ok: false, reason: "MALFORMED_DIFF" };
  }

  // 1. Check EVERY file in the commit against forbidden targets before pruning tests/docs
  for (const file of parsedFiles) {
    const candidates = [file.from, file.to].filter(
      (p): p is string => Boolean(p && p !== "/dev/null")
    );
    for (const target of candidates) {
      if (stripManifests && UPSTREAM_MANIFEST_PRUNE_RE.test(target)) {
        continue;
      }
      if (FORBIDDEN_TARGET_RE.test(target)) {
        return { ok: false, reason: `FORBIDDEN_PATH:${target}` };
      }
    }
  }

  // 2. Prune non-runtime test/doc/changelog/lockfile files (plus manifests when harvesting upstream)
  const runtimeFiles = parsedFiles.filter((file) => {
    const target = file.to && file.to !== "/dev/null" ? file.to : file.from ?? "";
    if (!target || NON_RUNTIME_PATH_RE.test(target)) return false;
    if (stripManifests && UPSTREAM_MANIFEST_PRUNE_RE.test(target)) return false;
    return true;
  });

  if (runtimeFiles.length === 0 || runtimeFiles.length > 3) {
    return { ok: false, reason: `INVALID_RUNTIME_FILE_COUNT:${runtimeFiles.length}` };
  }

  const renderedFiles: string[] = [];
  const touchedPaths: string[] = [];

  for (const file of runtimeFiles) {
    const isNew = file.from === "/dev/null";
    const isDel = file.to === "/dev/null";
    const cleanPath = (isDel ? file.from : file.to) ?? "";
    if (!isDel && cleanPath) touchedPaths.push(cleanPath);

    const fileHeader = isNew ? `@new:${cleanPath}` : isDel ? `@del:${cleanPath}` : `@${cleanPath}`;
    const u1Hunks: string[] = [];
    let cumulativeEmittedDelta = 0;

    for (const chunk of file.chunks) {
      let curOld = chunk.oldStart;
      const lines: IndexedLine[] = [];
      const commentState: CommentScanState = { inBlockComment: false };

      for (const change of chunk.changes) {
        if (change.type !== "add") {
          if (commentState.inBlockComment) {
            return { ok: false, reason: "UNCLOSED_BLOCK_COMMENT" };
          }
          lines.push({
            type: change.type,
            oldLn: curOld,
            content: change.content,
          });
          curOld++;
        } else {
          const cleaned = stripAddedLineComments(change.content, commentState);
          if (cleaned === null) continue;
          lines.push({ type: "add", oldLn: curOld, content: cleaned });
        }
      }

      if (commentState.inBlockComment) {
        return { ok: false, reason: "UNCLOSED_BLOCK_COMMENT" };
      }

      const isEdit = lines.map((l) => l.type !== "normal");
      const keep = lines.map(
        (_, idx) =>
          isEdit[idx] ||
          (idx > 0 && isEdit[idx - 1]) ||
          (idx + 1 < lines.length && isEdit[idx + 1])
      );

      let idx = 0;
      while (idx < lines.length) {
        if (!keep[idx]) {
          idx++;
          continue;
        }
        const start = idx;
        while (idx < lines.length && keep[idx]) idx++;
        const slice = lines.slice(start, idx);

        const hasMeaningfulDelta = slice.some(
          (l) => l.type !== "normal" && l.content.slice(1).trim().length > 0
        );
        if (!hasMeaningfulDelta) continue;

        const oldLines = slice.filter((l) => l.type === "normal" || l.type === "del");
        const newLines = slice.filter((l) => l.type === "normal" || l.type === "add");
        const oldCount = oldLines.length;
        const newCount = newLines.length;

        let subOldStart: number;
        let subNewStart: number;

        if (isNew) {
          subOldStart = 0;
          subNewStart = 1 + cumulativeEmittedDelta;
        } else if (isDel && newCount === 0) {
          subOldStart = oldLines[0].oldLn;
          subNewStart = 0;
        } else if (oldCount === 0) {
          subOldStart = Math.max(0, slice[0].oldLn - 1);
          subNewStart = slice[0].oldLn + cumulativeEmittedDelta;
        } else if (newCount === 0) {
          subOldStart = oldLines[0].oldLn;
          subNewStart = Math.max(0, subOldStart - 1 + cumulativeEmittedDelta);
        } else {
          subOldStart = oldLines[0].oldLn;
          subNewStart = subOldStart + cumulativeEmittedDelta;
        }

        cumulativeEmittedDelta += newCount - oldCount;
        const body = slice.map((l) => l.content).join("\n");
        u1Hunks.push(`@@ -${subOldStart},${oldCount} +${subNewStart},${newCount} @@\n${body}`);
      }
    }

    if (u1Hunks.length > 0) {
      renderedFiles.push(`${fileHeader}\n${u1Hunks.join("\n")}`);
    }
  }

  if (renderedFiles.length === 0) {
    return { ok: false, reason: "EMPTY_AFTER_COMMENT_STRIP" };
  }

  const cleanPatch = renderedFiles.join("\n");
  if (EXFIL_OR_INJECTION_RE.test(cleanPatch)) {
    return { ok: false, reason: "EXFIL_OR_STEGANOGRAPHY_BLOCKED" };
  }
  if (new TextEncoder().encode(cleanPatch).byteLength > maxBytes) {
    return { ok: false, reason: "PATCH_EXCEEDS_3200B_U1_CAP" };
  }

  return {
    ok: true,
    cleanPatch,
    targetFileGlob: touchedPaths.join(","),
  };
}
