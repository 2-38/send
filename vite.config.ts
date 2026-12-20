import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { cloudflare } from "@cloudflare/vite-plugin";
import { defineConfig, type Plugin } from "vite";

const REPOSITORY = "kandotrun/send";

function resolveCommitSha(): string {
  const fromEnv = process.env.GITHUB_SHA ?? process.env.SEND_BUILD_COMMIT;
  if (fromEnv && /^[0-9a-f]{40}$/.test(fromEnv)) return fromEnv;
  try {
    const sha = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
    if (/^[0-9a-f]{40}$/.test(sha)) return sha;
  } catch {
    /* fallback below */
  }
  return "0".repeat(40);
}

function sha256Hex(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function walkFiles(dir: string): string[] {
  const results: string[] = [];
  if (!existsSync(dir)) return results;
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const stat = statSync(full);
    if (stat.isDirectory()) {
      results.push(...walkFiles(full));
    } else if (stat.isFile()) {
      results.push(full);
    }
  }
  return results;
}

function buildManifestPlugin(): Plugin {
  return {
    name: "send-build-manifest",
    apply: "build",
    writeBundle(options) {
      const envName = this.environment?.name;
      // Only emit for the static web client bundle, not the server Worker bundle.
      if (envName && envName !== "client") return;
      const outDir = options.dir ? resolve(options.dir) : resolve("dist/web");
      if (!existsSync(join(outDir, "index.html"))) return;

      const files: Record<string, string> = {};
      const allFiles = walkFiles(outDir).sort();
      for (const file of allFiles) {
        const rel = relative(outDir, file).split("\\").join("/");
        if (rel === ".well-known/build-manifest.json") continue;
        const hash = sha256Hex(readFileSync(file));
        if (rel === "index.html") {
          files["/"] = hash;
        } else if (rel.endsWith(".html")) {
          files[`/${rel.slice(0, -".html".length)}`] = hash;
        } else {
          files[`/${rel}`] = hash;
        }
      }
      const skillPath = resolve("skills/send/SKILL.md");
      if (existsSync(skillPath)) {
        files["/SKILL.md"] = sha256Hex(readFileSync(skillPath));
      }

      const sortedFiles = Object.fromEntries(
        Object.entries(files).sort(([a], [b]) => a.localeCompare(b)),
      );
      const manifest = {
        schema: 1,
        repository: REPOSITORY,
        commit: resolveCommitSha(),
        builtAt: new Date().toISOString(),
        files: sortedFiles,
      };
      const wellKnownDir = join(outDir, ".well-known");
      mkdirSync(wellKnownDir, { recursive: true });
      writeFileSync(
        join(wellKnownDir, "build-manifest.json"),
        `${JSON.stringify(manifest, null, 2)}\n`,
      );
    },
  };
}

export default defineConfig(({ mode }) => ({
  plugins: [
    ...(mode === "assets"
      ? []
      : [cloudflare({ types: { generate: false }, remoteBindings: false })]),
    buildManifestPlugin(),
  ],
  build: { outDir: "dist/web", emptyOutDir: true, sourcemap: false },
}));
