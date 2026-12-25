#!/usr/bin/env node
// Language checker for code comments.
// Fails when a comment contains Cyrillic characters (pure Russian or mixed English+Russian).
// Cyrillic inside string literals, UI text, test data, error messages, logs and Rust
// #[error(...)] attributes is allowed and is never treated as a comment.

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import ts from 'typescript';

const ALLOWED_EXTENSIONS = new Set([
  '.rs',
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.css',
]);

const SCAN_DIRECTORIES = ['src', 'src-tauri', 'e2e', 'scripts'];

const EXCLUDED_DIRECTORY_NAMES = new Set([
  'node_modules',
  'target',
  'dist',
  'test-results',
  'review',
  '.git',
  'docs',
]);

// Cyrillic letters (basic block, supplement block, historic block) plus Cyrillic
// combining marks and Cyrillic-specific punctuation used in prose.
const CYRILLIC_PATTERN = /[\u0400-\u04FF\u0500-\u052F\u2DE0-\u2DFF\uA640-\uA69F\u0524-\u052F]/;

const MAX_REPORTED_TEXT_LENGTH = 240;

function parseArgs(argv) {
  let root = process.cwd();
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--root') {
      const value = argv[i + 1];
      if (!value) {
        throw new Error('Option --root requires a path argument.');
      }
      root = value;
      i += 1;
      continue;
    }
    if (arg.startsWith('--root=')) {
      root = arg.slice('--root='.length);
      continue;
    }
    if (arg === '--help' || arg === '-h') {
      console.log('Usage: node scripts/check-comment-language.mjs [--root path]');
      process.exit(0);
    }
    throw new Error(`Unknown argument: ${arg}`);
  }
  return { root };
}

function isExcludedDirectory(name) {
  return EXCLUDED_DIRECTORY_NAMES.has(name);
}

function collectFiles(rootDir) {
  const files = [];

  const walk = (dir) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const fullPath = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (isExcludedDirectory(entry.name)) continue;
        walk(fullPath);
        continue;
      }
      if (!entry.isFile()) continue;
      const ext = extensionOf(entry.name);
      if (!ALLOWED_EXTENSIONS.has(ext)) continue;
      files.push(fullPath);
    }
  };

  for (const dir of SCAN_DIRECTORIES) {
    const fullPath = join(rootDir, dir);
    if (!isDirectory(fullPath)) continue;
    walk(fullPath);
  }

  // Root level configuration files (vite.config.ts, playwright.config.ts, ...).
  let rootEntries;
  try {
    rootEntries = readdirSync(rootDir, { withFileTypes: true });
  } catch {
    rootEntries = [];
  }
  for (const entry of rootEntries) {
    if (!entry.isFile()) continue;
    const ext = extensionOf(entry.name);
    if (!ALLOWED_EXTENSIONS.has(ext)) continue;
    files.push(join(rootDir, entry.name));
  }

  return files.sort();
}

function extensionOf(name) {
  const index = name.lastIndexOf('.');
  if (index <= 0) return '';
  return name.slice(index).toLowerCase();
}

function isDirectory(path) {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

function isIdentChar(ch) {
  if (!ch) return false;
  if (ch === '_') return true;
  const code = ch.charCodeAt(0);
  if (code >= 48 && code <= 57) return true; // 0-9
  if (code >= 65 && code <= 90) return true; // A-Z
  if (code >= 97 && code <= 122) return true; // a-z
  if (code > 127) return /\p{L}|\p{N}/u.test(ch);
  return false;
}

function isCyrillic(text) {
  return CYRILLIC_PATTERN.test(text);
}

function normalizeCommentText(value) {
  return value.replace(/\s+/g, ' ').trim();
}

function truncateText(value) {
  const normalized = normalizeCommentText(value);
  if (normalized.length <= MAX_REPORTED_TEXT_LENGTH) return normalized;
  return `${normalized.slice(0, MAX_REPORTED_TEXT_LENGTH - 3)}...`;
}

function countNewlines(text, from, to) {
  let count = 0;
  for (let i = from; i < to; i += 1) {
    if (text[i] === '\n') count += 1;
  }
  return count;
}

// Skips a Rust string/byte-string/raw-string/char literal starting at `index`.
// Returns `index` unchanged when the position is not a literal start.
function skipRustLiteral(text, index) {
  const len = text.length;
  let i = index;

  if (text[i] === 'b' || text[i] === 'r') {
    const first = text[i];
    const second = text[i + 1];
    if ((first === 'b' && second === 'r') || (first === 'r' && second === 'b')) {
      i += 2;
    } else if (first === 'b' && (second === '"' || second === "'")) {
      i += 1;
    }
  }

  if (text[i] === 'r') {
    let j = i + 1;
    let hashes = 0;
    while (text[j] === '#') {
      hashes += 1;
      j += 1;
    }
    if (text[j] !== '"') return index;
    const closing = '"' + '#'.repeat(hashes);
    const end = text.indexOf(closing, j + 1);
    return end === -1 ? len : end + closing.length;
  }

  if (text[i] === '"') {
    i += 1;
    while (i < len) {
      const ch = text[i];
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '"') return i + 1;
      i += 1;
    }
    return len;
  }

  if (text[i] === "'") {
    i += 1;
    if (text[i] === '\\') {
      i += 2;
    } else if (i < len) {
      i += 1;
    }
    if (text[i] === "'") i += 1;
    return i;
  }

  return index;
}

function scanRust(text) {
  const violations = [];
  const len = text.length;
  let line = 1;
  let i = 0;

  const report = (commentText, startLine) => {
    if (!isCyrillic(commentText)) return;
    violations.push({ line: startLine, text: truncateText(commentText) });
  };

  while (i < len) {
    const ch = text[i];

    if (ch === '\n') {
      line += 1;
      i += 1;
      continue;
    }

    // Line comments: //, ///, //! and everything after them.
    if (ch === '/' && text[i + 1] === '/') {
      const startLine = line;
      let j = i;
      while (j < len && text[j] !== '\n') j += 1;
      report(text.slice(i, j), startLine);
      i = j;
      continue;
    }

    // Block comments with nesting: /* ... /* ... */ ... */
    if (ch === '/' && text[i + 1] === '*') {
      const startLine = line;
      let depth = 0;
      let j = i;
      while (j < len) {
        if (text[j] === '/' && text[j + 1] === '*') {
          depth += 1;
          j += 2;
          continue;
        }
        if (text[j] === '*' && text[j + 1] === '/') {
          depth -= 1;
          j += 2;
          if (depth === 0) break;
          continue;
        }
        if (text[j] === '\n') line += 1;
        j += 1;
      }
      report(text.slice(i, j), startLine);
      i = j;
      continue;
    }

    // String, byte string, raw string, byte char: never a comment.
    if (ch === '"' || ch === 'r' || ch === 'b') {
      const end = skipRustLiteral(text, i);
      if (end > i) {
        line += countNewlines(text, i, end);
        i = end;
        continue;
      }
    }

    // Char literals and lifetimes: 'a', 'a b', '\n', '\u{...}', ' '.
    if (ch === "'") {
      const next = text[i + 1];
      if (next === '\\') {
        let j = i + 2;
        if (text[j] === 'x') {
          j += 2;
        } else if (text[j] === 'u' && text[j + 1] === '{') {
          const close = text.indexOf('}', j);
          j = close === -1 ? len : close + 1;
        } else {
          j += 1;
        }
        if (text[j] === "'") j += 1;
        i = j;
        continue;
      }
      if (next === undefined) {
        i += 1;
        continue;
      }
      let j = i + 1;
      while (j < len && isIdentChar(text[j])) j += 1;
      if (text[j] === "'" && j > i + 1) {
        i = j + 1;
        continue;
      }
      if (text[i + 2] === "'") {
        i = i + 3;
        continue;
      }
      i = j > i + 1 ? j : i + 1;
      continue;
    }

    i += 1;
  }

  return violations;
}

function scanTypeScript(text) {
  const violations = [];
  // skipTrivia must be false so that comment tokens are reported.
  const scanner = ts.createScanner(
    ts.ScriptTarget.Latest,
    false,
    ts.LanguageVariant.JSX,
    text,
  );

  let token = scanner.scan();
  while (token !== ts.SyntaxKind.EndOfFileToken) {
    if (
      token === ts.SyntaxKind.SingleLineCommentTrivia ||
      token === ts.SyntaxKind.MultiLineCommentTrivia
    ) {
      const tokenText = scanner.getTokenText();
      if (isCyrillic(tokenText)) {
        const pos = scanner.getTokenPos();
        const line = text.slice(0, pos).split('\n').length;
        violations.push({ line, text: truncateText(tokenText) });
      }
    }
    token = scanner.scan();
  }

  return violations;
}

function scanCss(text) {
  const violations = [];
  const len = text.length;
  let line = 1;
  let i = 0;

  while (i < len) {
    const ch = text[i];

    if (ch === '\n') {
      line += 1;
      i += 1;
      continue;
    }

    if (ch === '/' && text[i + 1] === '*') {
      const startLine = line;
      let j = i + 2;
      while (j < len && !(text[j] === '*' && text[j + 1] === '/')) {
        if (text[j] === '\n') line += 1;
        j += 1;
      }
      const end = j < len ? j + 2 : len;
     const commentText = text.slice(i, end);
      if (isCyrillic(commentText)) {
        violations.push({ line: startLine, text: truncateText(commentText) });
      }
      i = end;
      continue;
    }

    // Quoted strings: `content: "Привет"` is UI text, never a comment.
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      while (j < len) {
        const current = text[j];
        if (current === '\\') {
          j += 2;
          continue;
        }
        if (current === quote) {
          j += 1;
          break;
        }
        if (current === '\n') break;
        j += 1;
      }
      line += countNewlines(text, i, j);
      i = j;
      continue;
    }

    i += 1;
  }

  return violations;
}

function scanFile(filePath, text) {
  const ext = extensionOf(filePath);
  if (ext === '.rs') return scanRust(text);
  if (ext === '.css') return scanCss(text);
  return scanTypeScript(text);
}

function formatLocation(rootDir, filePath, violation) {
  const displayPath = relative(rootDir, filePath).split(sep).join('/');
  return `${displayPath}:${violation.line}: ${violation.text}`;
}

function main() {
  const { root } = parseArgs(process.argv.slice(2));

  if (!isDirectory(root)) {
    throw new Error(`Root directory does not exist: ${root}`);
  }

  const files = collectFiles(root);
  const violations = [];

  for (const filePath of files) {
    let text;
    try {
      text = readFileSync(filePath, 'utf8');
    } catch (error) {
      console.warn(`Warning: cannot read ${filePath}: ${error.message}`);
      continue;
    }

    if (text.charCodeAt(0) === 0xfeff) {
      text = text.slice(1);
    }

    for (const violation of scanFile(filePath, text)) {
      violations.push({ file: filePath, line: violation.line, text: violation.text });
    }
  }

  if (violations.length === 0) {
    console.log(`Comment language check passed (${files.length} file(s) scanned).`);
    return 0;
  }

  console.error(`Found ${violations.length} comment(s) containing Cyrillic characters:`);
  console.error('');
  for (const violation of violations) {
    console.error(`  ${formatLocation(root, violation.file, violation)}`);
  }
  console.error('');
  console.error('Comments must be written in English.');
  console.error('Cyrillic is allowed only inside string literals, UI text, test data,');
  console.error('logs and Rust #[error(...)] attributes.');

  return 1;
}

try {
  process.exitCode = main();
} catch (error) {
  console.error(`check-comment-language: ${error.message}`);
  process.exitCode = 2;
}