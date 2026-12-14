// secrets-scan.mjs の --staged と監視語リストの場所の扱いのテスト（合成データだけ）。
// 実行: node --test scripts/
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, renameSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), 'secrets-scan.mjs');
const NEEDLE = 'Qzxsynthname';

let root;
let kbRoot;

function git(repo, ...args) {
  return execFileSync('git', args, { cwd: repo, encoding: 'utf8' });
}

// フックを持たない plumbing だけで最初の commit を作る（利用者の hook を動かさない）。
function commitAll(repo) {
  git(repo, 'add', '-A');
  const tree = git(repo, 'write-tree').trim();
  const commit = execFileSync('git', ['commit-tree', tree, '-m', 'init'], {
    cwd: repo,
    encoding: 'utf8',
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'Synthetic', GIT_AUTHOR_EMAIL: 'synthetic@example.invalid',
      GIT_COMMITTER_NAME: 'Synthetic', GIT_COMMITTER_EMAIL: 'synthetic@example.invalid',
    },
  }).trim();
  git(repo, 'update-ref', 'HEAD', commit);
}

function newRepo(name) {
  const repo = join(root, name);
  mkdirSync(repo);
  git(repo, 'init', '-q');
  return repo;
}

function scan(repo, env) {
  const childEnv = { ...process.env };
  delete childEnv.KB_ROOT;
  delete childEnv.FAMILY_ROOT;
  Object.assign(childEnv, env);
  return spawnSync(process.execPath, [SCRIPT, '--staged', '--block'], { cwd: repo, env: childEnv, encoding: 'utf8' });
}

before(() => {
  root = mkdtempSync(join(tmpdir(), 'secrets-scan-test-'));
  kbRoot = join(root, 'kb');
  mkdirSync(kbRoot);
  writeFileSync(join(kbRoot, 'people.csv'), `id,name\n1,${NEEDLE}\n`);
});

after(() => {
  if (root) rmSync(root, { recursive: true, force: true });
});

test('staged content is scanned even if the working tree no longer has the name', () => {
  const repo = newRepo('staged-vs-worktree');
  writeFileSync(join(repo, 'note.txt'), `contact ${NEEDLE}\n`);
  git(repo, 'add', 'note.txt');
  writeFileSync(join(repo, 'note.txt'), 'contact someone\n');
  const r = scan(repo, { KB_ROOT: kbRoot });
  assert.equal(r.status, 1, r.stdout + r.stderr);
});

test('a clean staged file passes even if the working tree has the name', () => {
  const repo = newRepo('clean-staged');
  writeFileSync(join(repo, 'note.txt'), 'contact someone\n');
  git(repo, 'add', 'note.txt');
  writeFileSync(join(repo, 'note.txt'), `contact ${NEEDLE}\n`);
  const r = scan(repo, { KB_ROOT: kbRoot });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

test('a renamed file with an added name is scanned', () => {
  const repo = newRepo('renamed');
  const body = Array.from({ length: 30 }, (_, i) => `line ${i} of ordinary text`).join('\n') + '\n';
  writeFileSync(join(repo, 'old.txt'), body);
  commitAll(repo);
  renameSync(join(repo, 'old.txt'), join(repo, 'new.txt'));
  writeFileSync(join(repo, 'new.txt'), body + `contact ${NEEDLE}\n`);
  git(repo, 'add', '-A');
  const status = git(repo, 'diff', '--cached', '--name-status');
  assert.match(status, /^R\d*\t/m, `fixture should be a rename: ${status}`);
  const r = scan(repo, { KB_ROOT: kbRoot });
  assert.equal(r.status, 1, r.stdout + r.stderr);
});

test('KB_ROOT set to a missing folder stops with exit 2', () => {
  const repo = newRepo('kb-missing');
  writeFileSync(join(repo, 'note.txt'), 'contact someone\n');
  git(repo, 'add', 'note.txt');
  const r = scan(repo, { KB_ROOT: join(root, 'no-such-kb') });
  assert.equal(r.status, 2, r.stdout + r.stderr);
});

test('FAMILY_ROOT set without people.csv stops with exit 2', () => {
  const repo = newRepo('family-missing');
  writeFileSync(join(repo, 'note.txt'), 'contact someone\n');
  git(repo, 'add', 'note.txt');
  const emptyFamily = join(root, 'empty-family');
  mkdirSync(emptyFamily);
  const r = scan(repo, { FAMILY_ROOT: emptyFamily });
  assert.equal(r.status, 2, r.stdout + r.stderr);
});

test('unset KB_ROOT / FAMILY_ROOT keeps the structural-only scan', () => {
  const repo = newRepo('unset');
  writeFileSync(join(repo, 'note.txt'), 'contact someone\n');
  git(repo, 'add', 'note.txt');
  const r = scan(repo, {});
  assert.equal(r.status, 0, r.stdout + r.stderr);
});
