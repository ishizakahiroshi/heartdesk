// secrets-scan.mjs の --staged・監視語リストの場所の扱い・短い名前の切れ目のテスト（合成データだけ）。
// 実行: node --test scripts/secrets-scan.test.mjs（Node 24 では `node --test scripts/` がフォルダを開けずに落ちる）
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

// 既定の引数は pre-commit（.githooks/pre-commit）と同じ呼び方。
function scan(repo, env, args = ['--staged', '--block']) {
  const childEnv = { ...process.env };
  delete childEnv.KB_ROOT;
  delete childEnv.FAMILY_ROOT;
  Object.assign(childEnv, env);
  return spawnSync(process.execPath, [SCRIPT, ...args], { cwd: repo, env: childEnv, encoding: 'utf8' });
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

// --- 短いかなだけの名前は、語の切れ目でだけ当てる ---
// 名前は合成（ゐ・ゑ・ヰ・ヱ・ヸ・ヹ・ヺ は今の名前に使われない字）。
const KATA2 = 'ヰヱ';
const HIRA2 = 'ゐゑ';
const KANA3 = 'ヸヹヺ';
const ASCII2 = 'Qz';

// 1 ファイル 1 行。[行, その行で当たるはずの名前]
const KANA_CASES = {
  // 同じ種類のかなの語に埋もれた形（ふつうの言葉の一部）。当たらない
  'embed-kata-middle': ['アヰヱイの設定', []],
  'embed-kata-word-end': ['アイヰヱを使う', []],
  'embed-kata-word-start': ['ヰヱアイを使う', []],
  'embed-kata-long-mark': ['ヰヱーを見る', []],
  'embed-kata-small-kana': ['ッヰヱの形', []],
  'embed-kata-halfwidth': ['ｱヰヱの形', []],
  'embed-hira-middle': ['これはあゐゑいです', []],
  'embed-hira-small-kana': ['「ゐゑっ」', []],
  'embed-hira-long-mark': ['「ゐゑー」', []],
  // 語の切れ目にある形。当たる
  'alone-kata': [KATA2, [KATA2]],
  'alone-hira': [HIRA2, [HIRA2]],
  'line-start-kata': ['ヰヱの件で連絡', [KATA2]],
  'line-end-kata': ['担当はヰヱ', [KATA2]],
  'line-end-hira': ['担当：ゐゑ', [HIRA2]],
  'brackets': ['「ヰヱ」と（ゐゑ）', [KATA2, HIRA2]],
  'punctuation': ['、ゐゑ。', [HIRA2]],
  'honorific-san': ['ゐゑさんに送る', [HIRA2]],
  'honorific-after-hira': ['このゐゑさん', [HIRA2]],
  'honorific-kun': ['ゐゑくん', [HIRA2]],
  'honorific-chan': ['ゐゑちゃん', [HIRA2]],
  'honorific-sama': ['ゐゑさま', [HIRA2]],
  'honorific-kanji': ['あゐゑ様', [HIRA2]],
  'honorific-kata-in-word': ['アヰヱさん', [KATA2]],
  'kanji-before': ['株式会社ヰヱ', [KATA2]],
  'kanji-after': ['ゐゑ社の件', [HIRA2]],
  'latin-digit': ['ヰヱAPIと2ゐゑ', [KATA2, HIRA2]],
  'kata-in-hira-text': ['これはヰヱです', [KATA2]],
  'hira-in-kata-text': ['テストゐゑテスト', [HIRA2]],
  'fullwidth-space': ['　ゐゑ　', [HIRA2]],
  'nakaguro': ['ヰヱ・アイ', [KATA2]],
  // 3 文字以上のかなは、これまでどおり部分文字列で当たる
  'long-kana-in-word': ['アヸヹヺイ', [KANA3]],
  'long-kana-in-hira-text': ['これはヸヹヺです', [KANA3]],
  // 英数字の短い名前は、これまでどおり英数字の切れ目で決まる
  'ascii-in-word': ['xQzx', []],
  'ascii-bounded': ['see Qz.', [ASCII2]],
};

function kanaKb(name) {
  const kb = join(root, name);
  mkdirSync(kb);
  writeFileSync(join(kb, 'people.csv'), `id,name\n1,${KATA2}\n2,${HIRA2}\n3,${KANA3}\n4,${ASCII2}\n`);
  return kb;
}

test('short kana-only names match only at a word boundary', async (t) => {
  const kb = kanaKb('kb-kana-cases');
  const repo = newRepo('kana-cases');
  for (const [name, [line]] of Object.entries(KANA_CASES)) writeFileSync(join(repo, `${name}.txt`), `${line}\n`);
  git(repo, 'add', '-A');
  const r = scan(repo, { KB_ROOT: kb }, ['--staged', '--format=json']);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const got = new Map();
  for (const h of JSON.parse(r.stdout).hits) {
    if (h.kind !== 'watchlist') continue;
    const key = h.file.replace(/\.txt$/, '');
    if (!got.has(key)) got.set(key, new Set());
    got.get(key).add(h.matched);
  }
  for (const [name, [line, want]] of Object.entries(KANA_CASES)) {
    await t.test(name, () => {
      assert.deepEqual([...(got.get(name) ?? [])].sort(), [...want].sort(), `line: ${line}`);
    });
  }
});

test('the pre-commit call passes ordinary words that contain a short kana name and blocks a real mention', () => {
  const kb = kanaKb('kb-kana-hook');
  const repo = newRepo('kana-hook');
  const words = Object.values(KANA_CASES).filter(([, want]) => want.length === 0).map(([line]) => line);
  writeFileSync(join(repo, 'words.md'), `${words.join('\n')}\n`);
  git(repo, 'add', 'words.md');
  const pass = scan(repo, { KB_ROOT: kb });
  assert.equal(pass.status, 0, pass.stdout + pass.stderr);
  writeFileSync(join(repo, 'mention.md'), `連絡先は${KATA2}さん\n`);
  git(repo, 'add', 'mention.md');
  const block = scan(repo, { KB_ROOT: kb });
  assert.equal(block.status, 1, block.stdout + block.stderr);
});
