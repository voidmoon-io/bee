// Trusted projects only. Keep project stdout separate from the receipt.
const { run } = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');

async function probe() {
  const files = Object.create(null);
  const cases = Object.create(null);
  for (const dir of ['.', 'test', 'tests']) {
    if (!fs.existsSync(dir) || !fs.lstatSync(dir).isDirectory()) continue;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!entry.isFile() || !/\.test\.[cm]?js$/.test(entry.name)) continue;
      const file = path.join(dir, entry.name);
      files[file] = createHash('sha256').update(fs.readFileSync(file)).digest('hex');
    }
  }
  const paths = Object.keys(files).sort().map(f => path.resolve(f));
  if (!paths.length) throw Error('no test files');
  let summary;
  let errors = false;
  for await (const {type, data} of run({files: paths})) {
    if (type === 'test:summary' && !data.file) summary = data;
    if (type !== 'test:pass' && type !== 'test:fail') continue;
    // Node can report a file with zero registered tests as a passing test.
    if (data.name === data.file || !data.file) {
      errors = true;
      continue;
    }
    if (data.details.type === 'suite') continue;
    const id = JSON.stringify([path.relative('.', data.file), data.line, data.column, data.name]);
    if (Object.hasOwn(cases, id)) throw Error('duplicate test identity');
    if (data.skip !== undefined || data.todo !== undefined) {
      cases[id] = 'unavailable';
    } else if (type === 'test:pass') {
      cases[id] = 'passed';
    } else {
      cases[id] = 'failed';
      if (data.details.error?.cause?.code !== 'ERR_ASSERTION') errors = true;
    }
  }
  if (!summary || summary.counts.tests !== Object.keys(cases).length) {
    throw Error('incomplete Node test stream');
  }
  console.log(JSON.stringify({cases, files, clean: summary.success, errors}));
}
probe().catch(() => { process.exitCode = 1; });
