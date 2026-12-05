// Regenerates the `*.hex` creation bytecode next to this script, so the
// tests never need a Solidity compiler:
//
//   npm install solc@0.8.39
//   node crates/execution/tests/fixtures/compile.js
//
// (set NODE_PATH if `solc` is installed elsewhere).
const fs = require('fs');
const path = require('path');
const solc = require('solc');

const contracts = {
  'ArtexToken.sol': 'ArtexToken',
  'SimpleStorage.sol': 'SimpleStorage',
  'MlDsaVerifier.sol': 'MlDsaVerifier',
};

const sources = {};
for (const file of Object.keys(contracts)) {
  sources[file] = { content: fs.readFileSync(path.join(__dirname, file), 'utf8') };
}

const input = {
  language: 'Solidity',
  sources,
  settings: {
    evmVersion: 'cancun',
    optimizer: { enabled: true, runs: 200 },
    metadata: { appendCBOR: false },
    outputSelection: { '*': { '*': ['evm.bytecode.object'] } },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input)));
const errors = (output.errors || []).filter((e) => e.severity === 'error');
for (const e of output.errors || []) console.error(e.formattedMessage);
if (errors.length > 0) process.exit(1);

for (const [file, name] of Object.entries(contracts)) {
  const hex = output.contracts[file][name].evm.bytecode.object;
  fs.writeFileSync(path.join(__dirname, `${name}.hex`), hex + '\n');
  console.log(`${name}: ${hex.length / 2} bytes (solc ${solc.version()})`);
}
