// Creates the value for DASHBOARD_ADMIN_PASSWORD_HASH.
//
// Usage (inside the backend folder or container):
//   node scripts/hash-password.js
//
// It asks for the password twice without showing it, then prints a scrypt
// hash. Put the printed line in the backend's .env file. The plain password
// is not saved anywhere.

const readline = require('node:readline');
const { hashPassword } = require('../services/dashboardAuth');

function askHidden(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    let muted = false;
    rl._writeToOutput = (text) => {
      if (!muted) rl.output.write(text);
    };
    rl.question(question, (answer) => {
      rl.close();
      process.stdout.write('\n');
      resolve(answer);
    });
    muted = true;
  });
}

(async () => {
  const first = await askHidden('New dashboard password: ');
  if (first.length < 12) {
    console.error('Use at least 12 characters.');
    process.exit(1);
  }
  const second = await askHidden('Type it again: ');
  if (first !== second) {
    console.error('The two passwords do not match.');
    process.exit(1);
  }
  console.log('\nAdd this line to the backend .env file:\n');
  console.log(`DASHBOARD_ADMIN_PASSWORD_HASH=${hashPassword(first)}`);
})();
