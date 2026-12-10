// Builds every variant into dist/<variant>/ and writes its compressed sizes.
import { execSync } from 'node:child_process';
const variants = process.argv.slice(2).length ? process.argv.slice(2) : ['antd', 'antd-naive', 'antd-runtime', 'antd-tanstack', 'mantine'];
for (const v of variants) {
  console.log(`\n== ${v}`);
  execSync('npx vite build --logLevel warn', { stdio: 'inherit', env: { ...process.env, SPIKE_VARIANT: v } });
}
