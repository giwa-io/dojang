import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/** Read the public interface and the custom errors its library calls can raise. */
export function readAbi({ source, errorSources = [] }, artifactsDir) {
  const read = (path) => JSON.parse(readFileSync(join(artifactsDir, path), 'utf8')).abi;
  const abi = [...read(source)];
  const seen = new Set(abi.map((item) => JSON.stringify(item)));
  for (const path of errorSources) {
    for (const item of read(path)) {
      if (item.type !== 'error') continue;
      const key = JSON.stringify(item);
      if (seen.has(key)) continue;
      seen.add(key);
      abi.push(item);
    }
  }
  return abi;
}
