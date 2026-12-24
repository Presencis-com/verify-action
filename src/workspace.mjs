import { constants as flags } from 'node:fs';
import { link, open, realpath, unlink } from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';

const directory = flags.O_RDONLY | flags.O_DIRECTORY | flags.O_NOFOLLOW;
const descriptors = process.platform === 'linux' ? '/proc/self/fd' : '/dev/fd';

// Anchor each lookup at the open parent, including the final read or publish.
async function withParent(workspace, name, output, operation) {
  if (!name || /[\x00-\x1f\x7f]/u.test(name) || name.split(path.sep).includes('..'))
    throw new Error('Expected a file path inside the workspace.');
  if (output && path.isAbsolute(name)) throw new Error('Skeleton path must be relative.');
  const root = await realpath(workspace);
  const local = path.relative(root, path.resolve(root, name));
  if (!local || local === '..' || local.startsWith('..' + path.sep) || path.isAbsolute(local))
    throw new Error('Path is outside the workspace.');
  const parts = local.split(path.sep);
  const base = parts.pop();
  let parent = await open(root, directory);
  try {
    for (const part of parts) {
      const child = await open(path.join(descriptors, String(parent.fd), part), directory);
      await parent.close();
      parent = child;
    }
    return await operation(path.join(descriptors, String(parent.fd)), base, local);
  } finally {
    await parent.close();
  }
}

export function readWorkspaceFile(root, name, maxBytes) {
  return withParent(root, name, false, async (dir, base) => {
    const file = await open(path.join(dir, base), flags.O_RDONLY | flags.O_NOFOLLOW | flags.O_NONBLOCK);
    try {
      const stat = await file.stat();
      if (!stat.isFile()) throw new Error('Input must be a regular file.');
      if (stat.size > maxBytes) throw new Error(`Input exceeds the ${maxBytes}-byte limit.`);
      const bytes = Buffer.alloc(stat.size);
      let offset = 0;
      while (offset < bytes.length) {
        const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
        if (!bytesRead) throw new Error('Input changed during the read.');
        offset += bytesRead;
      }
      if ((await file.read(Buffer.alloc(1), 0, 1, offset)).bytesRead)
        throw new Error('Input changed during the read.');
      return bytes;
    } finally {
      await file.close();
    }
  });
}

export function writeSkeleton(root, name, skeleton) {
  return withParent(root, name, true, async (dir, base, local) => {
    const temporary = path.join(dir, '.verify-' + randomUUID());
    const file = await open(temporary, 'wx', 0o600);
    try {
      try {
        await file.writeFile(JSON.stringify(skeleton, null, 2) + '\n');
      } finally {
        await file.close();
      }
      await link(temporary, path.join(dir, base));
      return local;
    } finally {
      await unlink(temporary);
    }
  });
}
