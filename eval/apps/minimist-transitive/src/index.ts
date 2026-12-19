import minimist from "minimist";
import mkdirp from "mkdirp";

export function createFolders(args: string[]): string[] {
  const folders = minimist(args)._;
  for (const folder of folders) mkdirp.sync(folder);
  return folders;
}

createFolders(process.argv.slice(2));
