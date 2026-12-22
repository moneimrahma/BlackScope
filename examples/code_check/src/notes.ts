import { createCipheriv, createHash, publicEncrypt, randomBytes } from "node:crypto";

// Customer notes are encrypted here and stay in the database for years.
export function seal(note: string, publicKey: string) {
  const key = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const data = Buffer.concat([cipher.update(note, "utf8"), cipher.final()]);
  return { iv, data, tag: cipher.getAuthTag(), key: publicEncrypt(publicKey, key) };
}

export function imageName(content: Buffer): string {
  return createHash("md5").update(content).digest("hex");
}
