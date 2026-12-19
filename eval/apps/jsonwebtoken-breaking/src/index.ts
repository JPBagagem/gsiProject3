import { generateKeyPairSync } from "node:crypto";
import jwt from "jsonwebtoken";

// jsonwebtoken 9 rejects RSA keys shorter than 2048 bits, so the upgrade breaks this app.
const { privateKey, publicKey } = generateKeyPairSync("rsa", {
  modulusLength: 1024,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

export function issue(user: string): string {
  return jwt.sign({ user }, privateKey, { algorithm: "RS256" });
}

export function authenticate(token: string): string {
  return (jwt.verify(token, publicKey) as { user: string }).user;
}

authenticate(issue("startup-check"));
