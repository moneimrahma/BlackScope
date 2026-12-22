import jwt from "jsonwebtoken";

const ALGORITHM = "RS256";

export function issue(customer: string, privateKey: string): string {
  return jwt.sign({ sub: customer }, privateKey, {
    algorithm: ALGORITHM,
    expiresIn: "15m",
  });
}

export function read(token: string, publicKey: string) {
  return jwt.verify(token, publicKey, { algorithms: [ALGORITHM] });
}
