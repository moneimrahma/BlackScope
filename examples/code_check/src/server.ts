import https from "node:https";
import type { RequestListener } from "node:http";

export function serve(app: RequestListener, key: string, cert: string) {
  return https
    .createServer(
      {
        key,
        cert,
        minVersion: "TLSv1.1",
        ecdhCurve: "X25519MLKEM768:X25519",
      },
      app,
    )
    .listen(8443);
}
