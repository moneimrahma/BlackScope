import { createHash } from "node:crypto";
import { imageName } from "../src/notes";

test("an image keeps its name", () => {
  const image = Buffer.from("fictional");
  expect(imageName(image)).toBe(createHash("md5").update(image).digest("hex"));
});
