import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

// Telegraph refuses the whole registration when a "required:" list is left blank, so none may be.
for (const file of ["picket.yaml", "picket-full.yaml", "picket-wide.yaml", "picket-start.yaml"]) {
  test(`${file} has no blank list of inputs`, () => {
    const lines = readFileSync(new URL(`../${file}`, import.meta.url), "utf8").split(/\r?\n/);
    lines.forEach((line, i) => {
      if (!/^\s*(required|optional):\s*$/.test(line)) return;
      const next = lines.slice(i + 1).find((l) => l.trim());
      assert.match(next ?? "", /^\s*- /, `line ${i + 1} of ${file} is blank`);
    });
  });
}
