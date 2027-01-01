import test from "node:test";
import assert from "node:assert/strict";
import { KEYSYM, planVncText } from "../src/lib/vnc-input.ts";

test("sends printable ASCII key by key with physical codes", () => {
  assert.deepEqual(planVncText("aB1@."), [
    { type: "key", keysym: 0x61, code: "KeyA" },
    { type: "key", keysym: 0x42, code: "KeyB" },
    { type: "key", keysym: 0x31, code: "Digit1" },
    { type: "key", keysym: 0x40, code: "Digit2" },
    { type: "key", keysym: 0x2e, code: "Period" },
  ]);
});

test("maps newline and tab to enter/tab keysyms", () => {
  assert.deepEqual(planVncText("\t\n"), [
    { type: "key", keysym: KEYSYM.tab, code: "Tab" },
    { type: "key", keysym: KEYSYM.enter, code: "Enter" },
  ]);
});

test("groups non-ASCII into clipboard paste runs between keys", () => {
  assert.deepEqual(planVncText("邮箱a密码"), [
    { type: "paste", text: "邮箱" },
    { type: "key", keysym: 0x61, code: "KeyA" },
    { type: "paste", text: "密码" },
  ]);
  assert.deepEqual(planVncText(""), []);
});
