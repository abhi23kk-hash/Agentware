import { strict as assert } from "node:assert";
import { test } from "node:test";
import "./api_error.js";

test("missing API route surfaces FastAPI's 404 detail", async () => {
  const error = await globalThis.cosignerResponseError(new Response(
    JSON.stringify({ detail: "Not Found" }),
    { status: 404, headers: { "Content-Type": "application/json" } },
  ));
  assert.deepEqual(error, {
    kind: "missing", status: 404, message: "Not Found", body: { detail: "Not Found" },
  });
});

test("structured backend errors surface their message", async () => {
  const error = await globalThis.cosignerResponseError(new Response(
    JSON.stringify({ error: { message: "archived source email is unavailable" } }),
    { status: 409, headers: { "Content-Type": "application/json" } },
  ));
  assert.equal(error.message, "archived source email is unavailable");
});
