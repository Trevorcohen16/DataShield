import test from "node:test";
import assert from "node:assert/strict";
import { DataShield, DataShieldAPIError } from "../dist/index.js";

test("inspect sends versioned request and returns findings", async () => {
  let request;
  const client = new DataShield({
    baseUrl: "https://example.test/",
    fetch: async (url, init) => {
      request = { url, init };
      return Response.json({
        findings: [], inspected_characters: 4, warning: "Best effort",
      });
    },
  });
  const result = await client.inspect("test", { minConfidence: 0.7 });
  assert.equal(request.url, "https://example.test/api/v1/inspect");
  assert.equal(JSON.parse(request.init.body).min_confidence, 0.7);
  assert.equal(request.init.headers["X-API-Key"], undefined);
  assert.equal(result.inspected_characters, 4);
});

test("configured API key is sent in the authentication header", async () => {
  let request;
  const client = new DataShield({
    baseUrl: "https://example.test",
    apiKey: "ds_test_key",
    fetch: async (url, init) => {
      request = { url, init };
      return Response.json({
        findings: [], inspected_characters: 4, warning: "Best effort",
      });
    },
  });
  await client.inspect("test");
  assert.equal(request.init.headers["X-API-Key"], "ds_test_key");
});

test("anonymize returns protected text", async () => {
  const client = new DataShield({
    baseUrl: "https://example.test/api/v1",
    fetch: async () => Response.json({
      protected_text: "[REDACTED]", findings: [], warning: "Best effort",
    }),
  });
  assert.equal((await client.anonymize("secret")).protected_text, "[REDACTED]");
});

test("non-success responses raise typed errors without echoing body", async () => {
  const client = new DataShield({
    baseUrl: "https://example.test",
    fetch: async () => new Response("sensitive server detail", { status: 422 }),
  });
  await assert.rejects(client.inspect("text"), (error) => {
    assert.ok(error instanceof DataShieldAPIError);
    assert.equal(error.status, 422);
    assert.equal(error.message.includes("sensitive server detail"), false);
    return true;
  });
});

test("empty input is rejected locally", async () => {
  const client = new DataShield({ baseUrl: "https://example.test" });
  await assert.rejects(client.inspect(""), TypeError);
});
