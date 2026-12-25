// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

import { Client, Credential, Refusal } from "@permguard/permguard";

async function main(): Promise<void> {
  const endpoint = process.env.PERMGUARD_PDP_URL ?? "grpc://localhost:7443";
  // The data plane's identifier, as the CLI names it: with it, the client proves who it is with the
  // one credential the environment names and asks its tokens for that data plane alone.
  const resource = process.env.PERMGUARD_DATA_PLANE;
  const client = new Client(
    endpoint,
    resource === undefined ? {} : { resource, credential: Credential.fromEnv() },
  );

  try {
    const response = await client.evaluate({
      zone: "acme",
      ledger: "main-ledger",
      subject: { type: "User", id: "alice" },
      resource: { type: "Document", id: "budget-2026" },
      action: { name: "read" },
      requestId: "example-1",
    });
    console.log(`permitted: ${response.decision}`);
  } catch (error) {
    if (error instanceof Refusal) {
      console.error(
        `PDP refused the request: class=${error.errorClass} code=${error.code} message=${error.message}`,
      );
      process.exitCode = 1;
      return;
    }
    throw error;
  } finally {
    client.close();
  }
}

void main();
