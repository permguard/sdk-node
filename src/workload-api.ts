// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

// The SPIFFE Workload API, as every SPIFFE library reads it (`req1-iam-community.md` SDKs,
// Authority Plane and SPIFFE): `SpiffeWorkloadAPI/FetchX509SVID` on the socket the environment
// names, with `workload.spiffe.io: true`; the first answer of the stream is the X.509-SVID the
// client takes, its SPIFFE ID the `client_id` the Authority Plane maps. Only the X.509-SVID: a
// JWT-SVID is a bearer, refused for workloads.

import { Client as GrpcClient, credentials, Metadata } from "@grpc/grpc-js";
import { BinaryReader } from "@protobuf-ts/runtime";
import { createPrivateKey } from "node:crypto";
import { Refusal } from "./errors";

const FETCH_X509_SVID = "/SpiffeWorkloadAPI/FetchX509SVID";
const DEADLINE_MS = 10_000;

/** The Workload API at a socket, and the SVID a client takes from it. */
export class WorkloadApi {
  private readonly target: string;

  constructor(
    readonly socket: string,
    /** The SPIFFE ID to take when the API gives several. */
    private readonly id: string | undefined,
  ) {
    if (socket.startsWith("unix://")) {
      this.target = `unix://${socket.slice("unix://".length)}`;
    } else if (socket.startsWith("tcp://")) {
      this.target = socket.slice("tcp://".length);
    } else {
      throw new Refusal("validation", Refusal.USAGE, `the Workload API socket ${socket} is unix:// or tcp://`);
    }
  }

  /** The SVID the API gives now: its certificate chain and its key, PEM. */
  fetch(): Promise<{ chain: string; key: string }> {
    const client = new GrpcClient(this.target, credentials.createInsecure(), { "grpc.enable_http_proxy": 0 });
    const metadata = new Metadata();
    metadata.set("workload.spiffe.io", "true");
    return new Promise<{ chain: string; key: string }>((resolve, reject) => {
      const call = client.makeServerStreamRequest(
        FETCH_X509_SVID,
        () => Buffer.alloc(0),
        (bytes: Buffer) => bytes,
        {},
        metadata,
        { deadline: Date.now() + DEADLINE_MS },
      );
      let answered = false;
      call.on("data", (bytes: Buffer) => {
        if (answered) return;
        answered = true;
        call.cancel();
        try {
          resolve(this.take(decode(bytes)));
        } catch (error) {
          reject(error);
        }
      });
      call.on("error", (error: Error) => {
        if (!answered) {
          reject(new Refusal(Refusal.UNAVAILABLE, Refusal.CONNECT_FAILED, `the Workload API at ${this.socket} gave no SVID: ${error.message}`));
        }
      });
      call.on("end", () => {
        if (!answered) reject(new Refusal(Refusal.UNAVAILABLE, Refusal.CONNECT_FAILED, `the Workload API at ${this.socket} gave no SVID`));
      });
    }).finally(() => client.close());
  }

  /** The SVID of `id`, or the only one. */
  private take(svids: Svid[]): { chain: string; key: string } {
    const chosen = this.id === undefined ? svids : svids.filter((svid) => svid.spiffeId === this.id);
    if (chosen.length !== 1) {
      throw new Refusal(
        "validation",
        Refusal.USAGE,
        this.id === undefined
          ? `the Workload API at ${this.socket} gives ${svids.length} SVIDs: name the SPIFFE ID to take`
          : `the Workload API at ${this.socket} gives no SVID of ${this.id}`,
      );
    }
    const key = createPrivateKey({ key: Buffer.from(chosen[0].key), format: "der", type: "pkcs8" });
    return {
      chain: certificates(chosen[0].chain).map((der) => pem("CERTIFICATE", der)).join(""),
      key: key.export({ type: "pkcs8", format: "pem" }).toString(),
    };
  }
}

interface Svid {
  spiffeId: string;
  /** The ASN.1 DER certificates, the leaf first, one after the other. */
  chain: Uint8Array;
  /** The ASN.1 DER PKCS#8 private key. */
  key: Uint8Array;
}

/** The SVIDs of an `X509SVIDResponse`: field 1, each `X509SVID` its `spiffe_id` (1), `x509_svid` (2) and `x509_svid_key` (3). */
function decode(bytes: Uint8Array): Svid[] {
  const svids: Svid[] = [];
  const response = new BinaryReader(bytes);
  while (response.pos < response.len) {
    const [field, wire] = response.tag();
    if (field !== 1) {
      response.skip(wire);
      continue;
    }
    const svid = new BinaryReader(response.bytes());
    const read: Svid = { spiffeId: "", chain: new Uint8Array(), key: new Uint8Array() };
    while (svid.pos < svid.len) {
      const [member, kind] = svid.tag();
      if (member === 1) read.spiffeId = svid.string();
      else if (member === 2) read.chain = svid.bytes();
      else if (member === 3) read.key = svid.bytes();
      else svid.skip(kind);
    }
    svids.push(read);
  }
  return svids;
}

/** The DER certificates `bytes` holds one after the other, each an ASN.1 SEQUENCE. */
function certificates(bytes: Uint8Array): Buffer[] {
  const all = Buffer.from(bytes);
  const found: Buffer[] = [];
  let at = 0;
  while (at < all.length) {
    if (all[at] !== 0x30 || at + 2 > all.length) throw malformed();
    let length = all[at + 1];
    let header = 2;
    if (length & 0x80) {
      const octets = length & 0x7f;
      if (octets === 0 || octets > 4 || at + 2 + octets > all.length) throw malformed();
      length = all.readUIntBE(at + 2, octets);
      header += octets;
    }
    if (at + header + length > all.length) throw malformed();
    found.push(all.subarray(at, at + header + length));
    at += header + length;
  }
  if (found.length === 0) throw malformed();
  return found;
}

function malformed(): Refusal {
  return new Refusal("validation", Refusal.USAGE, "the Workload API gave an SVID whose certificates do not read");
}

function pem(label: string, der: Buffer): string {
  const lines = der.toString("base64").match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}
